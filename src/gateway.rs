//! The OpenAI-compatible chat-completion engine: request/response shapes, the deterministic
//! cache key, token estimation, the offline extractive STUB, and upstream forwarding.
//!
//! This module is transport-agnostic: it knows nothing about auth, rate-limiting, the store, or
//! audit (those live in the handler). It turns a parsed [`ChatRequest`] into a [`Completion`] —
//! either by forwarding to a configured upstream (reqwest + rustls) or, when none is configured,
//! by synthesizing a deterministic answer EXTRACTIVELY from the conversation so the estate
//! (Grimoire et al.) stays fully functional offline.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::config::{Upstream, STUB_MODEL};
use crate::now_secs;
use crate::random_alnum;

/// One chat message (`role` is `system` | `user` | `assistant`; `content` is plain text).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChatMessage {
    pub role: String,
    #[serde(default)]
    pub content: String,
}

/// An inbound `POST /v1/chat/completions` body. Only the fields Relay acts on are typed. When
/// `stream` is `true` the handler answers as Server-Sent Events (OpenAI `chat.completion.chunk`
/// deltas); otherwise it answers with a single non-streaming `chat.completion` JSON exactly as
/// before.
#[derive(Clone, Debug, Deserialize)]
pub struct ChatRequest {
    pub model: String,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub max_tokens: Option<i64>,
    #[serde(default)]
    pub stream: Option<bool>,
}

/// The result of serving one request: the full `chat.completion` JSON to return (and cache), plus
/// the token counts for the request log.
#[derive(Clone, Debug)]
pub struct Completion {
    pub body: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
}

/// Upstream forwarding failure (surfaced by the handler as a `502`).
#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("upstream request failed: {0}")]
    Upstream(String),
}

/// Deterministic cache key: lowercase-hex SHA-256 of the model, the sampling parameters
/// (`temperature`, `max_tokens`), and every message, separated by control bytes so distinct inputs
/// can never collide by concatenation. Folding the sampling parameters in means `temperature=0` and
/// `temperature=1.5` over the same messages get DISTINCT cache keys (they no longer share a cached
/// answer). An unset parameter hashes as the empty string, so a request that omits it keeps a
/// stable key.
pub fn prompt_hash(
    model: &str,
    messages: &[ChatMessage],
    temperature: Option<f64>,
    max_tokens: Option<i64>,
) -> String {
    let mut h = Sha256::new();
    h.update(model.as_bytes());
    h.update([0x1e]); // record separator
    h.update(fmt_opt_f64(temperature).as_bytes());
    h.update([0x1f]); // unit separator
    h.update(fmt_opt_i64(max_tokens).as_bytes());
    h.update([0x1e]);
    for m in messages {
        h.update(m.role.as_bytes());
        h.update([0x1f]); // unit separator
        h.update(m.content.as_bytes());
        h.update([0x1e]);
    }
    hex::encode(h.finalize())
}

/// Canonical, deterministic rendering of an optional sampling float for the cache key. `None` is
/// the empty string (distinct from any present value); a present value uses Rust's shortest
/// round-trip float formatting, so `0.0`→`"0"` and `1.5`→`"1.5"` never collide.
fn fmt_opt_f64(v: Option<f64>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

/// Canonical rendering of an optional integer sampling parameter for the cache key.
fn fmt_opt_i64(v: Option<i64>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

/// Coarse token estimate (~4 chars/token, min 1 for non-empty text). Good enough for the cost log;
/// when an upstream returns real `usage`, that is preferred over this estimate.
pub fn approx_tokens(text: &str) -> i64 {
    let chars = text.chars().count();
    if chars == 0 {
        0
    } else {
        ((chars as f64 / 4.0).ceil() as i64).max(1)
    }
}

/// Sum of [`approx_tokens`] across the prompt messages (role + content).
pub fn prompt_token_estimate(messages: &[ChatMessage]) -> i64 {
    messages
        .iter()
        .map(|m| approx_tokens(&m.role) + approx_tokens(&m.content))
        .sum()
}

/// Build the deterministic OFFLINE stub completion. The answer is synthesized EXTRACTIVELY: the
/// most relevant sentences from the system/context/earlier turns (ranked by keyword overlap with
/// the last user message) are echoed back under a clear stub banner. The response shape is exactly
/// OpenAI's `chat.completion`.
pub fn stub_completion(model: &str, messages: &[ChatMessage]) -> Completion {
    let question = last_user_message(messages);
    let context = gather_context(messages);
    let answer = synthesize_answer(&question, &context);
    let prompt_tokens = prompt_token_estimate(messages);
    let completion_tokens = approx_tokens(&answer);

    let body = json!({
        "id": format!("chatcmpl-{}", random_alnum(24)),
        "object": "chat.completion",
        "created": now_secs(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": answer },
            "finish_reason": "stop"
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens
        }
    })
    .to_string();

    Completion {
        body,
        prompt_tokens,
        completion_tokens,
    }
}

/// Forward the request to a configured upstream OpenAI-compatible endpoint and return its verbatim
/// `chat.completion` JSON. The client `model` is rewritten via the upstream model map; `stream` is
/// forced off. Token counts come from the upstream `usage` when present, else are estimated.
pub async fn forward_upstream(
    client: &reqwest::Client,
    upstream: &Upstream,
    req: &ChatRequest,
) -> Result<Completion, GatewayError> {
    let upstream_model = upstream.map_model(&req.model);
    let mut payload = json!({
        "model": upstream_model,
        "messages": req.messages,
        "stream": false,
    });
    if let Some(t) = req.temperature {
        payload["temperature"] = json!(t);
    }
    if let Some(m) = req.max_tokens {
        payload["max_tokens"] = json!(m);
    }

    let mut request = client.post(&upstream.url).json(&payload);
    if !upstream.key.is_empty() {
        request = request.bearer_auth(&upstream.key);
    }

    let resp = request
        .send()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    if !status.is_success() {
        return Err(GatewayError::Upstream(format!(
            "upstream returned {status}: {}",
            text.chars().take(200).collect::<String>()
        )));
    }

    // Pull token counts out of the upstream usage block when present; otherwise estimate.
    let (prompt_tokens, completion_tokens) = match serde_json::from_str::<serde_json::Value>(&text)
    {
        Ok(v) => {
            let usage = &v["usage"];
            (
                usage["prompt_tokens"]
                    .as_i64()
                    .unwrap_or_else(|| prompt_token_estimate(&req.messages)),
                usage["completion_tokens"].as_i64().unwrap_or(0),
            )
        }
        Err(e) => return Err(GatewayError::Upstream(format!("invalid upstream JSON: {e}"))),
    };

    Ok(Completion {
        body: text,
        prompt_tokens,
        completion_tokens,
    })
}

/// The model name to record / advertise for stub mode.
pub fn stub_model() -> &'static str {
    STUB_MODEL
}

// ---------------------------------------------------------------------------
// Streaming (Server-Sent Events)
// ---------------------------------------------------------------------------

/// Pull the assistant `content` and the `usage` token counts out of a full `chat.completion` JSON
/// body (a cached row or a freshly built stub). Missing fields degrade to empty / `0` rather than
/// erroring, so a streamed cache hit never 500s.
pub fn extract_content_and_usage(body: &str) -> (String, i64, i64) {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => {
            let content = v["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let prompt_tokens = v["usage"]["prompt_tokens"].as_i64().unwrap_or(0);
            let completion_tokens = v["usage"]["completion_tokens"].as_i64().unwrap_or(0);
            (content, prompt_tokens, completion_tokens)
        }
        Err(_) => (String::new(), 0, 0),
    }
}

/// Render a complete OpenAI-style SSE stream for an already-known `content` string: a first chunk
/// carrying the assistant `role`, one `delta.content` chunk per whitespace-delimited token (so a
/// streaming client surfaces the answer token-by-token and the concatenated deltas reproduce
/// `content` byte-for-byte), a final `finish_reason:"stop"` chunk, and the terminating
/// `data: [DONE]`. Deterministic — used for the stub and for streamed cache hits.
pub fn content_to_sse(model: &str, content: &str) -> String {
    let id = format!("chatcmpl-{}", random_alnum(24));
    let created = now_secs();
    let mut out = String::new();
    out.push_str(&sse_chunk(&id, created, model, json!({ "role": "assistant" }), None));
    // `split_inclusive(' ')` keeps each token's trailing space, so concatenation is lossless even
    // across newlines; an empty answer simply emits no content chunks.
    for token in content.split_inclusive(' ') {
        out.push_str(&sse_chunk(&id, created, model, json!({ "content": token }), None));
    }
    out.push_str(&sse_chunk(&id, created, model, json!({}), Some("stop")));
    out.push_str("data: [DONE]\n\n");
    out
}

/// One `data: {chunk}\n\n` SSE event with the `chat.completion.chunk` envelope.
fn sse_chunk(
    id: &str,
    created: i64,
    model: &str,
    delta: serde_json::Value,
    finish_reason: Option<&str>,
) -> String {
    let obj = json!({
        "id": id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": delta,
            "finish_reason": finish_reason,
        }],
    });
    format!("data: {obj}\n\n")
}

/// Forward a streaming request to the configured upstream (`stream:true`) and return the live
/// response so the handler can pass its SSE body straight through to the client. The client `model`
/// is rewritten via the upstream model map, exactly like [`forward_upstream`]. A connect failure or
/// non-2xx status is surfaced as [`GatewayError`] BEFORE any bytes are streamed (so the handler can
/// still answer `502`); once streaming begins the status is already committed.
pub async fn forward_upstream_stream(
    client: &reqwest::Client,
    upstream: &Upstream,
    req: &ChatRequest,
) -> Result<reqwest::Response, GatewayError> {
    let upstream_model = upstream.map_model(&req.model);
    let mut payload = json!({
        "model": upstream_model,
        "messages": req.messages,
        "stream": true,
    });
    if let Some(t) = req.temperature {
        payload["temperature"] = json!(t);
    }
    if let Some(m) = req.max_tokens {
        payload["max_tokens"] = json!(m);
    }

    let mut request = client.post(&upstream.url).json(&payload);
    if !upstream.key.is_empty() {
        request = request.bearer_auth(&upstream.key);
    }

    let resp = request
        .send()
        .await
        .map_err(|e| GatewayError::Upstream(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(GatewayError::Upstream(format!(
            "upstream returned {status}: {}",
            text.chars().take(200).collect::<String>()
        )));
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Extractive stub helpers
// ---------------------------------------------------------------------------

/// The text of the last `user` message (the question), trimmed.
fn last_user_message(messages: &[ChatMessage]) -> String {
    messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.content.trim().to_string())
        .unwrap_or_default()
}

/// Concatenated context: every message EXCEPT the final user turn (system primers, prior
/// assistant answers, earlier user turns) — the material the stub draws its answer from.
fn gather_context(messages: &[ChatMessage]) -> String {
    // Index of the last user message, so we can exclude exactly it.
    let last_user_idx = messages
        .iter()
        .enumerate()
        .rev()
        .find(|(_, m)| m.role == "user")
        .map(|(i, _)| i);
    let mut parts = Vec::new();
    for (i, m) in messages.iter().enumerate() {
        if Some(i) == last_user_idx {
            continue;
        }
        let t = m.content.trim();
        if !t.is_empty() {
            parts.push(t);
        }
    }
    parts.join(" ")
}

/// Synthesize the extractive answer: rank context sentences by keyword overlap with the question,
/// echo the best few under the stub banner. Fully deterministic.
fn synthesize_answer(question: &str, context: &str) -> String {
    const BANNER: &str = "[relay-stub: no upstream configured]";
    let keywords = keywords_of(question);
    let sentences = split_sentences(context);

    // Score sentences by overlap; keep original order, take the top 3 scoring > 0.
    let mut scored: Vec<(usize, usize, &str)> = sentences
        .iter()
        .enumerate()
        .map(|(idx, s)| (overlap_score(s, &keywords), idx, *s))
        .filter(|(score, _, _)| *score > 0)
        .collect();
    // Highest score first; ties broken by original order for determinism.
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut chosen: Vec<(usize, &str)> = scored.into_iter().take(3).map(|(_, i, s)| (i, s)).collect();
    chosen.sort_by_key(|(i, _)| *i);

    if chosen.is_empty() {
        if question.is_empty() {
            format!(
                "{BANNER}\nNo user message was provided. Configure RELAY_UPSTREAM_URL to forward \
                 to a real model."
            )
        } else {
            format!(
                "{BANNER}\nYou asked: {q}\nNo upstream model is configured and no supporting \
                 context was supplied, so this is a deterministic extractive stub rather than a \
                 generated answer.",
                q = one_line(question, 400)
            )
        }
    } else {
        let bullets = chosen
            .iter()
            .map(|(_, s)| format!("- {}", one_line(s, 300)))
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "{BANNER}\nAnswer assembled from the most relevant supplied context:\n{bullets}",
        )
    }
}

/// Lowercase content words of length > 2 (a tiny stopword-free keyword set).
fn keywords_of(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() > 2)
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

/// Count how many of `keywords` appear (as whole lowercased words) in `sentence`.
fn overlap_score(sentence: &str, keywords: &[String]) -> usize {
    let words: Vec<String> = keywords_of(sentence);
    keywords.iter().filter(|k| words.contains(k)).count()
}

/// Split text into trimmed, non-empty sentences on `.`/`!`/`?`/newline boundaries.
fn split_sentences(text: &str) -> Vec<&str> {
    text.split(|c| matches!(c, '.' | '!' | '?' | '\n'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Collapse whitespace to single spaces and cap at `max` chars (appending `…` when truncated).
fn one_line(s: &str, max: usize) -> String {
    let collapsed = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > max {
        let head: String = collapsed.chars().take(max).collect();
        format!("{}…", head.trim_end())
    } else {
        collapsed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(role: &str, content: &str) -> ChatMessage {
        ChatMessage {
            role: role.to_string(),
            content: content.to_string(),
        }
    }

    #[test]
    fn prompt_hash_is_order_sensitive_and_stable() {
        let a = vec![msg("user", "hello")];
        let b = vec![msg("user", "hello")];
        let c = vec![msg("user", "Hello")];
        assert_eq!(prompt_hash("m", &a, None, None), prompt_hash("m", &b, None, None));
        assert_ne!(prompt_hash("m", &a, None, None), prompt_hash("m", &c, None, None));
        assert_ne!(prompt_hash("m1", &a, None, None), prompt_hash("m2", &a, None, None));
    }

    #[test]
    fn prompt_hash_folds_in_sampling_params() {
        let m = vec![msg("user", "hello")];
        // temperature=0 and temperature=1.5 over identical messages must NOT collide.
        assert_ne!(
            prompt_hash("m", &m, Some(0.0), None),
            prompt_hash("m", &m, Some(1.5), None)
        );
        // max_tokens changes the key too.
        assert_ne!(
            prompt_hash("m", &m, Some(0.0), Some(16)),
            prompt_hash("m", &m, Some(0.0), Some(256))
        );
        // Omitting a parameter (None) is distinct from any present value, and stable.
        assert_ne!(
            prompt_hash("m", &m, None, None),
            prompt_hash("m", &m, Some(0.0), None)
        );
        assert_eq!(
            prompt_hash("m", &m, Some(0.7), Some(64)),
            prompt_hash("m", &m, Some(0.7), Some(64))
        );
    }

    #[test]
    fn stub_shape_is_openai_compatible() {
        let messages = vec![
            msg("system", "The capital of France is Paris. Berlin is in Germany."),
            msg("user", "What is the capital of France?"),
        ];
        let c = stub_completion("relay-stub", &messages);
        let v: serde_json::Value = serde_json::from_str(&c.body).unwrap();
        assert_eq!(v["object"], "chat.completion");
        assert_eq!(v["choices"][0]["message"]["role"], "assistant");
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
        let content = v["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.contains("[relay-stub: no upstream configured]"));
        // The most relevant context sentence (mentioning France/Paris) is echoed.
        assert!(content.to_lowercase().contains("paris"));
        assert!(c.prompt_tokens > 0);
        assert_eq!(
            v["usage"]["total_tokens"].as_i64().unwrap(),
            c.prompt_tokens + c.completion_tokens
        );
    }

    #[test]
    fn stub_handles_no_context() {
        let messages = vec![msg("user", "anything at all here")];
        let c = stub_completion("relay-stub", &messages);
        let v: serde_json::Value = serde_json::from_str(&c.body).unwrap();
        let content = v["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.contains("deterministic extractive stub"));
    }

    #[test]
    fn sse_reconstructs_content_and_terminates() {
        let content = "Hello there, general kenobi.\nA new line too.";
        let sse = content_to_sse("relay-stub", content);
        // Terminates with [DONE].
        assert!(sse.trim_end().ends_with("data: [DONE]"));

        // Parse each `data:` chunk; the role chunk first, deltas reconstruct the content exactly,
        // and the final chunk carries finish_reason="stop".
        let mut rebuilt = String::new();
        let mut saw_role = false;
        let mut saw_stop = false;
        for line in sse.lines().filter(|l| l.starts_with("data: ")) {
            let payload = line.trim_start_matches("data: ");
            if payload == "[DONE]" {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(payload).unwrap();
            assert_eq!(v["object"], "chat.completion.chunk");
            let delta = &v["choices"][0]["delta"];
            if delta["role"] == "assistant" {
                saw_role = true;
            }
            if let Some(c) = delta["content"].as_str() {
                rebuilt.push_str(c);
            }
            if v["choices"][0]["finish_reason"] == "stop" {
                saw_stop = true;
            }
        }
        assert!(saw_role, "first chunk must announce the assistant role");
        assert!(saw_stop, "a chunk must carry finish_reason=stop");
        assert_eq!(rebuilt, content, "concatenated deltas must reproduce the content");
    }

    #[test]
    fn extract_content_and_usage_reads_completion() {
        let messages = vec![
            msg("system", "Paris is the capital of France."),
            msg("user", "What is the capital of France?"),
        ];
        let c = stub_completion("relay-stub", &messages);
        let (content, pt, ct) = extract_content_and_usage(&c.body);
        assert!(content.to_lowercase().contains("paris"));
        assert_eq!(pt, c.prompt_tokens);
        assert_eq!(ct, c.completion_tokens);
        // Garbage body degrades to empty / zero, never panics.
        assert_eq!(extract_content_and_usage("not json"), (String::new(), 0, 0));
    }
}
