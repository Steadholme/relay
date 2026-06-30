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

/// An inbound `POST /v1/chat/completions` body. Only the fields Relay acts on are typed; `stream`
/// is accepted but IGNORED (we always answer non-streaming, which OpenAI clients tolerate).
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

/// Deterministic cache key: lowercase-hex SHA-256 of the model plus every message, separated by
/// control bytes so distinct messages can never collide by concatenation.
pub fn prompt_hash(model: &str, messages: &[ChatMessage]) -> String {
    let mut h = Sha256::new();
    h.update(model.as_bytes());
    h.update([0x1e]); // record separator
    for m in messages {
        h.update(m.role.as_bytes());
        h.update([0x1f]); // unit separator
        h.update(m.content.as_bytes());
        h.update([0x1e]);
    }
    hex::encode(h.finalize())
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
        assert_eq!(prompt_hash("m", &a), prompt_hash("m", &b));
        assert_ne!(prompt_hash("m", &a), prompt_hash("m", &c));
        assert_ne!(prompt_hash("m1", &a), prompt_hash("m2", &a));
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
}
