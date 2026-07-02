//! Pure format-conversion between the internal OpenAI-chat representation and the two other wire
//! formats Relay understands (Anthropic Messages, Google Gemini `generateContent`), plus the
//! new-api reasoning-effort model-name suffix convention.
//!
//! Everything here is a PURE function over JSON / [`ChatRequest`] / strings — no I/O, no state — so
//! each direction is unit-tested in isolation and the handlers/gateway just call these. Conversions
//! are TEXT-FIRST: `tool_use` blocks, images, and other non-text content degrade to their text (or
//! are dropped) rather than erroring, a documented partial. Token usage is always carried across so
//! accounting stays exact.
//!
//! Three surfaces use this module:
//! - INBOUND `POST /v1/messages`: an Anthropic Messages request is converted to a [`ChatRequest`],
//!   run through the existing pipeline, and the OpenAI-shaped answer is converted BACK to the
//!   Anthropic Messages response (blocks + `stop_reason` + `usage`), including the Anthropic SSE
//!   event framing for `stream:true`.
//! - OUTBOUND per channel (`format = claude | gemini`): the OpenAI-chat request is translated to
//!   the upstream's native wire format and its response translated back to OpenAI-chat.
//! - REASONING EFFORT: the `-high` / `-medium` / `-low` / `-thinking` model-name suffixes are
//!   stripped to the real model and mapped to the per-format reasoning parameter.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::gateway::{ChatMessage, ChatRequest};
use crate::{now_secs, random_alnum};

// ===========================================================================
// Reasoning effort (new-api model-name suffix convention)
// ===========================================================================

/// A reasoning-effort level parsed from a model-name suffix (`-high` / `-medium` / `-low`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effort {
    Low,
    Medium,
    High,
}

impl Effort {
    /// The canonical lowercase label injected as OpenAI `reasoning_effort`.
    pub fn as_str(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
        }
    }

    /// The Anthropic extended-thinking budget (tokens) this effort maps to — the new-api ladder
    /// (`low=1280`, `medium=2048`, `high=4096`). Budget MUST stay under `max_tokens`.
    pub fn thinking_budget(self) -> i64 {
        match self {
            Effort::Low => 1280,
            Effort::Medium => 2048,
            Effort::High => 4096,
        }
    }
}

/// A model name split into its real model plus an optional reasoning directive. When neither
/// `effort` nor `thinking` is set the suffix was absent and `base_model == model` verbatim, so a
/// plain model routes/prices/caches EXACTLY as before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reasoning {
    pub base_model: String,
    pub effort: Option<Effort>,
    /// `true` when the model carried the `-thinking` suffix (enable thinking at a default budget).
    pub thinking: bool,
}

impl Reasoning {
    /// Whether any reasoning directive was requested (a suffix was present).
    pub fn is_active(&self) -> bool {
        self.effort.is_some() || self.thinking
    }
}

/// Reconstruct a [`Reasoning`] directive from an already-resolved OpenAI `reasoning_effort` string
/// (the value carried on [`ChatRequest::reasoning_effort`]). `base_model` is left empty because the
/// callers that need the effort ladder (`chat_to_claude_request`) take the model separately.
pub fn reasoning_from_effort(effort: Option<&str>) -> Reasoning {
    let effort = match effort.map(|s| s.trim().to_ascii_lowercase()) {
        Some(ref e) if e == "low" => Some(Effort::Low),
        Some(ref e) if e == "medium" => Some(Effort::Medium),
        Some(ref e) if e == "high" => Some(Effort::High),
        _ => None,
    };
    Reasoning {
        base_model: String::new(),
        effort,
        thinking: false,
    }
}

/// Parse the new-api reasoning suffix off a model name. Recognizes `-high` / `-medium` / `-low`
/// (an [`Effort`]) and `-thinking` (enable thinking). An unsuffixed model is returned verbatim with
/// no directive, so this is a no-op for every existing model.
pub fn parse_reasoning(model: &str) -> Reasoning {
    if let Some(base) = model.strip_suffix("-thinking") {
        if !base.is_empty() {
            return Reasoning {
                base_model: base.to_string(),
                effort: None,
                thinking: true,
            };
        }
    }
    for (suffix, effort) in [
        ("-high", Effort::High),
        ("-medium", Effort::Medium),
        ("-low", Effort::Low),
    ] {
        if let Some(base) = model.strip_suffix(suffix) {
            if !base.is_empty() {
                return Reasoning {
                    base_model: base.to_string(),
                    effort: Some(effort),
                    thinking: false,
                };
            }
        }
    }
    Reasoning {
        base_model: model.to_string(),
        effort: None,
        thinking: false,
    }
}

// ===========================================================================
// Stop-reason maps (new-api reasonmap.go, natively)
// ===========================================================================

/// Anthropic `stop_reason` -> OpenAI `finish_reason`.
pub fn claude_stop_to_openai(reason: &str) -> &'static str {
    match reason.to_ascii_lowercase().as_str() {
        "end_turn" | "stop_sequence" => "stop",
        "max_tokens" => "length",
        "tool_use" => "tool_calls",
        "refusal" => "content_filter",
        _ => "stop",
    }
}

/// OpenAI `finish_reason` -> Anthropic `stop_reason`.
pub fn openai_finish_to_claude(reason: &str) -> &'static str {
    match reason.to_ascii_lowercase().as_str() {
        "stop" => "end_turn",
        "length" | "max_tokens" => "max_tokens",
        "tool_calls" => "tool_use",
        "content_filter" => "refusal",
        _ => "end_turn",
    }
}

/// Google Gemini `finishReason` -> OpenAI `finish_reason`. `STOP` is the normal terminator;
/// `MAX_TOKENS` maps to `length`; every safety/other reason maps to `content_filter`.
pub fn gemini_finish_to_openai(reason: &str) -> &'static str {
    match reason.to_ascii_uppercase().as_str() {
        "STOP" | "" => "stop",
        "MAX_TOKENS" => "length",
        _ => "content_filter",
    }
}

// ===========================================================================
// INBOUND: Anthropic Messages request -> internal ChatRequest
// ===========================================================================

/// An inbound `POST /v1/messages` body (the Anthropic Messages API shape). Only the fields Relay
/// acts on are typed; `system` and each message `content` accept EITHER a plain string OR the
/// Anthropic content-block array (text-first: only `text` blocks contribute).
#[derive(Debug, Deserialize)]
pub struct ClaudeMessagesRequest {
    pub model: String,
    #[serde(default)]
    pub system: Option<Value>,
    #[serde(default)]
    pub messages: Vec<ClaudeInMessage>,
    #[serde(default)]
    pub max_tokens: Option<i64>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub stream: Option<bool>,
}

/// One inbound Anthropic message (`role` is `user` | `assistant`; `content` is a string or a
/// content-block array).
#[derive(Debug, Deserialize)]
pub struct ClaudeInMessage {
    pub role: String,
    #[serde(default)]
    pub content: Value,
}

/// Extract the plain text of an Anthropic content value: a JSON string is itself; a block array
/// concatenates the `text` of every `{"type":"text","text":...}` block (newline-joined); anything
/// else is empty. This is the text-first contract — tool_use / image blocks contribute no text.
pub fn claude_text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => {
            let mut parts: Vec<String> = Vec::new();
            for b in blocks {
                let is_text = b.get("type").and_then(Value::as_str).map(|t| t == "text").unwrap_or(false);
                if is_text {
                    if let Some(t) = b.get("text").and_then(Value::as_str) {
                        parts.push(t.to_string());
                    }
                }
            }
            parts.join("\n")
        }
        _ => String::new(),
    }
}

/// Convert an Anthropic Messages request into the internal [`ChatRequest`]. The Anthropic `system`
/// (string or block array) becomes a leading `system` chat message; each Anthropic message becomes
/// a chat message with its text extracted. `max_tokens` / `temperature` / `stream` carry across.
pub fn claude_request_to_chat(req: &ClaudeMessagesRequest) -> ChatRequest {
    let mut messages: Vec<ChatMessage> = Vec::new();
    if let Some(sys) = &req.system {
        let text = claude_text_of(sys);
        if !text.is_empty() {
            messages.push(ChatMessage {
                role: "system".to_string(),
                content: text,
            });
        }
    }
    for m in &req.messages {
        messages.push(ChatMessage {
            role: m.role.clone(),
            content: claude_text_of(&m.content),
        });
    }
    ChatRequest {
        model: req.model.clone(),
        messages,
        temperature: req.temperature,
        max_tokens: req.max_tokens,
        stream: req.stream,
        stream_options: None,
        reasoning_effort: None,
    }
}

// ===========================================================================
// INBOUND: OpenAI chat.completion -> Anthropic Messages response
// ===========================================================================

/// Convert an OpenAI `chat.completion` JSON body into the Anthropic Messages RESPONSE shape: a
/// single `text` content block, the mapped `stop_reason`, and `usage {input_tokens, output_tokens}`.
/// `model` is echoed as the client-facing model. A malformed body degrades to an empty message
/// rather than erroring.
pub fn chat_completion_to_claude(openai_body: &str, model: &str) -> String {
    let v: Value = serde_json::from_str(openai_body).unwrap_or(Value::Null);
    let text = v["choices"][0]["message"]["content"].as_str().unwrap_or_default();
    let finish = v["choices"][0]["finish_reason"].as_str().unwrap_or("stop");
    let stop_reason = openai_finish_to_claude(finish);
    let input_tokens = v["usage"]["prompt_tokens"].as_i64().unwrap_or(0);
    let output_tokens = v["usage"]["completion_tokens"].as_i64().unwrap_or(0);
    let id = v["id"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("msg_{}", random_alnum(24)));
    json!({
        "id": id,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{ "type": "text", "text": text }],
        "stop_reason": stop_reason,
        "stop_sequence": Value::Null,
        "usage": { "input_tokens": input_tokens, "output_tokens": output_tokens },
    })
    .to_string()
}

/// Build the Anthropic SSE event stream for an already-known answer — the inbound `stream:true`
/// framing (`message_start` -> `content_block_start` -> N `content_block_delta` -> `content_block_stop`
/// -> `message_delta` -> `message_stop`). Deltas are whitespace-chunked so concatenation reproduces
/// `text` byte-for-byte. Each event carries BOTH the `event:` and `data:` lines Anthropic clients
/// expect. Fully deterministic — the Anthropic analogue of [`crate::gateway::content_to_sse`].
pub fn claude_sse_from_completion(
    model: &str,
    text: &str,
    input_tokens: i64,
    output_tokens: i64,
    openai_finish: &str,
) -> String {
    let id = format!("msg_{}", random_alnum(24));
    let stop_reason = openai_finish_to_claude(openai_finish);
    let mut out = String::new();

    let message_start = json!({
        "type": "message_start",
        "message": {
            "id": id,
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [],
            "stop_reason": Value::Null,
            "stop_sequence": Value::Null,
            "usage": { "input_tokens": input_tokens, "output_tokens": 0 },
        }
    });
    out.push_str(&claude_event("message_start", &message_start));
    out.push_str(&claude_event(
        "content_block_start",
        &json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "text", "text": "" } }),
    ));
    for token in text.split_inclusive(' ') {
        out.push_str(&claude_event(
            "content_block_delta",
            &json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": token } }),
        ));
    }
    out.push_str(&claude_event(
        "content_block_stop",
        &json!({ "type": "content_block_stop", "index": 0 }),
    ));
    out.push_str(&claude_event(
        "message_delta",
        &json!({
            "type": "message_delta",
            "delta": { "stop_reason": stop_reason, "stop_sequence": Value::Null },
            "usage": { "output_tokens": output_tokens },
        }),
    ));
    out.push_str(&claude_event("message_stop", &json!({ "type": "message_stop" })));
    out
}

/// One Anthropic SSE event: an `event:` line naming the type, its `data:` JSON, and the blank-line
/// terminator.
fn claude_event(event: &str, data: &Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

// ===========================================================================
// OUTBOUND: internal ChatRequest -> Anthropic Messages request
// ===========================================================================

/// Translate the internal OpenAI-chat request into an Anthropic Messages request body for a
/// `format = claude` upstream. `system` messages are hoisted into the Anthropic `system` string;
/// the rest map by role. `max_tokens` is REQUIRED by Anthropic, so a default is supplied. When a
/// reasoning directive is active it is injected as `thinking` (budget from the effort ladder) and
/// `max_tokens` is raised above the budget. Text-first: only message text is carried.
pub fn chat_to_claude_request(model: &str, req: &ChatRequest, reasoning: &Reasoning) -> Value {
    let mut system = String::new();
    let mut messages: Vec<Value> = Vec::new();
    for m in &req.messages {
        match m.role.as_str() {
            "system" => {
                if !system.is_empty() {
                    system.push('\n');
                }
                system.push_str(&m.content);
            }
            "assistant" => messages.push(json!({ "role": "assistant", "content": m.content })),
            // Any non-system, non-assistant role (user / tool / other) rides as a user turn.
            _ => messages.push(json!({ "role": "user", "content": m.content })),
        }
    }
    // Anthropic requires a positive max_tokens; default to a sane cap when the client omitted it.
    let mut max_tokens = req.max_tokens.filter(|m| *m > 0).unwrap_or(1024);
    let mut payload = json!({
        "model": model,
        "messages": messages,
        "stream": req.stream == Some(true),
    });
    if !system.is_empty() {
        payload["system"] = json!(system);
    }
    if let Some(t) = req.temperature {
        payload["temperature"] = json!(t);
    }
    // Reasoning: an explicit effort maps to a thinking budget; a bare `-thinking` uses medium.
    if reasoning.is_active() {
        let budget = reasoning.effort.map(Effort::thinking_budget).unwrap_or(2048);
        // Anthropic requires max_tokens > thinking budget; keep headroom for the answer.
        if max_tokens <= budget {
            max_tokens = budget + 1024;
        }
        payload["thinking"] = json!({ "type": "enabled", "budget_tokens": budget });
    }
    payload["max_tokens"] = json!(max_tokens);
    payload
}

/// Translate an Anthropic Messages RESPONSE body back into an OpenAI `chat.completion` JSON string
/// (the `format = claude` return path). The `content` text blocks are concatenated, `stop_reason`
/// maps to `finish_reason`, and `usage` maps to prompt/completion tokens. A malformed body degrades
/// to an empty assistant message.
pub fn claude_response_to_openai(claude_body: &str, model: &str) -> String {
    let v: Value = serde_json::from_str(claude_body).unwrap_or(Value::Null);
    let mut text = String::new();
    if let Some(blocks) = v["content"].as_array() {
        for b in blocks {
            if b.get("type").and_then(Value::as_str) == Some("text") {
                if let Some(t) = b.get("text").and_then(Value::as_str) {
                    text.push_str(t);
                }
            }
        }
    }
    let finish = openai_from_claude_stop(v["stop_reason"].as_str());
    let prompt_tokens = v["usage"]["input_tokens"].as_i64().unwrap_or(0);
    let completion_tokens = v["usage"]["output_tokens"].as_i64().unwrap_or(0);
    openai_completion_json(model, &text, finish, prompt_tokens, completion_tokens)
}

/// Map an OPTIONAL Anthropic stop_reason to an OpenAI finish_reason (absent => `stop`).
fn openai_from_claude_stop(reason: Option<&str>) -> &'static str {
    match reason {
        Some(r) => claude_stop_to_openai(r),
        None => "stop",
    }
}

// ===========================================================================
// OUTBOUND: internal ChatRequest -> Google Gemini generateContent
// ===========================================================================

/// Translate the internal OpenAI-chat request into a Google Gemini `generateContent` request body
/// for a `format = gemini` upstream. `system` messages become `systemInstruction`; user turns use
/// role `user` and assistant turns role `model`. `temperature` / `max_tokens` map onto
/// `generationConfig`. FUNCTION CALLING is unsupported (new-api's own note) — this is text-first.
pub fn chat_to_gemini_request(req: &ChatRequest, _reasoning: &Reasoning) -> Value {
    let mut system = String::new();
    let mut contents: Vec<Value> = Vec::new();
    for m in &req.messages {
        match m.role.as_str() {
            "system" => {
                if !system.is_empty() {
                    system.push('\n');
                }
                system.push_str(&m.content);
            }
            "assistant" => {
                contents.push(json!({ "role": "model", "parts": [{ "text": m.content }] }))
            }
            _ => contents.push(json!({ "role": "user", "parts": [{ "text": m.content }] })),
        }
    }
    let mut gen_config = serde_json::Map::new();
    if let Some(t) = req.temperature {
        gen_config.insert("temperature".to_string(), json!(t));
    }
    if let Some(m) = req.max_tokens.filter(|m| *m > 0) {
        gen_config.insert("maxOutputTokens".to_string(), json!(m));
    }
    let mut payload = json!({ "contents": contents });
    if !gen_config.is_empty() {
        payload["generationConfig"] = Value::Object(gen_config);
    }
    if !system.is_empty() {
        payload["systemInstruction"] = json!({ "parts": [{ "text": system }] });
    }
    payload
}

/// Translate a Gemini `generateContent` RESPONSE body back into an OpenAI `chat.completion` JSON
/// string (the `format = gemini` return path). The first candidate's `text` parts are concatenated,
/// `finishReason` maps to `finish_reason`, and `usageMetadata` maps to prompt/completion tokens. A
/// malformed body degrades to an empty assistant message.
pub fn gemini_response_to_openai(gemini_body: &str, model: &str) -> String {
    let v: Value = serde_json::from_str(gemini_body).unwrap_or(Value::Null);
    let mut text = String::new();
    if let Some(parts) = v["candidates"][0]["content"]["parts"].as_array() {
        for p in parts {
            if let Some(t) = p.get("text").and_then(Value::as_str) {
                text.push_str(t);
            }
        }
    }
    let finish = gemini_finish_to_openai(
        v["candidates"][0]["finishReason"].as_str().unwrap_or("STOP"),
    );
    let prompt_tokens = v["usageMetadata"]["promptTokenCount"].as_i64().unwrap_or(0);
    let completion_tokens = v["usageMetadata"]["candidatesTokenCount"].as_i64().unwrap_or(0);
    openai_completion_json(model, &text, finish, prompt_tokens, completion_tokens)
}

// ===========================================================================
// Shared OpenAI chat.completion builder
// ===========================================================================

/// Build a canonical OpenAI `chat.completion` JSON string for an assistant `text` answer — the
/// shared target shape of every `... -> openai` conversion so token accounting stays uniform.
fn openai_completion_json(
    model: &str,
    text: &str,
    finish_reason: &str,
    prompt_tokens: i64,
    completion_tokens: i64,
) -> String {
    json!({
        "id": format!("chatcmpl-{}", random_alnum(24)),
        "object": "chat.completion",
        "created": now_secs(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": text },
            "finish_reason": finish_reason,
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
    })
    .to_string()
}

/// Inject the OpenAI `reasoning_effort` field into an outbound OpenAI payload when a directive is
/// active. A bare `-thinking` (no explicit level) maps to `medium`. No-op when inactive, so the
/// existing OpenAI payload is byte-identical for every unsuffixed model.
pub fn apply_openai_reasoning(payload: &mut Value, reasoning: &Reasoning) {
    if let Some(effort) = reasoning.effort {
        payload["reasoning_effort"] = json!(effort.as_str());
    } else if reasoning.thinking {
        payload["reasoning_effort"] = json!("medium");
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

    fn no_reasoning() -> Reasoning {
        Reasoning {
            base_model: String::new(),
            effort: None,
            thinking: false,
        }
    }

    // --- reasoning suffix -------------------------------------------------

    #[test]
    fn parse_reasoning_strips_effort_and_thinking() {
        assert_eq!(
            parse_reasoning("gpt-5-high"),
            Reasoning { base_model: "gpt-5".to_string(), effort: Some(Effort::High), thinking: false }
        );
        assert_eq!(
            parse_reasoning("o3-mini-low"),
            Reasoning { base_model: "o3-mini".to_string(), effort: Some(Effort::Low), thinking: false }
        );
        assert_eq!(
            parse_reasoning("claude-opus-4-8-thinking"),
            Reasoning { base_model: "claude-opus-4-8".to_string(), effort: None, thinking: true }
        );
        // Medium.
        assert_eq!(parse_reasoning("gpt-5-medium").effort, Some(Effort::Medium));
    }

    #[test]
    fn parse_reasoning_is_noop_for_plain_models() {
        // A plain model is returned verbatim with no directive — the backward-compatible path.
        let r = parse_reasoning("gpt-4o");
        assert_eq!(r.base_model, "gpt-4o");
        assert!(!r.is_active());
        // A bare suffix with no base ("-high") is NOT treated as a directive.
        assert_eq!(parse_reasoning("-high").base_model, "-high");
        assert!(!parse_reasoning("-high").is_active());
    }

    #[test]
    fn openai_reasoning_injection_is_conditional() {
        let mut p = json!({ "model": "gpt-5", "messages": [] });
        apply_openai_reasoning(&mut p, &no_reasoning());
        assert!(p.get("reasoning_effort").is_none(), "no directive => byte-identical payload");
        apply_openai_reasoning(&mut p, &parse_reasoning("gpt-5-high"));
        assert_eq!(p["reasoning_effort"], json!("high"));
        // -thinking maps to medium for OpenAI.
        let mut p2 = json!({});
        apply_openai_reasoning(&mut p2, &parse_reasoning("gpt-5-thinking"));
        assert_eq!(p2["reasoning_effort"], json!("medium"));
    }

    // --- stop-reason maps -------------------------------------------------

    #[test]
    fn stop_reason_maps_round_trip() {
        assert_eq!(claude_stop_to_openai("end_turn"), "stop");
        assert_eq!(claude_stop_to_openai("max_tokens"), "length");
        assert_eq!(claude_stop_to_openai("tool_use"), "tool_calls");
        assert_eq!(openai_finish_to_claude("stop"), "end_turn");
        assert_eq!(openai_finish_to_claude("length"), "max_tokens");
        assert_eq!(openai_finish_to_claude("tool_calls"), "tool_use");
        assert_eq!(gemini_finish_to_openai("STOP"), "stop");
        assert_eq!(gemini_finish_to_openai("MAX_TOKENS"), "length");
        assert_eq!(gemini_finish_to_openai("SAFETY"), "content_filter");
    }

    // --- inbound Claude request -> chat ----------------------------------

    #[test]
    fn claude_text_extraction_is_text_first() {
        assert_eq!(claude_text_of(&json!("hello")), "hello");
        assert_eq!(
            claude_text_of(&json!([
                { "type": "text", "text": "a" },
                { "type": "image", "source": {} },
                { "type": "text", "text": "b" }
            ])),
            "a\nb"
        );
        assert_eq!(claude_text_of(&json!({ "type": "tool_use" })), "");
    }

    #[test]
    fn claude_request_to_chat_hoists_system_and_maps_roles() {
        let req: ClaudeMessagesRequest = serde_json::from_value(json!({
            "model": "claude-3-5-sonnet",
            "system": "be terse",
            "max_tokens": 128,
            "temperature": 0.4,
            "stream": true,
            "messages": [
                { "role": "user", "content": "hi" },
                { "role": "assistant", "content": [{ "type": "text", "text": "yo" }] }
            ]
        }))
        .unwrap();
        let chat = claude_request_to_chat(&req);
        assert_eq!(chat.model, "claude-3-5-sonnet");
        assert_eq!(chat.max_tokens, Some(128));
        assert_eq!(chat.temperature, Some(0.4));
        assert_eq!(chat.stream, Some(true));
        assert_eq!(chat.messages.len(), 3);
        assert_eq!(chat.messages[0].role, "system");
        assert_eq!(chat.messages[0].content, "be terse");
        assert_eq!(chat.messages[2].content, "yo");
    }

    // --- inbound OpenAI -> Claude response --------------------------------

    #[test]
    fn openai_completion_to_claude_response_shape() {
        let openai = json!({
            "id": "chatcmpl-x",
            "choices": [{ "message": { "role": "assistant", "content": "the answer" }, "finish_reason": "length" }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 5 }
        })
        .to_string();
        let claude: Value = serde_json::from_str(&chat_completion_to_claude(&openai, "claude-x")).unwrap();
        assert_eq!(claude["type"], "message");
        assert_eq!(claude["role"], "assistant");
        assert_eq!(claude["model"], "claude-x");
        assert_eq!(claude["content"][0]["type"], "text");
        assert_eq!(claude["content"][0]["text"], "the answer");
        assert_eq!(claude["stop_reason"], "max_tokens");
        assert_eq!(claude["usage"]["input_tokens"], 11);
        assert_eq!(claude["usage"]["output_tokens"], 5);
    }

    #[test]
    fn claude_inbound_round_trip_preserves_text() {
        // Anthropic request -> chat -> (imagine the pipeline echoes it) -> Anthropic response.
        let req: ClaudeMessagesRequest = serde_json::from_value(json!({
            "model": "claude-x",
            "messages": [{ "role": "user", "content": "ping" }],
            "max_tokens": 64
        }))
        .unwrap();
        let chat = claude_request_to_chat(&req);
        let openai = openai_completion_json("claude-x", "pong", "stop", 3, 2);
        let claude: Value = serde_json::from_str(&chat_completion_to_claude(&openai, &chat.model)).unwrap();
        assert_eq!(claude["content"][0]["text"], "pong");
        assert_eq!(claude["stop_reason"], "end_turn");
    }

    // --- inbound Claude SSE framing ---------------------------------------

    #[test]
    fn claude_sse_framing_has_all_events_and_reconstructs_text() {
        let sse = claude_sse_from_completion("claude-x", "hello there world", 4, 3, "stop");
        // The mandatory Anthropic event frames appear in order.
        for ev in [
            "event: message_start",
            "event: content_block_start",
            "event: content_block_delta",
            "event: content_block_stop",
            "event: message_delta",
            "event: message_stop",
        ] {
            assert!(sse.contains(ev), "missing {ev}");
        }
        // Concatenated text_delta payloads reproduce the answer.
        let mut rebuilt = String::new();
        let mut saw_stop_reason = false;
        for line in sse.lines() {
            let Some(payload) = line.strip_prefix("data: ") else { continue };
            let v: Value = serde_json::from_str(payload).unwrap();
            if v["type"] == "content_block_delta" {
                rebuilt.push_str(v["delta"]["text"].as_str().unwrap());
            }
            if v["type"] == "message_delta" {
                assert_eq!(v["delta"]["stop_reason"], "end_turn");
                assert_eq!(v["usage"]["output_tokens"], 3);
                saw_stop_reason = true;
            }
            if v["type"] == "message_start" {
                assert_eq!(v["message"]["usage"]["input_tokens"], 4);
            }
        }
        assert_eq!(rebuilt, "hello there world");
        assert!(saw_stop_reason);
    }

    // --- outbound Claude request/response ---------------------------------

    #[test]
    fn chat_to_claude_request_hoists_system_and_defaults_max_tokens() {
        let req = ChatRequest {
            model: "claude-x".to_string(),
            messages: vec![msg("system", "sys"), msg("user", "hi"), msg("assistant", "prev")],
            temperature: Some(0.7),
            max_tokens: None,
            stream: None,
            stream_options: None,
            reasoning_effort: None,
        };
        let out = chat_to_claude_request("claude-x", &req, &no_reasoning());
        assert_eq!(out["system"], "sys");
        assert_eq!(out["model"], "claude-x");
        assert_eq!(out["temperature"], json!(0.7));
        assert_eq!(out["stream"], json!(false));
        // max_tokens defaulted because the client omitted it (Anthropic requires it).
        assert_eq!(out["max_tokens"], json!(1024));
        let messages = out["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["role"], "user");
        assert_eq!(messages[0]["content"], "hi");
        assert_eq!(messages[1]["role"], "assistant");
    }

    #[test]
    fn chat_to_claude_request_injects_thinking_and_raises_max_tokens() {
        let req = ChatRequest {
            model: "claude-opus".to_string(),
            messages: vec![msg("user", "hi")],
            temperature: None,
            max_tokens: Some(100),
            stream: None,
            stream_options: None,
            reasoning_effort: None,
        };
        let out = chat_to_claude_request("claude-opus", &req, &parse_reasoning("claude-opus-high"));
        assert_eq!(out["thinking"]["type"], "enabled");
        assert_eq!(out["thinking"]["budget_tokens"], json!(4096));
        // max_tokens (100) was under the budget (4096) => raised above it.
        assert_eq!(out["max_tokens"], json!(4096 + 1024));
    }

    #[test]
    fn claude_response_to_openai_shape() {
        let claude = json!({
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "content": [
                { "type": "thinking", "thinking": "hmm" },
                { "type": "text", "text": "first " },
                { "type": "text", "text": "second" }
            ],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 9, "output_tokens": 4 }
        })
        .to_string();
        let openai: Value = serde_json::from_str(&claude_response_to_openai(&claude, "claude-x")).unwrap();
        assert_eq!(openai["object"], "chat.completion");
        assert_eq!(openai["choices"][0]["message"]["content"], "first second");
        assert_eq!(openai["choices"][0]["finish_reason"], "stop");
        assert_eq!(openai["usage"]["prompt_tokens"], 9);
        assert_eq!(openai["usage"]["completion_tokens"], 4);
        assert_eq!(openai["usage"]["total_tokens"], 13);
    }

    #[test]
    fn chat_claude_outbound_round_trip() {
        // chat -> claude request -> (echo as claude response) -> chat completion.
        let req = ChatRequest {
            model: "claude-x".to_string(),
            messages: vec![msg("user", "ping")],
            temperature: None,
            max_tokens: Some(64),
            stream: None,
            stream_options: None,
            reasoning_effort: None,
        };
        let claude_req = chat_to_claude_request("claude-x", &req, &no_reasoning());
        assert_eq!(claude_req["messages"][0]["content"], "ping");
        let claude_resp = json!({
            "content": [{ "type": "text", "text": "pong" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 2, "output_tokens": 1 }
        })
        .to_string();
        let openai: Value = serde_json::from_str(&claude_response_to_openai(&claude_resp, "claude-x")).unwrap();
        assert_eq!(openai["choices"][0]["message"]["content"], "pong");
    }

    // --- outbound Gemini request/response ---------------------------------

    #[test]
    fn chat_to_gemini_request_maps_roles_and_config() {
        let req = ChatRequest {
            model: "gemini-2".to_string(),
            messages: vec![msg("system", "sys"), msg("user", "hi"), msg("assistant", "prev")],
            temperature: Some(0.2),
            max_tokens: Some(256),
            stream: None,
            stream_options: None,
            reasoning_effort: None,
        };
        let out = chat_to_gemini_request(&req, &no_reasoning());
        assert_eq!(out["systemInstruction"]["parts"][0]["text"], "sys");
        assert_eq!(out["generationConfig"]["temperature"], json!(0.2));
        assert_eq!(out["generationConfig"]["maxOutputTokens"], json!(256));
        let contents = out["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 2);
        assert_eq!(contents[0]["role"], "user");
        assert_eq!(contents[0]["parts"][0]["text"], "hi");
        // OpenAI `assistant` becomes Gemini `model`.
        assert_eq!(contents[1]["role"], "model");
    }

    #[test]
    fn gemini_response_to_openai_shape() {
        let gemini = json!({
            "candidates": [{
                "content": { "role": "model", "parts": [{ "text": "part1 " }, { "text": "part2" }] },
                "finishReason": "MAX_TOKENS",
                "index": 0
            }],
            "usageMetadata": { "promptTokenCount": 7, "candidatesTokenCount": 8, "totalTokenCount": 15 }
        })
        .to_string();
        let openai: Value = serde_json::from_str(&gemini_response_to_openai(&gemini, "gemini-2")).unwrap();
        assert_eq!(openai["choices"][0]["message"]["content"], "part1 part2");
        assert_eq!(openai["choices"][0]["finish_reason"], "length");
        assert_eq!(openai["usage"]["prompt_tokens"], 7);
        assert_eq!(openai["usage"]["completion_tokens"], 8);
    }

    #[test]
    fn conversions_never_panic_on_garbage() {
        assert!(!chat_completion_to_claude("not json", "m").is_empty());
        assert!(!claude_response_to_openai("not json", "m").is_empty());
        assert!(!gemini_response_to_openai("not json", "m").is_empty());
    }
}
