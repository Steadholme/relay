//! End-to-end flow for the format-conversion / reasoning-effort / token-group features over the
//! REAL router (no mocking of Relay internals). Upstreams are real local axum servers speaking the
//! native Anthropic / Gemini / OpenAI wire shapes, so the conversions are exercised on the wire.
//!
//! Covers:
//! - INBOUND Anthropic `POST /v1/messages` (non-stream + stream) against the offline stub,
//! - OUTBOUND `format=claude` and `format=gemini` channels (client speaks OpenAI throughout),
//! - reasoning-effort model-name suffix stripping + `reasoning_effort` injection,
//! - token-group scoped channel selection (a grouped key is fenced to its group),
//! - the pre-existing openai / no-group paths staying unchanged.

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::State as AxumState;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use relay::auth;
use relay::model::{ApiKey, Channel};
use relay::{app, build_dev_state, now_secs, AppState};
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Seed an active API key (optionally in a token group) and return its plaintext secret.
async fn seed_key_group(state: &AppState, group: &str) -> String {
    let secret = auth::new_api_key_secret();
    state
        .store
        .create_api_key(&ApiKey {
            id: format!("ak_{}", auth::hash_token(group).chars().take(6).collect::<String>()),
            name: "test".to_string(),
            key_hash: auth::hash_token(&secret),
            owner_sub: "u_test".to_string(),
            created_at: now_secs(),
            revoked_at: 0,
            budget_tokens: 0,
            budget_usd: 0.0,
            group: group.to_string(),
            token_quota: -1,
            expires_at: 0,
        })
        .await
        .unwrap();
    secret
}

fn channel(id: &str, base_url: &str, models: &str, format: &str, group: &str) -> Channel {
    Channel {
        id: id.to_string(),
        name: format!("name-{id}"),
        base_url: base_url.to_string(),
        api_key: "sk-upstream".to_string(),
        models: models.to_string(),
        model_mapping: String::new(),
        weight: 0,
        priority: 0,
        enabled: true,
        auto_ban: true,
        consecutive_failures: 0,
        last_error: String::new(),
        last_test_ms: 0,
        last_test_at: 0,
        cooldown_until: 0,
        format: format.to_string(),
        group: group.to_string(),
        created_at: 1,
    }
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn post_json(path: &str, secret: &str, payload: serde_json::Value) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(payload.to_string()))
        .unwrap()
}

type Seen = Arc<Mutex<Vec<serde_json::Value>>>;

// A fake Anthropic upstream: records the request body it received, answers the native Claude shape.
async fn fake_claude(AxumState(seen): AxumState<Seen>, body: String) -> axum::response::Response {
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    seen.lock().unwrap().push(v);
    Json(serde_json::json!({
        "id": "msg_up",
        "type": "message",
        "role": "assistant",
        "model": "claude-native",
        "content": [{ "type": "text", "text": "claude says hi" }],
        "stop_reason": "end_turn",
        "usage": { "input_tokens": 12, "output_tokens": 4 }
    }))
    .into_response()
}

// A fake Gemini upstream: records the request, answers the native generateContent shape.
async fn fake_gemini(AxumState(seen): AxumState<Seen>, body: String) -> axum::response::Response {
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    seen.lock().unwrap().push(v);
    Json(serde_json::json!({
        "candidates": [{
            "content": { "role": "model", "parts": [{ "text": "gemini says hi" }] },
            "finishReason": "STOP",
            "index": 0
        }],
        "usageMetadata": { "promptTokenCount": 9, "candidatesTokenCount": 6, "totalTokenCount": 15 }
    }))
    .into_response()
}

// A fake OpenAI upstream that echoes whether it received `reasoning_effort`.
async fn fake_openai(AxumState(seen): AxumState<Seen>, body: String) -> axum::response::Response {
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    seen.lock().unwrap().push(v);
    Json(serde_json::json!({
        "id": "chatcmpl-x", "object": "chat.completion", "created": 1, "model": "m",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": "ok" }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5 }
    }))
    .into_response()
}

async fn spawn(kind: &str) -> (String, Seen) {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let router = match kind {
        "claude" => Router::new().route("/v1/messages", post(fake_claude)),
        "gemini" => Router::new()
            .route("/v1beta/models/{model_action}", post(fake_gemini)),
        _ => Router::new().route("/v1/chat/completions", post(fake_openai)),
    }
    .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), seen)
}

// ---------------------------------------------------------------------------
// INBOUND Anthropic Messages (/v1/messages) — against the offline stub
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inbound_messages_non_stream_returns_anthropic_shape() {
    let state = build_dev_state();
    let secret = seed_key_group(&state, "").await;
    let router = app(state);
    let resp = router
        .oneshot(post_json(
            "/v1/messages",
            &secret,
            serde_json::json!({
                "model": "relay-stub",
                "system": "The capital of France is Paris.",
                "max_tokens": 64,
                "messages": [{ "role": "user", "content": "What is the capital of France?" }]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    // Anthropic Messages response framing.
    assert_eq!(v["type"], "message");
    assert_eq!(v["role"], "assistant");
    assert_eq!(v["model"], "relay-stub");
    assert_eq!(v["content"][0]["type"], "text");
    assert!(v["content"][0]["text"].as_str().unwrap().to_lowercase().contains("paris"));
    assert_eq!(v["stop_reason"], "end_turn");
    assert!(v["usage"]["input_tokens"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn inbound_messages_stream_emits_anthropic_sse() {
    let state = build_dev_state();
    let secret = seed_key_group(&state, "").await;
    let router = app(state);
    let resp = router
        .oneshot(post_json(
            "/v1/messages",
            &secret,
            serde_json::json!({
                "model": "relay-stub",
                "max_tokens": 64,
                "stream": true,
                "messages": [{ "role": "user", "content": "hello there" }]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(ct.starts_with("text/event-stream"), "streamed messages must be SSE, got {ct}");
    let sse = body_string(resp).await;
    for ev in ["event: message_start", "event: content_block_delta", "event: message_delta", "event: message_stop"] {
        assert!(sse.contains(ev), "missing Anthropic event {ev}");
    }
}

// ---------------------------------------------------------------------------
// OUTBOUND format channels — client speaks OpenAI throughout
// ---------------------------------------------------------------------------

#[tokio::test]
async fn outbound_claude_channel_translates_both_ways() {
    let state = build_dev_state();
    let secret = seed_key_group(&state, "").await;
    let (url, seen) = spawn("claude").await;
    state
        .store
        .create_channel(&channel("ch_c", &url, "gpt-4o", "claude", ""))
        .await
        .unwrap();
    let router = app(state);
    let resp = router
        .oneshot(post_json(
            "/v1/chat/completions",
            &secret,
            serde_json::json!({
                "model": "gpt-4o",
                "messages": [
                    { "role": "system", "content": "be nice" },
                    { "role": "user", "content": "hi" }
                ]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // The upstream received a native Anthropic request (system hoisted, max_tokens present).
    let up = seen.lock().unwrap()[0].clone();
    assert_eq!(up["system"], "be nice");
    assert_eq!(up["messages"][0]["role"], "user");
    assert!(up["max_tokens"].as_i64().unwrap() > 0);
    // The client got a normal OpenAI chat.completion back.
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["object"], "chat.completion");
    assert_eq!(v["choices"][0]["message"]["content"], "claude says hi");
    assert_eq!(v["choices"][0]["finish_reason"], "stop");
    assert_eq!(v["usage"]["prompt_tokens"], 12);
    assert_eq!(v["usage"]["completion_tokens"], 4);
}

#[tokio::test]
async fn outbound_gemini_channel_translates_both_ways() {
    let state = build_dev_state();
    let secret = seed_key_group(&state, "").await;
    let (url, seen) = spawn("gemini").await;
    state
        .store
        .create_channel(&channel("ch_g", &url, "gpt-4o", "gemini", ""))
        .await
        .unwrap();
    let router = app(state);
    let resp = router
        .oneshot(post_json(
            "/v1/chat/completions",
            &secret,
            serde_json::json!({
                "model": "gpt-4o",
                "messages": [
                    { "role": "system", "content": "sys" },
                    { "role": "user", "content": "hi" }
                ]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let up = seen.lock().unwrap()[0].clone();
    assert_eq!(up["systemInstruction"]["parts"][0]["text"], "sys");
    assert_eq!(up["contents"][0]["role"], "user");
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "gemini says hi");
    assert_eq!(v["usage"]["prompt_tokens"], 9);
    assert_eq!(v["usage"]["completion_tokens"], 6);
}

// ---------------------------------------------------------------------------
// Reasoning-effort suffix stripping + injection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn reasoning_suffix_strips_model_and_injects_effort() {
    let state = build_dev_state();
    let secret = seed_key_group(&state, "").await;
    let (url, seen) = spawn("openai").await;
    // The channel serves the REAL model name (no suffix); routing must strip `-high` to reach it.
    state
        .store
        .create_channel(&channel("ch_o", &url, "gpt-5", "openai", ""))
        .await
        .unwrap();
    let router = app(state);
    let resp = router
        .oneshot(post_json(
            "/v1/chat/completions",
            &secret,
            serde_json::json!({
                "model": "gpt-5-high",
                "messages": [{ "role": "user", "content": "hi" }]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "the -high suffix must resolve to the gpt-5 channel");
    let up = seen.lock().unwrap()[0].clone();
    // The upstream saw the REAL model + the injected reasoning_effort.
    assert_eq!(up["model"], "gpt-5");
    assert_eq!(up["reasoning_effort"], "high");
}

#[tokio::test]
async fn plain_model_injects_no_reasoning_effort() {
    // Backward-compat: an unsuffixed model forwards a byte-identical payload (no reasoning_effort).
    let state = build_dev_state();
    let secret = seed_key_group(&state, "").await;
    let (url, seen) = spawn("openai").await;
    state
        .store
        .create_channel(&channel("ch_o", &url, "gpt-4o", "openai", ""))
        .await
        .unwrap();
    let router = app(state);
    let resp = router
        .oneshot(post_json(
            "/v1/chat/completions",
            &secret,
            serde_json::json!({ "model": "gpt-4o", "messages": [{ "role": "user", "content": "hi" }] }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let up = seen.lock().unwrap()[0].clone();
    assert_eq!(up["model"], "gpt-4o");
    assert!(up.get("reasoning_effort").is_none(), "no suffix => no reasoning_effort injected");
}

// ---------------------------------------------------------------------------
// Token-group scoped channel selection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn grouped_key_is_fenced_to_its_group() {
    let state = build_dev_state();
    // A key in group "team-a"; two channels serve the same model but in different groups.
    let secret = seed_key_group(&state, "team-a").await;
    let (url_a, seen_a) = spawn("openai").await;
    let (url_b, seen_b) = spawn("openai").await;
    state
        .store
        .create_channel(&channel("ch_a", &url_a, "shared", "openai", "team-a"))
        .await
        .unwrap();
    state
        .store
        .create_channel(&channel("ch_b", &url_b, "shared", "openai", "team-b"))
        .await
        .unwrap();
    let router = app(state);
    // Fire several requests (UNIQUE prompts so the response cache never short-circuits the
    // upstream); every one must land on team-a's channel, never team-b's.
    for i in 0..8 {
        let resp = router
            .clone()
            .oneshot(post_json(
                "/v1/chat/completions",
                &secret,
                serde_json::json!({ "model": "shared", "messages": [{ "role": "user", "content": format!("hi {i}") }] }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert_eq!(seen_a.lock().unwrap().len(), 8, "the grouped key must use its own group's channel");
    assert_eq!(seen_b.lock().unwrap().len(), 0, "the grouped key must NEVER cross into another group");
}

#[tokio::test]
async fn key_in_missing_group_gets_503_not_a_wrong_channel() {
    // A key in a group with NO channel (and no default pool) has no candidate => 503.
    let state = build_dev_state();
    let secret = seed_key_group(&state, "orphan").await;
    let (url, _seen) = spawn("openai").await;
    state
        .store
        .create_channel(&channel("ch_a", &url, "shared", "openai", "team-a"))
        .await
        .unwrap();
    let router = app(state);
    let resp = router
        .oneshot(post_json(
            "/v1/chat/completions",
            &secret,
            serde_json::json!({ "model": "shared", "messages": [{ "role": "user", "content": "hi" }] }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["error"]["type"], "no_available_channel");
}
