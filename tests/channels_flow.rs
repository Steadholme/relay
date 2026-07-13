//! Channel-routing flow over the real router: selection, model_mapping rewrite, retry/failover,
//! auto-ban, `/v1/models` union, the no-channels backward-compat path, and the admin channel CRUD
//! guards. Upstreams are REAL local HTTP servers (an ephemeral axum listener) or dead sockets —
//! no mocking of Relay internals.

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::extract::State as AxumState;
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use relay::auth;
use relay::model::{ApiKey, Channel, AUTO_BAN_THRESHOLD};
use relay::{app, build_dev_state, now_secs, AppState};
use tower::ServiceExt;

/// A base_url that refuses connections immediately (nothing listens on tcpmux).
const DEAD_UPSTREAM: &str = "http://127.0.0.1:1";
const ECHOED_PROVIDER_SECRET: &str = "sk-upstream-secret";

/// Seed an active API key into the dev store and return its plaintext secret.
async fn seed_key(state: &AppState) -> String {
    let secret = auth::new_api_key_secret();
    state
        .store
        .create_api_key(&ApiKey {
            id: "ak_test".to_string(),
            name: "test".to_string(),
            key_hash: auth::hash_token(&secret),
            owner_sub: "u_test".to_string(),
            created_at: now_secs(),
            revoked_at: 0,
            budget_tokens: 0,
            budget_usd: 0.0,
            group: String::new(),
            token_quota: -1,
            expires_at: 0,
        })
        .await
        .unwrap();
    secret
}

/// A channel row with the routing knobs under test.
#[allow(clippy::too_many_arguments)] // Test fixture mirrors every routing selector explicitly.
fn channel(
    id: &str,
    base_url: &str,
    models: &str,
    mapping: &str,
    priority: i64,
    weight: i64,
    enabled: bool,
    auto_ban: bool,
) -> Channel {
    Channel {
        id: id.to_string(),
        name: format!("name-{id}"),
        base_url: base_url.to_string(),
        api_key: "sk-upstream-secret".to_string(),
        models: models.to_string(),
        model_mapping: mapping.to_string(),
        weight,
        priority,
        enabled,
        auto_ban,
        consecutive_failures: 0,
        last_error: String::new(),
        last_test_ms: 0,
        last_test_at: 0,
        cooldown_until: 0,
        format: String::new(),
        group: String::new(),
        created_at: 1,
    }
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn chat_request(secret: &str, payload: String) -> Request<Body> {
    Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(payload))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Fake upstream: a real local OpenAI-shaped server recording the models it saw.
// ---------------------------------------------------------------------------

type Seen = Arc<Mutex<Vec<String>>>;

async fn fake_chat(AxumState(seen): AxumState<Seen>, body: String) -> axum::response::Response {
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let model = v["model"].as_str().unwrap_or_default().to_string();
    seen.lock().unwrap().push(format!("chat:{model}"));
    if v["stream"].as_bool() == Some(true) {
        let sse = concat!(
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"},\"finish_reason\":null}]}\n\n",
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"fake-stream\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":7,\"total_tokens\":12}}\n\n",
            "data: [DONE]\n\n",
        );
        ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
    } else {
        Json(serde_json::json!({
            "id": "chatcmpl-fake",
            "object": "chat.completion",
            "created": 1,
            "model": model,
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "fake answer" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5 }
        }))
        .into_response()
    }
}

async fn fake_embeddings(
    AxumState(seen): AxumState<Seen>,
    body: String,
) -> axum::response::Response {
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let model = v["model"].as_str().unwrap_or_default().to_string();
    seen.lock().unwrap().push(format!("embed:{model}"));
    Json(serde_json::json!({
        "object": "list",
        "data": [{ "object": "embedding", "index": 0, "embedding": [0.25, 0.5] }],
        "model": model,
        "usage": { "prompt_tokens": 3, "total_tokens": 3 }
    }))
    .into_response()
}

/// A persistently failing upstream (500 — retryable).
async fn fake_chat_500() -> axum::response::Response {
    (StatusCode::INTERNAL_SERVER_ERROR, "upstream exploded").into_response()
}

/// A throttled upstream (429 — retryable, but must not count toward auto-ban).
async fn fake_chat_429() -> axum::response::Response {
    (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response()
}

/// A rejecting upstream (400 — NOT retryable: the request itself is at fault).
async fn fake_chat_400() -> axum::response::Response {
    (StatusCode::BAD_REQUEST, "bad request per upstream").into_response()
}

/// A redirecting endpoint. Provider clients must surface this response and never follow it to the
/// healthy handler, otherwise a post-preflight redirect could cross the egress boundary.
async fn fake_chat_redirect() -> axum::response::Response {
    (
        StatusCode::TEMPORARY_REDIRECT,
        [(header::LOCATION, "/v1/chat/completions")],
    )
        .into_response()
}

async fn fake_models_redirect() -> axum::response::Response {
    (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, "/v1/models")]).into_response()
}

/// A hostile Provider that echoes the received credential marker in its error body.
async fn fake_chat_echo_secret() -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        format!("rejected credential {ECHOED_PROVIDER_SECRET}"),
    )
        .into_response()
}

async fn fake_models(
    AxumState(seen): AxumState<Seen>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    seen.lock()
        .unwrap()
        .push(format!("catalog:{authorization}"));
    Json(serde_json::json!({
        "object": "list",
        "data": [
            { "id": "model-b" },
            { "id": "model-a" },
            { "id": "model-b" },
            { "id": "invalid model" }
        ]
    }))
    .into_response()
}

async fn fake_models_echo_secret() -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        format!("catalog rejected credential {ECHOED_PROVIDER_SECRET}"),
    )
        .into_response()
}

async fn fake_models_too_large() -> axum::response::Response {
    let oversized = "m".repeat(1_048_600);
    (
        [(header::CONTENT_TYPE, "application/json")],
        format!(r#"{{"data":[{{"id":"{oversized}"}}]}}"#),
    )
        .into_response()
}

async fn fake_claude_models(
    AxumState(seen): AxumState<Seen>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    seen.lock().unwrap().push(format!("claude-catalog:{key}"));
    Json(serde_json::json!({
        "data": [{ "id": "claude-model" }],
        "has_more": true,
        "last_id": "claude-model"
    }))
    .into_response()
}

async fn fake_gemini_models(
    AxumState(seen): AxumState<Seen>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> axum::response::Response {
    let key = headers
        .get("x-goog-api-key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    seen.lock()
        .unwrap()
        .push(format!("gemini-catalog:{key}:{}", uri.query().unwrap_or_default()));
    Json(serde_json::json!({
        "models": [
            { "name": "models/gemini-chat", "supportedGenerationMethods": ["generateContent"] },
            { "name": "models/gemini-embed", "supportedGenerationMethods": ["embedContent"] }
        ]
    }))
    .into_response()
}

/// Serve the fake upstream on an ephemeral local port. Routes:
/// - `/v1/...` — the healthy recorder,
/// - `/flaky/v1/chat/completions` — always 500,
/// - `/throttled/v1/chat/completions` — always 429,
/// - `/bad/v1/chat/completions` — always 400.
/// - `/redirect/v1/chat/completions` — redirects toward the healthy handler.
/// - `/echo/v1/chat/completions` — rejects while echoing a credential marker.
async fn spawn_fake_upstream() -> (String, Seen) {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let router = Router::new()
        .route("/v1/chat/completions", post(fake_chat))
        .route("/v1/models", get(fake_models))
        .route("/v1/embeddings", post(fake_embeddings))
        .route("/flaky/v1/chat/completions", post(fake_chat_500))
        .route("/throttled/v1/chat/completions", post(fake_chat_429))
        .route("/bad/v1/chat/completions", post(fake_chat_400))
        .route("/redirect/v1/chat/completions", post(fake_chat_redirect))
        .route("/redirect/v1/models", get(fake_models_redirect))
        .route("/echo/v1/chat/completions", post(fake_chat_echo_secret))
        .route("/echo/v1/models", get(fake_models_echo_secret))
        .route("/large/v1/models", get(fake_models_too_large))
        .route("/claude/v1/models", get(fake_claude_models))
        .route("/gemini/v1beta/models", get(fake_gemini_models))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (format!("http://{addr}"), seen)
}

// ---------------------------------------------------------------------------
// Routing: selection + model_mapping + cache + retry + auto-ban
// ---------------------------------------------------------------------------

#[tokio::test]
async fn provider_runtime_never_follows_redirects() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel(
            "ch_redirect",
            &format!("{url}/redirect"),
            "model-a",
            "",
            0,
            100,
            true,
            true,
        ))
        .await
        .unwrap();

    let response = app(state)
        .oneshot(chat_request(
            &secret,
            serde_json::json!({
                "model": "model-a",
                "messages": [{ "role": "user", "content": "ping" }]
            })
            .to_string(),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(
        seen.lock().unwrap().is_empty(),
        "the Provider client must not follow a redirect to the healthy handler"
    );
}

#[tokio::test]
async fn provider_error_body_never_reaches_store_json_or_html() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, _seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel(
            "ch_echo",
            &format!("{url}/echo"),
            "model-a",
            "",
            0,
            100,
            true,
            true,
        ))
        .await
        .unwrap();
    let router = app(state.clone());

    let response = router
        .clone()
        .oneshot(chat_request(
            &secret,
            serde_json::json!({
                "model": "model-a",
                "messages": [{ "role": "user", "content": "ping" }]
            })
            .to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(!body_string(response).await.contains(ECHOED_PROVIDER_SECRET));
    let stored = state.store.find_channel("ch_echo").await.unwrap().unwrap();
    assert!(!stored.last_error.contains(ECHOED_PROVIDER_SECRET));
    assert!(stored.last_error.contains("auth_rejected"));

    let (cookie, token) = csrf_pair();
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/channels/ch_echo/test.json",
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_string(response).await;
    assert!(!json.contains(ECHOED_PROVIDER_SECRET));
    assert!(json.contains("auth_rejected"));

    let response = router
        .oneshot(
            Request::get("/admin/providers")
                .header("x-auth-subject", "u_admin")
                .header("x-auth-email", "admin@w33d.xyz")
                .header("x-auth-groups", "admins")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = body_string(response).await;
    assert!(!html.contains(ECHOED_PROVIDER_SECRET));
    assert!(html.contains("auth_rejected"));
}

#[tokio::test]
async fn channel_routes_rewrites_model_and_caches() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel(
            "ch_a",
            &url,
            "alias",
            "alias=real-model",
            0,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    let router = app(state.clone());

    let payload =
        r#"{"model":"alias","messages":[{"role":"user","content":"route me please"}]}"#.to_string();
    let resp = router
        .clone()
        .oneshot(chat_request(&secret, payload.clone()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body1 = body_string(resp).await;
    let v: serde_json::Value = serde_json::from_str(&body1).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "fake answer");
    // The channel's model_mapping rewrote the requested model for the upstream.
    assert_eq!(seen.lock().unwrap().as_slice(), ["chat:real-model"]);

    // The request log records the CLIENT model (the alias), not the upstream one.
    let log = state.store.list_request_log("u_test").await.unwrap();
    assert_eq!(log[0].model, "alias");
    assert!(!log[0].cached);

    // Success reset the channel's health counters.
    let c = state.store.find_channel("ch_a").await.unwrap().unwrap();
    assert_eq!(c.consecutive_failures, 0);
    assert!(c.last_error.is_empty());

    // The response cache keeps working through channel routing: the identical request is a
    // byte-identical hit and never touches the upstream again.
    let resp2 = router
        .clone()
        .oneshot(chat_request(&secret, payload))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(body_string(resp2).await, body1);
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "cache hit must not re-contact the upstream"
    );
}

#[tokio::test]
async fn retry_falls_through_to_lower_priority_channel() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, seen) = spawn_fake_upstream().await;
    // The top tier always 500s; the lower tier is healthy.
    state
        .store
        .create_channel(&channel(
            "ch_flaky",
            &format!("{url}/flaky"),
            "m",
            "",
            10,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    state
        .store
        .create_channel(&channel("ch_ok", &url, "m", "", 0, 0, true, true))
        .await
        .unwrap();
    let router = app(state.clone());

    let resp = router
        .clone()
        .oneshot(chat_request(
            &secret,
            r#"{"model":"m","messages":[{"role":"user","content":"failover please"}]}"#.to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the retry must serve from the healthy tier"
    );
    assert_eq!(seen.lock().unwrap().as_slice(), ["chat:m"]);

    // The failed channel accrued exactly one consecutive failure; the healthy one none.
    let flaky = state.store.find_channel("ch_flaky").await.unwrap().unwrap();
    assert_eq!(flaky.consecutive_failures, 1);
    assert!(flaky.last_error.contains("500"));
    assert!(flaky.enabled, "one failure must not ban");
    let ok = state.store.find_channel("ch_ok").await.unwrap().unwrap();
    assert_eq!(ok.consecutive_failures, 0);
}

#[tokio::test]
async fn throttle_429_fails_over_to_sibling() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, seen) = spawn_fake_upstream().await;
    // The top tier is rate-limited; the lower tier is healthy and should serve the request.
    state
        .store
        .create_channel(&channel(
            "ch_throttled",
            &format!("{url}/throttled"),
            "m",
            "",
            10,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    state
        .store
        .create_channel(&channel("ch_ok", &url, "m", "", 0, 0, true, true))
        .await
        .unwrap();
    let router = app(state.clone());

    let resp = router
        .clone()
        .oneshot(chat_request(
            &secret,
            r#"{"model":"m","messages":[{"role":"user","content":"rate limit failover please"}]}"#
                .to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "429 must fail over to the healthy sibling"
    );
    assert_eq!(seen.lock().unwrap().as_slice(), ["chat:m"]);

    let throttled = state
        .store
        .find_channel("ch_throttled")
        .await
        .unwrap()
        .unwrap();
    assert!(
        throttled.cooldown_until > now_secs(),
        "429 must stamp a short cooldown"
    );
    assert_eq!(
        throttled.consecutive_failures, 0,
        "429 must not count as a failure"
    );
    assert!(
        throttled.last_error.is_empty(),
        "429 body must not be stored as last_error"
    );
    assert!(
        throttled.enabled,
        "429 must not disable a healthy-but-throttled channel"
    );
    let ok = state.store.find_channel("ch_ok").await.unwrap().unwrap();
    assert_eq!(ok.consecutive_failures, 0);
}

#[tokio::test]
async fn throttle_never_permanent_bans_single_channel() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, _seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel(
            "ch_throttled",
            &format!("{url}/throttled"),
            "m",
            "",
            0,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    let router = app(state.clone());

    for i in 1..=(AUTO_BAN_THRESHOLD + 1) {
        let resp = router
            .clone()
            .oneshot(chat_request(
                &secret,
                format!(
                    r#"{{"model":"m","messages":[{{"role":"user","content":"throttle {i}"}}]}}"#
                ),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "attempt {i} must surface 502"
        );
        let c = state
            .store
            .find_channel("ch_throttled")
            .await
            .unwrap()
            .unwrap();
        assert!(c.enabled, "429 must never auto-disable the channel");
        assert_eq!(c.consecutive_failures, 0, "429 must not bump failure count");
        assert!(
            c.cooldown_until > now_secs(),
            "each 429 should refresh cooldown"
        );
    }
}

#[tokio::test]
async fn non_retryable_4xx_does_not_fail_over() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel(
            "ch_bad",
            &format!("{url}/bad"),
            "m",
            "",
            10,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    state
        .store
        .create_channel(&channel("ch_ok", &url, "m", "", 0, 0, true, true))
        .await
        .unwrap();
    let router = app(state.clone());

    let resp = router
        .clone()
        .oneshot(chat_request(
            &secret,
            r#"{"model":"m","messages":[{"role":"user","content":"a 4xx is my own fault"}]}"#
                .to_string(),
        ))
        .await
        .unwrap();
    // A 4xx means the request itself was rejected — another channel won't fix it: 502, no retry.
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(
        seen.lock().unwrap().is_empty(),
        "the healthy channel must never be tried"
    );
    let bad = state.store.find_channel("ch_bad").await.unwrap().unwrap();
    assert_eq!(bad.consecutive_failures, 1);
}

#[tokio::test]
async fn auto_ban_trips_after_three_consecutive_failures() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    // The only channel for `m` refuses connections; auto_ban is on.
    state
        .store
        .create_channel(&channel(
            "ch_dead",
            DEAD_UPSTREAM,
            "m",
            "",
            0,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    // A second dead channel WITHOUT auto_ban, on its own model.
    state
        .store
        .create_channel(&channel(
            "ch_manual",
            DEAD_UPSTREAM,
            "m2",
            "",
            0,
            0,
            true,
            false,
        ))
        .await
        .unwrap();
    let router = app(state.clone());

    let make = |model: &str| {
        chat_request(
            &secret,
            format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"burn"}}]}}"#),
        )
    };

    for i in 1..=3 {
        let resp = router.clone().oneshot(make("m")).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "attempt {i} must 502"
        );
        let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
        assert_eq!(v["error"]["type"], "upstream_error");
    }
    let c = state.store.find_channel("ch_dead").await.unwrap().unwrap();
    assert!(
        !c.enabled,
        "the third consecutive failure must auto-disable the channel"
    );
    assert_eq!(c.consecutive_failures, 3);
    assert!(c.is_auto_banned());

    // With the only channel banned, the model has NO candidates: 503 no_available_channel.
    let resp = router.clone().oneshot(make("m")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["error"]["type"], "no_available_channel");

    // auto_ban=false: the counter climbs but the channel is never disabled.
    for _ in 0..3 {
        let resp = router.clone().oneshot(make("m2")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }
    let manual = state
        .store
        .find_channel("ch_manual")
        .await
        .unwrap()
        .unwrap();
    assert!(manual.enabled, "auto_ban=false must never auto-disable");
    assert_eq!(manual.consecutive_failures, 3);
}

// ---------------------------------------------------------------------------
// Streaming + embeddings ride the same channel selection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn streaming_routes_through_the_channel_and_records_usage() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel(
            "ch_a",
            &url,
            "alias",
            "alias=real-model",
            0,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    let router = app(state.clone());

    let resp = router
        .clone()
        .oneshot(chat_request(
            &secret,
            r#"{"model":"alias","stream":true,"messages":[{"role":"user","content":"stream me"}]}"#
                .to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );
    let body = body_string(resp).await;
    // The upstream SSE passes through verbatim, and the mapping applied on the stream path too.
    assert!(body.contains("fake-stream"));
    assert!(body.trim_end().ends_with("data: [DONE]"));
    assert_eq!(seen.lock().unwrap().as_slice(), ["chat:real-model"]);

    // The teed accounting recorded the upstream's explicit usage chunk (5 + 7 tokens).
    for _ in 0..200 {
        let u = state.store.usage_since("ak_test", 0).await.unwrap();
        if u.tokens > 0 {
            assert_eq!(u.tokens, 12);
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("stream usage was never recorded");
}

#[tokio::test]
async fn embeddings_route_through_the_channel_with_mapping() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let (url, seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel(
            "ch_e",
            &url,
            "embed-model",
            "embed-model=real-embed",
            0,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    let router = app(state.clone());

    let req = Request::post("/v1/embeddings")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(
            r#"{"model":"embed-model","input":"vectorize me"}"#,
        ))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["object"], "list");
    assert_eq!(v["data"][0]["embedding"][0], 0.25);
    assert_eq!(seen.lock().unwrap().as_slice(), ["embed:real-embed"]);
    let c = state.store.find_channel("ch_e").await.unwrap().unwrap();
    assert_eq!(c.consecutive_failures, 0);
}

// ---------------------------------------------------------------------------
// /v1/models union + backward compatibility
// ---------------------------------------------------------------------------

#[tokio::test]
async fn models_lists_union_of_enabled_channels() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    state
        .store
        .create_channel(&channel(
            "ch_1",
            "http://a",
            "gpt-4o,fast",
            "",
            0,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    state
        .store
        .create_channel(&channel(
            "ch_2",
            "http://b",
            "fast,extra",
            "",
            5,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    state
        .store
        .create_channel(&channel(
            "ch_3", "http://c", "hidden", "", 0, 0, false, true,
        ))
        .await
        .unwrap();

    let req = Request::get("/v1/models")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::empty())
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    // Sorted union, deduped, DISABLED channels excluded.
    assert_eq!(ids, vec!["extra", "fast", "gpt-4o"]);
}

#[tokio::test]
async fn no_channel_rows_keeps_the_original_stub_path() {
    // BACKWARD COMPAT: with zero channel rows the gateway serves the env/stub path unchanged —
    // the deterministic stub completion and the stub model advertisement.
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state);

    let resp = router
        .clone()
        .oneshot(chat_request(
            &secret,
            r#"{"model":"relay-stub","messages":[{"role":"user","content":"no channels here"}]}"#
                .to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert!(v["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .contains("[relay-stub: no upstream configured]"));

    let req = Request::get("/v1/models")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["relay-stub", "relay-embed-stub"]);
}

// ---------------------------------------------------------------------------
// Admin channel CRUD: gated by require_admin + CSRF, audited, key never leaks
// ---------------------------------------------------------------------------

/// A `__Host-csrf` cookie + matching hidden-field token, for the double-submit POSTs.
fn csrf_pair() -> (String, String) {
    let token = auth::new_csrf_token();
    (format!("__Host-csrf={token}"), token)
}

fn admin_post(uri: &str, cookie: &str, form: String) -> Request<Body> {
    Request::post(uri)
        .header("x-auth-subject", "u_admin")
        .header("x-auth-email", "admin@w33d.xyz")
        .header("x-auth-groups", "admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie.to_string())
        .body(Body::from(form))
        .unwrap()
}

#[tokio::test]
async fn admin_channel_crud_guards_and_lifecycle() {
    let state = build_dev_state();
    let (url, _seen) = spawn_fake_upstream().await;
    let router = app(state.clone());

    // Non-admin cannot create: 403 even with a valid CSRF pair.
    let (cookie, token) = csrf_pair();
    let req = Request::post("/admin/channels")
        .header("x-auth-groups", "readers")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!(
            "csrf_token={token}&name=x&base_url=http%3A%2F%2Fx"
        )))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Admin but missing CSRF => 400.
    let req = Request::post("/admin/channels")
        .header("x-auth-groups", "admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("name=x&base_url=http%3A%2F%2Fx"))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // Admin + CSRF but missing required fields => 400.
    let (cookie, token) = csrf_pair();
    let req = admin_post(
        "/admin/channels",
        &cookie,
        format!("csrf_token={token}&name=&base_url="),
    );
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // The first Provider explicitly acknowledges that publishing switches Relay into channel mode.
    let (cookie, token) = csrf_pair();
    let req = admin_post(
        "/admin/channels",
        &cookie,
        format!("csrf_token={token}&name=unconfirmed&base_url={url}&models=gpt-4o&enabled=on"),
    );
    let response = router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(response)
        .await
        .contains("first Provider requires confirmation"));
    assert!(state.store.list_channels().await.unwrap().is_empty());

    // Create.
    let (cookie, token) = csrf_pair();
    let form = format!(
        "csrf_token={token}&name=openai-primary&base_url={url}&\
         api_key=sk-supersecretvalue123&models=gpt-4o%2Cfast&model_mapping=fast%3Dgpt-4o-mini&\
         priority=7&weight=42&enabled=on&auto_ban=on&confirm_channel_mode=on"
    );
    let resp = router
        .clone()
        .oneshot(admin_post("/admin/channels", &cookie, form))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/admin/providers");
    let listed = state.store.list_channels().await.unwrap();
    assert_eq!(listed.len(), 1);
    let c = &listed[0];
    assert_eq!(c.name, "openai-primary");
    assert_eq!(c.base_url, url);
    assert_eq!(c.models, "gpt-4o,fast");
    assert_eq!(c.model_mapping, "fast=gpt-4o-mini");
    assert_eq!(c.priority, 7);
    assert_eq!(c.weight, 42);
    assert!(c.enabled && c.auto_ban);
    assert!(c.last_test_ms >= 1 && c.last_test_at > 0);
    let id = c.id.clone();

    // The dashboard lists the channel; the api_key plaintext NEVER renders.
    let req = Request::get("/admin/providers")
        .header("x-auth-groups", "admins")
        .header("x-auth-email", "admin@w33d.xyz")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("openai-primary"));
    assert!(page.contains("enabled"));
    assert!(
        !page.contains("sk-supersecretvalue123"),
        "the upstream key must be masked"
    );

    // Edit page: admin-only, prefilled, no key echo.
    let req = Request::get(format!("/admin/channels/{id}"))
        .header("x-auth-groups", "readers")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let req = Request::get(format!("/admin/channels/{id}"))
        .header("x-auth-groups", "admins")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains(&url));
    assert!(!page.contains("sk-supersecretvalue123"));

    // Update: rename + retier; a BLANK api_key keeps the stored secret.
    let (cookie, token) = csrf_pair();
    let form = format!(
        "csrf_token={token}&name=renamed&base_url={url}&api_key=&\
         models=gpt-4o&model_mapping=&priority=1&weight=0&enabled=on&auto_ban=on"
    );
    let resp = router
        .clone()
        .oneshot(admin_post(&format!("/admin/channels/{id}"), &cookie, form))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/admin/providers");
    let c = state.store.find_channel(&id).await.unwrap().unwrap();
    assert_eq!(c.name, "renamed");
    assert_eq!(c.priority, 1);
    assert_eq!(
        c.api_key, "sk-supersecretvalue123",
        "blank key on edit keeps the stored one"
    );

    // Connectivity-affecting edits are verified before mutation; a failed endpoint remains out.
    let (cookie, token) = csrf_pair();
    let form = format!(
        "csrf_token={token}&name=unverified-edit&base_url={DEAD_UPSTREAM}&api_key=&\
         models=gpt-4o&model_mapping=&priority=1&weight=0&enabled=on&auto_ban=on"
    );
    let resp = router
        .clone()
        .oneshot(admin_post(&format!("/admin/channels/{id}"), &cookie, form))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let c = state.store.find_channel(&id).await.unwrap().unwrap();
    assert_eq!(c.name, "renamed");
    assert_eq!(c.base_url, url);

    // Toggle: disable, then re-enable (which resets the failure counter).
    state
        .store
        .record_channel_failure(&id, "boom")
        .await
        .unwrap();
    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_post(
            &format!("/admin/channels/{id}/toggle"),
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/admin/providers");
    let c = state.store.find_channel(&id).await.unwrap().unwrap();
    assert!(!c.enabled);
    assert_eq!(c.consecutive_failures, 1, "disable preserves the counter");
    let (cookie, token) = csrf_pair();
    router
        .clone()
        .oneshot(admin_post(
            &format!("/admin/channels/{id}/toggle"),
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    let c = state.store.find_channel(&id).await.unwrap().unwrap();
    assert!(c.enabled);
    assert_eq!(c.consecutive_failures, 0, "re-enable resets the counter");

    // Toggle without CSRF is rejected; non-admin delete is rejected.
    let req = Request::post(format!("/admin/channels/{id}/toggle"))
        .header("x-auth-groups", "admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(""))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let (cookie, token) = csrf_pair();
    let req = Request::post(format!("/admin/channels/{id}/delete"))
        .header("x-auth-groups", "readers")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}")))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Delete.
    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_post(
            &format!("/admin/channels/{id}/delete"),
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/admin/providers");
    assert!(state.store.list_channels().await.unwrap().is_empty());
}

#[tokio::test]
async fn provider_preflight_is_stateless_and_publish_repeats_the_probe() {
    let state = build_dev_state();
    let (url, _seen) = spawn_fake_upstream().await;
    let router = app(state.clone());

    let (passing_cookie, passing_token) = csrf_pair();
    // Deliberately omit `enabled`: Publish must ignore a tampered checkbox payload and create an
    // immediately eligible verified Provider, never a disabled row that strands channel mode.
    let passing_form = format!(
        "csrf_token={passing_token}&name=guided-provider&base_url={url}&api_key=sk-guided-secret&\
         models=probe-model&priority=3&weight=100&auto_ban=on&format=openai&confirm_channel_mode=on"
    );
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/preflight.json",
            &passing_cookie,
            passing_form.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["passed"], true);
    assert_eq!(body["code"], "verified");
    assert!(body["ms"].as_i64().unwrap() >= 1);
    assert!(
        state.store.list_channels().await.unwrap().is_empty(),
        "preflight must never activate channel mode"
    );

    let (failing_cookie, failing_token) = csrf_pair();
    let rejected_secret = "sk-never-render-this";
    let failing_form = format!(
        "csrf_token={failing_token}&name=dead-provider&base_url={DEAD_UPSTREAM}&api_key={rejected_secret}&\
         models=probe-model&priority=0&weight=100&enabled=on&auto_ban=on&format=openai&confirm_channel_mode=on"
    );
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/preflight.json",
            &failing_cookie,
            failing_form.clone(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(body["passed"], false);
    assert_eq!(body["code"], "connection_error");
    assert!(!body.to_string().contains(rejected_secret));
    assert!(state.store.list_channels().await.unwrap().is_empty());

    let response = router
        .clone()
        .oneshot(admin_post("/admin/channels", &failing_cookie, failing_form))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let error_page = body_string(response).await;
    assert!(error_page.contains("Nothing was published"));
    assert!(!error_page.contains(rejected_secret));
    assert!(state.store.list_channels().await.unwrap().is_empty());

    let response = router
        .clone()
        .oneshot(admin_post("/admin/channels", &passing_cookie, passing_form))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let channels = state.store.list_channels().await.unwrap();
    assert_eq!(channels.len(), 1);
    assert!(channels[0].enabled, "verified Publish is always immediately eligible");
    assert!(channels[0].last_test_at > 0 && channels[0].last_test_ms >= 1);
}

#[tokio::test]
async fn provider_model_discovery_is_stateless_bounded_and_secret_safe() {
    let state = build_dev_state();
    let (url, seen) = spawn_fake_upstream().await;
    let router = app(state.clone());

    let (cookie, token) = csrf_pair();
    let response = router
        .clone()
        .oneshot(
            Request::post("/admin/providers/discover.json")
                .header("x-auth-groups", "readers")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", cookie)
                .body(Body::from(format!("csrf_token={token}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let (cookie, token) = csrf_pair();
    let secret = ECHOED_PROVIDER_SECRET;
    let form = format!(
        "csrf_token={token}&base_url={url}&api_key={secret}&models=alias,model-a,missing-model&\
         model_mapping=alias%3Dmodel-b&format=openai"
    );
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/discover.json",
            &cookie,
            form,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_string(response).await;
    assert!(!body.contains(secret));
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["discovered"], serde_json::json!(["model-a", "model-b"]));
    assert_eq!(value["available"], serde_json::json!([]));
    assert_eq!(value["configured"], serde_json::json!(["alias", "model-a"]));
    assert_eq!(value["missing"], serde_json::json!(["missing-model"]));
    assert_eq!(value["unobserved"], serde_json::json!([]));
    assert_eq!(value["complete"], serde_json::json!(true));
    assert!(
        state.store.list_channels().await.unwrap().is_empty(),
        "model discovery must never activate channel mode"
    );
    assert!(seen.lock().unwrap().contains(&format!("catalog:Bearer {secret}")));

    let (cookie, token) = csrf_pair();
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/discover.json",
            &cookie,
            format!(
                "csrf_token={token}&base_url={url}%2Fclaude&api_key={secret}&models=claude-later&format=claude"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value =
        serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(value["discovered"], serde_json::json!(["claude-model"]));
    assert_eq!(value["missing"], serde_json::json!([]));
    assert_eq!(value["unobserved"], serde_json::json!(["claude-later"]));
    assert_eq!(value["complete"], serde_json::json!(false));

    let (cookie, token) = csrf_pair();
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/discover.json",
            &cookie,
            format!(
                "csrf_token={token}&base_url={url}%2Fgemini&api_key={secret}&models=&format=gemini"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: serde_json::Value =
        serde_json::from_str(&body_string(response).await).unwrap();
    assert_eq!(value["discovered"], serde_json::json!(["gemini-chat"]));
    {
        let catalog_requests = seen.lock().unwrap();
        assert!(catalog_requests.contains(&format!("claude-catalog:{secret}")));
        assert!(catalog_requests.contains(&format!(
            "gemini-catalog:{secret}:pageSize=500"
        )));
    }

    let (cookie, token) = csrf_pair();
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/discover.json",
            &cookie,
            format!(
                "csrf_token={token}&base_url={url}%2Fecho&api_key={secret}&models=&format=openai"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_string(response).await;
    assert!(body.contains("auth_rejected"));
    assert!(!body.contains(secret));

    let (cookie, token) = csrf_pair();
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/discover.json",
            &cookie,
            format!(
                "csrf_token={token}&base_url={url}%2Fredirect&api_key={secret}&models=&format=openai"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_string(response).await;
    assert!(body.contains("request_rejected"));
    assert!(!body.contains(secret));
    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.starts_with("catalog:"))
            .count(),
        1,
        "model discovery must not follow a redirect into the healthy catalog"
    );

    let (cookie, token) = csrf_pair();
    let response = router
        .clone()
        .oneshot(admin_post(
            "/admin/providers/discover.json",
            &cookie,
            format!(
                "csrf_token={token}&base_url={url}%2Flarge&api_key={secret}&models=&format=openai"
            ),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_string(response).await;
    assert!(body.contains("catalog_too_large"));
    assert!(!body.contains(secret));
    assert!(state.store.list_channels().await.unwrap().is_empty());
}

#[tokio::test]
async fn admin_channels_page_shows_cooling_pill() {
    let state = build_dev_state();
    state
        .store
        .create_channel(&channel(
            "ch_cool",
            "http://upstream",
            "m",
            "",
            0,
            0,
            true,
            true,
        ))
        .await
        .unwrap();
    state
        .store
        .set_channel_cooldown("ch_cool", now_secs() + 30)
        .await
        .unwrap();
    let router = app(state.clone());

    let req = Request::get("/admin/providers")
        .header("x-auth-groups", "readers")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let req = Request::get("/admin/providers")
        .header("x-auth-groups", "admins")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = body_string(resp).await;
    assert!(page.contains("enabled"));
    assert!(
        page.contains("cooling ·"),
        "cooldown pill must render on the channels table"
    );
}

#[tokio::test]
async fn admin_channel_test_records_latency_and_result() {
    let state = build_dev_state();
    let (url, seen) = spawn_fake_upstream().await;
    state
        .store
        .create_channel(&channel("ch_t", &url, "probe-model", "", 0, 0, true, true))
        .await
        .unwrap();
    let router = app(state.clone());

    // Test the healthy channel: 1-token probe to its FIRST model, latency recorded, no error.
    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_post(
            "/admin/channels/ch_t/test",
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/admin/providers");
    assert_eq!(seen.lock().unwrap().as_slice(), ["chat:probe-model"]);
    let c = state.store.find_channel("ch_t").await.unwrap().unwrap();
    assert!(
        c.last_test_ms >= 1,
        "latency must be recorded, got {}",
        c.last_test_ms
    );
    assert!(c.last_error.is_empty());

    // Point the channel at a dead socket: the test records the failure.
    let mut dead = c.clone();
    dead.base_url = DEAD_UPSTREAM.to_string();
    state.store.update_channel(&dead).await.unwrap();
    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_post(
            "/admin/channels/ch_t/test",
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let c = state.store.find_channel("ch_t").await.unwrap().unwrap();
    assert!(
        !c.last_error.is_empty(),
        "a failed test must record its error"
    );

    // The dashboard renders the failing pill.
    let req = Request::get("/admin/providers")
        .header("x-auth-groups", "admins")
        .body(Body::empty())
        .unwrap();
    let page = body_string(router.clone().oneshot(req).await.unwrap()).await;
    assert!(
        page.contains("fail ·"),
        "the last-test pill must surface the failure"
    );
}
