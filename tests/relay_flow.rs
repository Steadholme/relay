//! End-to-end flow over the real router (in-process via `tower::oneshot`, no port bind, no DB).
//!
//! Exercises the public `/v1` gateway: bearer-key auth, the offline stub completion, the response
//! cache (a repeated identical prompt returns the byte-identical cached body), and `/v1/models`.

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use relay::auth;
use relay::model::{
    ApiKey, CacheEntry, Channel, DailyCost, DailyModelUsage, DailyUsage, GroupRatio, KeyUsage,
    LogEntry, LogFilter, ModelAlias, ModelPrice, ModelUsage, OwnerUsage, PeriodUsage, Redemption,
    RequestLog, RequestStats, UserCredit,
};
use relay::store::{Store, StoreError};
use relay::{app, build_dev_state, now_secs, AppState};
use std::sync::Arc;
use tower::ServiceExt;

/// Store decorator used by the topology fail-closed regression. Every operation delegates to the
/// real in-memory Store except `list_channels`, which simulates the narrow failure this test needs.
/// Keeping auth, limits, aliases, cache, and logging functional proves the request reaches the
/// Provider-topology boundary rather than failing earlier for an unrelated reason.
struct FailingChannelListStore {
    inner: Arc<dyn Store>,
}

macro_rules! impl_failing_channel_list_store {
    ($(async fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[async_trait]
        impl Store for FailingChannelListStore {
            $(
                async fn $name(&self, $($arg: $ty),*) -> $ret {
                    self.inner.$name($($arg),*).await
                }
            )*

            async fn list_channels(&self) -> Result<Vec<Channel>, StoreError> {
                Err(StoreError::Backend(
                    "injected channel topology outage".to_string(),
                ))
            }
        }
    };
}

impl_failing_channel_list_store! {
    async fn create_api_key(key: &ApiKey) -> Result<(), StoreError>;
    async fn upsert_api_key(key: &ApiKey) -> Result<(), StoreError>;
    async fn list_api_keys(owner_sub: &str) -> Result<Vec<ApiKey>, StoreError>;
    async fn list_all_api_keys() -> Result<Vec<ApiKey>, StoreError>;
    async fn find_api_key_by_id(id: &str) -> Result<Option<ApiKey>, StoreError>;
    async fn find_api_key_by_hash(key_hash: &str) -> Result<Option<ApiKey>, StoreError>;
    async fn revoke_api_key(id: &str, owner_sub: &str, revoked_at: i64) -> Result<bool, StoreError>;
    async fn set_api_key_budget(id: &str, owner_sub: &str, budget_tokens: i64, budget_usd: f64) -> Result<bool, StoreError>;
    async fn set_api_key_group(id: &str, owner_sub: &str, group: &str) -> Result<bool, StoreError>;
    async fn insert_request_log(entry: &RequestLog) -> Result<(), StoreError>;
    async fn list_request_log(owner_sub: &str) -> Result<Vec<RequestLog>, StoreError>;
    async fn request_stats(owner_sub: &str) -> Result<RequestStats, StoreError>;
    async fn usage_by_key(owner_sub: &str) -> Result<Vec<KeyUsage>, StoreError>;
    async fn usage_all_keys() -> Result<Vec<KeyUsage>, StoreError>;
    async fn request_stats_all() -> Result<RequestStats, StoreError>;
    async fn usage_since(api_key_id: &str, since: i64) -> Result<PeriodUsage, StoreError>;
    async fn usage_by_key_since(since: i64) -> Result<Vec<KeyUsage>, StoreError>;
    async fn usage_by_model_since(since: i64) -> Result<Vec<ModelUsage>, StoreError>;
    async fn daily_cost_since(since: i64) -> Result<Vec<DailyCost>, StoreError>;
    async fn daily_usage_since(since: i64, owner_sub: Option<&str>) -> Result<Vec<DailyUsage>, StoreError>;
    async fn daily_model_usage_since(since: i64, owner_sub: Option<&str>) -> Result<Vec<DailyModelUsage>, StoreError>;
    async fn usage_for_key_since(api_key_id: &str, since: i64) -> Result<KeyUsage, StoreError>;
    async fn list_model_prices() -> Result<Vec<ModelPrice>, StoreError>;
    async fn find_model_price(model: &str) -> Result<Option<ModelPrice>, StoreError>;
    async fn upsert_model_price(price: &ModelPrice) -> Result<(), StoreError>;
    async fn delete_model_price(model: &str) -> Result<bool, StoreError>;
    async fn find_user_credit(owner_sub: &str) -> Result<Option<UserCredit>, StoreError>;
    async fn list_user_credits() -> Result<Vec<UserCredit>, StoreError>;
    async fn adjust_user_credit(owner_sub: &str, delta_micro: i64, updated_at: i64) -> Result<i64, StoreError>;
    async fn deduct_user_credit(owner_sub: &str, amount_micro: i64, updated_at: i64) -> Result<(), StoreError>;
    async fn decrement_token_quota(id: &str, amount_micro: i64) -> Result<(), StoreError>;
    async fn create_redemption(r: &Redemption) -> Result<(), StoreError>;
    async fn list_redemptions() -> Result<Vec<Redemption>, StoreError>;
    async fn disable_redemption(code: &str) -> Result<bool, StoreError>;
    async fn redeem_code(code: &str, redeemer_sub: &str, now: i64) -> Result<Option<i64>, StoreError>;
    async fn list_group_ratios() -> Result<Vec<GroupRatio>, StoreError>;
    async fn find_group_ratio(group_name: &str) -> Result<Option<i64>, StoreError>;
    async fn upsert_group_ratio(ratio: &GroupRatio) -> Result<(), StoreError>;
    async fn delete_group_ratio(group_name: &str) -> Result<bool, StoreError>;
    async fn list_model_aliases() -> Result<Vec<ModelAlias>, StoreError>;
    async fn find_model_alias(alias: &str) -> Result<Option<String>, StoreError>;
    async fn upsert_model_alias(alias: &ModelAlias) -> Result<(), StoreError>;
    async fn delete_model_alias(alias: &str) -> Result<bool, StoreError>;
    async fn usage_by_owner_since(since: i64) -> Result<Vec<OwnerUsage>, StoreError>;
    async fn query_logs(filter: &LogFilter) -> Result<Vec<LogEntry>, StoreError>;
    async fn get_cache(prompt_hash: &str) -> Result<Option<CacheEntry>, StoreError>;
    async fn put_cache(entry: &CacheEntry) -> Result<(), StoreError>;
    async fn delete_cache(prompt_hash: &str) -> Result<(), StoreError>;
    async fn cache_size() -> Result<i64, StoreError>;
    async fn clear_cache_all() -> Result<u64, StoreError>;
    async fn clear_cache_by_owner(owner_sub: &str) -> Result<u64, StoreError>;
    async fn find_channel(id: &str) -> Result<Option<Channel>, StoreError>;
    async fn create_channel(channel: &Channel) -> Result<(), StoreError>;
    async fn update_channel(channel: &Channel) -> Result<bool, StoreError>;
    async fn delete_channel(id: &str) -> Result<bool, StoreError>;
    async fn set_channel_enabled(id: &str, enabled: bool) -> Result<bool, StoreError>;
    async fn record_channel_success(id: &str) -> Result<(), StoreError>;
    async fn record_channel_failure(id: &str, error: &str) -> Result<i64, StoreError>;
    async fn set_channel_cooldown(id: &str, until: i64) -> Result<(), StoreError>;
    async fn record_channel_test(id: &str, ms: i64, error: &str) -> Result<(), StoreError>;
}

/// Seed an active API key into the dev store and return its plaintext secret.
async fn seed_key(state: &AppState) -> String {
    seed_key_with_budget(state, 0, 0.0).await
}

/// Seed an active API key with an optional monthly token/USD budget (`0` = unlimited).
async fn seed_key_with_budget(state: &AppState, budget_tokens: i64, budget_usd: f64) -> String {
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
            budget_tokens,
            budget_usd,
            group: String::new(),
            token_quota: -1,
            expires_at: 0,
        })
        .await
        .unwrap();
    secret
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn healthz_is_public_ok() {
    let state = build_dev_state();
    let resp = app(state)
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_string(resp).await, "ok");
}

#[tokio::test]
async fn chat_completions_requires_a_key() {
    let state = build_dev_state();
    let req = Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"model":"x","messages":[{"role":"user","content":"hi"}]}"#,
        ))
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .unwrap(),
        "Bearer"
    );
}

#[tokio::test]
async fn channel_store_outage_fails_closed_across_every_provider_data_path() {
    let mut state = build_dev_state();
    let secret = seed_key(&state).await;
    let chat_payload = r#"{"model":"relay-stub","messages":[{"role":"user","content":"topology outage regression"}]}"#;

    // Warm the response cache through a genuinely empty channel list. The same request must still
    // fail once topology becomes unavailable; a cache hit is not authority to bypass channel mode.
    let warm = Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(chat_payload))
        .unwrap();
    let warm_response = app(state.clone()).oneshot(warm).await.unwrap();
    assert_eq!(warm_response.status(), StatusCode::OK);

    let healthy_store = Arc::clone(&state.store);
    state.store = Arc::new(FailingChannelListStore {
        inner: healthy_store,
    });
    let router = app(state);

    let requests = vec![
        (
            "chat (including a pre-existing cache entry)",
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::from(chat_payload))
                .unwrap(),
        ),
        (
            "stream",
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::from(
                    r#"{"model":"relay-stub","stream":true,"messages":[{"role":"user","content":"do not stream a fallback"}]}"#,
                ))
                .unwrap(),
        ),
        (
            "embeddings",
            Request::post("/v1/embeddings")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::from(
                    r#"{"model":"relay-embed","input":"do not embed with a fallback"}"#,
                ))
                .unwrap(),
        ),
        (
            "models",
            Request::get("/v1/models")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap(),
        ),
    ];

    for (surface, request) in requests {
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{surface} must fail closed when Provider topology cannot be loaded"
        );
        let body = body_string(response).await;
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["error"]["type"], "service_unavailable", "{surface}");
        assert!(
            json["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("Provider routing is temporarily unavailable"),
            "{surface} must return an actionable availability error: {body}"
        );
        assert!(
            !body.contains("relay-stub") && !body.contains("embedding"),
            "{surface} must not leak a fallback response: {body}"
        );
    }
}

#[tokio::test]
async fn stub_completion_and_cache_hit() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state);

    let payload = r#"{"model":"relay-stub","messages":[
        {"role":"system","content":"Paris is the capital of France. Berlin is the capital of Germany."},
        {"role":"user","content":"What is the capital of France?"}
    ]}"#;

    let make = || {
        Request::post("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::from(payload))
            .unwrap()
    };

    let resp1 = router.clone().oneshot(make()).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1 = body_string(resp1).await;
    let v1: serde_json::Value = serde_json::from_str(&body1).unwrap();
    assert_eq!(v1["object"], "chat.completion");
    let content = v1["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(content.contains("[relay-stub: no upstream configured]"));
    assert!(content.to_lowercase().contains("paris"));

    // Second identical request is served from cache -> byte-identical body (same id).
    let resp2 = router.clone().oneshot(make()).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = body_string(resp2).await;
    assert_eq!(
        body1, body2,
        "cache hit must return the stored body verbatim"
    );
}

#[tokio::test]
async fn stub_streams_sse_token_by_token() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state);

    let payload = r#"{"model":"relay-stub","stream":true,"messages":[
        {"role":"system","content":"Paris is the capital of France. Berlin is the capital of Germany."},
        {"role":"user","content":"What is the capital of France?"}
    ]}"#;
    let req = Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(payload))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap(),
        "text/event-stream"
    );

    let body = body_string(resp).await;
    // SSE shape: chunk objects, a terminal [DONE], and the deltas reconstruct the stub answer.
    assert!(body.contains("\"object\":\"chat.completion.chunk\""));
    assert!(body.trim_end().ends_with("data: [DONE]"));
    let mut content = String::new();
    for line in body.lines().filter(|l| l.starts_with("data: ")) {
        let payload = line.trim_start_matches("data: ");
        if payload == "[DONE]" {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(payload).unwrap();
        if let Some(c) = v["choices"][0]["delta"]["content"].as_str() {
            content.push_str(c);
        }
    }
    assert!(content.contains("[relay-stub: no upstream configured]"));
    assert!(content.to_lowercase().contains("paris"));
}

#[tokio::test]
async fn streaming_bypasses_cache_read_and_write() {
    // Streamed responses BYPASS the response cache in BOTH directions: a streamed request must
    // never create a cache row (the pass-through is unbuffered — there is no assembled body to
    // store), and an existing cached row must never short-circuit a stream request into a
    // synthetic replay.
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state.clone());

    let messages = r#"[{"role":"user","content":"only one line of context here please"}]"#;
    let stream_req = || {
        Request::post("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::from(format!(
                r#"{{"model":"relay-stub","stream":true,"messages":{messages}}}"#
            )))
            .unwrap()
    };

    // 1. A streamed request does NOT write the cache.
    let resp = router.clone().oneshot(stream_req()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = body_string(resp).await;
    assert_eq!(
        state.store.cache_size().await.unwrap(),
        0,
        "stream must not write the cache"
    );

    // 2. The identical NON-stream request is a miss served fresh, populating the cache as before.
    let json_req = Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(format!(
            r#"{{"model":"relay-stub","messages":{messages}}}"#
        )))
        .unwrap();
    let resp2 = router.clone().oneshot(json_req).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(
        resp2
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap(),
        "application/json"
    );
    let v: serde_json::Value = serde_json::from_str(&body_string(resp2).await).unwrap();
    assert_eq!(v["object"], "chat.completion");
    assert_eq!(state.store.cache_size().await.unwrap(), 1);

    // 3. A stream request over the now-cached prompt is NOT served from the cached JSON — it
    //    still streams SSE (cache read bypassed) and the cache row is untouched.
    let resp3 = router.clone().oneshot(stream_req()).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    assert_eq!(
        resp3
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap(),
        "text/event-stream"
    );
    let body3 = body_string(resp3).await;
    assert!(body3.trim_end().ends_with("data: [DONE]"));
    assert_eq!(state.store.cache_size().await.unwrap(), 1);
}

/// Poll the per-key usage rollup until the post-stream accounting task lands (bounded wait — the
/// tee records usage asynchronously after the response body finishes streaming).
async fn wait_for_usage(state: &AppState, key_id: &str) -> relay::model::PeriodUsage {
    for _ in 0..200 {
        let u = state.store.usage_since(key_id, 0).await.unwrap();
        if u.tokens > 0 {
            return u;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("stream usage was never recorded");
}

#[tokio::test]
async fn streamed_usage_is_recorded_from_usage_chunk() {
    // The stream is teed: the final `usage` chunk is parsed after the stream ends and recorded in
    // the request log exactly like the non-streaming path (same rollup the budget check reads).
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state.clone());

    let req = Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(
            r#"{"model":"relay-stub","stream":true,"messages":[{"role":"user","content":"count my tokens please"}]}"#,
        ))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;

    // The stub SSE carries an explicit usage chunk (the include_usage shape).
    let mut reported: Option<i64> = None;
    for line in body.lines().filter(|l| l.starts_with("data: ")) {
        let payload = line.trim_start_matches("data: ");
        if payload == "[DONE]" {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(payload).unwrap();
        if let (Some(pt), Some(ct)) = (
            v["usage"]["prompt_tokens"].as_i64(),
            v["usage"]["completion_tokens"].as_i64(),
        ) {
            reported = Some(pt + ct);
        }
    }
    let reported = reported.expect("stub SSE must carry a usage chunk");

    // The recorded rollup matches the usage the stream reported (exact, not estimated).
    let usage = wait_for_usage(&state, "ak_test").await;
    assert_eq!(usage.tokens, reported);

    // One real (non-cached) request-log row for the streamed request.
    let logs = state.store.list_request_log("u_test").await.unwrap();
    assert_eq!(logs.len(), 1);
    assert!(!logs[0].cached);
    assert!(logs[0].completion_tokens > 0);
}

#[tokio::test]
async fn stream_budget_precheck_enforces_429() {
    // The budget precheck runs BEFORE any streaming starts: after the first request consumes the
    // 1-token budget, a stream:true request is refused with the same JSON budget_exceeded
    // envelope the non-streaming path returns — no SSE bytes, no upstream/stub contact.
    let state = build_dev_state();
    let secret = seed_key_with_budget(&state, 1, 0.0).await;
    let router = app(state);

    let resp1 = router
        .clone()
        .oneshot(
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::from(
                    r#"{"model":"relay-stub","messages":[{"role":"user","content":"burn the budget"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let resp2 = router
        .clone()
        .oneshot(
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::from(
                    r#"{"model":"relay-stub","stream":true,"messages":[{"role":"user","content":"burn the budget"}]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        resp2
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap(),
        "application/json"
    );
    let v: serde_json::Value = serde_json::from_str(&body_string(resp2).await).unwrap();
    assert_eq!(v["error"]["type"], "budget_exceeded");
}

#[tokio::test]
async fn models_lists_stub_for_keyed_caller() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let req = Request::get("/v1/models")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::empty())
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["object"], "list");
    assert_eq!(v["data"][0]["id"], "relay-stub");
    assert_eq!(v["data"][0]["owned_by"], "relay");
    // The embeddings stub model is advertised alongside the chat stub model.
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&"relay-embed-stub"),
        "models must advertise the embeddings stub"
    );
}

#[tokio::test]
async fn model_catalog_page_renders_price_rows_and_nav() {
    let state = build_dev_state();
    state
        .store
        .upsert_model_price(&ModelPrice {
            model: "gpt-4o".to_string(),
            prompt_per_1k: 2500,
            completion_per_1k: 10_000,
            enabled: true,
        })
        .await
        .unwrap();
    let resp = app(state)
        .oneshot(
            Request::get("/models")
                .header("x-auth-subject", "u_test")
                .header("x-auth-email", "u@test.local")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Model catalog"));
    assert!(body.contains("gpt-4o"));
    assert!(body.contains("$2.50"));
    assert!(body.contains("href=\"/models\""));
    assert!(body.contains("href=\"/playground\""));
}

#[tokio::test]
async fn playground_html_post_forces_buffered_completion() {
    let state = build_dev_state();
    let _secret = seed_key(&state).await;
    let router = app(state);
    let (cookie, token) = csrf_pair();
    let resp = router
        .oneshot(
            Request::post("/playground/run")
                .header("x-auth-subject", "u_test")
                .header("x-auth-email", "u@test.local")
                .header("cookie", cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={token}&key_id=ak_test&model=relay-stub&temperature=0.7&max_tokens=64&stream=1&transcript=%5B%5D&prompt=hello"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_ne!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap(),
        "text/event-stream"
    );
    let body = body_string(resp).await;
    assert!(body.contains("Assistant"));
    assert!(body.contains("Raw response"));
    assert!(body.contains("relay-stub"));
}

#[tokio::test]
async fn playground_json_post_returns_completion_payload() {
    let state = build_dev_state();
    let _secret = seed_key(&state).await;
    let router = app(state);
    let (cookie, token) = csrf_pair();
    let resp = router
        .oneshot(
            Request::post("/playground/run.json")
                .header("x-auth-subject", "u_test")
                .header("x-auth-email", "u@test.local")
                .header("cookie", cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf_token={token}&key_id=ak_test&model=relay-stub&temperature=0.7&max_tokens=64&transcript=%5B%5D&prompt=hello"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["ok"], true);
    assert!(v["content"]
        .as_str()
        .unwrap()
        .contains("[relay-stub: no upstream configured]"));
    assert!(v["prompt_tokens"].as_i64().unwrap() > 0);
    assert!(v["transcript"].as_str().unwrap().contains("assistant"));
}

#[tokio::test]
async fn embeddings_requires_a_key() {
    let state = build_dev_state();
    let req = Request::post("/v1/embeddings")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"model":"relay-embed-stub","input":"hi"}"#))
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .unwrap(),
        "Bearer"
    );
}

#[tokio::test]
async fn embeddings_stub_shape_and_determinism() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state);

    // A batch (array) input returns one embedding per element, in order.
    let batch = Request::post("/v1/embeddings")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(
            r#"{"model":"relay-embed-stub","input":["the quick brown fox","a second sentence"]}"#,
        ))
        .unwrap();
    let resp = router.clone().oneshot(batch).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["object"], "list");
    assert_eq!(v["model"], "relay-embed-stub");
    let data = v["data"].as_array().unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["object"], "embedding");
    assert_eq!(data[0]["index"], 0);
    assert_eq!(data[1]["index"], 1);
    let dim = data[0]["embedding"].as_array().unwrap().len();
    assert_eq!(dim, 256);
    assert_eq!(
        v["usage"]["total_tokens"].as_i64().unwrap(),
        v["usage"]["prompt_tokens"].as_i64().unwrap()
    );

    // Determinism: a single-string request for the same text reproduces the batch's first vector.
    let single = Request::post("/v1/embeddings")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(
            r#"{"model":"relay-embed-stub","input":"the quick brown fox"}"#,
        ))
        .unwrap();
    let resp2 = router.clone().oneshot(single).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let v2: serde_json::Value = serde_json::from_str(&body_string(resp2).await).unwrap();
    assert_eq!(v2["data"][0]["embedding"], data[0]["embedding"]);
}

#[tokio::test]
async fn embeddings_rejects_empty_input() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let req = Request::post("/v1/embeddings")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(r#"{"model":"relay-embed-stub","input":[]}"#))
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["error"]["type"], "invalid_request_error");
}

#[tokio::test]
async fn budget_exceeded_after_first_request() {
    // A tiny 1-token monthly budget: the first request (period usage 0) passes and logs tokens;
    // the second is refused with 429 {"type":"budget_exceeded"} before any completion is served.
    let state = build_dev_state();
    let secret = seed_key_with_budget(&state, 1, 0.0).await;
    let router = app(state);

    let make = || {
        Request::post("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::from(
                r#"{"model":"relay-stub","messages":[{"role":"user","content":"hello there budget"}]}"#,
            ))
            .unwrap()
    };

    let resp1 = router.clone().oneshot(make()).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let resp2 = router.clone().oneshot(make()).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp2).await).unwrap();
    assert_eq!(v["error"]["type"], "budget_exceeded");
}

#[tokio::test]
async fn temperature_splits_cache_key() {
    // temperature is folded into the cache key: temp=0 and temp=1.5 over identical messages no
    // longer collide (distinct completions), while a repeated temp=0 is a byte-identical cache hit.
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state);

    let make = |temp: &str| {
        Request::post("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::from(format!(
                r#"{{"model":"relay-stub","temperature":{temp},"messages":[{{"role":"user","content":"same prompt different temp"}}]}}"#
            )))
            .unwrap()
    };

    let b0 = body_string(router.clone().oneshot(make("0")).await.unwrap()).await;
    let b15 = body_string(router.clone().oneshot(make("1.5")).await.unwrap()).await;
    let v0: serde_json::Value = serde_json::from_str(&b0).unwrap();
    let v15: serde_json::Value = serde_json::from_str(&b15).unwrap();
    assert_ne!(
        v0["id"], v15["id"],
        "different temperature must be a cache miss"
    );

    // Repeating temp=0 IS a cache hit -> the stored body verbatim (same id).
    let b0_again = body_string(router.clone().oneshot(make("0")).await.unwrap()).await;
    assert_eq!(b0, b0_again, "same temperature must hit the cache");
}

// ---------------------------------------------------------------------------
// /admin subtree: gated by require_admin (X-Auth-Groups) + CSRF on mutations.
// ---------------------------------------------------------------------------

/// A `__Host-csrf` cookie + matching hidden-field token, for the double-submit POSTs.
fn csrf_pair() -> (String, String) {
    let token = auth::new_csrf_token();
    (format!("__Host-csrf={token}"), token)
}

#[tokio::test]
async fn admin_forbidden_for_non_admin() {
    let state = build_dev_state();
    // A signed-in but non-admin user: an X-Auth-Groups that carries no admin group.
    let req = Request::get("/admin")
        .header("x-auth-subject", "u_eve")
        .header("x-auth-email", "eve@w33d.xyz")
        .header("x-auth-groups", "readers,writers")
        .body(Body::empty())
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_forbidden_without_groups() {
    // No X-Auth-Groups at all => not an admin => 403.
    let state = build_dev_state();
    let req = Request::get("/admin")
        .header("x-auth-subject", "u_nobody")
        .body(Body::empty())
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_dashboard_visible_for_admin() {
    let state = build_dev_state();
    // Seed keys for two different owners so the all-keys view spans owners.
    seed_key(&state).await; // owner u_test
    state
        .store
        .create_api_key(&ApiKey {
            id: "ak_other".to_string(),
            name: "bob-key".to_string(),
            key_hash: auth::hash_token(&auth::new_api_key_secret()),
            owner_sub: "u_bob".to_string(),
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

    let req = Request::get("/admin")
        .header("x-auth-subject", "u_admin")
        .header("x-auth-email", "admin@w33d.xyz")
        .header("x-auth-groups", "admins")
        .body(Body::empty())
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains("Relay Admin"));
    // Both owners' keys are listed across owners.
    assert!(body.contains("u_test"));
    assert!(body.contains("u_bob"));
    assert!(body.contains("Cache admin"));
}

#[tokio::test]
async fn admin_set_budget_on_any_key() {
    let state = build_dev_state();
    // A key owned by someone OTHER than the acting admin.
    state
        .store
        .create_api_key(&ApiKey {
            id: "ak_bob".to_string(),
            name: "bob-key".to_string(),
            key_hash: auth::hash_token(&auth::new_api_key_secret()),
            owner_sub: "u_bob".to_string(),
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

    let (cookie, token) = csrf_pair();
    let req = Request::post("/admin/keys/ak_bob/budget")
        .header("x-auth-subject", "u_admin")
        .header("x-auth-email", "admin@w33d.xyz")
        .header("x-auth-groups", "infra-admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!(
            "csrf_token={token}&budget_tokens=500&budget_usd=2.5"
        )))
        .unwrap();
    let resp = app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    // The budget landed on another owner's key.
    let k = state
        .store
        .find_api_key_by_id("ak_bob")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(k.budget_tokens, 500);
    assert!((k.budget_usd - 2.5).abs() < 1e-9);
}

#[tokio::test]
async fn admin_budget_requires_admin_and_csrf() {
    let state = build_dev_state();
    // Non-admin cannot mutate: 403 even with a valid CSRF pair.
    let (cookie, token) = csrf_pair();
    let req = Request::post("/admin/keys/ak_x/budget")
        .header("x-auth-subject", "u_eve")
        .header("x-auth-groups", "readers")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}&budget_tokens=1")))
        .unwrap();
    let resp = app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Admin but MISSING CSRF => 400 (double-submit mismatch).
    let req = Request::post("/admin/keys/ak_x/budget")
        .header("x-auth-groups", "admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("budget_tokens=1"))
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_cache_purge_all_and_by_owner() {
    let state = build_dev_state();
    let secret = seed_key(&state).await; // key ak_test owned by u_test
    let router = app(state.clone());

    // Serve two DIFFERENT prompts so two cache rows exist, both under owner u_test.
    for content in ["first admin prompt here", "second admin prompt here"] {
        let req = Request::post("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::from(format!(
                r#"{{"model":"relay-stub","messages":[{{"role":"user","content":"{content}"}}]}}"#
            )))
            .unwrap();
        assert_eq!(
            router.clone().oneshot(req).await.unwrap().status(),
            StatusCode::OK
        );
    }
    assert_eq!(state.store.cache_size().await.unwrap(), 2);

    // Purge by owner (u_test) removes both rows.
    let (cookie, token) = csrf_pair();
    let req = Request::post("/admin/cache/purge")
        .header("x-auth-groups", "admins")
        .header("x-auth-email", "admin@w33d.xyz")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}&owner_sub=u_test")))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(state.store.cache_size().await.unwrap(), 0);

    // Repopulate one row, then purge the ENTIRE cache (blank owner_sub).
    let req = Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(
            r#"{"model":"relay-stub","messages":[{"role":"user","content":"a third admin prompt"}]}"#,
        ))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(state.store.cache_size().await.unwrap(), 1);

    let (cookie, token) = csrf_pair();
    let req = Request::post("/admin/cache/purge")
        .header("x-auth-groups", "admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}")))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(state.store.cache_size().await.unwrap(), 0);
}

#[tokio::test]
async fn admin_cache_purge_forbidden_for_non_admin() {
    let state = build_dev_state();
    let (cookie, token) = csrf_pair();
    let req = Request::post("/admin/cache/purge")
        .header("x-auth-groups", "writers")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}")))
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn revoked_key_is_rejected() {
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    state
        .store
        .revoke_api_key("ak_test", "u_test", now_secs())
        .await
        .unwrap();
    let req = Request::get("/v1/models")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::empty())
        .unwrap();
    let resp = app(state).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
