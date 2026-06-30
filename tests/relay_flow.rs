//! End-to-end flow over the real router (in-process via `tower::oneshot`, no port bind, no DB).
//!
//! Exercises the public `/v1` gateway: bearer-key auth, the offline stub completion, the response
//! cache (a repeated identical prompt returns the byte-identical cached body), and `/v1/models`.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use relay::auth;
use relay::model::ApiKey;
use relay::{app, build_dev_state, now_secs, AppState};
use tower::ServiceExt;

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
        .body(Body::from(r#"{"model":"x","messages":[{"role":"user","content":"hi"}]}"#))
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
    assert_eq!(body1, body2, "cache hit must return the stored body verbatim");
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
