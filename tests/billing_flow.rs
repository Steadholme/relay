//! End-to-end billing/accounting flow over the real router (in-process via `tower::oneshot`).
//!
//! Exercises the per-model pricing pipeline added on top of the existing gateway: a priced model
//! computes an integer micro-USD cost and decrements the key's budget by it; an UNPRICED model is
//! byte-for-byte the old flat-cost path (cost_micro == 0); the admin Pricing CRUD is admin-gated +
//! CSRF-protected; and `GET /v1/usage` returns the caller key's own windowed totals.

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use relay::auth;
use relay::model::{ApiKey, ModelPrice};
use relay::{app, build_dev_state, now_secs, AppState};
use tower::ServiceExt;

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

async fn seed_key(state: &AppState) -> String {
    seed_key_with_budget(state, 0, 0.0).await
}

async fn seed_price(state: &AppState, model: &str, prompt_per_1k: i64, completion_per_1k: i64) {
    state
        .store
        .upsert_model_price(&ModelPrice {
            model: model.to_string(),
            prompt_per_1k,
            completion_per_1k,
            enabled: true,
        })
        .await
        .unwrap();
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn chat(secret: &str, content: &str) -> Request<Body> {
    Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(format!(
            r#"{{"model":"relay-stub","messages":[{{"role":"user","content":"{content}"}}]}}"#
        )))
        .unwrap()
}

/// A `__Host-csrf` cookie + matching hidden-field token, for the double-submit POSTs.
fn csrf_pair() -> (String, String) {
    let token = auth::new_csrf_token();
    (format!("__Host-csrf={token}"), token)
}

#[tokio::test]
async fn priced_model_records_cost_micro_and_decrements_budget() {
    // $1 / 1k on both prompt and completion so a tiny stub request costs well over a 1-cent budget.
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 1_000_000, 1_000_000).await;
    let secret = seed_key_with_budget(&state, 0, 0.01).await;
    let router = app(state.clone());

    // First request passes (period usage is 0 at the precheck) and logs the computed cost.
    let resp1 = router
        .clone()
        .oneshot(chat(&secret, "burn the budget now"))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let logs = state.store.list_request_log("u_test").await.unwrap();
    assert_eq!(logs.len(), 1);
    let row = &logs[0];
    // Integer micro-USD cost was computed and is non-zero (the priced path, not the flat fallback).
    assert!(
        row.cost_micro > 0,
        "priced model must record a positive micro-USD cost"
    );
    // cost_usd stays in lockstep with cost_micro (derived, not the empty env map's 0).
    assert!((row.cost_usd - row.cost_micro as f64 / 1_000_000.0).abs() < 1e-9);
    // The cost equals the integer per-1k math over the recorded tokens.
    let expected = row.prompt_tokens * 1_000_000 / 1000 + row.completion_tokens * 1_000_000 / 1000;
    assert_eq!(row.cost_micro, expected);

    // The second request is refused: the budget was decremented by the computed per-model cost.
    let resp2 = router
        .clone()
        .oneshot(chat(&secret, "burn the budget now"))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp2).await).unwrap();
    assert_eq!(v["error"]["type"], "budget_exceeded");
}

#[tokio::test]
async fn unpriced_model_is_backward_compatible_zero_cost() {
    // No price row + the default empty env price map => cost_micro and cost_usd are exactly 0, the
    // pre-pricing behavior. A budget by cost is therefore never tripped by an unpriced model.
    let state = build_dev_state();
    let secret = seed_key(&state).await;
    let router = app(state.clone());

    let resp = router
        .clone()
        .oneshot(chat(&secret, "no price configured here"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let logs = state.store.list_request_log("u_test").await.unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(
        logs[0].cost_micro, 0,
        "unpriced model must cost 0 micro-USD"
    );
    assert_eq!(
        logs[0].cost_usd, 0.0,
        "unpriced model must cost $0 (unchanged)"
    );
    // Tokens are still recorded exactly as before.
    assert!(logs[0].prompt_tokens > 0);
}

#[tokio::test]
async fn usage_endpoint_returns_caller_totals() {
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 2_000, 8_000).await;
    let secret = seed_key(&state).await;
    let router = app(state.clone());

    // No key => 401 (the endpoint uses the same bearer auth as the rest of /v1).
    let noauth = router
        .clone()
        .oneshot(Request::get("/v1/usage").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(noauth.status(), StatusCode::UNAUTHORIZED);

    // Two DISTINCT prompts => two live request-log rows.
    for content in ["first usage prompt here", "second usage prompt here"] {
        assert_eq!(
            router
                .clone()
                .oneshot(chat(&secret, content))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    let resp = router
        .clone()
        .oneshot(
            Request::get("/v1/usage?window=24h")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(v["object"], "usage");
    assert_eq!(v["window"], "24h");
    assert_eq!(v["requests"], 2);
    assert_eq!(
        v["total_tokens"].as_i64().unwrap(),
        v["prompt_tokens"].as_i64().unwrap() + v["completion_tokens"].as_i64().unwrap()
    );
    let micro = v["cost_micro_usd"].as_i64().unwrap();
    assert!(
        micro > 0,
        "priced usage must report a positive micro-USD total"
    );
    assert!((v["cost_usd"].as_f64().unwrap() - micro as f64 / 1_000_000.0).abs() < 1e-9);

    // An unknown/blank window defaults to 30d.
    let dflt = router
        .clone()
        .oneshot(
            Request::get("/v1/usage")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&body_string(dflt).await).unwrap();
    assert_eq!(v["window"], "30d");
}

#[tokio::test]
async fn admin_price_crud_and_guards() {
    let state = build_dev_state();
    let router = app(state.clone());

    // The operator overview keeps estate Usage; Pricing lives in the focused Routing surface.
    let dash = router
        .clone()
        .oneshot(
            Request::get("/admin?window=7d")
                .header("x-auth-groups", "admins")
                .header("x-auth-email", "admin@w33d.xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dash.status(), StatusCode::OK);
    let body = body_string(dash).await;
    assert!(body.contains("Usage &amp; cost"));
    assert!(body.contains("Daily cost"));
    // The selected window tab is active.
    assert!(body.contains(r#"class="tab is-active" href="/admin?window=7d""#));

    let routing = router
        .clone()
        .oneshot(
            Request::get("/admin/routing")
                .header("x-auth-groups", "admins")
                .header("x-auth-email", "admin@w33d.xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(routing.status(), StatusCode::OK);
    assert!(body_string(routing).await.contains("Pricing"));

    // A non-admin cannot upsert a price, even with a valid CSRF pair.
    let (cookie, token) = csrf_pair();
    let forbidden = router
        .clone()
        .oneshot(
            Request::post("/admin/prices")
                .header("x-auth-groups", "readers")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", cookie)
                .body(Body::from(format!(
                    "csrf_token={token}&model=gpt-4o&prompt_per_1k=2500&completion_per_1k=10000&enabled=on"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Admin but MISSING CSRF => 400 (double-submit mismatch).
    let no_csrf = router
        .clone()
        .oneshot(
            Request::post("/admin/prices")
                .header("x-auth-groups", "admins")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(
                    "model=gpt-4o&prompt_per_1k=2500&completion_per_1k=10000",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::BAD_REQUEST);

    // Admin + CSRF: the upsert lands.
    let (cookie, token) = csrf_pair();
    let ok = router
        .clone()
        .oneshot(
            Request::post("/admin/prices")
                .header("x-auth-groups", "infra-admins")
                .header("x-auth-email", "admin@w33d.xyz")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", cookie)
                .body(Body::from(format!(
                    "csrf_token={token}&model=gpt-4o&prompt_per_1k=2500&completion_per_1k=10000&enabled=on"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    assert_eq!(ok.headers()[header::LOCATION], "/admin/routing");
    let p = state
        .store
        .find_model_price("gpt-4o")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p.prompt_per_1k, 2500);
    assert_eq!(p.completion_per_1k, 10_000);
    assert!(p.enabled);

    // Delete removes the row (the model then falls back to the flat/env cost).
    let (cookie, token) = csrf_pair();
    let del = router
        .clone()
        .oneshot(
            Request::post("/admin/prices/delete")
                .header("x-auth-groups", "admins")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", cookie)
                .body(Body::from(format!("csrf_token={token}&model=gpt-4o")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::SEE_OTHER);
    assert_eq!(del.headers()[header::LOCATION], "/admin/routing");
    assert!(state
        .store
        .find_model_price("gpt-4o")
        .await
        .unwrap()
        .is_none());
}
