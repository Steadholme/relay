//! End-to-end asset-management flow over the real router (in-process via `tower::oneshot`).
//!
//! Exercises the new-api "AI Asset Management" core added on top of the gateway, NATIVELY:
//! - USER CREDITS: a request decrements the owner's balance by the computed per-model cost; a
//!   caller with NO credit row falls back to the existing per-key budget (byte-identical).
//! - SELF-SERVICE TOKENS: a signed-in user mints an owner-scoped key with a per-token quota +
//!   expiry; an expired key is rejected `401`; an exhausted quota is refused `429`.
//! - REDEMPTION: batch-generate (admin) -> redeem (user, single-use, credits) -> second redeem 400.
//! - LOGS / STATS / RATIOS / ALIASES: admin views + a group multiplier + an alias resolution
//!   observed through a served `/v1` request.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use relay::auth;
use relay::model::{ApiKey, GroupRatio, ModelAlias, ModelPrice};
use relay::{app, build_dev_state, now_secs, AppState};
use tower::ServiceExt;

// --------------------------------------------------------------------------- helpers

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn csrf_pair() -> (String, String) {
    let token = auth::new_csrf_token();
    (format!("__Host-csrf={token}"), token)
}

/// Seed a key with explicit owner/quota/expiry, returning the plaintext secret.
async fn seed_key(
    state: &AppState,
    id: &str,
    owner: &str,
    token_quota: i64,
    expires_at: i64,
) -> String {
    let secret = auth::new_api_key_secret();
    state
        .store
        .create_api_key(&ApiKey {
            id: id.to_string(),
            name: "test".to_string(),
            key_hash: auth::hash_token(&secret),
            owner_sub: owner.to_string(),
            created_at: now_secs(),
            revoked_at: 0,
            budget_tokens: 0,
            budget_usd: 0.0,
            group: String::new(),
            token_quota,
            expires_at,
        })
        .await
        .unwrap();
    secret
}

async fn seed_price(state: &AppState, model: &str, p: i64, c: i64) {
    state
        .store
        .upsert_model_price(&ModelPrice {
            model: model.to_string(),
            prompt_per_1k: p,
            completion_per_1k: c,
            enabled: true,
        })
        .await
        .unwrap();
}

fn chat(secret: &str, model: &str, content: &str) -> Request<Body> {
    Request::post("/v1/chat/completions")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(format!(
            r#"{{"model":"{model}","messages":[{{"role":"user","content":"{content}"}}]}}"#
        )))
        .unwrap()
}

// --------------------------------------------------------------------------- 1. credits + fallback

#[tokio::test]
async fn credit_row_decrements_and_refuses_when_exhausted() {
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 1_000_000, 1_000_000).await; // $1/1k both sides
    let secret = seed_key(&state, "ak_credit", "u_alice", -1, 0).await;
    // A tiny credit row: enough for exactly one small request, then exhausted.
    state
        .store
        .adjust_user_credit("u_alice", 10_000, now_secs())
        .await
        .unwrap();
    let router = app(state.clone());

    let r1 = router
        .clone()
        .oneshot(chat(&secret, "relay-stub", "spend it"))
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    // The balance was decremented by the computed cost.
    let bal = state
        .store
        .find_user_credit("u_alice")
        .await
        .unwrap()
        .unwrap()
        .balance_micro;
    assert!(
        bal < 10_000,
        "balance must drop after a priced request (was 10000, now {bal})"
    );

    // Drain to <= 0 then the next request is refused with insufficient_credit.
    state
        .store
        .adjust_user_credit("u_alice", -bal, now_secs())
        .await
        .unwrap();
    let r2 = router
        .clone()
        .oneshot(chat(&secret, "relay-stub", "spend it"))
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    let v: serde_json::Value = serde_json::from_str(&body_string(r2).await).unwrap();
    assert_eq!(v["error"]["type"], "insufficient_credit");
}

#[tokio::test]
async fn no_credit_row_falls_back_to_key_budget_byte_identical() {
    // A key WITH a monthly USD budget and NO credit row must behave exactly like the pre-credit
    // path: first request ok, second refused with `budget_exceeded` (not `insufficient_credit`).
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 1_000_000, 1_000_000).await;
    // Budgeted key (0.01 USD/mo), no credit row.
    let secret = auth::new_api_key_secret();
    state
        .store
        .create_api_key(&ApiKey {
            id: "ak_budget".to_string(),
            name: "b".to_string(),
            key_hash: auth::hash_token(&secret),
            owner_sub: "u_bob".to_string(),
            created_at: now_secs(),
            revoked_at: 0,
            budget_tokens: 0,
            budget_usd: 0.01,
            group: String::new(),
            token_quota: -1,
            expires_at: 0,
        })
        .await
        .unwrap();
    let router = app(state.clone());

    let r1 = router
        .clone()
        .oneshot(chat(&secret, "relay-stub", "burn budget"))
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let r2 = router
        .clone()
        .oneshot(chat(&secret, "relay-stub", "burn budget"))
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    let v: serde_json::Value = serde_json::from_str(&body_string(r2).await).unwrap();
    assert_eq!(
        v["error"]["type"], "budget_exceeded",
        "no credit row => existing budget path"
    );
    // No credit row was ever created for the budget-only owner.
    assert!(state
        .store
        .find_user_credit("u_bob")
        .await
        .unwrap()
        .is_none());
}

// --------------------------------------------------------------------------- 2. self-service tokens

#[tokio::test]
async fn self_minted_token_scopes_quota_and_expiry() {
    let state = build_dev_state();
    let router = app(state.clone());

    // A signed-in user mints their own key with a quota + 30-day expiry via the console form.
    let (cookie, token) = csrf_pair();
    let mint = router
        .clone()
        .oneshot(
            Request::post("/keys")
                .header("x-auth-subject", "u_carol")
                .header("x-auth-email", "carol@w33d.xyz")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", cookie)
                .body(Body::from(format!(
                    "csrf_token={token}&name=my-key&group=team-a&quota=5000000&expires_days=30"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mint.status(), StatusCode::OK);

    // The key is owner-scoped, with the quota + expiry persisted.
    let keys = state.store.list_api_keys("u_carol").await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].owner_sub, "u_carol");
    assert_eq!(keys[0].group, "team-a");
    assert_eq!(keys[0].token_quota, 5_000_000);
    assert!(keys[0].expires_at > now_secs());
    // Another user cannot see it (owner-scoped listing).
    assert!(state
        .store
        .list_api_keys("u_dave")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn expired_token_is_rejected_and_exhausted_quota_is_refused() {
    let state = build_dev_state();
    // Expired key (expires_at in the past) => 401.
    let expired = seed_key(&state, "ak_exp", "u_e", -1, now_secs() - 10).await;
    // Exhausted-quota key (token_quota == 0) => 429.
    let drained = seed_key(&state, "ak_zero", "u_z", 0, 0).await;
    let router = app(state.clone());

    let r_exp = router
        .clone()
        .oneshot(chat(&expired, "relay-stub", "hi"))
        .await
        .unwrap();
    assert_eq!(r_exp.status(), StatusCode::UNAUTHORIZED);

    let r_zero = router
        .clone()
        .oneshot(chat(&drained, "relay-stub", "hi"))
        .await
        .unwrap();
    assert_eq!(r_zero.status(), StatusCode::TOO_MANY_REQUESTS);
    let v: serde_json::Value = serde_json::from_str(&body_string(r_zero).await).unwrap();
    assert_eq!(v["error"]["type"], "insufficient_quota");
}

#[tokio::test]
async fn priced_request_decrements_token_quota() {
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 1_000_000, 1_000_000).await;
    // Big credit balance so credits never gate; a finite token quota that should shrink.
    let secret = seed_key(&state, "ak_q", "u_q", 5_000_000, 0).await;
    state
        .store
        .adjust_user_credit("u_q", 1_000_000_000, now_secs())
        .await
        .unwrap();
    let router = app(state.clone());

    let r = router
        .clone()
        .oneshot(chat(&secret, "relay-stub", "spend quota"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let after = state
        .store
        .find_api_key_by_id("ak_q")
        .await
        .unwrap()
        .unwrap()
        .token_quota;
    assert!(
        (0..5_000_000).contains(&after),
        "token quota must decrement (now {after})"
    );
}

// --------------------------------------------------------------------------- 3. redemption codes

#[tokio::test]
async fn admin_generates_and_user_redeems_single_use() {
    let state = build_dev_state();
    let router = app(state.clone());

    // Admin batch-generates 2 codes of $5 each; the reveal page shows them once.
    let (cookie, token) = csrf_pair();
    let gen = router
        .clone()
        .oneshot(
            Request::post("/admin/redemptions")
                .header("x-auth-groups", "admins")
                .header("x-auth-email", "admin@w33d.xyz")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", cookie)
                .body(Body::from(format!(
                    "csrf_token={token}&count=2&amount_micro=5000000"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(gen.status(), StatusCode::OK);
    let reveal = body_string(gen).await;

    let codes = state.store.list_redemptions().await.unwrap();
    assert_eq!(codes.len(), 2);
    // Each freshly minted code's plaintext appears exactly once on the reveal page.
    let code = codes[0].code.clone();
    assert!(reveal.contains(&code), "the generated code is shown once");

    // A non-admin cannot generate codes.
    let (c2, t2) = csrf_pair();
    let forbidden = router
        .clone()
        .oneshot(
            Request::post("/admin/redemptions")
                .header("x-auth-groups", "readers")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", c2)
                .body(Body::from(format!(
                    "csrf_token={t2}&count=1&amount_micro=1000000"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // The user redeems the code => balance credited by $5.
    let (rc, rt) = csrf_pair();
    let redeem = router
        .clone()
        .oneshot(
            Request::post("/redeem")
                .header("x-auth-subject", "u_frank")
                .header("x-auth-email", "frank@w33d.xyz")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", rc)
                .body(Body::from(format!("csrf_token={rt}&code={code}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redeem.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        state
            .store
            .find_user_credit("u_frank")
            .await
            .unwrap()
            .unwrap()
            .balance_micro,
        5_000_000
    );

    // Re-redeeming the same code is refused (single-use) => 400, no extra credit.
    let (rc2, rt2) = csrf_pair();
    let again = router
        .clone()
        .oneshot(
            Request::post("/redeem")
                .header("x-auth-subject", "u_frank")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("cookie", rc2)
                .body(Body::from(format!("csrf_token={rt2}&code={code}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        state
            .store
            .find_user_credit("u_frank")
            .await
            .unwrap()
            .unwrap()
            .balance_micro,
        5_000_000
    );
}

// --------------------------------------------------------------------------- 4. admin logs view

#[tokio::test]
async fn admin_logs_view_filters_and_is_guarded() {
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 2_000, 8_000).await;
    let secret = seed_key(&state, "ak_log", "u_log", -1, 0).await;
    let router = app(state.clone());

    // Two served requests populate the log.
    for c in ["first log line here", "second log line here"] {
        assert_eq!(
            router
                .clone()
                .oneshot(chat(&secret, "relay-stub", c))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    // Non-admin is forbidden.
    let forbidden = router
        .clone()
        .oneshot(
            Request::get("/admin/logs")
                .header("x-auth-groups", "readers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Admin sees the owner + model in the rendered table.
    let ok = router
        .clone()
        .oneshot(
            Request::get("/admin/logs?term=u_log&status=ok&window=24h")
                .header("x-auth-groups", "admins")
                .header("x-auth-email", "admin@w33d.xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let body = body_string(ok).await;
    assert!(body.contains("Request logs"));
    assert!(body.contains("u_log"));
    assert!(body.contains("relay-stub"));
}

// --------------------------------------------------------------------------- 5. stats / analytics

#[tokio::test]
async fn admin_analytics_shows_top_consumers() {
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 1_000_000, 1_000_000).await;
    let secret = seed_key(&state, "ak_an", "u_top", -1, 0).await;
    let router = app(state.clone());
    assert_eq!(
        router
            .clone()
            .oneshot(chat(&secret, "relay-stub", "make some usage"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let dash = router
        .clone()
        .oneshot(
            Request::get("/admin?window=30d")
                .header("x-auth-groups", "admins")
                .header("x-auth-email", "admin@w33d.xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dash.status(), StatusCode::OK);
    let body = body_string(dash).await;
    assert!(body.contains("top consumers"));
    assert!(
        body.contains("u_top"),
        "the consuming owner appears in the ranking"
    );
    // The new admin sections render natively.
    assert!(body.contains("Redemption codes"));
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
    assert!(body_string(routing).await.contains("Group ratios"));
}

// --------------------------------------------------------------------------- 6. group multiplier + alias

#[tokio::test]
async fn group_multiplier_scales_cost() {
    // A 2.0x group multiplier doubles the recorded micro-USD cost of a grouped key's request.
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 1_000_000, 1_000_000).await;
    state
        .store
        .upsert_group_ratio(&GroupRatio {
            group_name: "team-2x".to_string(),
            multiplier_milli: 2000,
        })
        .await
        .unwrap();
    // A grouped key (team-2x) and an ungrouped key, otherwise identical.
    let grouped = auth::new_api_key_secret();
    state
        .store
        .create_api_key(&ApiKey {
            id: "ak_g".to_string(),
            name: "g".to_string(),
            key_hash: auth::hash_token(&grouped),
            owner_sub: "u_g".to_string(),
            created_at: now_secs(),
            revoked_at: 0,
            budget_tokens: 0,
            budget_usd: 0.0,
            group: "team-2x".to_string(),
            token_quota: -1,
            expires_at: 0,
        })
        .await
        .unwrap();
    let plain = seed_key(&state, "ak_p", "u_p", -1, 0).await;
    let router = app(state.clone());

    // Distinct prompts so neither rides the other's cache.
    assert_eq!(
        router
            .clone()
            .oneshot(chat(&grouped, "relay-stub", "grouped prompt here"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        router
            .clone()
            .oneshot(chat(&plain, "relay-stub", "plain prompt here"))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    // Assert each row against ITS OWN token counts (price is 1_000_000/1k => 1000 micro/token), so
    // the 2.0x group multiplier is validated independent of the exact stub token shapes.
    let gr = state.store.list_request_log("u_g").await.unwrap().remove(0);
    let pr = state.store.list_request_log("u_p").await.unwrap().remove(0);
    let base_g = gr.prompt_tokens * 1000 + gr.completion_tokens * 1000;
    let base_p = pr.prompt_tokens * 1000 + pr.completion_tokens * 1000;
    assert!(base_g > 0 && base_p > 0);
    assert_eq!(
        gr.cost_micro,
        base_g * 2,
        "the 2.0x group multiplier doubles the grouped key's cost"
    );
    assert_eq!(
        pr.cost_micro, base_p,
        "the ungrouped key bills at 1.0x (no multiplier)"
    );
}

#[tokio::test]
async fn model_alias_resolves_to_real_model() {
    // A request for the alias `gpt-fast` is logged (and priced) as the real `relay-stub` model.
    let state = build_dev_state();
    seed_price(&state, "relay-stub", 1_000_000, 1_000_000).await;
    state
        .store
        .upsert_model_alias(&ModelAlias {
            alias: "gpt-fast".to_string(),
            target: "relay-stub".to_string(),
        })
        .await
        .unwrap();
    let secret = seed_key(&state, "ak_al", "u_al", -1, 0).await;
    let router = app(state.clone());

    let r = router
        .clone()
        .oneshot(chat(&secret, "gpt-fast", "alias me"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let logs = state.store.list_request_log("u_al").await.unwrap();
    assert_eq!(logs.len(), 1);
    // Logged/priced as the RESOLVED model, and priced (cost > 0 => the real model's price applied).
    assert_eq!(logs[0].model, "relay-stub");
    assert!(
        logs[0].cost_micro > 0,
        "the alias resolved to a priced real model"
    );
}
