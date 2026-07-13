//! The additive `*.json` sibling routes (progressive-enhancement path). Each mirrors its form
//! route's authz + double-submit CSRF + audit, but returns a small JSON envelope so the browser can
//! update in place. The ORIGINAL form routes are covered by the other flows; here we assert the
//! JSON siblings enforce the same guards and return the expected shape. Upstreams are a dead socket
//! (no network) so a channel test deterministically fails.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use relay::auth;
use relay::model::{ApiKey, Channel, Redemption};
use relay::{app, build_dev_state, now_secs};
use tower::ServiceExt;

const DEAD_UPSTREAM: &str = "http://127.0.0.1:1";

fn csrf_pair() -> (String, String) {
    let token = auth::new_csrf_token();
    (format!("__Host-csrf={token}"), token)
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn admin_json_post(uri: &str, cookie: &str, form: String) -> Request<Body> {
    Request::post(uri)
        .header("x-auth-subject", "u_admin")
        .header("x-auth-email", "admin@w33d.xyz")
        .header("x-auth-groups", "admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie.to_string())
        .body(Body::from(form))
        .unwrap()
}

fn channel(id: &str, base_url: &str, models: &str, enabled: bool) -> Channel {
    Channel {
        id: id.to_string(),
        name: format!("name-{id}"),
        base_url: base_url.to_string(),
        api_key: "sk-secret".to_string(),
        models: models.to_string(),
        model_mapping: String::new(),
        weight: 0,
        priority: 0,
        enabled,
        auto_ban: true,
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

#[tokio::test]
async fn channel_toggle_json_guards_disables_and_requires_verification_to_reenable() {
    let state = build_dev_state();
    state
        .store
        .create_channel(&channel("ch_j", DEAD_UPSTREAM, "m", true))
        .await
        .unwrap();
    // Give it a failure so the re-enable-clears-counter behavior is observable.
    state
        .store
        .record_channel_failure("ch_j", "boom")
        .await
        .unwrap();
    let router = app(state.clone());

    // Non-admin => 403 JSON envelope.
    let (cookie, token) = csrf_pair();
    let req = Request::post("/admin/channels/ch_j/toggle.json")
        .header("x-auth-groups", "readers")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}")))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(resp).await["ok"], false);

    // Admin but no CSRF => 400 JSON envelope.
    let req = Request::post("/admin/channels/ch_j/toggle.json")
        .header("x-auth-groups", "admins")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(""))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["ok"], false);

    // Admin + CSRF => disable (counter preserved).
    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_json_post(
            "/admin/channels/ch_j/toggle.json",
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v = body_json(resp).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["enabled"], false);
    assert_eq!(v["failures"], 1);
    assert!(
        !state
            .store
            .find_channel("ch_j")
            .await
            .unwrap()
            .unwrap()
            .enabled
    );

    // Toggle again tries to re-enable, but the dead Provider must remain disabled because the
    // authority now requires a fresh passing probe before it can receive traffic.
    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_json_post(
            "/admin/channels/ch_j/toggle.json",
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let v = body_json(resp).await;
    assert_eq!(v["ok"], false);
    let channel = state.store.find_channel("ch_j").await.unwrap().unwrap();
    assert!(!channel.enabled);
    assert_eq!(channel.consecutive_failures, 1);
}

#[tokio::test]
async fn channel_test_json_reports_failure_and_records_latency() {
    let state = build_dev_state();
    state
        .store
        .create_channel(&channel("ch_t", DEAD_UPSTREAM, "probe", true))
        .await
        .unwrap();
    let router = app(state.clone());

    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_json_post(
            "/admin/channels/ch_t/test.json",
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v = body_json(resp).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["passed"], false, "a dead upstream must fail the probe");
    assert!(v["ms"].as_i64().unwrap() >= 1);
    assert!(!v["error"].as_str().unwrap().is_empty());
    // The failure was persisted on the row.
    let c = state.store.find_channel("ch_t").await.unwrap().unwrap();
    assert!(c.last_test_ms >= 1 && !c.last_error.is_empty());
}

#[tokio::test]
async fn rendered_admin_page_carries_progressive_hooks_and_script() {
    let state = build_dev_state();
    state
        .store
        .create_channel(&channel("ch_r", DEAD_UPSTREAM, "m", true))
        .await
        .unwrap();
    let router = app(state);

    let req = Request::get("/admin/providers")
        .header("x-auth-groups", "admins")
        .header("x-auth-email", "admin@w33d.xyz")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let page = String::from_utf8(bytes.to_vec()).unwrap();

    // The optimistic hooks are present on the channels row (JS enhances them).
    assert!(page.contains("data-relay-toggle"));
    assert!(page.contains("data-channel-row=\"ch_r\""));
    // The progressive-enhancement script + toast region are injected (placeholder resolved).
    assert!(page.contains("<script>"));
    assert!(page.contains("id=\"relay-toasts\""));
    assert!(
        !page.contains("{{SCRIPT}}"),
        "the script placeholder must be substituted"
    );
    // The original form route is still present (no-JS fallback preserved).
    assert!(page.contains("action=\"/admin/channels/ch_r/toggle\""));
}

#[tokio::test]
async fn channel_delete_json_removes_the_row() {
    let state = build_dev_state();
    state
        .store
        .create_channel(&channel("ch_d", DEAD_UPSTREAM, "m", true))
        .await
        .unwrap();
    let router = app(state.clone());

    let (cookie, token) = csrf_pair();
    let resp = router
        .clone()
        .oneshot(admin_json_post(
            "/admin/channels/ch_d/delete.json",
            &cookie,
            format!("csrf_token={token}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v = body_json(resp).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["deleted"], true);
    assert!(state.store.list_channels().await.unwrap().is_empty());
}

#[tokio::test]
async fn key_revoke_json_is_owner_scoped() {
    let state = build_dev_state();
    let secret = auth::new_api_key_secret();
    state
        .store
        .create_api_key(&ApiKey {
            id: "ak_owned".to_string(),
            name: "owned".to_string(),
            key_hash: auth::hash_token(&secret),
            owner_sub: "u_owner".to_string(),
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
    let router = app(state.clone());

    // A DIFFERENT user cannot revoke it (owner-scoped): ok=true but revoked=false, key still active.
    let (cookie, token) = csrf_pair();
    let req = Request::post("/keys/ak_owned/revoke.json")
        .header("x-auth-subject", "u_other")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}")))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let v = body_json(resp).await;
    assert_eq!(v["revoked"], false);
    assert!(state
        .store
        .find_api_key_by_id("ak_owned")
        .await
        .unwrap()
        .unwrap()
        .is_active());

    // The owner revokes it => revoked=true, key no longer active.
    let (cookie, token) = csrf_pair();
    let req = Request::post("/keys/ak_owned/revoke.json")
        .header("x-auth-subject", "u_owner")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!("csrf_token={token}")))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let v = body_json(resp).await;
    assert_eq!(v["revoked"], true);
    assert!(!state
        .store
        .find_api_key_by_id("ak_owned")
        .await
        .unwrap()
        .unwrap()
        .is_active());
}

#[tokio::test]
async fn redeem_json_credits_balance_and_is_single_use() {
    let state = build_dev_state();
    state
        .store
        .create_redemption(&Redemption {
            code: "GIFTCODE12345678".to_string(),
            amount_micro: 5_000_000,
            created_by: "u_admin".to_string(),
            redeemed_by: String::new(),
            redeemed_at: 0,
            status: Redemption::ACTIVE.to_string(),
            created_at: now_secs(),
        })
        .await
        .unwrap();
    let router = app(state.clone());

    let (cookie, token) = csrf_pair();
    let req = Request::post("/redeem.json")
        .header("x-auth-subject", "u_redeemer")
        .header("x-auth-email", "r@w33d.xyz")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!(
            "csrf_token={token}&code=GIFTCODE12345678"
        )))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v = body_json(resp).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["amount_micro"], 5_000_000);
    assert_eq!(v["balance_micro"], 5_000_000);
    assert_eq!(v["balance_usd"], "$5.0000");
    assert_eq!(
        state
            .store
            .find_user_credit("u_redeemer")
            .await
            .unwrap()
            .unwrap()
            .balance_micro,
        5_000_000
    );

    // Re-redeeming the same code is refused (single-use) => 400, no extra credit.
    let (cookie, token) = csrf_pair();
    let req = Request::post("/redeem.json")
        .header("x-auth-subject", "u_redeemer")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(format!(
            "csrf_token={token}&code=GIFTCODE12345678"
        )))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(resp).await["ok"], false);
    assert_eq!(
        state
            .store
            .find_user_credit("u_redeemer")
            .await
            .unwrap()
            .unwrap()
            .balance_micro,
        5_000_000
    );
}
