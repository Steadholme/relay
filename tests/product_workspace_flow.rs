//! Product-shell regression coverage for the Relay workspace split.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use relay::handlers::PROVIDER_HEALTH_FRESH_SECS;
use relay::model::Channel;
use relay::{app, build_dev_state, now_secs, AppState};
use tower::ServiceExt;

async fn html(state: &AppState, path: &str) -> String {
    let response = app(state.clone())
        .oneshot(
            Request::get(path)
                .header("x-auth-subject", "u_product")
                .header("x-auth-email", "product@w33d.xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET {path}");
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn channel(id: &str) -> Channel {
    Channel {
        id: id.to_string(),
        name: "unverified provider".to_string(),
        base_url: "http://127.0.0.1:9".to_string(),
        api_key: String::new(),
        models: "mock-model".to_string(),
        model_mapping: String::new(),
        weight: 1,
        priority: 10,
        enabled: true,
        auto_ban: true,
        consecutive_failures: 0,
        last_error: String::new(),
        last_test_ms: 0,
        last_test_at: 0,
        cooldown_until: 0,
        format: "openai".to_string(),
        group: String::new(),
        created_at: now_secs(),
    }
}

#[tokio::test]
async fn developer_workspace_splits_overview_keys_and_usage() {
    let state = build_dev_state();
    let overview = html(&state, "/").await;
    assert!(overview.contains("Gateway overview"));
    assert!(overview.contains("Request → model → Provider"));
    assert!(overview.contains("https://ai.w33d.xyz/v1"));
    assert!(!overview.contains("https://relay.w33d.xyz"));
    assert!(overview.contains("class=\"relay-rail\""));
    assert!(overview.contains("class=\"relay-bottomnav\""));
    assert!(overview.contains("page-console relay-ui-v4"));
    assert!(overview.contains("aria-label=\"Current location\""));
    assert!(!overview.contains("Traffic path"));
    assert!(!overview.contains("Data plane path"));
    assert!(overview.contains("href=\"/keys\""));
    assert!(overview.contains("href=\"/usage\""));
    assert!(
        !overview.contains("href=\"/admin\""),
        "ordinary workspace pages must not disclose the operator control plane"
    );

    let keys = html(&state, "/keys").await;
    assert!(keys.contains("<h1>API Keys</h1>"));
    assert!(keys.contains("Create and reveal key"));
    assert!(keys.contains("From zero to a metered request"));

    let usage = html(&state, "/usage?window=7d&chart=top").await;
    assert!(usage.contains("Traffic, cost, and failures"));
    assert!(usage.contains("Usage &amp; cost"));
    assert!(usage.contains("Prompt content is never stored"));
}

#[tokio::test]
async fn overview_fails_loudly_when_channel_mode_has_no_verified_provider() {
    let state = build_dev_state();
    state
        .store
        .create_channel(&channel("ch_unverified"))
        .await
        .unwrap();

    let overview = html(&state, "/").await;
    assert!(overview.contains("No verified Provider route"));
    assert!(overview.contains("Channel mode disables the stub fallback"));
    assert!(overview.contains("0/1"));
    assert!(overview.contains("rl-route-map__node--danger"));
}

#[tokio::test]
async fn historical_provider_success_expires_instead_of_rendering_permanently_green() {
    let state = build_dev_state();
    let mut stale = channel("ch_stale");
    stale.last_test_at = now_secs() - PROVIDER_HEALTH_FRESH_SECS - 1;
    stale.last_test_ms = 42;
    state.store.create_channel(&stale).await.unwrap();

    let overview = html(&state, "/").await;
    assert!(overview.contains("No verified Provider route"));
    assert!(overview.contains("0/1"));

    let response = app(state)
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
    assert_eq!(response.status(), StatusCode::OK);
    let providers = String::from_utf8(
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(providers.contains("stale · 42 ms"));
    assert!(providers.contains("stale, unchecked, or failing"));
}

#[tokio::test]
async fn operator_control_plane_splits_providers_and_routing_without_weakening_authz() {
    let state = build_dev_state();
    state
        .store
        .create_channel(&channel("ch_control"))
        .await
        .unwrap();
    let router = app(state);

    let forbidden = router
        .clone()
        .oneshot(
            Request::get("/admin/providers")
                .header("x-auth-subject", "u_reader")
                .header("x-auth-groups", "readers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let providers = router
        .clone()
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
    assert_eq!(providers.status(), StatusCode::OK);
    let providers = String::from_utf8(
        to_bytes(providers.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(providers.contains("<h1>Providers</h1>"));
    assert!(providers.contains("data-channel-row=\"ch_control\""));
    assert!(providers.contains("href=\"/admin/routing\""));
    assert!(providers.contains("href=\"/admin/logs\""));
    assert!(providers.contains("href=\"/admin/providers/new\""));

    let onboarding = router
        .clone()
        .oneshot(
            Request::get("/admin/providers/new")
                .header("x-auth-subject", "u_admin")
                .header("x-auth-email", "admin@w33d.xyz")
                .header("x-auth-groups", "admins")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(onboarding.status(), StatusCode::OK);
    let onboarding = String::from_utf8(
        to_bytes(onboarding.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(onboarding.contains("<h1>Connect a Provider</h1>"));
    assert!(onboarding.contains("data-provider-onboarding"));
    assert!(onboarding.contains("data-onboarding-step=\"4\""));
    assert!(onboarding.contains("data-discover=\"/admin/providers/discover.json\""));
    assert!(onboarding.contains("data-provider-discover"));
    assert!(onboarding.contains("data-provider-discovery-list=\"available\""));
    assert!(onboarding.contains("data-provider-discovery-list=\"configured\""));
    assert!(onboarding.contains("data-provider-discovery-list=\"missing\""));
    assert!(onboarding.contains("action=\"/admin/channels\""));
    assert!(onboarding.contains("<textarea id=\"ch_models\""));
    assert!(onboarding.contains("data-provider-preflight-title"));
    assert!(onboarding.contains("data-provider-preflight-detail"));
    assert!(!onboarding.contains("name=\"api_key\" value="));

    let routing = router
        .oneshot(
            Request::get("/admin/routing")
                .header("x-auth-subject", "u_admin")
                .header("x-auth-email", "admin@w33d.xyz")
                .header("x-auth-groups", "admins")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(routing.status(), StatusCode::OK);
    let routing = String::from_utf8(
        to_bytes(routing.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(routing.contains("<h1>Routing policies</h1>"));
    assert!(routing.contains("Client model → alias → group → Provider"));
    assert!(routing.contains("Pricing"));
}
