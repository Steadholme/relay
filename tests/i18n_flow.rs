//! Shell-level i18n: the rendered console reflects the negotiated locale in `<html lang>` and the
//! language switcher. The `__Secure-lang` cookie wins over `Accept-Language`; English is the default.
//! End-to-end through the real router (no GATEWAY_HMAC_KEY in the test env, so identity comes from
//! the injected `X-Auth-*` headers exactly like behind Sluice).

use axum::body::{to_bytes, Body};
use axum::http::Request;
use relay::{app, build_dev_state};
use tower::ServiceExt;

/// Render the SSO console (`GET /`) with optional `Cookie` / `Accept-Language` and return the HTML.
async fn get_console(cookie: Option<&str>, accept_language: Option<&str>) -> String {
    let mut req = Request::get("/")
        .header("x-auth-subject", "u_admin")
        .header("x-auth-email", "admin@w33d.xyz")
        .header("x-auth-groups", "admins");
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    if let Some(al) = accept_language {
        req = req.header("accept-language", al);
    }
    let resp = app(build_dev_state())
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn accept_language_sets_html_lang_and_switcher() {
    let html = get_console(None, Some("ja-JP, en;q=0.5")).await;
    assert!(
        html.contains(r#"<html lang="ja""#),
        "Accept-Language ja should set <html lang=\"ja\">"
    );
    assert!(
        html.contains(r#"href="/_gw/lang?to=ja""#),
        "language switcher should link the ja option"
    );
    assert!(
        html.contains(r#"aria-current="true""#),
        "the negotiated locale should be marked active in the switcher"
    );
}

#[tokio::test]
async fn secure_lang_cookie_wins_over_accept_language() {
    // Explicit user choice (cookie) must override the browser's Accept-Language.
    let html = get_console(Some("__Secure-lang=zh"), Some("ja-JP")).await;
    assert!(
        html.contains(r#"<html lang="zh-Hans""#),
        "__Secure-lang=zh cookie should win over Accept-Language ja"
    );
}

#[tokio::test]
async fn defaults_to_english() {
    let html = get_console(None, None).await;
    assert!(
        html.contains(r#"<html lang="en""#),
        "no cookie and no Accept-Language should default to English"
    );
}
