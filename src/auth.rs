//! Two authentication surfaces + double-submit CSRF, deliberately split at the Sluice gateway.
//!
//! - The browser workspaces (`ai.w33d.xyz/` and `/admin`) are `auth=sso`: the gateway runs OIDC,
//!   STRIPS inbound `X-Auth-*`, injects the verified identity, and signs the subject/groups tuple.
//!   When `GATEWAY_HMAC_KEY` is configured, Relay rejects browser requests that lack that signed
//!   subject. State-changing POSTs additionally carry a double-submit CSRF token.
//!
//! - The OpenAI-compatible gateway (`ai.w33d.xyz/v1/...`) is `auth=public` at the gateway — an SDK
//!   / `curl` client cannot speak the browser OIDC/cookie SSO — so Relay does its OWN bearer auth
//!   there against a minted API key (`Authorization: Bearer <relay key>`, verified by SHA-256
//!   against `api_keys.key_hash`). Only the hash is ever stored; the plaintext is shown once.

use std::sync::OnceLock;

use axum::http::{header, HeaderMap};
use sha2::{Digest, Sha256};

use crate::error::AppError;
use crate::random_alnum;

pub const HEADER_SUBJECT: &str = "x-auth-subject";
pub const HEADER_EMAIL: &str = "x-auth-email";
pub const HEADER_SCOPE: &str = "x-auth-scope";
pub const HEADER_GROUPS: &str = "x-auth-groups";
/// HMAC binding the injected identity to a 1-minute window (set by Sluice when GATEWAY_HMAC_KEY
/// is configured). See [`gateway_identity_ok`].
pub const HEADER_SIG: &str = "x-auth-sig";

/// Dev/test fallback identity used ONLY when signing is disabled and no gateway headers are
/// present (local `cargo run` or the DB-free test suite). Production browser routes reject this
/// fallback before handlers run.
pub const DEV_SUBJECT: &str = "dev-user";
pub const DEV_EMAIL: &str = "dev@relay.local";

/// Double-submit CSRF cookie. `__Host-` prefix => Secure + Path=/ + no Domain, so the browser only
/// ever returns it over TLS to this exact host.
pub const CSRF_COOKIE: &str = "__Host-csrf";
/// CSRF cookie lifetime, seconds.
const CSRF_TTL: u64 = 3600;
/// CSRF token length (characters from the 62-symbol alphabet ~= 238 bits).
const CSRF_LEN: usize = 40;

/// Minted API-key secret length (62-symbol alphabet). Shown once, then only its hash is kept.
const API_KEY_SECRET_LEN: usize = 40;
/// Human-recognizable prefix on a freshly minted API key (greppable in client configs).
pub const API_KEY_PREFIX: &str = "relay_sk_";

/// The authenticated console user. Subject is the ownership key; email is display-only.
#[derive(Clone, Debug)]
pub struct Identity {
    pub subject: String,
    pub email: String,
}

/// Resolve the current console user from the gateway-injected headers, falling back to the dev
/// identity when none are present (so the service still runs DB-free locally and in tests).
pub fn identity(headers: &HeaderMap) -> Identity {
    Identity {
        subject: header_value(headers, HEADER_SUBJECT).unwrap_or_else(|| DEV_SUBJECT.to_string()),
        email: header_value(headers, HEADER_EMAIL).unwrap_or_else(|| DEV_EMAIL.to_string()),
    }
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

// ---------------------------------------------------------------------------
// Admin authorization (X-Auth-Groups)
// ---------------------------------------------------------------------------

/// Group names that authorize the `/admin` panel. Membership in ANY of these lets a user manage
/// every owner's keys + the shared response cache. Same shape as Echo's `MODERATOR_GROUPS`.
pub const ADMIN_GROUPS: &[&str] = &["admins", "infra-admins"];

/// The authenticated user's groups, parsed from the comma-separated `X-Auth-Groups` header
/// (injected AND HMAC-verified by the gateway, so it is trustworthy). Empty when absent/blank.
pub fn author_groups(headers: &HeaderMap) -> Vec<String> {
    header_value(headers, HEADER_GROUPS)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the authenticated user belongs to `group` (exact match against `X-Auth-Groups`).
pub fn has_group(headers: &HeaderMap, group: &str) -> bool {
    author_groups(headers).iter().any(|g| g == group)
}

/// Whether the authenticated user is in ANY [`ADMIN_GROUPS`] entry.
pub fn is_admin(headers: &HeaderMap) -> bool {
    let groups = author_groups(headers);
    ADMIN_GROUPS.iter().any(|a| groups.iter().any(|g| g == a))
}

/// Require admin group membership for the `/admin` subtree. `Forbidden` (403) when the
/// authenticated user carries no admin group — an ordinary signed-in user never sees the panel.
pub fn require_admin(headers: &HeaderMap) -> Result<(), AppError> {
    if is_admin(headers) {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "the admin panel requires an admin group".to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Gateway identity signature (X-Auth-Sig) verification
// ---------------------------------------------------------------------------

/// The shared gateway HMAC key, read once from `GATEWAY_HMAC_KEY`. Empty (unset) disables
/// verification — the pre-signature behavior, fully backward compatible.
fn gateway_key() -> &'static str {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| std::env::var("GATEWAY_HMAC_KEY").unwrap_or_default())
        .as_str()
}

/// Verify the gateway-injected identity is authentic. When `GATEWAY_HMAC_KEY` is set AND an
/// identity (`X-Auth-Subject`) is present, a valid `X-Auth-Sig` — HMAC-SHA256 over
/// `subject "\n" groups "\n" minute` for the current OR previous minute — is REQUIRED; a rogue
/// peer that POSTs `X-Auth-Subject` directly (bypassing Sluice) cannot forge it. Returns:
/// - `true` when the key is unset (verification off), or no identity header is present
///   (public/dev path), or the signature is valid;
/// - `false` when an identity is present but the signature is missing or invalid (=> 401).
pub fn gateway_identity_ok(headers: &HeaderMap) -> bool {
    let key = gateway_key();
    if key.is_empty() {
        return true;
    }
    verify_gateway_identity(key, headers, false, now_unix())
}

/// Require a signed gateway identity for the browser console when identity signing is enabled.
///
/// Relay deliberately exposes `/v1/*` without browser SSO because SDK clients authenticate with a
/// Relay bearer key. The browser workspace is different: in production it must never fall back to
/// [`DEV_SUBJECT`] merely because an internal peer bypassed Sluice. Dev/test remains zero-config
/// because an unset `GATEWAY_HMAC_KEY` still disables verification.
pub fn gateway_console_identity_ok(headers: &HeaderMap) -> bool {
    let key = gateway_key();
    if key.is_empty() {
        return true;
    }
    verify_gateway_identity(key, headers, true, now_unix())
}

fn verify_gateway_identity(
    key: &str,
    headers: &HeaderMap,
    require_subject: bool,
    now: i64,
) -> bool {
    let Some(subject) = header_value(headers, HEADER_SUBJECT) else {
        return !require_subject;
    };
    let groups = header_value(headers, HEADER_GROUPS).unwrap_or_default();
    let Some(sig) = header_value(headers, HEADER_SIG) else {
        return false; // identity present but unsigned — reject
    };
    let win = now / 60;
    // Accept the current and previous minute (clock skew + minute-boundary tolerance).
    [win, win - 1].iter().any(|&w| {
        ct_eq(
            sig.as_bytes(),
            sign_identity(key, &subject, &groups, w).as_bytes(),
        )
    })
}

/// Recompute the gateway signature — byte-identical to Sluice's `auth.SignIdentity` (Go).
fn sign_identity(key: &str, subject: &str, groups: &str, window: i64) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key len");
    mac.update(subject.as_bytes());
    mac.update(b"\n");
    mac.update(groups.as_bytes());
    mac.update(b"\n");
    mac.update(window.to_string().as_bytes());
    to_hex(&mac.finalize().into_bytes())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// API keys (/v1 bearer auth)
// ---------------------------------------------------------------------------

/// Mint a fresh API-key secret (the value shown ONCE to the user). Only its [`hash_token`] is
/// stored.
pub fn new_api_key_secret() -> String {
    format!("{API_KEY_PREFIX}{}", random_alnum(API_KEY_SECRET_LEN))
}

/// Lowercase hex SHA-256 of a token secret — the value persisted in `api_keys.key_hash` and the
/// lookup key used when verifying a `/v1` bearer token.
pub fn hash_token(secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    hex::encode(h.finalize())
}

/// Parse the token from a `Authorization: Bearer <token>` header, if present and non-empty.
pub fn parse_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?
        .trim();
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

// ---------------------------------------------------------------------------
// CSRF (double-submit)
// ---------------------------------------------------------------------------

/// Mint a fresh CSRF token (same value goes in the cookie and the form field).
pub fn new_csrf_token() -> String {
    random_alnum(CSRF_LEN)
}

/// `Set-Cookie` value for the (JS-readable) CSRF cookie.
pub fn csrf_cookie(value: &str) -> String {
    format!("{CSRF_COOKIE}={value}; Path=/; Secure; SameSite=Lax; Max-Age={CSRF_TTL}")
}

/// Double-submit check: the `submitted` form token must equal the `__Host-csrf` cookie.
pub fn verify_csrf(headers: &HeaderMap, submitted: &str) -> bool {
    match get_cookie(headers, CSRF_COOKIE) {
        Some(cookie) if !cookie.is_empty() => ct_eq(cookie.as_bytes(), submitted.as_bytes()),
        _ => false,
    }
}

/// Read a single cookie value from the request's `Cookie` header(s).
pub fn get_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for hv in headers.get_all(header::COOKIE).iter() {
        let Ok(raw) = hv.to_str() else { continue };
        for pair in raw.split(';') {
            let pair = pair.trim();
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

/// Length-checked constant-time byte comparison (no early return on the first differing byte).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn identity_falls_back_to_dev() {
        let id = identity(&HeaderMap::new());
        assert_eq!(id.subject, DEV_SUBJECT);
        assert_eq!(id.email, DEV_EMAIL);
    }

    #[test]
    fn identity_reads_gateway_headers() {
        let mut h = HeaderMap::new();
        h.insert(HEADER_SUBJECT, HeaderValue::from_static("u_admin"));
        h.insert(HEADER_EMAIL, HeaderValue::from_static("a@w33d.xyz"));
        let id = identity(&h);
        assert_eq!(id.subject, "u_admin");
        assert_eq!(id.email, "a@w33d.xyz");
    }

    #[test]
    fn sign_identity_matches_go_vector() {
        // MUST equal sluice/internal/auth/sig_test.go — the cross-language contract.
        assert_eq!(
            sign_identity("test-key", "usr_alice", "admins,devs", 1),
            "ddc77236dcfb03dd9f462f7c84e1b25e58f5fc380997695a689e6c3ac4bb3777"
        );
        assert_eq!(
            sign_identity("test-key", "usr_bob", "", 2),
            "930f82fb1224e69c9c5bc46e545c3b108b1eeb6c9078c7a33fc24f30c595f658"
        );
    }

    #[test]
    fn gateway_ok_when_key_unset() {
        // No GATEWAY_HMAC_KEY in the test env => verification disabled => always ok.
        let mut h = HeaderMap::new();
        h.insert(HEADER_SUBJECT, HeaderValue::from_static("u_admin"));
        assert!(gateway_identity_ok(&h));
        assert!(gateway_console_identity_ok(&HeaderMap::new()));
    }

    #[test]
    fn console_identity_requires_a_subject_and_valid_signature_when_signing_is_enabled() {
        let key = "test-key";
        let now = 120;
        assert!(!verify_gateway_identity(key, &HeaderMap::new(), true, now));
        assert!(verify_gateway_identity(key, &HeaderMap::new(), false, now));

        let mut signed = HeaderMap::new();
        signed.insert(HEADER_SUBJECT, HeaderValue::from_static("usr_bob"));
        signed.insert(
            HEADER_SIG,
            HeaderValue::from_static(
                "930f82fb1224e69c9c5bc46e545c3b108b1eeb6c9078c7a33fc24f30c595f658",
            ),
        );
        assert!(verify_gateway_identity(key, &signed, true, now));

        signed.insert(HEADER_SIG, HeaderValue::from_static("forged"));
        assert!(!verify_gateway_identity(key, &signed, true, now));
    }

    #[test]
    fn api_key_hash_is_stable_and_prefixed() {
        let secret = new_api_key_secret();
        assert!(secret.starts_with(API_KEY_PREFIX));
        assert_eq!(hash_token(&secret), hash_token(&secret));
        assert_ne!(hash_token(&secret), hash_token("relay_sk_other"));
        // Known vector: sha256("") well-known digest.
        assert_eq!(
            hash_token(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn bearer_parses_token() {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            "Bearer relay_sk_abc".parse().unwrap(),
        );
        assert_eq!(parse_bearer(&h).as_deref(), Some("relay_sk_abc"));
        assert!(parse_bearer(&HeaderMap::new()).is_none());
        let mut empty = HeaderMap::new();
        empty.insert(header::AUTHORIZATION, "Bearer ".parse().unwrap());
        assert!(parse_bearer(&empty).is_none());
    }

    #[test]
    fn has_group_and_require_admin() {
        // no X-Auth-Groups -> no groups, not an admin, require_admin rejects.
        let mut none = HeaderMap::new();
        none.insert(HEADER_SUBJECT, HeaderValue::from_static("u_eve"));
        assert!(author_groups(&none).is_empty());
        assert!(!has_group(&none, "admins"));
        assert!(!is_admin(&none));
        assert!(require_admin(&none).is_err());

        // comma-separated groups, with whitespace, parse and match by exact name.
        let mut admins = HeaderMap::new();
        admins.insert(
            HEADER_GROUPS,
            HeaderValue::from_static("dev, infra-admins ,x"),
        );
        assert!(has_group(&admins, "infra-admins"));
        assert!(has_group(&admins, "dev"));
        assert!(!has_group(&admins, "admins"));
        assert!(is_admin(&admins), "infra-admins authorizes the panel");
        assert!(require_admin(&admins).is_ok());

        // "admins" alone authorizes; a non-admin group alone does not.
        let mut plain = HeaderMap::new();
        plain.insert(HEADER_GROUPS, HeaderValue::from_static("admins"));
        assert!(is_admin(&plain));
        let mut other = HeaderMap::new();
        other.insert(HEADER_GROUPS, HeaderValue::from_static("readers,writers"));
        assert!(!is_admin(&other));
        assert!(require_admin(&other).is_err());
    }

    #[test]
    fn csrf_double_submit() {
        let token = new_csrf_token();
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            format!("{CSRF_COOKIE}={token}").parse().unwrap(),
        );
        assert!(verify_csrf(&h, &token));
        assert!(!verify_csrf(&h, "not-the-token"));
        assert!(!verify_csrf(&HeaderMap::new(), &token));
    }
}
