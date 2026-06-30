//! Two authentication surfaces + double-submit CSRF, deliberately split at the Sluice gateway.
//!
//! - The WEB console (`ai.w33d.xyz/`) is `auth=sso`: the gateway runs the OIDC browser login
//!   against Keystone, STRIPS any inbound `X-Auth-*`, and injects the verified `X-Auth-Subject` /
//!   `X-Auth-Email` / `X-Auth-Scope`. Relay is internal-only, so it TRUSTS those headers as the
//!   authenticated user. State-changing POSTs additionally carry a double-submit CSRF token.
//!
//! - The OpenAI-compatible gateway (`ai.w33d.xyz/v1/...`) is `auth=public` at the gateway — an SDK
//!   / `curl` client cannot speak the browser OIDC/cookie SSO — so Relay does its OWN bearer auth
//!   there against a minted API key (`Authorization: Bearer <relay key>`, verified by SHA-256
//!   against `api_keys.key_hash`). Only the hash is ever stored; the plaintext is shown once.

use axum::http::{header, HeaderMap};
use sha2::{Digest, Sha256};

use crate::random_alnum;

pub const HEADER_SUBJECT: &str = "x-auth-subject";
pub const HEADER_EMAIL: &str = "x-auth-email";
pub const HEADER_SCOPE: &str = "x-auth-scope";

/// Dev/test fallback identity used ONLY when no gateway headers are present (local `cargo run` or
/// the DB-free test suite). In production every console request arrives with `X-Auth-*` injected.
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
        h.insert(header::AUTHORIZATION, "Bearer relay_sk_abc".parse().unwrap());
        assert_eq!(parse_bearer(&h).as_deref(), Some("relay_sk_abc"));
        assert!(parse_bearer(&HeaderMap::new()).is_none());
        let mut empty = HeaderMap::new();
        empty.insert(header::AUTHORIZATION, "Bearer ".parse().unwrap());
        assert!(parse_bearer(&empty).is_none());
    }

    #[test]
    fn csrf_double_submit() {
        let token = new_csrf_token();
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, format!("{CSRF_COOKIE}={token}").parse().unwrap());
        assert!(verify_csrf(&h, &token));
        assert!(!verify_csrf(&h, "not-the-token"));
        assert!(!verify_csrf(&HeaderMap::new(), &token));
    }
}
