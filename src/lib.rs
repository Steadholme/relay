//! Relay — sovereign OpenAI-compatible LLM gateway for the Steadholme stack.
//!
//! Library root: defines [`AppState`], wires the routes via [`app`], and provides
//! [`build_dev_state`] (in-memory store, no upstream, audit off) and [`build_state_from_env`]
//! (env-selected store + optional upstream + Watchtower audit). Integration tests consume [`app`]
//! directly via `tower::oneshot`, exactly like the rest of the estate.
//!
//! Relay serves TWO surfaces on one subdomain (`ai.w33d.xyz`), split at the Sluice gateway
//! (the loom/cellar precedent):
//!
//! - The Developer Workspace and Operator Control Plane are `auth=sso`. Their gateway-injected
//!   identity must carry a valid HMAC signature in production; operator handlers additionally
//!   require `admins` or `infra-admins` membership.
//! - The OpenAI-compatible gateway under `/v1/` is `auth=public` at the gateway — an SDK/`curl`
//!   client cannot speak the browser OIDC/cookie SSO — so Relay does its OWN bearer-key auth
//!   there (`Authorization: Bearer <relay key>`, verified by SHA-256 against `api_keys.key_hash`).
//!
//! Every served `/v1/chat/completions` is audited (non-blocking -> Watchtower), cached
//! (sha256(model+messages)), and per-key rate limited. With no upstream configured it serves a
//! deterministic offline STUB so dependents (Grimoire) stay functional.

pub mod audit;
pub mod auth;
pub mod config;
pub mod convert;
pub mod error;
pub mod gateway;
pub mod handlers;
pub mod health;
pub mod model;
pub mod ratelimit;
pub mod routing;
pub mod store;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::routing::{get, post};
use axum::Router;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::audit::AuditSink;
use crate::auth::hash_token;
use crate::config::{env_nonempty, Config};
use crate::model::ApiKey;
use crate::ratelimit::RateLimiter;
use crate::store::{InMemoryStore, PgStore, Store};

/// Shared application state. Cheap to clone (everything behind `Arc` / cloneable handles).
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub store: Arc<dyn Store>,
    pub rate: Arc<RateLimiter>,
    pub http: reqwest::Client,
    pub audit: AuditSink,
}

/// Build the router wiring all endpoints onto `state`.
///
/// The console routes sit at the service root (Sluice forwards them unmodified); the `/v1/*`
/// subtree is the public OpenAI-compatible gateway (Relay enforces its own bearer-key auth there).
pub fn app(state: AppState) -> Router {
    let console = Router::new()
        // --- SSO web console ---
        .route("/", get(handlers::console::index))
        .route(
            "/keys",
            get(handlers::console::keys).post(handlers::console::create_key),
        )
        .route("/usage", get(handlers::console::usage))
        .route("/keys/{id}/revoke", post(handlers::console::revoke_key))
        // Additive JSON sibling for the optimistic (no-reload) revoke; the form route above stays.
        .route(
            "/keys/{id}/revoke.json",
            post(handlers::console::revoke_key_json),
        )
        .route("/keys/{id}/budget", post(handlers::console::set_budget))
        .route("/models", get(handlers::models::catalog))
        .route("/playground", get(handlers::playground::playground))
        .route("/playground/run", post(handlers::playground::run))
        .route("/playground/run.json", post(handlers::playground::run_json))
        // --- user credits: redeem a gift/recharge code into the caller's balance ---
        .route("/redeem", post(handlers::assets::redeem_submit))
        // Additive JSON sibling for the in-place wallet update; the form route above stays.
        .route("/redeem.json", post(handlers::assets::redeem_json))
        // --- admin panel (gated by require_admin on every handler) ---
        .route("/admin", get(handlers::admin::index))
        .route("/admin/providers", get(handlers::admin::providers))
        .route("/admin/providers/new", get(handlers::admin::new_provider))
        .route(
            "/admin/providers/preflight.json",
            post(handlers::admin::preflight_channel_json),
        )
        .route(
            "/admin/providers/discover.json",
            post(handlers::admin::discover_channel_models_json),
        )
        .route("/admin/routing", get(handlers::admin::routing))
        // --- admin: request-log query view (filters + keyset pagination) ---
        .route("/admin/logs", get(handlers::assets::logs))
        // --- admin: per-user credit adjust (audited) ---
        .route(
            "/admin/credits/adjust",
            post(handlers::assets::adjust_credit),
        )
        // --- admin: redemption codes (batch-generate / disable) ---
        .route(
            "/admin/redemptions",
            post(handlers::assets::create_redemptions),
        )
        .route(
            "/admin/redemptions/disable",
            post(handlers::assets::disable_redemption),
        )
        // --- admin: group cost multipliers + model aliases ---
        .route("/admin/ratios", post(handlers::assets::upsert_ratio))
        .route("/admin/ratios/delete", post(handlers::assets::delete_ratio))
        .route("/admin/aliases", post(handlers::assets::upsert_alias))
        .route(
            "/admin/aliases/delete",
            post(handlers::assets::delete_alias),
        )
        .route("/admin/keys/{id}/budget", post(handlers::admin::set_budget))
        .route("/admin/keys/{id}/group", post(handlers::admin::set_group))
        .route("/admin/cache/purge", post(handlers::admin::purge_cache))
        // --- per-model pricing (admin CRUD; CSRF + audited) ---
        .route("/admin/prices", post(handlers::admin::upsert_price))
        .route("/admin/prices/delete", post(handlers::admin::delete_price))
        // --- upstream channels (admin CRUD + toggle + test; all CSRF + audited) ---
        .route("/admin/channels", post(handlers::admin::create_channel))
        .route(
            "/admin/channels/{id}",
            get(handlers::admin::edit_channel).post(handlers::admin::update_channel),
        )
        .route(
            "/admin/channels/{id}/delete",
            post(handlers::admin::delete_channel),
        )
        .route(
            "/admin/channels/{id}/toggle",
            post(handlers::admin::toggle_channel),
        )
        .route(
            "/admin/channels/{id}/test",
            post(handlers::admin::test_channel),
        )
        // Additive JSON siblings for the optimistic channels table (no full-page reload). Each
        // mirrors the form route's admin scope + CSRF + audit; the form routes above are unchanged.
        .route(
            "/admin/channels/{id}/delete.json",
            post(handlers::admin::delete_channel_json),
        )
        .route(
            "/admin/channels/{id}/toggle.json",
            post(handlers::admin::toggle_channel_json),
        )
        .route(
            "/admin/channels/{id}/test.json",
            post(handlers::admin::test_channel_json),
        )
        // Production has a gateway HMAC key, so every browser/control-plane route must carry a
        // signed subject. Without this route-local fence an internal peer could bypass Sluice and
        // fall through to the local-only `dev-user` identity. Dev/test remains keyless and keeps
        // the zero-config fallback.
        .route_layer(axum::middleware::from_fn(require_console_identity));

    let public_api = Router::new()
        .route("/healthz", get(handlers::health::healthz))
        // --- public OpenAI-compatible gateway (own bearer-key auth) ---
        .route("/v1/chat/completions", post(handlers::v1::chat_completions))
        .route("/v1/messages", post(handlers::v1::messages))
        .route("/v1/embeddings", post(handlers::v1::embeddings))
        .route("/v1/models", get(handlers::v1::list_models))
        .route("/v1/usage", get(handlers::v1::usage));

    Router::new()
        .merge(console)
        .merge(public_api)
        // Reject a forged gateway identity (spoofed X-Auth-* from a rogue in-network peer):
        // when GATEWAY_HMAC_KEY is set, an injected identity MUST carry a valid X-Auth-Sig.
        // No-op when the key is unset or no identity is present (/v1 public / healthz / dev).
        .layer(axum::middleware::from_fn(require_gateway_sig))
        .with_state(state)
}

/// Browser/control-plane routes are not reachable with Relay bearer keys; they require Sluice's
/// signed identity whenever the production HMAC contract is enabled.
async fn require_console_identity(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if auth::gateway_console_identity_ok(req.headers()) {
        next.run(req).await
    } else {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            [(axum::http::header::CACHE_CONTROL, "private, no-store")],
            "signed gateway identity required",
        )
            .into_response()
    }
}

/// Middleware enforcing [`auth::gateway_identity_ok`] — 401 on a missing/invalid signature.
async fn require_gateway_sig(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if auth::gateway_identity_ok(req.headers()) {
        next.run(req).await
    } else {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid or missing gateway identity signature",
        )
            .into_response()
    }
}

/// Construct dev state: dev [`Config`] (no upstream — stub mode), an empty [`InMemoryStore`], a
/// fresh rate limiter, a reqwest client, and a disabled audit sink. Tests reuse this shape.
pub fn build_dev_state() -> AppState {
    let config = Config::dev();
    let rate = Arc::new(RateLimiter::new(
        config.rate_capacity,
        config.rate_refill_per_sec,
    ));
    AppState {
        config: Arc::new(config),
        store: Arc::new(InMemoryStore::new()),
        rate,
        http: build_http_client(),
        audit: AuditSink::disabled(),
    }
}

/// Build runtime state from the environment.
///
/// [`Config`] comes from [`Config::from_env`]. The store is selected by `RELAY_STORE`:
/// - `memory` (default): empty [`InMemoryStore`] — no database required.
/// - `postgres`: connect `RELAY_DATABASE_URL`, run the idempotent migration, wire [`PgStore`].
///
/// The audit sink is enabled by `AUDIT_ENABLED` + `WATCHTOWER_URL` + `AUDIT_INGEST_TOKEN`. Returns
/// an error string on misconfiguration so `main` can fail loudly.
pub async fn build_state_from_env() -> Result<AppState, String> {
    let config = Config::from_env();

    let store_kind = env_nonempty("RELAY_STORE").unwrap_or_else(|| "memory".to_string());
    let require_persistence = require_persistence();
    validate_identity_posture(
        require_persistence,
        env_nonempty("GATEWAY_HMAC_KEY").as_deref(),
    )?;
    let store: Arc<dyn Store> = match store_kind.as_str() {
        "postgres" => {
            let database_url = env_nonempty("RELAY_DATABASE_URL")
                .or_else(|| env_nonempty("DATABASE_URL"))
                .ok_or_else(|| "RELAY_STORE=postgres requires RELAY_DATABASE_URL".to_string())?;
            tracing::info!("RELAY_STORE=postgres — connecting to database");
            let pg = PgStore::connect(&database_url)
                .await
                .map_err(|e| format!("connect postgres: {e}"))?;
            pg.migrate()
                .await
                .map_err(|e| format!("run migration: {e}"))?;
            tracing::info!("postgres store ready (migrated)");
            Arc::new(pg)
        }
        "memory" => {
            // Durability guard: under the prod profile (or an explicit REQUIRE_PERSISTENCE) the
            // volatile in-memory store would silently drop every API key + request log on restart.
            // Refuse at STARTUP naming the exact vars to set (never panic mid-request). Dev, with
            // STEADHOLME_PROFILE unset, is untouched and stays memory-friendly.
            if require_persistence {
                return Err(
                    "STEADHOLME_PROFILE=prod (or REQUIRE_PERSISTENCE) refuses the volatile in-memory \
                     store: set RELAY_STORE=postgres and RELAY_DATABASE_URL (or DATABASE_URL) to \
                     persist api keys + request logs"
                        .to_string(),
                );
            }
            Arc::new(InMemoryStore::new())
        }
        other => return Err(format!("unknown RELAY_STORE={other} (use memory|postgres)")),
    };
    tracing::info!(store = %store_kind, "durability posture");

    // Seed internal service API keys so the AI plane (Familiar/Warden/Grimoire/…) authenticates
    // against /v1 out of the box. Idempotent: safe to re-run on every boot, and a rotated secret
    // is picked up. Consumers already hold the plaintext keys in their own env.
    if let Some(spec) = env_nonempty("RELAY_SERVICE_KEYS") {
        let pairs = parse_service_keys(&spec);
        let mut seeded = 0;
        for (name, secret) in &pairs {
            let key_hash = hash_token(secret);
            // Idempotent on the ACTUAL goal — "this secret can authenticate". If a row with this
            // hash already exists (possibly under another id), the consumer already works: skip
            // quietly. Otherwise upsert by our stable id (which also rotates a changed secret).
            match store.find_api_key_by_hash(&key_hash).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    let key = ApiKey {
                        id: format!("ak_svc_{name}"),
                        name: name.clone(),
                        key_hash,
                        owner_sub: "service".to_string(),
                        created_at: now_secs(),
                        revoked_at: 0,
                        budget_tokens: 0,
                        budget_usd: 0.0,
                        group: String::new(),
                        token_quota: -1,
                        expires_at: 0,
                    };
                    match store.upsert_api_key(&key).await {
                        Ok(()) => seeded += 1,
                        Err(e) => {
                            tracing::error!(error = %e, service = %name, "failed to seed service api key")
                        }
                    }
                }
                Err(e) => tracing::error!(error = %e, service = %name, "service key lookup failed"),
            }
        }
        tracing::info!(
            seeded,
            present = pairs.len(),
            "internal service api keys ensured"
        );
    }

    let rate = Arc::new(RateLimiter::new(
        config.rate_capacity,
        config.rate_refill_per_sec,
    ));

    let audit = AuditSink::start(
        env_truthy("AUDIT_ENABLED"),
        &env_nonempty("WATCHTOWER_URL").unwrap_or_default(),
        env_nonempty("AUDIT_INGEST_TOKEN").as_deref(),
    );

    match &config.upstream {
        Some(u) => tracing::info!(url = %u.url, "upstream model gateway configured"),
        None => tracing::info!("no upstream configured — serving deterministic stub completions"),
    }

    let state = AppState {
        config: Arc::new(config),
        store,
        rate,
        http: build_http_client(),
        audit,
    };

    // Optional background channel health monitor — default OFF, so an unconfigured deployment is
    // unchanged. Spawned once here (never in dev/test state); the JoinHandle is intentionally
    // detached (a process-lifetime daemon).
    if let Some(cfg) = crate::health::from_env() {
        // Detach the daemon: dropping the returned JoinHandle does not cancel the task.
        crate::health::spawn(state.clone(), cfg);
    }

    Ok(state)
}

/// The shared reqwest client used for upstream forwarding (rustls; bounded timeout so a slow
/// upstream cannot hang a request indefinitely).
fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(10))
        .build()
        .expect("failed to build reqwest client")
}

/// Whether this boot must refuse a volatile (in-memory) store. True under the prod profile
/// (`STEADHOLME_PROFILE=prod`, case-insensitive) or an explicit truthy `REQUIRE_PERSISTENCE`.
/// When both are unset the dev in-memory path is preserved unchanged.
fn require_persistence() -> bool {
    env_nonempty("STEADHOLME_PROFILE")
        .map(|p| p.trim().eq_ignore_ascii_case("prod"))
        .unwrap_or(false)
        || env_truthy("REQUIRE_PERSISTENCE")
}

/// Production cannot safely expose the browser workspace without Sluice's identity signature.
/// Keep local development zero-config, but fail closed before opening a listener under the same
/// production posture that already requires durable storage.
fn validate_identity_posture(production: bool, hmac_key: Option<&str>) -> Result<(), String> {
    if production && hmac_key.map(str::trim).unwrap_or_default().is_empty() {
        return Err(
            "STEADHOLME_PROFILE=prod (or REQUIRE_PERSISTENCE) requires a non-empty \
             GATEWAY_HMAC_KEY for signed browser identity"
                .to_string(),
        );
    }
    Ok(())
}

/// Interpret a boolean-ish env var (`on` / `true` / `1` / `yes`, case-insensitive).
fn env_truthy(key: &str) -> bool {
    matches!(
        std::env::var(key)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "on" | "true" | "1" | "yes"
    )
}

/// Current wall-clock time in epoch seconds (`created_at` granularity).
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_secs() as i64
}

/// Epoch-seconds of the start of the UTC calendar month containing `now` — the per-key budget
/// period boundary. Usage is summed from this instant to enforce a MONTHLY budget. Falls back to
/// `now` on the (unreachable) date-conversion error, so a budget check never panics.
pub fn month_start_secs(now: i64) -> i64 {
    use time::{Date, OffsetDateTime, Time};
    let Ok(dt) = OffsetDateTime::from_unix_timestamp(now) else {
        return now;
    };
    match Date::from_calendar_date(dt.year(), dt.month(), 1) {
        Ok(first) => first
            .with_time(Time::MIDNIGHT)
            .assume_utc()
            .unix_timestamp(),
        Err(_) => now,
    }
}

/// Parse a `RELAY_SERVICE_KEYS` spec: comma-separated `name=secret` pairs (e.g.
/// `familiar=sk-...,warden=sk-...`). Blank or malformed entries are skipped. `sk-*` secrets
/// contain no comma, so a plain comma split is unambiguous.
fn parse_service_keys(spec: &str) -> Vec<(String, String)> {
    spec.split(',')
        .filter_map(|pair| {
            let (name, secret) = pair.split_once('=')?;
            let (name, secret) = (name.trim(), secret.trim());
            (!name.is_empty() && !secret.is_empty()).then(|| (name.to_string(), secret.to_string()))
        })
        .collect()
}

/// Generate a random URL-safe alphanumeric string of `len` characters from a 62-symbol alphabet,
/// via the OS CSPRNG. Used for ids, the API-key secret, and the CSRF token. The modulo over 62
/// introduces a negligible bias that is irrelevant for tokens of this size.
pub fn random_alnum(len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
        .collect()
}

#[cfg(test)]
mod service_key_tests {
    use super::{parse_service_keys, validate_identity_posture};

    #[test]
    fn parses_pairs_and_skips_garbage() {
        let got = parse_service_keys("familiar=sk-a, warden=sk-b ,,broken,empty=,=nokey");
        assert_eq!(
            got,
            vec![
                ("familiar".to_string(), "sk-a".to_string()),
                ("warden".to_string(), "sk-b".to_string()),
            ]
        );
    }

    #[test]
    fn production_requires_gateway_identity_signing() {
        assert!(validate_identity_posture(true, None).is_err());
        assert!(validate_identity_posture(true, Some("  ")).is_err());
        assert!(validate_identity_posture(true, Some("secret")).is_ok());
        assert!(validate_identity_posture(false, None).is_ok());
    }
}
