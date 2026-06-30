//! Domain rows: API keys, request-log entries, cached completions.
//!
//! Each struct maps 1:1 to a table row (see [`crate::store`]). Field types are deliberately the
//! portable set the PostgreSQL layer uses (`String` -> TEXT, `i64` -> BIGINT, `bool` -> BOOLEAN),
//! so the in-memory and Postgres stores share one shape and the SQL stays FusionDB-portable.

/// A minted API key (the credential `/v1/*` callers present as `Authorization: Bearer <key>`).
/// Only the SHA-256 `key_hash` is ever stored — the plaintext is shown ONCE at creation time.
#[derive(Clone, Debug)]
pub struct ApiKey {
    pub id: String,
    pub name: String,
    pub key_hash: String,
    pub owner_sub: String,
    pub created_at: i64,
    /// `0` while active; the revocation epoch-seconds once revoked.
    pub revoked_at: i64,
}

impl ApiKey {
    /// A key authenticates only while it has not been revoked.
    pub fn is_active(&self) -> bool {
        self.revoked_at == 0
    }
}

/// One served `/v1/chat/completions` request (audit/cost row). Carries NO prompt text — only the
/// `prompt_hash` (sha256 of model+messages) and token counts.
#[derive(Clone, Debug)]
pub struct RequestLog {
    pub id: String,
    pub api_key_id: String,
    pub model: String,
    pub prompt_hash: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    /// Estimated USD cost of this request (from the optional per-model price table). `0` when no
    /// price is configured for the model — the default.
    pub cost_usd: f64,
    pub cached: bool,
    pub created_at: i64,
}

/// A cached completion, keyed by `prompt_hash` (sha256 of model+messages). `response_body` is the
/// full OpenAI-shaped `chat.completion` JSON returned verbatim on a hit.
#[derive(Clone, Debug)]
pub struct CacheEntry {
    pub prompt_hash: String,
    pub model: String,
    pub response_body: String,
    pub created_at: i64,
}

/// Aggregate counters for the console cache hit-rate tile. The token/cost sums are additive fields
/// for the usage tiles — the original `total`/`cached`/[`hit_rate_pct`] behavior is unchanged.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestStats {
    pub total: i64,
    pub cached: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cost_usd: f64,
}

impl RequestStats {
    /// Cache hit-rate as a 0–100 percentage (0 when there is no traffic yet).
    pub fn hit_rate_pct(&self) -> i64 {
        if self.total <= 0 {
            0
        } else {
            ((self.cached as f64 / self.total as f64) * 100.0).round() as i64
        }
    }
}

/// Per-API-key usage rollup for the console "Usage & cost" table. Aggregated from the request log
/// (scoped to one owner); carries NO prompt text.
#[derive(Clone, Debug, Default)]
pub struct KeyUsage {
    pub api_key_id: String,
    pub requests: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cost_usd: f64,
}
