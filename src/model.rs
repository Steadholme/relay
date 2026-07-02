//! Domain rows: API keys, request-log entries, cached completions, upstream channels.
//!
//! Each struct maps 1:1 to a table row (see [`crate::store`]). Field types are deliberately the
//! portable set the PostgreSQL layer uses (`String` -> TEXT, `i64` -> BIGINT, `bool` -> BOOLEAN),
//! so the in-memory and Postgres stores share one shape and the SQL stays FusionDB-portable.

use std::collections::HashMap;

use crate::config::Upstream;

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
    /// Optional monthly token budget (prompt+completion). `0` means unlimited.
    pub budget_tokens: i64,
    /// Optional monthly USD budget (estimated, from the price table). `0` means unlimited.
    pub budget_usd: f64,
}

impl ApiKey {
    /// A key authenticates only while it has not been revoked.
    pub fn is_active(&self) -> bool {
        self.revoked_at == 0
    }

    /// Whether ANY monthly budget (tokens or USD) is set on this key. `false` keys skip the
    /// (extra) usage rollup entirely, so the default unlimited key path is unchanged.
    pub fn has_budget(&self) -> bool {
        self.budget_tokens > 0 || self.budget_usd > 0.0
    }
}

/// A single key's usage over a bounded period (the current calendar month), used ONLY to enforce
/// the per-key budget. Summed from the request log; carries NO prompt text.
#[derive(Clone, Copy, Debug, Default)]
pub struct PeriodUsage {
    /// prompt + completion tokens summed over the period.
    pub tokens: i64,
    /// Estimated USD cost summed over the period.
    pub cost_usd: f64,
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

/// Consecutive upstream failures after which an `auto_ban` channel is auto-disabled (the new-api
/// auto-ban trip point). Re-enabling a channel resets the counter.
pub const AUTO_BAN_THRESHOLD: i64 = 3;

/// One upstream CHANNEL: an OpenAI-compatible endpoint serving a set of model names, selected per
/// request by priority tier + weighted random (the new-api channel scheme, implemented natively).
/// When the channels table is EMPTY the gateway falls back to the single env-configured upstream
/// (or the offline stub) exactly as before — channels are purely additive.
#[derive(Clone, Debug)]
pub struct Channel {
    pub id: String,
    pub name: String,
    /// Upstream base URL (e.g. `https://api.openai.com`); `/v1/chat/completions` is derived — see
    /// [`chat_url`](Self::chat_url).
    pub base_url: String,
    /// Bearer key sent to this upstream. Empty = no Authorization header.
    pub api_key: String,
    /// Comma-separated model names this channel serves (the requested, client-facing names).
    pub models: String,
    /// Newline/comma-separated `from=to` pairs rewriting the requested model for THIS upstream.
    pub model_mapping: String,
    /// Weighted-random share within a priority tier (larger = more traffic; `0` still serves —
    /// the selection smoothing keeps every candidate reachable).
    pub weight: i64,
    /// Priority tier: HIGHER tiers are tried first; lower tiers only serve on retry/failover.
    pub priority: i64,
    pub enabled: bool,
    /// Auto-disable this channel once [`AUTO_BAN_THRESHOLD`] consecutive failures accumulate.
    pub auto_ban: bool,
    pub consecutive_failures: i64,
    /// Most recent upstream/test failure message (empty when healthy).
    pub last_error: String,
    /// Latency of the last admin "Test" in milliseconds; `0` = never tested.
    pub last_test_ms: i64,
    pub created_at: i64,
}

impl Channel {
    /// The trimmed, non-empty model names this channel serves.
    pub fn model_list(&self) -> Vec<String> {
        self.models
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Whether this channel serves the (client-requested) `model`. Blank list entries (a trailing
    /// comma) never match, so an empty requested model can't ride one.
    pub fn serves_model(&self, model: &str) -> bool {
        self.models
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .any(|m| m == model)
    }

    /// Parse `model_mapping` (`from=to` pairs split on newline OR comma) into the rewrite map.
    /// Blank/garbled entries are skipped, mirroring the env `RELAY_UPSTREAM_MODEL_MAP` parser.
    pub fn mapping(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for pair in self.model_mapping.split([',', '\n']) {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                let (k, v) = (k.trim(), v.trim());
                if !k.is_empty() && !v.is_empty() {
                    map.insert(k.to_string(), v.to_string());
                }
            }
        }
        map
    }

    /// This channel's chat-completions endpoint, derived from `base_url` by the OpenAI convention.
    /// A base that already names the full endpoint (or the `/v1` root) is respected verbatim, so
    /// `https://api.openai.com`, `https://api.openai.com/v1`, and a full endpoint URL all work.
    pub fn chat_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/chat/completions") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/chat/completions")
        } else {
            format!("{base}/v1/chat/completions")
        }
    }

    /// View this channel as an [`Upstream`] target so the existing forwarding functions
    /// ([`crate::gateway::forward_upstream`] et al.) serve it unchanged — the per-channel
    /// `model_mapping` rides as the upstream model map.
    pub fn to_upstream(&self) -> Upstream {
        Upstream {
            url: self.chat_url(),
            key: self.api_key.clone(),
            model_map: self.mapping(),
        }
    }

    /// Whether this channel is sitting in the auto-banned state (disabled by the failure trip, as
    /// opposed to an operator's manual disable). Drives the admin status pill.
    pub fn is_auto_banned(&self) -> bool {
        !self.enabled && self.auto_ban && self.consecutive_failures >= AUTO_BAN_THRESHOLD
    }
}

#[cfg(test)]
mod channel_tests {
    use super::*;

    fn channel(models: &str, mapping: &str, base_url: &str) -> Channel {
        Channel {
            id: "ch_1".to_string(),
            name: "c".to_string(),
            base_url: base_url.to_string(),
            api_key: String::new(),
            models: models.to_string(),
            model_mapping: mapping.to_string(),
            weight: 0,
            priority: 0,
            enabled: true,
            auto_ban: true,
            consecutive_failures: 0,
            last_error: String::new(),
            last_test_ms: 0,
            created_at: 1,
        }
    }

    #[test]
    fn serves_model_trims_comma_list() {
        let c = channel("gpt-4o, fast ,", "", "http://x");
        assert!(c.serves_model("gpt-4o"));
        assert!(c.serves_model("fast"));
        assert!(!c.serves_model("other"));
        assert!(!c.serves_model(""));
        assert_eq!(c.model_list(), vec!["gpt-4o".to_string(), "fast".to_string()]);
    }

    #[test]
    fn mapping_parses_newline_and_comma_pairs() {
        let c = channel("m", "gpt-4o=qwen-max\nfast = qwen-turbo ,,bad,x=", "http://x");
        let m = c.mapping();
        assert_eq!(m.get("gpt-4o").map(String::as_str), Some("qwen-max"));
        assert_eq!(m.get("fast").map(String::as_str), Some("qwen-turbo"));
        assert_eq!(m.len(), 2);
        // The Upstream view applies the rewrite with verbatim fallback.
        let u = c.to_upstream();
        assert_eq!(u.map_model("gpt-4o"), "qwen-max");
        assert_eq!(u.map_model("unmapped"), "unmapped");
    }

    #[test]
    fn chat_url_derivation_variants() {
        assert_eq!(
            channel("m", "", "https://api.openai.com").chat_url(),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            channel("m", "", "https://api.openai.com/v1/").chat_url(),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            channel("m", "", "https://proxy/v1/chat/completions").chat_url(),
            "https://proxy/v1/chat/completions"
        );
        // The derived Upstream also resolves the sibling embeddings endpoint.
        assert_eq!(
            channel("m", "", "https://api.openai.com").to_upstream().embeddings_url(),
            "https://api.openai.com/v1/embeddings"
        );
    }

    #[test]
    fn auto_banned_state_requires_trip_and_auto_ban() {
        let mut c = channel("m", "", "http://x");
        assert!(!c.is_auto_banned());
        c.enabled = false;
        c.consecutive_failures = AUTO_BAN_THRESHOLD;
        assert!(c.is_auto_banned());
        c.auto_ban = false;
        assert!(!c.is_auto_banned(), "manual-only channels are never shown auto-banned");
        c.auto_ban = true;
        c.consecutive_failures = 1;
        assert!(!c.is_auto_banned(), "below the trip point it is a manual disable");
    }
}
