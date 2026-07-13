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
    /// Optional token GROUP scoping model access: a key in group `X` may only route through
    /// channels in group `X` (or the default/empty pool). Empty (`""`, the default) = any channel,
    /// so every pre-existing key stays unrestricted.
    pub group: String,
    /// Optional per-token REMAINING spend quota in micro-USD (the self-service-token cap). `-1`
    /// (the default) = unlimited, so every pre-existing key is unaffected; `>= 0` decrements as the
    /// token spends and `0` means exhausted.
    pub token_quota: i64,
    /// Optional expiry, epoch-seconds. `0` (the default) = never expires, so pre-existing keys are
    /// unaffected; a non-zero value at/after `now` makes the key unusable (`401`).
    pub expires_at: i64,
}

impl ApiKey {
    /// A key authenticates only while it has not been revoked.
    pub fn is_active(&self) -> bool {
        self.revoked_at == 0
    }

    /// Whether this key is past its (optional) expiry at `now`. `expires_at == 0` never expires.
    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at != 0 && self.expires_at <= now
    }

    /// A key is usable on `/v1` only while active AND not expired.
    pub fn is_usable(&self, now: i64) -> bool {
        self.is_active() && !self.is_expired(now)
    }

    /// Whether a per-token spend quota is configured (`>= 0`; `-1` = unlimited).
    pub fn has_token_quota(&self) -> bool {
        self.token_quota >= 0
    }

    /// Whether the per-token quota is set AND already exhausted (`0` remaining).
    pub fn token_quota_exhausted(&self) -> bool {
        self.token_quota == 0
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
    /// price is configured for the model — the default. Kept in lockstep with [`cost_micro`](Self::cost_micro):
    /// `cost_usd == cost_micro / 1_000_000` for a priced model.
    pub cost_usd: f64,
    /// Integer micro-USD cost of this request (the canonical, float-free accounting figure). For a
    /// model with a [`ModelPrice`] row it is computed by integer per-1k math; otherwise it is the
    /// existing flat/env cost rounded to micro-USD. `0` when no price applies.
    pub cost_micro: i64,
    pub cached: bool,
    /// Outcome of the served request: `"ok"` (the default, backward compatible) or `"error"` (an
    /// upstream/channel failure row). Drives the admin Logs status filter.
    pub status: String,
    /// End-to-end serve latency in milliseconds; `0` for pre-existing rows and cache-only paths that
    /// were not timed. Purely additive — never gates a request.
    pub latency_ms: i64,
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
    /// Integer micro-USD cost summed over the rows — the float-free accounting figure.
    pub cost_micro: i64,
}

/// Per-MODEL usage rollup over a time window — the admin "Usage" panel's per-model breakdown.
/// Aggregated across every owner (estate-wide); carries NO prompt text.
#[derive(Clone, Debug, Default)]
pub struct ModelUsage {
    pub model: String,
    pub requests: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cost_usd: f64,
    pub cost_micro: i64,
}

/// One day's total micro-USD cost — a single bar in the admin daily-cost chart. `day_index` is the
/// integer number of whole UTC days since the epoch (`created_at / 86400`); multiply by
/// [`crate::config::DAY_SECS`] for the day's midnight epoch-seconds.
#[derive(Clone, Copy, Debug, Default)]
pub struct DailyCost {
    pub day_index: i64,
    pub cost_micro: i64,
}

/// One day's request totals for dashboard analytics. `day_index` is whole UTC days since epoch.
#[derive(Clone, Copy, Debug, Default)]
pub struct DailyUsage {
    pub day_index: i64,
    pub requests: i64,
    pub errors: i64,
    pub cached_hits: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cost_micro: i64,
    pub latency_ms_sum: i64,
}

/// One model's contribution inside one day bucket for stacked dashboard charts.
#[derive(Clone, Debug, Default)]
pub struct DailyModelUsage {
    pub day_index: i64,
    pub model: String,
    pub requests: i64,
    pub tokens: i64,
    pub cost_micro: i64,
}

/// A per-model price row (the `model_prices` table). Rates are integer MICRO-USD per 1000 tokens —
/// no floats in storage — so `$2.50 / 1M prompt tokens` is `2500` micro-USD per 1k. A `disabled`
/// row is ignored by the cost pipeline (the request falls back to the flat/env cost), so an
/// operator can pause a price without deleting it.
#[derive(Clone, Debug)]
pub struct ModelPrice {
    pub model: String,
    /// Micro-USD charged per 1000 PROMPT (input) tokens.
    pub prompt_per_1k: i64,
    /// Micro-USD charged per 1000 COMPLETION (output) tokens.
    pub completion_per_1k: i64,
    pub enabled: bool,
}

impl ModelPrice {
    /// Integer micro-USD cost of one request under this price. Computed multiply-FIRST
    /// (`tokens * per_1k / 1000`) so a sub-1000-token request is not truncated to zero; the final
    /// integer division floors (rounds down) the fractional micro-USD, the only rounding step.
    /// Negative token counts are clamped to `0` (a malformed usage block never yields a credit).
    pub fn cost_micro(&self, prompt_tokens: i64, completion_tokens: i64) -> i64 {
        let pt = prompt_tokens.max(0);
        let ct = completion_tokens.max(0);
        pt * self.prompt_per_1k / 1000 + ct * self.completion_per_1k / 1000
    }
}

/// The sensible default price rows seeded into an EMPTY `model_prices` table on first migrate
/// (Postgres only — the in-memory dev/test store keeps an empty table, so the flat/env cost path
/// stays byte-identical). Rates are micro-USD per 1000 tokens. The offline stub is seeded at `0`
/// so its cost stays exactly `$0` under the new pipeline.
pub fn default_model_prices() -> Vec<ModelPrice> {
    vec![
        // gpt-4o: $2.50 / 1M prompt, $10.00 / 1M completion.
        ModelPrice {
            model: "gpt-4o".to_string(),
            prompt_per_1k: 2500,
            completion_per_1k: 10_000,
            enabled: true,
        },
        // gpt-4o-mini: $0.15 / 1M prompt, $0.60 / 1M completion.
        ModelPrice {
            model: "gpt-4o-mini".to_string(),
            prompt_per_1k: 150,
            completion_per_1k: 600,
            enabled: true,
        },
        // The deterministic offline stub is free.
        ModelPrice {
            model: crate::config::STUB_MODEL.to_string(),
            prompt_per_1k: 0,
            completion_per_1k: 0,
            enabled: true,
        },
    ]
}

/// Consecutive upstream failures after which an `auto_ban` channel is auto-disabled (the new-api
/// auto-ban trip point). Re-enabling a channel resets the counter.
pub const AUTO_BAN_THRESHOLD: i64 = 3;

/// Short per-channel cooldown after an upstream throttle/timeout, in seconds.
pub const CHANNEL_COOLDOWN_SECS: i64 = 20;

/// The outbound WIRE FORMAT a channel's upstream speaks. `OpenAI` (the default) forwards the
/// OpenAI-chat request verbatim; `Claude` / `Gemini` translate to/from that upstream's native
/// protocol (see [`crate::convert`]) so a client always speaks OpenAI. Unknown/blank => `OpenAI`,
/// so every pre-existing channel is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ChannelFormat {
    #[default]
    OpenAI,
    Claude,
    Gemini,
}

impl ChannelFormat {
    /// Parse the stored `channels.format` text (case-insensitive; blank/unknown => `OpenAI`).
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "anthropic" => ChannelFormat::Claude,
            "gemini" | "google" => ChannelFormat::Gemini,
            _ => ChannelFormat::OpenAI,
        }
    }

    /// The canonical stored/rendered label.
    pub fn as_str(self) -> &'static str {
        match self {
            ChannelFormat::OpenAI => "openai",
            ChannelFormat::Claude => "claude",
            ChannelFormat::Gemini => "gemini",
        }
    }
}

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
    /// Latency of the last admin "Test" / health probe in milliseconds; `0` = never tested.
    pub last_test_ms: i64,
    /// Epoch-seconds of the last "Test" / health probe; `0` = never tested. Drives the admin
    /// "last checked" column.
    pub last_test_at: i64,
    /// Epoch-seconds until which the router should prefer a sibling channel after a transient
    /// upstream throttle. `0` means no cooldown.
    pub cooldown_until: i64,
    /// Outbound wire format (`openai` | `claude` | `gemini`); blank/unknown => `openai`. Stored as
    /// TEXT so the migration is a plain idempotent ALTER with a portable default.
    pub format: String,
    /// Optional token GROUP this channel belongs to (see [`ApiKey::group`]). Empty = the default
    /// pool usable by any key.
    pub group: String,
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

    /// Whether this channel is currently in its short throttle cooldown window.
    pub fn is_cooling_down(&self, now: i64) -> bool {
        self.cooldown_until > now
    }

    /// The parsed outbound [`ChannelFormat`] (blank/unknown => `OpenAI`).
    pub fn channel_format(&self) -> ChannelFormat {
        ChannelFormat::parse(&self.format)
    }

    /// Whether a key in `key_group` may route through this channel. Empty on EITHER side is the
    /// default/any pool, so pre-existing (empty-group) keys and channels always match; two
    /// NON-empty groups must be equal. This is the token-group access gate.
    pub fn serves_group(&self, key_group: &str) -> bool {
        key_group.is_empty() || self.group.is_empty() || key_group == self.group
    }

    /// This channel's Anthropic Messages endpoint, derived from `base_url` (`.../v1/messages`).
    /// A base already naming `/messages` or the `/v1` root is respected.
    pub fn claude_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/messages") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{base}/messages")
        } else {
            format!("{base}/v1/messages")
        }
    }

    /// Provider model-catalog endpoint derived from the configured base URL. OpenAI-compatible
    /// and Anthropic providers expose `data[].id` from `/v1/models`; Gemini exposes
    /// `models[].name` from `/v1beta/models`.
    pub fn models_url(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.ends_with("/models") {
            return base.to_string();
        }
        if self.channel_format() == ChannelFormat::Gemini {
            if let Some((root, _)) = base.split_once("/models/") {
                return format!("{root}/models");
            }
            if base.ends_with("/v1beta") || base.ends_with("/v1") {
                return format!("{base}/models");
            }
            return format!("{base}/v1beta/models");
        }
        for suffix in ["/chat/completions", "/messages", "/embeddings"] {
            if let Some(root) = base.strip_suffix(suffix) {
                return format!("{root}/models");
            }
        }
        if base.ends_with("/v1") {
            format!("{base}/models")
        } else {
            format!("{base}/v1/models")
        }
    }

    /// This channel's Google Gemini `generateContent` endpoint for `model`. `stream` selects
    /// `streamGenerateContent?alt=sse`. A base already carrying `:generateContent` is respected.
    pub fn gemini_url(&self, model: &str, stream: bool) -> String {
        let base = self.base_url.trim_end_matches('/');
        if base.contains(":generateContent") || base.contains(":streamGenerateContent") {
            return base.to_string();
        }
        let root = if base.ends_with("/v1beta") || base.ends_with("/v1") {
            base.to_string()
        } else {
            format!("{base}/v1beta")
        };
        if stream {
            format!("{root}/models/{model}:streamGenerateContent?alt=sse")
        } else {
            format!("{root}/models/{model}:generateContent")
        }
    }
}

/// A per-user CREDIT balance (the `user_credits` table), keyed by the gateway-injected subject
/// (`X-Auth-Subject`). The new balance layer applies to a caller ONLY when a row exists here; with
/// no row the caller falls back to the existing per-key monthly budget behavior, byte-identical.
#[derive(Clone, Debug)]
pub struct UserCredit {
    pub owner_sub: String,
    /// Remaining balance in micro-USD (integer, float-free accounting). May go slightly negative on
    /// the final overspending request; the precheck refuses once it is `<= 0`.
    pub balance_micro: i64,
    pub updated_at: i64,
}

/// A gift/recharge REDEMPTION code (the `redemptions` table). Single-use: `active` -> `used` on the
/// first successful redeem (race-safe conditional UPDATE), or `disabled` by an admin. `redeemed_by`
/// is `""` and `redeemed_at` is `0` until it is redeemed.
#[derive(Clone, Debug)]
pub struct Redemption {
    pub code: String,
    pub amount_micro: i64,
    pub created_by: String,
    pub redeemed_by: String,
    pub redeemed_at: i64,
    /// One of `"active"` | `"used"` | `"disabled"`.
    pub status: String,
    pub created_at: i64,
}

impl Redemption {
    /// Canonical status strings.
    pub const ACTIVE: &'static str = "active";
    pub const USED: &'static str = "used";
    pub const DISABLED: &'static str = "disabled";

    /// Whether this code can still be redeemed.
    pub fn is_active(&self) -> bool {
        self.status == Self::ACTIVE
    }
}

/// A per-GROUP cost MULTIPLIER (the `group_ratios` table). `multiplier_milli` is thousandths, so
/// `1000` = 1.0x (no change). Applied to a request's micro-USD cost by the key/user group. An empty
/// table (or an unmatched group) is a 1.0x no-op, so pricing is byte-identical until configured.
#[derive(Clone, Debug)]
pub struct GroupRatio {
    pub group_name: String,
    pub multiplier_milli: i64,
}

impl GroupRatio {
    /// The identity multiplier (1.0x) in thousandths — the value an empty/unmatched group uses.
    pub const IDENTITY_MILLI: i64 = 1000;

    /// Apply this multiplier to a micro-USD cost: `micro * multiplier_milli / 1000` (multiply-first
    /// so a small cost is not truncated to zero). A negative multiplier clamps to `0`.
    pub fn apply(multiplier_milli: i64, micro: i64) -> i64 {
        micro * multiplier_milli.max(0) / Self::IDENTITY_MILLI
    }
}

/// A client-facing model ALIAS -> real model (the `model_aliases` table). A request naming `alias`
/// is resolved to `target` for routing + pricing + logging. An empty table is a no-op.
#[derive(Clone, Debug)]
pub struct ModelAlias {
    pub alias: String,
    pub target: String,
}

/// Per-OWNER usage rollup over a window — the admin Analytics "top consumers" ranking. Aggregated
/// across every one of the owner's keys (GROUP BY owner); carries NO prompt text.
#[derive(Clone, Debug, Default)]
pub struct OwnerUsage {
    pub owner_sub: String,
    pub requests: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cost_micro: i64,
}

/// One row of the admin Logs view: a `request_log` row joined to its key's owner + human name.
#[derive(Clone, Debug)]
pub struct LogEntry {
    pub id: String,
    pub api_key_id: String,
    pub owner_sub: String,
    pub key_name: String,
    pub model: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cost_micro: i64,
    pub latency_ms: i64,
    pub status: String,
    pub cached: bool,
    pub created_at: i64,
}

/// Filters + keyset cursor for the admin log query. Empty string / zero fields mean "no constraint",
/// so the default filter returns the newest page across every owner.
#[derive(Clone, Debug, Default)]
pub struct LogFilter {
    /// Substring matched against owner_sub OR api_key_id OR key name. `""` = any.
    pub term: String,
    /// Substring matched against the model name. `""` = any.
    pub model: String,
    /// `"ok"` | `"error"`; `""` = any status.
    pub status: String,
    /// `created_at >= since`. `0` = no lower bound.
    pub since: i64,
    /// Keyset cursor: return rows strictly OLDER than `(cursor_created_at, cursor_id)`. A
    /// `cursor_created_at` of `0` starts from the newest row (first page).
    pub cursor_created_at: i64,
    pub cursor_id: String,
    /// Page size (rows returned).
    pub limit: i64,
}

#[cfg(test)]
mod price_tests {
    use super::*;

    #[test]
    fn cost_micro_multiplies_first_and_floors() {
        // $2.50/1M prompt = 2500 micro/1k, $10/1M completion = 10000 micro/1k.
        let p = ModelPrice {
            model: "gpt-4o".to_string(),
            prompt_per_1k: 2500,
            completion_per_1k: 10_000,
            enabled: true,
        };
        // 1000 prompt + 1000 completion => 2500 + 10000 = 12500 micro-USD ($0.0125).
        assert_eq!(p.cost_micro(1000, 1000), 12_500);
        // Sub-1000 tokens must NOT truncate to zero (multiply-first): 500 prompt => 500*2500/1000 = 1250.
        assert_eq!(p.cost_micro(500, 0), 1250);
        // The fractional micro-USD floors: 1 prompt token => 1*2500/1000 = 2 (2.5 floored).
        assert_eq!(p.cost_micro(1, 0), 2);
        // Negative counts clamp to zero (a malformed usage block never credits).
        assert_eq!(p.cost_micro(-9, -9), 0);
        // A zero-rate model is always free.
        let free = ModelPrice {
            model: "stub".to_string(),
            prompt_per_1k: 0,
            completion_per_1k: 0,
            enabled: true,
        };
        assert_eq!(free.cost_micro(9_999, 9_999), 0);
    }

    #[test]
    fn defaults_are_seeded_with_stub_free() {
        let seeds = default_model_prices();
        assert!(seeds
            .iter()
            .any(|p| p.model == "gpt-4o" && p.completion_per_1k == 10_000));
        let stub = seeds
            .iter()
            .find(|p| p.model == crate::config::STUB_MODEL)
            .unwrap();
        assert_eq!(
            stub.cost_micro(1_000, 1_000),
            0,
            "the offline stub is seeded free"
        );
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
            last_test_at: 0,
            cooldown_until: 0,
            format: String::new(),
            group: String::new(),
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
        assert_eq!(
            c.model_list(),
            vec!["gpt-4o".to_string(), "fast".to_string()]
        );
    }

    #[test]
    fn mapping_parses_newline_and_comma_pairs() {
        let c = channel(
            "m",
            "gpt-4o=qwen-max\nfast = qwen-turbo ,,bad,x=",
            "http://x",
        );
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
            channel("m", "", "https://api.openai.com")
                .to_upstream()
                .embeddings_url(),
            "https://api.openai.com/v1/embeddings"
        );
    }

    #[test]
    fn format_and_group_and_derived_urls() {
        let mut c = channel("m", "", "https://api.anthropic.com");
        // Blank format => OpenAI (backward compatible); parsed variants.
        assert_eq!(c.channel_format(), ChannelFormat::OpenAI);
        c.format = "Claude".to_string();
        assert_eq!(c.channel_format(), ChannelFormat::Claude);
        assert_eq!(c.claude_url(), "https://api.anthropic.com/v1/messages");
        assert_eq!(c.models_url(), "https://api.anthropic.com/v1/models");
        c.base_url = "https://api.anthropic.com/v1/messages".to_string();
        assert_eq!(c.models_url(), "https://api.anthropic.com/v1/models");
        assert_eq!(
            channel("m", "", "https://gw/v1beta").gemini_url("gemini-2", false),
            "https://gw/v1beta/models/gemini-2:generateContent"
        );
        assert_eq!(
            channel("m", "", "https://gw").gemini_url("gemini-2", true),
            "https://gw/v1beta/models/gemini-2:streamGenerateContent?alt=sse"
        );
        let mut gemini = channel("m", "", "https://gw");
        gemini.format = "gemini".to_string();
        assert_eq!(gemini.models_url(), "https://gw/v1beta/models");
        gemini.base_url =
            "https://gw/v1beta/models/gemini-2:generateContent".to_string();
        assert_eq!(gemini.models_url(), "https://gw/v1beta/models");
        // Group gate: empty on either side is the default pool; two non-empty must match.
        let mut g = channel("m", "", "http://x");
        assert!(g.serves_group("")); // empty key => any
        assert!(g.serves_group("team-a")); // empty channel group => default pool
        g.group = "team-a".to_string();
        assert!(g.serves_group("")); // empty key still allowed
        assert!(g.serves_group("team-a"));
        assert!(!g.serves_group("team-b")); // two distinct non-empty groups => blocked
    }

    #[test]
    fn auto_banned_state_requires_trip_and_auto_ban() {
        let mut c = channel("m", "", "http://x");
        assert!(!c.is_auto_banned());
        assert!(!c.is_cooling_down(100));
        c.cooldown_until = 120;
        assert!(c.is_cooling_down(100));
        assert!(!c.is_cooling_down(120));
        c.enabled = false;
        c.consecutive_failures = AUTO_BAN_THRESHOLD;
        assert!(c.is_auto_banned());
        c.auto_ban = false;
        assert!(
            !c.is_auto_banned(),
            "manual-only channels are never shown auto-banned"
        );
        c.auto_ban = true;
        c.consecutive_failures = 1;
        assert!(
            !c.is_auto_banned(),
            "below the trip point it is a manual disable"
        );
    }
}
