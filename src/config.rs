//! Server configuration, env-driven with working dev defaults.
//!
//! Every value keeps its dev default when the corresponding env var is unset/empty, so the
//! in-memory dev path boots with NO configuration, NO database, and NO upstream — exactly like
//! loom/sanctum. Production overrides each via the environment. The upstream API key and the
//! audit ingest token are resolved in [`crate::build_state_from_env`] / passed to the upstream
//! client, not stored here in plaintext config that ends up in logs.

use std::collections::HashMap;

/// Default listen address (all interfaces, internal-only port 9080).
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:9080";

/// Public base URL of this service (used only for absolute links / the README).
pub const DEFAULT_PUBLIC_BASE_URL: &str = "https://ai.w33d.xyz";

/// The synthetic model the stub serves (and advertises on `/v1/models`) when no upstream is set.
pub const STUB_MODEL: &str = "relay-stub";

/// The synthetic EMBEDDINGS model the offline stub serves (and advertises on `/v1/models`) when no
/// upstream is set — a deterministic, purely local feature-hashing embedding.
pub const EMBEDDING_STUB_MODEL: &str = "relay-embed-stub";

/// Hard cap on how many request-log rows the console renders.
pub const LOG_LIMIT: usize = 50;

/// Seconds in one UTC day — the daily-cost chart bucket width and the window-math unit.
pub const DAY_SECS: i64 = 86_400;

/// Default per-key rate-limit bucket capacity (burst) and refill rate (tokens/second).
pub const DEFAULT_RATE_CAPACITY: f64 = 60.0;
pub const DEFAULT_RATE_REFILL_PER_SEC: f64 = 1.0;

/// Default response-cache time-to-live, seconds. `0` disables expiry (a cached completion is kept
/// forever — the original behavior), so leaving `RELAY_CACHE_TTL_SECS` unset changes nothing.
pub const DEFAULT_CACHE_TTL_SECS: i64 = 0;

/// Upstream OpenAI-compatible target. Present only when `RELAY_UPSTREAM_URL` (the full
/// chat-completions endpoint, e.g. `https://api.openai.com/v1/chat/completions`) is configured.
#[derive(Clone, Debug)]
pub struct Upstream {
    /// Full chat-completions endpoint URL.
    pub url: String,
    /// Bearer key sent to the upstream (`RELAY_UPSTREAM_KEY`). Empty string when unset.
    pub key: String,
    /// Optional `client-model -> upstream-model` rewrite map (`RELAY_UPSTREAM_MODEL_MAP`).
    pub model_map: HashMap<String, String>,
}

impl Upstream {
    /// Resolve the upstream model name for an inbound `model`, applying the rewrite map (falling
    /// back to the requested model verbatim when unmapped).
    pub fn map_model<'a>(&'a self, model: &'a str) -> &'a str {
        self.model_map.get(model).map(String::as_str).unwrap_or(model)
    }

    /// The set of model names this gateway advertises on `/v1/models` (the map keys, sorted). Empty
    /// when no map is configured.
    pub fn advertised_models(&self) -> Vec<String> {
        let mut v: Vec<String> = self.model_map.keys().cloned().collect();
        v.sort();
        v
    }

    /// The upstream embeddings endpoint URL, derived from the configured chat-completions [`url`]
    /// by the OpenAI convention (`.../v1/chat/completions` -> `.../v1/embeddings`). When the URL
    /// does not carry the `/chat/completions` suffix it is used verbatim (already an embeddings
    /// endpoint, or a proxy that routes by body).
    pub fn embeddings_url(&self) -> String {
        match self.url.strip_suffix("/chat/completions") {
            Some(base) => format!("{base}/embeddings"),
            None => self.url.clone(),
        }
    }
}

/// Per-million-token price for one model (`prompt` = input tokens, `completion` = output tokens),
/// in USD. Used only to estimate the cost shown on the console — never to gate a request.
#[derive(Clone, Copy, Debug)]
pub struct Price {
    pub prompt_per_1m: f64,
    pub completion_per_1m: f64,
}

/// Optional `client-model -> price` table (`RELAY_PRICE_MAP`). Empty by default, so every model
/// costs `0` and the cost column simply reads `$0.0000` until prices are configured. The estimate
/// is purely informational and additive — it never affects auth, caching, or rate limiting.
#[derive(Clone, Debug, Default)]
pub struct PriceMap {
    prices: HashMap<String, Price>,
}

impl PriceMap {
    /// Estimated USD cost of one request for `model` given its token counts. Unknown models (and
    /// the default empty map) cost `0`.
    pub fn cost(&self, model: &str, prompt_tokens: i64, completion_tokens: i64) -> f64 {
        match self.prices.get(model) {
            Some(p) => {
                (prompt_tokens as f64 / 1_000_000.0) * p.prompt_per_1m
                    + (completion_tokens as f64 / 1_000_000.0) * p.completion_per_1m
            }
            None => 0.0,
        }
    }

    /// Whether any price is configured (the console hides the cost column when none is).
    pub fn is_empty(&self) -> bool {
        self.prices.is_empty()
    }
}

/// Runtime configuration. Cheap to clone; shared read-only behind `Arc`.
#[derive(Clone, Debug)]
pub struct Config {
    /// Listen address (`BIND_ADDR`).
    pub bind_addr: String,
    /// Public base URL (`PUBLIC_BASE_URL`).
    pub public_base_url: String,
    /// Configured upstream, or `None` (stub mode).
    pub upstream: Option<Upstream>,
    /// Per-key token-bucket capacity (`RELAY_RATE_CAPACITY`).
    pub rate_capacity: f64,
    /// Per-key token-bucket refill rate, tokens/second (`RELAY_RATE_REFILL_PER_SEC`).
    pub rate_refill_per_sec: f64,
    /// Response-cache TTL in seconds (`RELAY_CACHE_TTL_SECS`); `0` = never expire (default).
    pub cache_ttl_secs: i64,
    /// Optional per-model price table (`RELAY_PRICE_MAP`) for the console cost estimate. Empty by
    /// default (every model costs `0`).
    pub price_map: PriceMap,
}

impl Config {
    /// Default development configuration (in-memory, no database, no upstream — stub mode).
    pub fn dev() -> Self {
        Config {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            public_base_url: DEFAULT_PUBLIC_BASE_URL.to_string(),
            upstream: None,
            rate_capacity: DEFAULT_RATE_CAPACITY,
            rate_refill_per_sec: DEFAULT_RATE_REFILL_PER_SEC,
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            price_map: PriceMap::default(),
        }
    }

    /// Configuration with the dev defaults overridden by environment variables.
    pub fn from_env() -> Self {
        let mut config = Config::dev();
        if let Some(v) = env_nonempty("BIND_ADDR") {
            config.bind_addr = v;
        }
        if let Some(v) = env_nonempty("PUBLIC_BASE_URL") {
            config.public_base_url = v.trim_end_matches('/').to_string();
        }
        if let Some(url) = env_nonempty("RELAY_UPSTREAM_URL") {
            config.upstream = Some(Upstream {
                url,
                key: env_nonempty("RELAY_UPSTREAM_KEY").unwrap_or_default(),
                model_map: parse_model_map(
                    env_nonempty("RELAY_UPSTREAM_MODEL_MAP").as_deref().unwrap_or(""),
                ),
            });
        }
        if let Some(v) = env_nonempty("RELAY_RATE_CAPACITY").and_then(|v| v.parse::<f64>().ok()) {
            if v > 0.0 {
                config.rate_capacity = v;
            }
        }
        if let Some(v) =
            env_nonempty("RELAY_RATE_REFILL_PER_SEC").and_then(|v| v.parse::<f64>().ok())
        {
            if v > 0.0 {
                config.rate_refill_per_sec = v;
            }
        }
        if let Some(v) = env_nonempty("RELAY_CACHE_TTL_SECS").and_then(|v| v.parse::<i64>().ok()) {
            if v >= 0 {
                config.cache_ttl_secs = v;
            }
        }
        if let Some(spec) = env_nonempty("RELAY_PRICE_MAP") {
            config.price_map = parse_price_map(&spec);
        }
        config
    }

    /// Whether a cache row created at `created_at` is still fresh at `now` under `cache_ttl_secs`.
    /// A TTL of `0` (the default) means "never expire" — the original cache behavior.
    pub fn cache_is_fresh(&self, created_at: i64, now: i64) -> bool {
        self.cache_ttl_secs <= 0 || now.saturating_sub(created_at) < self.cache_ttl_secs
    }

    /// Short human label for the upstream status shown on the console.
    pub fn upstream_label(&self) -> String {
        match &self.upstream {
            Some(u) => u.url.clone(),
            None => "stub (no upstream configured)".to_string(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::dev()
    }
}

/// Parse a `a=b,c=d` model-rewrite spec into a map. Blank/garbled entries are skipped.
fn parse_model_map(spec: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in spec.split(',') {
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

/// Parse a `model=prompt/completion,...` price spec (USD per 1M tokens) into a [`PriceMap`].
/// Blank/garbled entries are skipped, so a malformed env var degrades to "no price" rather than
/// failing startup. Example: `gpt-4o=2.5/10,relay-stub=0/0`.
fn parse_price_map(spec: &str) -> PriceMap {
    let mut prices = HashMap::new();
    for pair in spec.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((model, rates)) = pair.split_once('=') else {
            continue;
        };
        let model = model.trim();
        let Some((p, c)) = rates.split_once('/') else {
            continue;
        };
        let (Ok(prompt_per_1m), Ok(completion_per_1m)) =
            (p.trim().parse::<f64>(), c.trim().parse::<f64>())
        else {
            continue;
        };
        if model.is_empty() || prompt_per_1m < 0.0 || completion_per_1m < 0.0 {
            continue;
        }
        prices.insert(
            model.to_string(),
            Price {
                prompt_per_1m,
                completion_per_1m,
            },
        );
    }
    PriceMap { prices }
}

/// Read an env var, returning `None` when unset OR empty (empty never clobbers a default).
pub fn env_nonempty(key: &str) -> Option<String> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_map_parses_pairs_and_skips_garbage() {
        let m = parse_model_map("gpt=real-gpt, fast = real-fast ,,bad,x=");
        assert_eq!(m.get("gpt").map(String::as_str), Some("real-gpt"));
        assert_eq!(m.get("fast").map(String::as_str), Some("real-fast"));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn upstream_maps_model_with_fallback() {
        let mut model_map = HashMap::new();
        model_map.insert("alias".to_string(), "real".to_string());
        let u = Upstream {
            url: "http://x/v1/chat/completions".to_string(),
            key: String::new(),
            model_map,
        };
        assert_eq!(u.map_model("alias"), "real");
        assert_eq!(u.map_model("other"), "other");
        assert_eq!(u.advertised_models(), vec!["alias".to_string()]);
    }

    #[test]
    fn price_map_parses_and_estimates_cost() {
        let pm = parse_price_map("gpt-4o=2.5/10, free=0/0 ,,bad,nope=x/y,half=1/2");
        assert!(!pm.is_empty());
        // 1M prompt + 1M completion of gpt-4o = 2.5 + 10 = 12.5 USD.
        assert!((pm.cost("gpt-4o", 1_000_000, 1_000_000) - 12.5).abs() < 1e-9);
        // Known model with zero price, and an unknown model, both cost 0.
        assert_eq!(pm.cost("free", 1_000_000, 1_000_000), 0.0);
        assert_eq!(pm.cost("unknown", 1_000_000, 1_000_000), 0.0);
        // Garbage entries were skipped; only the three valid models survive.
        assert!((pm.cost("half", 1_000_000, 1_000_000) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn cache_ttl_zero_never_expires_positive_expires() {
        let mut c = Config::dev();
        // Default TTL 0 => a very old row is still fresh (never expires).
        assert_eq!(c.cache_ttl_secs, 0);
        assert!(c.cache_is_fresh(0, 1_000_000));
        // A positive TTL expires rows older than the window.
        c.cache_ttl_secs = 60;
        assert!(c.cache_is_fresh(100, 159)); // 59s old — fresh
        assert!(!c.cache_is_fresh(100, 160)); // exactly 60s old — expired
        assert!(!c.cache_is_fresh(100, 5_000)); // long stale
    }

    #[test]
    fn empty_price_map_costs_zero() {
        let pm = PriceMap::default();
        assert!(pm.is_empty());
        assert_eq!(pm.cost("anything", 9_999, 9_999), 0.0);
    }
}
