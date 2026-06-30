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

/// Hard cap on how many request-log rows the console renders.
pub const LOG_LIMIT: usize = 50;

/// Default per-key rate-limit bucket capacity (burst) and refill rate (tokens/second).
pub const DEFAULT_RATE_CAPACITY: f64 = 60.0;
pub const DEFAULT_RATE_REFILL_PER_SEC: f64 = 1.0;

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
        config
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
}
