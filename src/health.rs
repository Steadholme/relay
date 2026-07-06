//! Optional background CHANNEL health monitor (new-api's periodic channel test, natively).
//!
//! Default-OFF and opt-in: unless `RELAY_HEALTH_INTERVAL_SECS` is set to a positive value nothing
//! is spawned and behavior is byte-identical. When enabled, a single bounded, cancellable Tokio
//! task wakes on a fixed interval (NEVER a busy loop — `tokio::time::interval`, floored to 5s), and
//! each cycle sends a 1-token probe to every enabled (or auto-banned) channel's CHEAPEST model
//! (its first), recording `last_test_ms` + the result via the same store method the admin "Test"
//! button uses. When `RELAY_HEALTH_AUTOREENABLE` is truthy, an auto-banned channel that passes the
//! probe is re-enabled (clearing its failure counter) and the event is audited.
//!
//! The probe rides [`crate::gateway::forward_channel`], so it exercises the channel's real outbound
//! format (openai / claude / gemini) exactly like live traffic.

use std::time::{Duration, Instant};

use crate::audit::AuditEvent;
use crate::config::env_nonempty;
use crate::gateway::{self, ChatMessage, ChatRequest};
use crate::AppState;

/// The minimum probe interval — a floor so a mis-set tiny value can never approximate a busy loop.
const MIN_INTERVAL_SECS: u64 = 5;

/// Resolved health-monitor configuration (present only when enabled).
#[derive(Clone, Copy, Debug)]
pub struct HealthConfig {
    /// How often to probe every channel.
    pub interval: Duration,
    /// Whether a passing probe re-enables an auto-banned channel.
    pub reenable: bool,
}

/// Read the health-monitor configuration from the environment. Returns `None` (disabled — the
/// default) unless `RELAY_HEALTH_INTERVAL_SECS` parses to a positive integer.
pub fn from_env() -> Option<HealthConfig> {
    let secs = env_nonempty("RELAY_HEALTH_INTERVAL_SECS")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    if secs == 0 {
        return None;
    }
    Some(HealthConfig {
        interval: Duration::from_secs(secs.max(MIN_INTERVAL_SECS)),
        reenable: truthy("RELAY_HEALTH_AUTOREENABLE"),
    })
}

/// Spawn the bounded health-probe loop. The returned [`JoinHandle`](tokio::task::JoinHandle) can be
/// aborted to cancel it (the process otherwise runs it as a daemon for its lifetime).
pub fn spawn(state: AppState, cfg: HealthConfig) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cfg.interval);
        // If a cycle overruns the interval, skip the missed ticks instead of bursting — bounded.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tracing::info!(interval_secs = cfg.interval.as_secs(), reenable = cfg.reenable, "channel health monitor started");
        loop {
            ticker.tick().await;
            run_cycle(&state, cfg.reenable).await;
        }
    })
}

/// Probe every candidate channel once. A candidate is either currently enabled (verify it still
/// works) or auto-banned (see whether it recovered). A store error aborts only THIS cycle.
pub async fn run_cycle(state: &AppState, reenable: bool) {
    let channels = match state.store.list_channels().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "health monitor: channel list failed — skipping cycle");
            return;
        }
    };
    for channel in channels {
        if !(channel.enabled || channel.is_auto_banned()) {
            continue; // a manually-disabled channel is left alone
        }
        let Some(model) = channel.model_list().into_iter().next() else {
            continue; // nothing to probe
        };
        let probe = ChatRequest {
            model,
            messages: vec![ChatMessage {
                role: "user".to_string(),
                content: "ping".to_string(),
            }],
            temperature: None,
            max_tokens: Some(1),
            stream: None,
            stream_options: None,
            reasoning_effort: None,
        };
        let started = Instant::now();
        let result = gateway::forward_channel(&state.http, &channel, &probe).await;
        let ms = (started.elapsed().as_millis() as i64).max(1);
        let (error, ok) = match &result {
            Ok(_) => (String::new(), true),
            Err(e) => (e.to_string(), false),
        };
        if let Err(e) = state.store.record_channel_test(&channel.id, ms, &error).await {
            tracing::warn!(error = %e, channel = %channel.id, "health monitor: record test failed");
        }
        // Recovery: an auto-banned channel that now passes is brought back (counter reset).
        if ok && reenable && channel.is_auto_banned() {
            match state.store.set_channel_enabled(&channel.id, true).await {
                Ok(_) => {
                    tracing::info!(channel = %channel.id, "health monitor: auto-banned channel re-enabled after passing probe");
                    state.audit.emit(AuditEvent::notice(
                        "relay.channel_health_reenable",
                        "health-monitor",
                        &channel.id,
                        "auto-banned channel re-enabled after a passing health probe",
                    ));
                }
                Err(e) => tracing::warn!(error = %e, channel = %channel.id, "health monitor: re-enable failed"),
            }
        }
    }
}

/// Interpret a boolean-ish env var (`on` / `true` / `1` / `yes`, case-insensitive).
fn truthy(key: &str) -> bool {
    matches!(
        std::env::var(key).unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "on" | "true" | "1" | "yes"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ApiKey, Channel, AUTO_BAN_THRESHOLD};
    use crate::{build_dev_state, now_secs};

    fn auto_banned_channel(base_url: &str) -> Channel {
        Channel {
            id: "ch_hp".to_string(),
            name: "probe".to_string(),
            base_url: base_url.to_string(),
            api_key: String::new(),
            models: "relay-stub".to_string(),
            model_mapping: String::new(),
            weight: 0,
            priority: 0,
            enabled: false,
            auto_ban: true,
            consecutive_failures: AUTO_BAN_THRESHOLD,
            last_error: "boom".to_string(),
            last_test_ms: 0,
            last_test_at: 0,
            cooldown_until: 0,
            format: String::new(),
            group: String::new(),
            created_at: now_secs(),
        }
    }

    #[tokio::test]
    async fn passing_probe_reenables_auto_banned_channel() {
        // A local OpenAI-shaped upstream that always answers => the probe passes.
        let app = axum::Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!({
                    "id": "x", "object": "chat.completion", "created": 1, "model": "relay-stub",
                    "choices": [{"index":0,"message":{"role":"assistant","content":"pong"},"finish_reason":"stop"}],
                    "usage": {"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let state = build_dev_state();
        // Seed a key so the state is realistic (not strictly needed by the probe).
        state
            .store
            .create_api_key(&ApiKey {
                id: "ak".to_string(),
                name: "k".to_string(),
                key_hash: "h".to_string(),
                owner_sub: "u".to_string(),
                created_at: now_secs(),
                revoked_at: 0,
                budget_tokens: 0,
                budget_usd: 0.0,
                group: String::new(),
                token_quota: -1,
                expires_at: 0,
            })
            .await
            .unwrap();
        state
            .store
            .create_channel(&auto_banned_channel(&format!("http://{addr}")))
            .await
            .unwrap();

        // With re-enable ON, the passing probe brings the auto-banned channel back.
        run_cycle(&state, true).await;
        let c = state.store.find_channel("ch_hp").await.unwrap().unwrap();
        assert!(c.enabled, "a passing probe must re-enable the auto-banned channel");
        assert_eq!(c.consecutive_failures, 0, "re-enable resets the failure counter");
        assert!(c.last_test_ms > 0, "the probe latency was recorded");
        assert!(c.last_test_at > 0, "the probe timestamp was recorded");
    }

    #[tokio::test]
    async fn failing_probe_leaves_channel_banned() {
        let state = build_dev_state();
        // Dead upstream => the probe fails; the channel stays banned even with re-enable on.
        state
            .store
            .create_channel(&auto_banned_channel("http://127.0.0.1:1"))
            .await
            .unwrap();
        run_cycle(&state, true).await;
        let c = state.store.find_channel("ch_hp").await.unwrap().unwrap();
        assert!(!c.enabled, "a failing probe must NOT re-enable the channel");
        assert!(!c.last_error.is_empty(), "the failure was recorded");
    }
}
