//! Storage: API keys, request log, response cache.
//!
//! `Store` is a small async trait with an in-memory and a PostgreSQL implementation, mirroring the
//! keystone/loom/sanctum seam: handlers depend only on the trait, so a FusionDB-backed store can
//! drop in later. The PostgreSQL layer uses ONLY portable standard SQL
//! (TEXT/BIGINT/BOOLEAN/DOUBLE PRECISION, PRIMARY KEY/UNIQUE/NOT NULL/DEFAULT, parameterized
//! queries, `INSERT .. ON CONFLICT`, plain indexes) and runtime queries (no compile-time macros),
//! so the build needs NO database and the same statements later run unchanged on FusionDB over
//! pgwire. There is NO JSONB/array/SERIAL/extension/vendor type anywhere.
//!
//! The trait is async: the axum handlers `.await` it directly on the serving runtime, and
//! `PgStore` drives sqlx natively — there is NO `block_in_place` and NO sync-over-async bridge.

use std::sync::Mutex;

use async_trait::async_trait;
use thiserror::Error;

use crate::config::LOG_LIMIT;
use crate::model::{
    ApiKey, CacheEntry, Channel, DailyCost, DailyModelUsage, DailyUsage, GroupRatio, KeyUsage,
    LogEntry, LogFilter, ModelAlias, ModelPrice, ModelUsage, OwnerUsage, PeriodUsage, Redemption,
    RequestLog, RequestStats, UserCredit,
};

/// Storage failure surfaced to the handler layer (mapped to a 500 `server_error`).
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("store error: {0}")]
    Backend(String),
}

/// Pluggable store.
#[async_trait]
pub trait Store: Send + Sync {
    // --- api keys ------------------------------------------------------------
    /// Insert a freshly minted API key (only the hash is stored).
    async fn create_api_key(&self, key: &ApiKey) -> Result<(), StoreError>;

    /// Idempotently insert-or-update a key BY ID — used to seed internal service keys at boot.
    /// On id conflict it refreshes the hash/name/owner and clears any revocation, so re-running
    /// at every startup is safe and a rotated secret is picked up.
    async fn upsert_api_key(&self, key: &ApiKey) -> Result<(), StoreError>;

    /// A user's keys, newest-first (for the console list/revoke view; the hash is never shown).
    async fn list_api_keys(&self, owner_sub: &str) -> Result<Vec<ApiKey>, StoreError>;

    /// EVERY key across ALL owners, newest-first — the admin all-keys view. The hash is never
    /// shown; `owner_sub` identifies whose key it is.
    async fn list_all_api_keys(&self) -> Result<Vec<ApiKey>, StoreError>;

    /// Find a key by its id (any owner) — the admin path uses this to resolve a key's owner before
    /// reusing the owner-scoped [`set_api_key_budget`](Self::set_api_key_budget).
    async fn find_api_key_by_id(&self, id: &str) -> Result<Option<ApiKey>, StoreError>;

    /// Find a key by its hash — the `/v1` bearer verification path. Returns the row even when
    /// revoked (the caller decides; that keeps "revoked" distinguishable from "unknown").
    async fn find_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKey>, StoreError>;

    /// Revoke a key (set `revoked_at`), scoped to its owner. Returns whether a row changed.
    async fn revoke_api_key(
        &self,
        id: &str,
        owner_sub: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError>;

    /// Set (or clear, with `0`) a key's monthly token/USD budget, scoped to its owner. Returns
    /// whether a row changed (an active, owned key existed).
    async fn set_api_key_budget(
        &self,
        id: &str,
        owner_sub: &str,
        budget_tokens: i64,
        budget_usd: f64,
    ) -> Result<bool, StoreError>;

    /// Set (or clear, with `""`) a key's token GROUP, scoped to its owner. Returns whether a row
    /// changed (an active, owned key existed). Empty = unrestricted (any channel).
    async fn set_api_key_group(
        &self,
        id: &str,
        owner_sub: &str,
        group: &str,
    ) -> Result<bool, StoreError>;

    // --- request log ---------------------------------------------------------
    /// Append one served-request row (audit/cost). Carries NO prompt text.
    async fn insert_request_log(&self, entry: &RequestLog) -> Result<(), StoreError>;

    /// Recent request-log rows for the keys owned by `owner_sub`, newest-first, capped at
    /// [`LOG_LIMIT`].
    async fn list_request_log(&self, owner_sub: &str) -> Result<Vec<RequestLog>, StoreError>;

    /// Aggregate (total, cached) counts across `owner_sub`'s request log — the cache hit-rate tile.
    async fn request_stats(&self, owner_sub: &str) -> Result<RequestStats, StoreError>;

    /// Per-key usage rollup (requests, token sums, estimated cost) for `owner_sub`'s keys — the
    /// console "Usage & cost" table.
    async fn usage_by_key(&self, owner_sub: &str) -> Result<Vec<KeyUsage>, StoreError>;

    /// Per-key usage rollup across ALL owners — the admin all-keys usage + cost table.
    async fn usage_all_keys(&self) -> Result<Vec<KeyUsage>, StoreError>;

    /// Aggregate (total, cached, tokens, cost) across the WHOLE request log — the admin cache
    /// hit-rate + cost tiles (every owner).
    async fn request_stats_all(&self) -> Result<RequestStats, StoreError>;

    /// One key's usage (total tokens + estimated cost) since `since` epoch-seconds inclusive — the
    /// per-key budget check. Reuses the request log's `cost_usd`, so it stays in lockstep with the
    /// console cost estimate.
    async fn usage_since(&self, api_key_id: &str, since: i64) -> Result<PeriodUsage, StoreError>;

    // --- windowed usage rollups (admin Usage panel + /v1/usage) --------------
    /// Per-API-key usage rollup (requests, token sums, micro-USD cost) across ALL owners for rows at
    /// or after `since` — the admin per-key usage table over a selectable window. One GROUP BY
    /// aggregate, newest-cost first.
    async fn usage_by_key_since(&self, since: i64) -> Result<Vec<KeyUsage>, StoreError>;

    /// Per-MODEL usage rollup across ALL owners for rows at or after `since` — the admin per-model
    /// usage table. One GROUP BY aggregate, highest-cost first.
    async fn usage_by_model_since(&self, since: i64) -> Result<Vec<ModelUsage>, StoreError>;

    /// Total micro-USD cost bucketed by whole UTC day for rows at or after `since` — the admin
    /// daily-cost bar chart. One GROUP BY aggregate keyed on `created_at / 86400`, oldest day first.
    async fn daily_cost_since(&self, since: i64) -> Result<Vec<DailyCost>, StoreError>;

    /// Daily request totals for rows at or after `since`. When `owner_sub` is `Some`, rows are scoped
    /// through that owner's API keys; `None` means estate-wide.
    async fn daily_usage_since(
        &self,
        since: i64,
        owner_sub: Option<&str>,
    ) -> Result<Vec<DailyUsage>, StoreError>;

    /// Daily per-model totals for rows at or after `since`, optionally scoped to one owner.
    async fn daily_model_usage_since(
        &self,
        since: i64,
        owner_sub: Option<&str>,
    ) -> Result<Vec<DailyModelUsage>, StoreError>;

    /// ONE key's windowed usage rollup (requests, token sums, micro-USD cost) for rows at or after
    /// `since` — the caller-facing `GET /v1/usage` totals.
    async fn usage_for_key_since(
        &self,
        api_key_id: &str,
        since: i64,
    ) -> Result<KeyUsage, StoreError>;

    // --- per-model pricing (model_prices) ------------------------------------
    /// Every configured model price, model-ascending — the admin Pricing table.
    async fn list_model_prices(&self) -> Result<Vec<ModelPrice>, StoreError>;

    /// Find one model's price row (any enabled state) — the per-request cost lookup.
    async fn find_model_price(&self, model: &str) -> Result<Option<ModelPrice>, StoreError>;

    /// Insert-or-update a model price by its `model` key (idempotent upsert) — the admin Pricing
    /// create/edit form.
    async fn upsert_model_price(&self, price: &ModelPrice) -> Result<(), StoreError>;

    /// Delete a model price by `model`. Returns whether a row was removed (the model then falls
    /// back to the flat/env cost).
    async fn delete_model_price(&self, model: &str) -> Result<bool, StoreError>;

    // --- user credits (user_credits) -----------------------------------------
    /// One user's credit balance, or `None` when no row exists (=> the caller falls back to the
    /// existing per-key budget behavior, byte-identical).
    async fn find_user_credit(&self, owner_sub: &str) -> Result<Option<UserCredit>, StoreError>;

    /// Every credit row, highest balance first — the admin Credits view.
    async fn list_user_credits(&self) -> Result<Vec<UserCredit>, StoreError>;

    /// Adjust (create-or-increment) a user's balance by `delta_micro` (may be negative), stamping
    /// `updated_at`. Race-safe via an upsert that adds to the stored balance. Returns the NEW
    /// balance. This is the admin +/- grant and the redemption credit primitive.
    async fn adjust_user_credit(
        &self,
        owner_sub: &str,
        delta_micro: i64,
        updated_at: i64,
    ) -> Result<i64, StoreError>;

    /// Decrement a user's balance by `amount_micro` ONLY when a credit row already exists (a no-op
    /// otherwise, so a caller with no credit row is unaffected). Best-effort post-serve metering.
    async fn deduct_user_credit(
        &self,
        owner_sub: &str,
        amount_micro: i64,
        updated_at: i64,
    ) -> Result<(), StoreError>;

    /// Decrement a token's remaining per-token quota by `amount_micro`, clamped at `0` and applied
    /// ONLY when the quota is set (`>= 0`; the `-1` unlimited sentinel is never touched). No-op for
    /// an unlimited or missing key.
    async fn decrement_token_quota(&self, id: &str, amount_micro: i64) -> Result<(), StoreError>;

    // --- redemption codes (redemptions) --------------------------------------
    /// Insert a freshly generated redemption code.
    async fn create_redemption(&self, r: &Redemption) -> Result<(), StoreError>;

    /// Every redemption code, newest first — the admin Redemptions list.
    async fn list_redemptions(&self) -> Result<Vec<Redemption>, StoreError>;

    /// Disable an ACTIVE code (so it can no longer be redeemed). Returns whether a row changed.
    async fn disable_redemption(&self, code: &str) -> Result<bool, StoreError>;

    /// Atomically redeem `code` for `redeemer_sub`: flip `active` -> `used` (race-safe conditional
    /// UPDATE — only one concurrent caller wins) AND credit the redeemer's balance by the code's
    /// amount, stamping `now`. Returns `Some(amount_micro)` on success, or `None` when the code is
    /// missing / already used / disabled (indistinguishable to the caller by design).
    async fn redeem_code(
        &self,
        code: &str,
        redeemer_sub: &str,
        now: i64,
    ) -> Result<Option<i64>, StoreError>;

    // --- group ratios + model aliases (group_ratios / model_aliases) ---------
    /// Every group multiplier, group-ascending — the admin Pricing ratios table.
    async fn list_group_ratios(&self) -> Result<Vec<GroupRatio>, StoreError>;

    /// One group's multiplier (thousandths), or `None` when unset (=> 1.0x, no change).
    async fn find_group_ratio(&self, group_name: &str) -> Result<Option<i64>, StoreError>;

    /// Insert-or-update a group multiplier by `group_name`.
    async fn upsert_group_ratio(&self, ratio: &GroupRatio) -> Result<(), StoreError>;

    /// Delete a group multiplier. Returns whether a row was removed.
    async fn delete_group_ratio(&self, group_name: &str) -> Result<bool, StoreError>;

    /// Every model alias, alias-ascending — the admin Pricing aliases table.
    async fn list_model_aliases(&self) -> Result<Vec<ModelAlias>, StoreError>;

    /// Resolve one alias to its target model, or `None` when unset (=> the model is unchanged).
    async fn find_model_alias(&self, alias: &str) -> Result<Option<String>, StoreError>;

    /// Insert-or-update a model alias by `alias`.
    async fn upsert_model_alias(&self, alias: &ModelAlias) -> Result<(), StoreError>;

    /// Delete a model alias. Returns whether a row was removed.
    async fn delete_model_alias(&self, alias: &str) -> Result<bool, StoreError>;

    // --- admin analytics + logs ----------------------------------------------
    /// Per-OWNER usage rollup across ALL owners for rows at or after `since` — the admin Analytics
    /// top-consumers ranking. One GROUP BY aggregate, highest-cost first.
    async fn usage_by_owner_since(&self, since: i64) -> Result<Vec<OwnerUsage>, StoreError>;

    /// The admin Logs query: request-log rows (joined to their key's owner + name) matching
    /// `filter`, newest first, keyset-paginated. One query.
    async fn query_logs(&self, filter: &LogFilter) -> Result<Vec<LogEntry>, StoreError>;

    // --- response cache ------------------------------------------------------
    /// Fetch a cached completion by its `prompt_hash`.
    async fn get_cache(&self, prompt_hash: &str) -> Result<Option<CacheEntry>, StoreError>;

    /// Store a completion in the cache. First writer wins (`ON CONFLICT DO NOTHING`): a concurrent
    /// identical miss simply keeps the existing row.
    async fn put_cache(&self, entry: &CacheEntry) -> Result<(), StoreError>;

    /// Evict a cache row by its `prompt_hash` (used to expire a stale entry so the next miss can
    /// refresh it). A no-op when the row is already gone.
    async fn delete_cache(&self, prompt_hash: &str) -> Result<(), StoreError>;

    /// Number of rows currently in the response cache — the admin "cache size" tile.
    async fn cache_size(&self) -> Result<i64, StoreError>;

    /// Purge the ENTIRE response cache. Returns how many rows were removed (admin destructive op).
    async fn clear_cache_all(&self) -> Result<u64, StoreError>;

    /// Purge only the cache rows produced by `owner_sub`'s keys — a cache row's `prompt_hash`
    /// appears in that owner's request log. Returns how many rows were removed.
    async fn clear_cache_by_owner(&self, owner_sub: &str) -> Result<u64, StoreError>;

    // --- channels --------------------------------------------------------------
    /// Every channel row (enabled AND disabled), highest priority first. An EMPTY result keeps the
    /// gateway on the original env-upstream path — channels are purely additive.
    async fn list_channels(&self) -> Result<Vec<Channel>, StoreError>;

    /// Find one channel by id.
    async fn find_channel(&self, id: &str) -> Result<Option<Channel>, StoreError>;

    /// Insert a new channel row.
    async fn create_channel(&self, channel: &Channel) -> Result<(), StoreError>;

    /// Update a channel's OPERATOR-EDITED fields (name, base_url, api_key, models, model_mapping,
    /// weight, priority, enabled, auto_ban) by id — the health counters (`consecutive_failures`,
    /// `last_error`, `last_test_ms`) and `created_at` are owned by the runtime and untouched.
    /// Returns whether a row changed.
    async fn update_channel(&self, channel: &Channel) -> Result<bool, StoreError>;

    /// Delete a channel by id. Returns whether a row was removed.
    async fn delete_channel(&self, id: &str) -> Result<bool, StoreError>;

    /// Enable/disable a channel. ENABLING also resets `consecutive_failures` (a fresh start after
    /// an auto-ban or manual pause); disabling leaves the counter so the admin panel can tell an
    /// auto-ban from a manual disable. Returns whether a row changed.
    async fn set_channel_enabled(&self, id: &str, enabled: bool) -> Result<bool, StoreError>;

    /// Record a successful upstream call through a channel: reset `consecutive_failures` and clear
    /// `last_error`.
    async fn record_channel_success(&self, id: &str) -> Result<(), StoreError>;

    /// Record a failed upstream call through a channel: increment `consecutive_failures` and stamp
    /// `last_error`. Returns the NEW consecutive-failure count (the auto-ban trip input); `0` when
    /// the channel no longer exists.
    async fn record_channel_failure(&self, id: &str, error: &str) -> Result<i64, StoreError>;

    /// Stamp a short runtime-owned cooldown window after an upstream throttle. This does not touch
    /// failure counters or operator-edited fields.
    async fn set_channel_cooldown(&self, id: &str, until: i64) -> Result<(), StoreError>;

    /// Record an admin "Test" outcome: the measured latency (ms) and the failure message (empty on
    /// success).
    async fn record_channel_test(&self, id: &str, ms: i64, error: &str) -> Result<(), StoreError>;
}

// --------------------------------------------------------------------------------------
// In-memory store (the default; keeps the whole service database-free for dev + tests).
// --------------------------------------------------------------------------------------

/// In-memory `Store`. Each `Mutex<Vec<_>>` critical section is fully synchronous (no `.await` held
/// across the guard), so the std `Mutex` is correct here.
#[derive(Default)]
pub struct InMemoryStore {
    api_keys: Mutex<Vec<ApiKey>>,
    request_log: Mutex<Vec<RequestLog>>,
    cache: Mutex<Vec<CacheEntry>>,
    channels: Mutex<Vec<Channel>>,
    model_prices: Mutex<Vec<ModelPrice>>,
    user_credits: Mutex<Vec<UserCredit>>,
    redemptions: Mutex<Vec<Redemption>>,
    group_ratios: Mutex<Vec<GroupRatio>>,
    model_aliases: Mutex<Vec<ModelAlias>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The set of key ids owned by `owner_sub` (used to scope the request-log views).
    fn owned_key_ids(&self, owner_sub: &str) -> Vec<String> {
        self.api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .iter()
            .filter(|k| k.owner_sub == owner_sub)
            .map(|k| k.id.clone())
            .collect()
    }
}

#[async_trait]
impl Store for InMemoryStore {
    async fn create_api_key(&self, key: &ApiKey) -> Result<(), StoreError> {
        self.api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .push(key.clone());
        Ok(())
    }

    async fn upsert_api_key(&self, key: &ApiKey) -> Result<(), StoreError> {
        let mut keys = self.api_keys.lock().expect("api_keys lock poisoned");
        match keys.iter_mut().find(|k| k.id == key.id) {
            Some(existing) => *existing = key.clone(),
            None => keys.push(key.clone()),
        }
        Ok(())
    }

    async fn list_api_keys(&self, owner_sub: &str) -> Result<Vec<ApiKey>, StoreError> {
        let mut v: Vec<ApiKey> = self
            .api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .iter()
            .filter(|k| k.owner_sub == owner_sub)
            .cloned()
            .collect();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(v)
    }

    async fn list_all_api_keys(&self) -> Result<Vec<ApiKey>, StoreError> {
        let mut v: Vec<ApiKey> = self
            .api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .clone();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(v)
    }

    async fn find_api_key_by_id(&self, id: &str) -> Result<Option<ApiKey>, StoreError> {
        Ok(self
            .api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .iter()
            .find(|k| k.id == id)
            .cloned())
    }

    async fn find_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKey>, StoreError> {
        Ok(self
            .api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .iter()
            .find(|k| k.key_hash == key_hash)
            .cloned())
    }

    async fn revoke_api_key(
        &self,
        id: &str,
        owner_sub: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError> {
        let mut keys = self.api_keys.lock().expect("api_keys lock poisoned");
        match keys
            .iter_mut()
            .find(|k| k.id == id && k.owner_sub == owner_sub && k.revoked_at == 0)
        {
            Some(k) => {
                k.revoked_at = revoked_at;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn set_api_key_budget(
        &self,
        id: &str,
        owner_sub: &str,
        budget_tokens: i64,
        budget_usd: f64,
    ) -> Result<bool, StoreError> {
        let mut keys = self.api_keys.lock().expect("api_keys lock poisoned");
        match keys
            .iter_mut()
            .find(|k| k.id == id && k.owner_sub == owner_sub && k.revoked_at == 0)
        {
            Some(k) => {
                k.budget_tokens = budget_tokens.max(0);
                k.budget_usd = budget_usd.max(0.0);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn set_api_key_group(
        &self,
        id: &str,
        owner_sub: &str,
        group: &str,
    ) -> Result<bool, StoreError> {
        let mut keys = self.api_keys.lock().expect("api_keys lock poisoned");
        match keys
            .iter_mut()
            .find(|k| k.id == id && k.owner_sub == owner_sub && k.revoked_at == 0)
        {
            Some(k) => {
                k.group = group.to_string();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn insert_request_log(&self, entry: &RequestLog) -> Result<(), StoreError> {
        self.request_log
            .lock()
            .expect("request_log lock poisoned")
            .push(entry.clone());
        Ok(())
    }

    async fn list_request_log(&self, owner_sub: &str) -> Result<Vec<RequestLog>, StoreError> {
        let owned = self.owned_key_ids(owner_sub);
        let mut v: Vec<RequestLog> = self
            .request_log
            .lock()
            .expect("request_log lock poisoned")
            .iter()
            .filter(|r| owned.iter().any(|id| id == &r.api_key_id))
            .cloned()
            .collect();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        v.truncate(LOG_LIMIT);
        Ok(v)
    }

    async fn request_stats(&self, owner_sub: &str) -> Result<RequestStats, StoreError> {
        let owned = self.owned_key_ids(owner_sub);
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut stats = RequestStats::default();
        for r in log.iter() {
            if owned.iter().any(|id| id == &r.api_key_id) {
                stats.total += 1;
                if r.cached {
                    stats.cached += 1;
                }
                stats.prompt_tokens += r.prompt_tokens;
                stats.completion_tokens += r.completion_tokens;
                stats.cost_usd += r.cost_usd;
            }
        }
        Ok(stats)
    }

    async fn usage_by_key(&self, owner_sub: &str) -> Result<Vec<KeyUsage>, StoreError> {
        let owned = self.owned_key_ids(owner_sub);
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_key: std::collections::HashMap<String, KeyUsage> =
            std::collections::HashMap::new();
        for r in log.iter() {
            if !owned.iter().any(|id| id == &r.api_key_id) {
                continue;
            }
            let u = by_key
                .entry(r.api_key_id.clone())
                .or_insert_with(|| KeyUsage {
                    api_key_id: r.api_key_id.clone(),
                    ..KeyUsage::default()
                });
            u.requests += 1;
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_usd += r.cost_usd;
            u.cost_micro += r.cost_micro;
        }
        let mut v: Vec<KeyUsage> = by_key.into_values().collect();
        v.sort_by(|a, b| a.api_key_id.cmp(&b.api_key_id));
        Ok(v)
    }

    async fn usage_all_keys(&self) -> Result<Vec<KeyUsage>, StoreError> {
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_key: std::collections::HashMap<String, KeyUsage> =
            std::collections::HashMap::new();
        for r in log.iter() {
            let u = by_key
                .entry(r.api_key_id.clone())
                .or_insert_with(|| KeyUsage {
                    api_key_id: r.api_key_id.clone(),
                    ..KeyUsage::default()
                });
            u.requests += 1;
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_usd += r.cost_usd;
            u.cost_micro += r.cost_micro;
        }
        let mut v: Vec<KeyUsage> = by_key.into_values().collect();
        v.sort_by(|a, b| a.api_key_id.cmp(&b.api_key_id));
        Ok(v)
    }

    async fn request_stats_all(&self) -> Result<RequestStats, StoreError> {
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut stats = RequestStats::default();
        for r in log.iter() {
            stats.total += 1;
            if r.cached {
                stats.cached += 1;
            }
            stats.prompt_tokens += r.prompt_tokens;
            stats.completion_tokens += r.completion_tokens;
            stats.cost_usd += r.cost_usd;
        }
        Ok(stats)
    }

    async fn usage_since(&self, api_key_id: &str, since: i64) -> Result<PeriodUsage, StoreError> {
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut usage = PeriodUsage::default();
        for r in log.iter() {
            if r.api_key_id == api_key_id && r.created_at >= since {
                usage.tokens += r.prompt_tokens + r.completion_tokens;
                usage.cost_usd += r.cost_usd;
            }
        }
        Ok(usage)
    }

    async fn usage_by_key_since(&self, since: i64) -> Result<Vec<KeyUsage>, StoreError> {
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_key: std::collections::HashMap<String, KeyUsage> =
            std::collections::HashMap::new();
        for r in log.iter().filter(|r| r.created_at >= since) {
            let u = by_key
                .entry(r.api_key_id.clone())
                .or_insert_with(|| KeyUsage {
                    api_key_id: r.api_key_id.clone(),
                    ..KeyUsage::default()
                });
            u.requests += 1;
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_usd += r.cost_usd;
            u.cost_micro += r.cost_micro;
        }
        let mut v: Vec<KeyUsage> = by_key.into_values().collect();
        // Highest cost first (ties by id) — mirrors the Pg ORDER BY.
        v.sort_by(|a, b| {
            b.cost_micro
                .cmp(&a.cost_micro)
                .then_with(|| a.api_key_id.cmp(&b.api_key_id))
        });
        Ok(v)
    }

    async fn usage_by_model_since(&self, since: i64) -> Result<Vec<ModelUsage>, StoreError> {
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_model: std::collections::HashMap<String, ModelUsage> =
            std::collections::HashMap::new();
        for r in log.iter().filter(|r| r.created_at >= since) {
            let u = by_model
                .entry(r.model.clone())
                .or_insert_with(|| ModelUsage {
                    model: r.model.clone(),
                    ..ModelUsage::default()
                });
            u.requests += 1;
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_usd += r.cost_usd;
            u.cost_micro += r.cost_micro;
        }
        let mut v: Vec<ModelUsage> = by_model.into_values().collect();
        v.sort_by(|a, b| {
            b.cost_micro
                .cmp(&a.cost_micro)
                .then_with(|| a.model.cmp(&b.model))
        });
        Ok(v)
    }

    async fn daily_cost_since(&self, since: i64) -> Result<Vec<DailyCost>, StoreError> {
        use crate::config::DAY_SECS;
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_day: std::collections::BTreeMap<i64, i64> = std::collections::BTreeMap::new();
        for r in log.iter().filter(|r| r.created_at >= since) {
            *by_day.entry(r.created_at / DAY_SECS).or_insert(0) += r.cost_micro;
        }
        Ok(by_day
            .into_iter()
            .map(|(day_index, cost_micro)| DailyCost {
                day_index,
                cost_micro,
            })
            .collect())
    }

    async fn daily_usage_since(
        &self,
        since: i64,
        owner_sub: Option<&str>,
    ) -> Result<Vec<DailyUsage>, StoreError> {
        use crate::config::DAY_SECS;
        let allowed_keys = owner_sub.map(|owner| {
            self.api_keys
                .lock()
                .expect("api_keys lock poisoned")
                .iter()
                .filter(|k| k.owner_sub == owner)
                .map(|k| k.id.clone())
                .collect::<std::collections::HashSet<_>>()
        });
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_day: std::collections::BTreeMap<i64, DailyUsage> =
            std::collections::BTreeMap::new();
        for r in log.iter().filter(|r| r.created_at >= since) {
            if let Some(keys) = &allowed_keys {
                if !keys.contains(&r.api_key_id) {
                    continue;
                }
            }
            let day_index = r.created_at / DAY_SECS;
            let u = by_day.entry(day_index).or_insert_with(|| DailyUsage {
                day_index,
                ..DailyUsage::default()
            });
            u.requests += 1;
            if r.status == "error" {
                u.errors += 1;
            }
            if r.cached {
                u.cached_hits += 1;
            }
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_micro += r.cost_micro;
            u.latency_ms_sum += r.latency_ms.max(0);
        }
        Ok(by_day.into_values().collect())
    }

    async fn daily_model_usage_since(
        &self,
        since: i64,
        owner_sub: Option<&str>,
    ) -> Result<Vec<DailyModelUsage>, StoreError> {
        use crate::config::DAY_SECS;
        let allowed_keys = owner_sub.map(|owner| {
            self.api_keys
                .lock()
                .expect("api_keys lock poisoned")
                .iter()
                .filter(|k| k.owner_sub == owner)
                .map(|k| k.id.clone())
                .collect::<std::collections::HashSet<_>>()
        });
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_day_model: std::collections::BTreeMap<(i64, String), DailyModelUsage> =
            std::collections::BTreeMap::new();
        for r in log.iter().filter(|r| r.created_at >= since) {
            if let Some(keys) = &allowed_keys {
                if !keys.contains(&r.api_key_id) {
                    continue;
                }
            }
            let day_index = r.created_at / DAY_SECS;
            let key = (day_index, r.model.clone());
            let u = by_day_model.entry(key).or_insert_with(|| DailyModelUsage {
                day_index,
                model: r.model.clone(),
                ..DailyModelUsage::default()
            });
            u.requests += 1;
            u.tokens += r.prompt_tokens + r.completion_tokens;
            u.cost_micro += r.cost_micro;
        }
        Ok(by_day_model.into_values().collect())
    }

    async fn usage_for_key_since(
        &self,
        api_key_id: &str,
        since: i64,
    ) -> Result<KeyUsage, StoreError> {
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut u = KeyUsage {
            api_key_id: api_key_id.to_string(),
            ..KeyUsage::default()
        };
        for r in log.iter() {
            if r.api_key_id == api_key_id && r.created_at >= since {
                u.requests += 1;
                u.prompt_tokens += r.prompt_tokens;
                u.completion_tokens += r.completion_tokens;
                u.cost_usd += r.cost_usd;
                u.cost_micro += r.cost_micro;
            }
        }
        Ok(u)
    }

    async fn list_model_prices(&self) -> Result<Vec<ModelPrice>, StoreError> {
        let mut v: Vec<ModelPrice> = self
            .model_prices
            .lock()
            .expect("model_prices lock poisoned")
            .clone();
        v.sort_by(|a, b| a.model.cmp(&b.model));
        Ok(v)
    }

    async fn find_model_price(&self, model: &str) -> Result<Option<ModelPrice>, StoreError> {
        Ok(self
            .model_prices
            .lock()
            .expect("model_prices lock poisoned")
            .iter()
            .find(|p| p.model == model)
            .cloned())
    }

    async fn upsert_model_price(&self, price: &ModelPrice) -> Result<(), StoreError> {
        let mut prices = self
            .model_prices
            .lock()
            .expect("model_prices lock poisoned");
        match prices.iter_mut().find(|p| p.model == price.model) {
            Some(existing) => *existing = price.clone(),
            None => prices.push(price.clone()),
        }
        Ok(())
    }

    async fn delete_model_price(&self, model: &str) -> Result<bool, StoreError> {
        let mut prices = self
            .model_prices
            .lock()
            .expect("model_prices lock poisoned");
        let before = prices.len();
        prices.retain(|p| p.model != model);
        Ok(prices.len() != before)
    }

    async fn find_user_credit(&self, owner_sub: &str) -> Result<Option<UserCredit>, StoreError> {
        Ok(self
            .user_credits
            .lock()
            .expect("user_credits lock poisoned")
            .iter()
            .find(|c| c.owner_sub == owner_sub)
            .cloned())
    }

    async fn list_user_credits(&self) -> Result<Vec<UserCredit>, StoreError> {
        let mut v: Vec<UserCredit> = self
            .user_credits
            .lock()
            .expect("user_credits lock poisoned")
            .clone();
        v.sort_by(|a, b| {
            b.balance_micro
                .cmp(&a.balance_micro)
                .then_with(|| a.owner_sub.cmp(&b.owner_sub))
        });
        Ok(v)
    }

    async fn adjust_user_credit(
        &self,
        owner_sub: &str,
        delta_micro: i64,
        updated_at: i64,
    ) -> Result<i64, StoreError> {
        let mut credits = self
            .user_credits
            .lock()
            .expect("user_credits lock poisoned");
        match credits.iter_mut().find(|c| c.owner_sub == owner_sub) {
            Some(c) => {
                c.balance_micro += delta_micro;
                c.updated_at = updated_at;
                Ok(c.balance_micro)
            }
            None => {
                credits.push(UserCredit {
                    owner_sub: owner_sub.to_string(),
                    balance_micro: delta_micro,
                    updated_at,
                });
                Ok(delta_micro)
            }
        }
    }

    async fn deduct_user_credit(
        &self,
        owner_sub: &str,
        amount_micro: i64,
        updated_at: i64,
    ) -> Result<(), StoreError> {
        let mut credits = self
            .user_credits
            .lock()
            .expect("user_credits lock poisoned");
        if let Some(c) = credits.iter_mut().find(|c| c.owner_sub == owner_sub) {
            c.balance_micro -= amount_micro;
            c.updated_at = updated_at;
        }
        Ok(())
    }

    async fn decrement_token_quota(&self, id: &str, amount_micro: i64) -> Result<(), StoreError> {
        let mut keys = self.api_keys.lock().expect("api_keys lock poisoned");
        if let Some(k) = keys.iter_mut().find(|k| k.id == id) {
            if k.token_quota >= 0 {
                k.token_quota = (k.token_quota - amount_micro).max(0);
            }
        }
        Ok(())
    }

    async fn create_redemption(&self, r: &Redemption) -> Result<(), StoreError> {
        let mut reds = self.redemptions.lock().expect("redemptions lock poisoned");
        if reds.iter().any(|x| x.code == r.code) {
            return Err(StoreError::Backend("duplicate redemption code".to_string()));
        }
        reds.push(r.clone());
        Ok(())
    }

    async fn list_redemptions(&self) -> Result<Vec<Redemption>, StoreError> {
        let mut v: Vec<Redemption> = self
            .redemptions
            .lock()
            .expect("redemptions lock poisoned")
            .clone();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.code.cmp(&a.code))
        });
        Ok(v)
    }

    async fn disable_redemption(&self, code: &str) -> Result<bool, StoreError> {
        let mut reds = self.redemptions.lock().expect("redemptions lock poisoned");
        match reds
            .iter_mut()
            .find(|r| r.code == code && r.status == Redemption::ACTIVE)
        {
            Some(r) => {
                r.status = Redemption::DISABLED.to_string();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn redeem_code(
        &self,
        code: &str,
        redeemer_sub: &str,
        now: i64,
    ) -> Result<Option<i64>, StoreError> {
        // Claim the code (active -> used) under the redemptions lock, then credit the balance.
        // No `.await` is held across either guard, so the two locks are a linear critical section.
        let amount = {
            let mut reds = self.redemptions.lock().expect("redemptions lock poisoned");
            match reds
                .iter_mut()
                .find(|r| r.code == code && r.status == Redemption::ACTIVE)
            {
                Some(r) => {
                    r.status = Redemption::USED.to_string();
                    r.redeemed_by = redeemer_sub.to_string();
                    r.redeemed_at = now;
                    r.amount_micro
                }
                None => return Ok(None),
            }
        };
        self.adjust_user_credit(redeemer_sub, amount, now).await?;
        Ok(Some(amount))
    }

    async fn list_group_ratios(&self) -> Result<Vec<GroupRatio>, StoreError> {
        let mut v: Vec<GroupRatio> = self
            .group_ratios
            .lock()
            .expect("group_ratios lock poisoned")
            .clone();
        v.sort_by(|a, b| a.group_name.cmp(&b.group_name));
        Ok(v)
    }

    async fn find_group_ratio(&self, group_name: &str) -> Result<Option<i64>, StoreError> {
        Ok(self
            .group_ratios
            .lock()
            .expect("group_ratios lock poisoned")
            .iter()
            .find(|r| r.group_name == group_name)
            .map(|r| r.multiplier_milli))
    }

    async fn upsert_group_ratio(&self, ratio: &GroupRatio) -> Result<(), StoreError> {
        let mut ratios = self
            .group_ratios
            .lock()
            .expect("group_ratios lock poisoned");
        match ratios.iter_mut().find(|r| r.group_name == ratio.group_name) {
            Some(existing) => existing.multiplier_milli = ratio.multiplier_milli,
            None => ratios.push(ratio.clone()),
        }
        Ok(())
    }

    async fn delete_group_ratio(&self, group_name: &str) -> Result<bool, StoreError> {
        let mut ratios = self
            .group_ratios
            .lock()
            .expect("group_ratios lock poisoned");
        let before = ratios.len();
        ratios.retain(|r| r.group_name != group_name);
        Ok(ratios.len() != before)
    }

    async fn list_model_aliases(&self) -> Result<Vec<ModelAlias>, StoreError> {
        let mut v: Vec<ModelAlias> = self
            .model_aliases
            .lock()
            .expect("model_aliases lock poisoned")
            .clone();
        v.sort_by(|a, b| a.alias.cmp(&b.alias));
        Ok(v)
    }

    async fn find_model_alias(&self, alias: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .model_aliases
            .lock()
            .expect("model_aliases lock poisoned")
            .iter()
            .find(|a| a.alias == alias)
            .map(|a| a.target.clone()))
    }

    async fn upsert_model_alias(&self, alias: &ModelAlias) -> Result<(), StoreError> {
        let mut aliases = self
            .model_aliases
            .lock()
            .expect("model_aliases lock poisoned");
        match aliases.iter_mut().find(|a| a.alias == alias.alias) {
            Some(existing) => existing.target = alias.target.clone(),
            None => aliases.push(alias.clone()),
        }
        Ok(())
    }

    async fn delete_model_alias(&self, alias: &str) -> Result<bool, StoreError> {
        let mut aliases = self
            .model_aliases
            .lock()
            .expect("model_aliases lock poisoned");
        let before = aliases.len();
        aliases.retain(|a| a.alias != alias);
        Ok(aliases.len() != before)
    }

    async fn usage_by_owner_since(&self, since: i64) -> Result<Vec<OwnerUsage>, StoreError> {
        // Map api_key_id -> owner_sub, then roll the windowed log up by owner.
        let owner_of: std::collections::HashMap<String, String> = self
            .api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .iter()
            .map(|k| (k.id.clone(), k.owner_sub.clone()))
            .collect();
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_owner: std::collections::HashMap<String, OwnerUsage> =
            std::collections::HashMap::new();
        for r in log.iter().filter(|r| r.created_at >= since) {
            let Some(owner) = owner_of.get(&r.api_key_id) else {
                continue;
            };
            let u = by_owner.entry(owner.clone()).or_insert_with(|| OwnerUsage {
                owner_sub: owner.clone(),
                ..OwnerUsage::default()
            });
            u.requests += 1;
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_micro += r.cost_micro;
        }
        let mut v: Vec<OwnerUsage> = by_owner.into_values().collect();
        v.sort_by(|a, b| {
            b.cost_micro
                .cmp(&a.cost_micro)
                .then_with(|| a.owner_sub.cmp(&b.owner_sub))
        });
        Ok(v)
    }

    async fn query_logs(&self, filter: &LogFilter) -> Result<Vec<LogEntry>, StoreError> {
        // Resolve owner + name per key for the join, then filter/sort/keyset in memory.
        let (owner_of, name_of): (
            std::collections::HashMap<String, String>,
            std::collections::HashMap<String, String>,
        ) = {
            let keys = self.api_keys.lock().expect("api_keys lock poisoned");
            (
                keys.iter()
                    .map(|k| (k.id.clone(), k.owner_sub.clone()))
                    .collect(),
                keys.iter()
                    .map(|k| (k.id.clone(), k.name.clone()))
                    .collect(),
            )
        };
        let term = filter.term.to_lowercase();
        let model_term = filter.model.to_lowercase();
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut rows: Vec<LogEntry> = log
            .iter()
            .filter_map(|r| {
                let owner = owner_of.get(&r.api_key_id).cloned().unwrap_or_default();
                let name = name_of.get(&r.api_key_id).cloned().unwrap_or_default();
                if filter.since > 0 && r.created_at < filter.since {
                    return None;
                }
                if !filter.status.is_empty() && r.status != filter.status {
                    return None;
                }
                if !model_term.is_empty() && !r.model.to_lowercase().contains(&model_term) {
                    return None;
                }
                if !term.is_empty() {
                    let hay = format!(
                        "{} {} {}",
                        owner.to_lowercase(),
                        r.api_key_id.to_lowercase(),
                        name.to_lowercase()
                    );
                    if !hay.contains(&term) {
                        return None;
                    }
                }
                Some(LogEntry {
                    id: r.id.clone(),
                    api_key_id: r.api_key_id.clone(),
                    owner_sub: owner,
                    key_name: name,
                    model: r.model.clone(),
                    prompt_tokens: r.prompt_tokens,
                    completion_tokens: r.completion_tokens,
                    cost_micro: r.cost_micro,
                    latency_ms: r.latency_ms,
                    status: r.status.clone(),
                    cached: r.cached,
                    created_at: r.created_at,
                })
            })
            .collect();
        // Newest first.
        rows.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        // Keyset: keep rows strictly older than the cursor (created_at, id).
        if filter.cursor_created_at > 0 {
            rows.retain(|r| {
                r.created_at < filter.cursor_created_at
                    || (r.created_at == filter.cursor_created_at && r.id < filter.cursor_id)
            });
        }
        let limit = filter.limit.max(0) as usize;
        rows.truncate(limit);
        Ok(rows)
    }

    async fn get_cache(&self, prompt_hash: &str) -> Result<Option<CacheEntry>, StoreError> {
        Ok(self
            .cache
            .lock()
            .expect("cache lock poisoned")
            .iter()
            .find(|c| c.prompt_hash == prompt_hash)
            .cloned())
    }

    async fn put_cache(&self, entry: &CacheEntry) -> Result<(), StoreError> {
        let mut cache = self.cache.lock().expect("cache lock poisoned");
        if !cache.iter().any(|c| c.prompt_hash == entry.prompt_hash) {
            cache.push(entry.clone());
        }
        Ok(())
    }

    async fn delete_cache(&self, prompt_hash: &str) -> Result<(), StoreError> {
        self.cache
            .lock()
            .expect("cache lock poisoned")
            .retain(|c| c.prompt_hash != prompt_hash);
        Ok(())
    }

    async fn cache_size(&self) -> Result<i64, StoreError> {
        Ok(self.cache.lock().expect("cache lock poisoned").len() as i64)
    }

    async fn clear_cache_all(&self) -> Result<u64, StoreError> {
        let mut cache = self.cache.lock().expect("cache lock poisoned");
        let removed = cache.len() as u64;
        cache.clear();
        Ok(removed)
    }

    async fn clear_cache_by_owner(&self, owner_sub: &str) -> Result<u64, StoreError> {
        let owned = self.owned_key_ids(owner_sub);
        // The prompt_hashes this owner's keys produced (from the request log).
        let hashes: std::collections::HashSet<String> = {
            let log = self.request_log.lock().expect("request_log lock poisoned");
            log.iter()
                .filter(|r| owned.iter().any(|id| id == &r.api_key_id))
                .map(|r| r.prompt_hash.clone())
                .collect()
        };
        let mut cache = self.cache.lock().expect("cache lock poisoned");
        let before = cache.len();
        cache.retain(|c| !hashes.contains(&c.prompt_hash));
        Ok((before - cache.len()) as u64)
    }

    async fn list_channels(&self) -> Result<Vec<Channel>, StoreError> {
        let mut v: Vec<Channel> = self
            .channels
            .lock()
            .expect("channels lock poisoned")
            .clone();
        v.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(v)
    }

    async fn find_channel(&self, id: &str) -> Result<Option<Channel>, StoreError> {
        Ok(self
            .channels
            .lock()
            .expect("channels lock poisoned")
            .iter()
            .find(|c| c.id == id)
            .cloned())
    }

    async fn create_channel(&self, channel: &Channel) -> Result<(), StoreError> {
        self.channels
            .lock()
            .expect("channels lock poisoned")
            .push(channel.clone());
        Ok(())
    }

    async fn update_channel(&self, channel: &Channel) -> Result<bool, StoreError> {
        let mut channels = self.channels.lock().expect("channels lock poisoned");
        match channels.iter_mut().find(|c| c.id == channel.id) {
            Some(existing) => {
                existing.name = channel.name.clone();
                existing.base_url = channel.base_url.clone();
                existing.api_key = channel.api_key.clone();
                existing.models = channel.models.clone();
                existing.model_mapping = channel.model_mapping.clone();
                existing.weight = channel.weight;
                existing.priority = channel.priority;
                existing.enabled = channel.enabled;
                existing.auto_ban = channel.auto_ban;
                existing.last_test_ms = channel.last_test_ms;
                existing.last_error = channel.last_error.clone();
                existing.last_test_at = channel.last_test_at;
                existing.format = channel.format.clone();
                existing.group = channel.group.clone();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn delete_channel(&self, id: &str) -> Result<bool, StoreError> {
        let mut channels = self.channels.lock().expect("channels lock poisoned");
        let before = channels.len();
        channels.retain(|c| c.id != id);
        Ok(channels.len() != before)
    }

    async fn set_channel_enabled(&self, id: &str, enabled: bool) -> Result<bool, StoreError> {
        let mut channels = self.channels.lock().expect("channels lock poisoned");
        match channels.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                c.enabled = enabled;
                if enabled {
                    c.consecutive_failures = 0;
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn record_channel_success(&self, id: &str) -> Result<(), StoreError> {
        let mut channels = self.channels.lock().expect("channels lock poisoned");
        if let Some(c) = channels.iter_mut().find(|c| c.id == id) {
            c.consecutive_failures = 0;
            c.last_error.clear();
        }
        Ok(())
    }

    async fn record_channel_failure(&self, id: &str, error: &str) -> Result<i64, StoreError> {
        let mut channels = self.channels.lock().expect("channels lock poisoned");
        match channels.iter_mut().find(|c| c.id == id) {
            Some(c) => {
                c.consecutive_failures += 1;
                c.last_error = error.to_string();
                Ok(c.consecutive_failures)
            }
            None => Ok(0),
        }
    }

    async fn set_channel_cooldown(&self, id: &str, until: i64) -> Result<(), StoreError> {
        let mut channels = self.channels.lock().expect("channels lock poisoned");
        if let Some(c) = channels.iter_mut().find(|c| c.id == id) {
            c.cooldown_until = until;
        }
        Ok(())
    }

    async fn record_channel_test(&self, id: &str, ms: i64, error: &str) -> Result<(), StoreError> {
        let mut channels = self.channels.lock().expect("channels lock poisoned");
        if let Some(c) = channels.iter_mut().find(|c| c.id == id) {
            c.last_test_ms = ms;
            c.last_error = error.to_string();
            c.last_test_at = crate::now_secs();
        }
        Ok(())
    }
}

// --------------------------------------------------------------------------------------
// PostgreSQL-backed store (portable: standard SQL, runtime queries, no macros).
// --------------------------------------------------------------------------------------
//
// Selected at runtime by `RELAY_STORE=postgres`. Each method drives sqlx natively and the handlers
// `.await` it on the serving runtime — NO `block_in_place`, NO sync-over-async. The DB enforces the
// PRIMARY KEY / UNIQUE constraints, so no in-process serializer is needed (`ON CONFLICT` handles
// concurrent identical cache misses and duplicate log ids).

use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::Row;

/// PostgreSQL-backed [`Store`]. Holds just a `PgPool`.
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    /// Open a pooled connection. Async; call from within a Tokio runtime.
    pub async fn connect(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await?;
        Ok(Self::from_pool(pool))
    }

    /// Construct from an existing pool (used by tests that share a pool).
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Idempotent, portable migration. Standard SQL only — safe to run on every startup.
    pub async fn migrate(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS api_keys (\
                 id TEXT PRIMARY KEY, \
                 name TEXT NOT NULL, \
                 key_hash TEXT NOT NULL UNIQUE, \
                 owner_sub TEXT NOT NULL, \
                 created_at BIGINT NOT NULL, \
                 revoked_at BIGINT NOT NULL DEFAULT 0\
             )",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_api_keys_owner ON api_keys (owner_sub)")
            .execute(&self.pool)
            .await?;
        // Additive: optional monthly per-key budgets for existing deployments (idempotent, standard
        // SQL). `0` means unlimited, so pre-existing rows default to the unchanged (no-budget) path.
        sqlx::query(
            "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS budget_tokens BIGINT NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS budget_usd DOUBLE PRECISION NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;
        // Additive: the optional token GROUP scoping model access (idempotent; standard SQL). `''`
        // (the default) means unrestricted, so pre-existing keys reach every channel unchanged.
        sqlx::query(
            "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS group_name TEXT NOT NULL DEFAULT ''",
        )
        .execute(&self.pool)
        .await?;
        // Additive self-service-token columns (idempotent; portable). `token_quota = -1` (unlimited)
        // and `expires_at = 0` (never) keep every pre-existing key's behavior byte-identical.
        sqlx::query(
            "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS token_quota BIGINT NOT NULL DEFAULT -1",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS expires_at BIGINT NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS request_log (\
                 id TEXT PRIMARY KEY, \
                 api_key_id TEXT NOT NULL DEFAULT '', \
                 model TEXT NOT NULL, \
                 prompt_hash TEXT NOT NULL, \
                 prompt_tokens BIGINT NOT NULL DEFAULT 0, \
                 completion_tokens BIGINT NOT NULL DEFAULT 0, \
                 cached BOOLEAN NOT NULL DEFAULT FALSE, \
                 created_at BIGINT NOT NULL\
             )",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_request_log_key ON request_log (api_key_id, created_at)",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_request_log_created_at ON request_log (created_at)",
        )
        .execute(&self.pool)
        .await?;
        // Additive: the cost estimate column for existing deployments (idempotent; standard SQL).
        sqlx::query(
            "ALTER TABLE request_log ADD COLUMN IF NOT EXISTS cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;
        // Additive: the integer micro-USD cost column (the float-free accounting figure). Existing
        // rows default to `0` — the flat/env cost path stays unchanged for them.
        sqlx::query(
            "ALTER TABLE request_log ADD COLUMN IF NOT EXISTS cost_micro BIGINT NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;
        // Additive log columns: outcome + latency for the admin Logs view. Existing rows default to
        // `status='ok'` and `latency_ms=0`, so historical data reads as successful/untimed.
        sqlx::query(
            "ALTER TABLE request_log ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'ok'",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "ALTER TABLE request_log ADD COLUMN IF NOT EXISTS latency_ms BIGINT NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS cache (\
                 prompt_hash TEXT PRIMARY KEY, \
                 model TEXT NOT NULL, \
                 response_body TEXT NOT NULL, \
                 created_at BIGINT NOT NULL\
             )",
        )
        .execute(&self.pool)
        .await?;

        // Upstream channels (the new-api channel scheme). An EMPTY table keeps the gateway on the
        // original env-upstream path, so existing deployments migrate with zero behavior change.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS channels (\
                 id TEXT PRIMARY KEY, \
                 name TEXT NOT NULL, \
                 base_url TEXT NOT NULL, \
                 api_key TEXT NOT NULL DEFAULT '', \
                 models TEXT NOT NULL DEFAULT '', \
                 model_mapping TEXT NOT NULL DEFAULT '', \
                 weight BIGINT NOT NULL DEFAULT 0, \
                 priority BIGINT NOT NULL DEFAULT 0, \
                 enabled BOOLEAN NOT NULL DEFAULT TRUE, \
                 auto_ban BOOLEAN NOT NULL DEFAULT TRUE, \
                 consecutive_failures BIGINT NOT NULL DEFAULT 0, \
                 last_error TEXT NOT NULL DEFAULT '', \
                 last_test_ms BIGINT NOT NULL DEFAULT 0, \
                 created_at BIGINT NOT NULL\
             )",
        )
        .execute(&self.pool)
        .await?;
        // Additive channel columns (idempotent ALTERs; portable standard SQL). Each keeps the
        // pre-existing behavior for a row that omits it: `format=''` => OpenAI, `group_name=''` =>
        // the default pool, `last_test_at=0` => never probed.
        sqlx::query(
            "ALTER TABLE channels ADD COLUMN IF NOT EXISTS format TEXT NOT NULL DEFAULT 'openai'",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "ALTER TABLE channels ADD COLUMN IF NOT EXISTS group_name TEXT NOT NULL DEFAULT ''",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "ALTER TABLE channels ADD COLUMN IF NOT EXISTS last_test_at BIGINT NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "ALTER TABLE channels ADD COLUMN IF NOT EXISTS cooldown_until BIGINT NOT NULL DEFAULT 0",
        )
        .execute(&self.pool)
        .await?;

        // Per-model pricing (micro-USD per 1k tokens). An EMPTY table keeps every model on the
        // flat/env cost path, so existing deployments migrate with zero behavior change; a model
        // WITH a row is priced by integer per-1k math.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS model_prices (\
                 model TEXT PRIMARY KEY, \
                 prompt_per_1k BIGINT NOT NULL DEFAULT 0, \
                 completion_per_1k BIGINT NOT NULL DEFAULT 0, \
                 enabled BOOLEAN NOT NULL DEFAULT TRUE\
             )",
        )
        .execute(&self.pool)
        .await?;
        // Seed a few sensible defaults ONLY on first migrate (the table is empty). Idempotent: a
        // deployment that already has price rows — or that deleted the seeds — is never re-seeded.
        let count: i64 = sqlx::query("SELECT COUNT(*) AS n FROM model_prices")
            .fetch_one(&self.pool)
            .await?
            .try_get("n")?;
        if count == 0 {
            for p in crate::model::default_model_prices() {
                sqlx::query(
                    "INSERT INTO model_prices (model, prompt_per_1k, completion_per_1k, enabled) \
                     VALUES ($1, $2, $3, $4) ON CONFLICT (model) DO NOTHING",
                )
                .bind(&p.model)
                .bind(p.prompt_per_1k)
                .bind(p.completion_per_1k)
                .bind(p.enabled)
                .execute(&self.pool)
                .await?;
            }
            tracing::info!("model_prices seeded with default rows (first migrate)");
        }

        // Per-user credit balances. An EMPTY table keeps every caller on the existing per-key
        // budget behavior — the new balance layer applies to a caller only once a row exists.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS user_credits (\
                 owner_sub TEXT PRIMARY KEY, \
                 balance_micro BIGINT NOT NULL DEFAULT 0, \
                 updated_at BIGINT NOT NULL DEFAULT 0\
             )",
        )
        .execute(&self.pool)
        .await?;

        // Gift/recharge redemption codes. `code` is the UNIQUE primary key; `redeemed_by=''` and
        // `redeemed_at=0` mean "not yet redeemed"; `status` is active|used|disabled.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS redemptions (\
                 code TEXT PRIMARY KEY, \
                 amount_micro BIGINT NOT NULL DEFAULT 0, \
                 created_by TEXT NOT NULL DEFAULT '', \
                 redeemed_by TEXT NOT NULL DEFAULT '', \
                 redeemed_at BIGINT NOT NULL DEFAULT 0, \
                 status TEXT NOT NULL DEFAULT 'active', \
                 created_at BIGINT NOT NULL DEFAULT 0\
             )",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "CREATE INDEX IF NOT EXISTS idx_redemptions_created ON redemptions (created_at)",
        )
        .execute(&self.pool)
        .await?;

        // Per-group cost multipliers (thousandths; 1000 = 1.0x). An EMPTY table is a 1.0x no-op.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS group_ratios (\
                 group_name TEXT PRIMARY KEY, \
                 multiplier_milli BIGINT NOT NULL DEFAULT 1000\
             )",
        )
        .execute(&self.pool)
        .await?;

        // Client-facing model aliases -> real model. An EMPTY table leaves every model unchanged.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS model_aliases (\
                 alias TEXT PRIMARY KEY, \
                 target TEXT NOT NULL DEFAULT ''\
             )",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    fn api_key_from_row(row: &PgRow) -> Result<ApiKey, sqlx::Error> {
        Ok(ApiKey {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            key_hash: row.try_get("key_hash")?,
            owner_sub: row.try_get("owner_sub")?,
            created_at: row.try_get("created_at")?,
            revoked_at: row.try_get("revoked_at")?,
            budget_tokens: row.try_get("budget_tokens")?,
            budget_usd: row.try_get("budget_usd")?,
            group: row.try_get("group_name")?,
            token_quota: row.try_get("token_quota")?,
            expires_at: row.try_get("expires_at")?,
        })
    }

    fn channel_from_row(row: &PgRow) -> Result<Channel, sqlx::Error> {
        Ok(Channel {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            base_url: row.try_get("base_url")?,
            api_key: row.try_get("api_key")?,
            models: row.try_get("models")?,
            model_mapping: row.try_get("model_mapping")?,
            weight: row.try_get("weight")?,
            priority: row.try_get("priority")?,
            enabled: row.try_get("enabled")?,
            auto_ban: row.try_get("auto_ban")?,
            consecutive_failures: row.try_get("consecutive_failures")?,
            last_error: row.try_get("last_error")?,
            last_test_ms: row.try_get("last_test_ms")?,
            last_test_at: row.try_get("last_test_at")?,
            cooldown_until: row.try_get("cooldown_until")?,
            format: row.try_get("format")?,
            group: row.try_get("group_name")?,
            created_at: row.try_get("created_at")?,
        })
    }

    fn log_from_row(row: &PgRow) -> Result<RequestLog, sqlx::Error> {
        Ok(RequestLog {
            id: row.try_get("id")?,
            api_key_id: row.try_get("api_key_id")?,
            model: row.try_get("model")?,
            prompt_hash: row.try_get("prompt_hash")?,
            prompt_tokens: row.try_get("prompt_tokens")?,
            completion_tokens: row.try_get("completion_tokens")?,
            cost_usd: row.try_get("cost_usd")?,
            cost_micro: row.try_get("cost_micro")?,
            cached: row.try_get("cached")?,
            status: row.try_get("status")?,
            latency_ms: row.try_get("latency_ms")?,
            created_at: row.try_get("created_at")?,
        })
    }

    fn model_price_from_row(row: &PgRow) -> Result<ModelPrice, sqlx::Error> {
        Ok(ModelPrice {
            model: row.try_get("model")?,
            prompt_per_1k: row.try_get("prompt_per_1k")?,
            completion_per_1k: row.try_get("completion_per_1k")?,
            enabled: row.try_get("enabled")?,
        })
    }

    /// Map an aggregate row (the `api_key_id, requests, prompt_tokens, completion_tokens, cost_usd,
    /// cost_micro` shape) into a [`KeyUsage`]. Shared by the owner-scoped, all-keys, windowed, and
    /// single-key rollups so their column contract stays in one place.
    fn key_usage_from_row(row: &PgRow) -> Result<KeyUsage, sqlx::Error> {
        Ok(KeyUsage {
            api_key_id: row.try_get("api_key_id")?,
            requests: row.try_get("requests")?,
            prompt_tokens: row.try_get("prompt_tokens")?,
            completion_tokens: row.try_get("completion_tokens")?,
            cost_usd: row.try_get("cost_usd")?,
            cost_micro: row.try_get("cost_micro")?,
        })
    }
}

#[async_trait]
impl Store for PgStore {
    async fn create_api_key(&self, key: &ApiKey) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO api_keys \
                 (id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd, \
                  group_name, token_quota, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&key.id)
        .bind(&key.name)
        .bind(&key.key_hash)
        .bind(&key.owner_sub)
        .bind(key.created_at)
        .bind(key.revoked_at)
        .bind(key.budget_tokens)
        .bind(key.budget_usd)
        .bind(&key.group)
        .bind(key.token_quota)
        .bind(key.expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn upsert_api_key(&self, key: &ApiKey) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO api_keys \
                 (id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd, \
                  group_name, token_quota, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, key_hash = EXCLUDED.key_hash, \
             owner_sub = EXCLUDED.owner_sub, revoked_at = EXCLUDED.revoked_at, \
             budget_tokens = EXCLUDED.budget_tokens, budget_usd = EXCLUDED.budget_usd, \
             group_name = EXCLUDED.group_name, token_quota = EXCLUDED.token_quota, \
             expires_at = EXCLUDED.expires_at",
        )
        .bind(&key.id)
        .bind(&key.name)
        .bind(&key.key_hash)
        .bind(&key.owner_sub)
        .bind(key.created_at)
        .bind(key.revoked_at)
        .bind(key.budget_tokens)
        .bind(key.budget_usd)
        .bind(&key.group)
        .bind(key.token_quota)
        .bind(key.expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn list_api_keys(&self, owner_sub: &str) -> Result<Vec<ApiKey>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd, \
                    group_name, token_quota, expires_at \
             FROM api_keys WHERE owner_sub = $1 ORDER BY created_at DESC, id DESC",
        )
        .bind(owner_sub)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::api_key_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn list_all_api_keys(&self) -> Result<Vec<ApiKey>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd, \
                    group_name, token_quota, expires_at \
             FROM api_keys ORDER BY created_at DESC, id DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::api_key_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn find_api_key_by_id(&self, id: &str) -> Result<Option<ApiKey>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd, \
                    group_name, token_quota, expires_at \
             FROM api_keys WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(
                Self::api_key_from_row(&r).map_err(|e| StoreError::Backend(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn find_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKey>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd, \
                    group_name, token_quota, expires_at \
             FROM api_keys WHERE key_hash = $1",
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(
                Self::api_key_from_row(&r).map_err(|e| StoreError::Backend(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn revoke_api_key(
        &self,
        id: &str,
        owner_sub: &str,
        revoked_at: i64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE api_keys SET revoked_at = $1 \
             WHERE id = $2 AND owner_sub = $3 AND revoked_at = 0",
        )
        .bind(revoked_at)
        .bind(id)
        .bind(owner_sub)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_api_key_budget(
        &self,
        id: &str,
        owner_sub: &str,
        budget_tokens: i64,
        budget_usd: f64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE api_keys SET budget_tokens = $1, budget_usd = $2 \
             WHERE id = $3 AND owner_sub = $4 AND revoked_at = 0",
        )
        .bind(budget_tokens.max(0))
        .bind(budget_usd.max(0.0))
        .bind(id)
        .bind(owner_sub)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn insert_request_log(&self, entry: &RequestLog) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO request_log \
                 (id, api_key_id, model, prompt_hash, prompt_tokens, completion_tokens, cost_usd, \
                  cost_micro, cached, status, latency_ms, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT (id) DO NOTHING",
        )
        .bind(&entry.id)
        .bind(&entry.api_key_id)
        .bind(&entry.model)
        .bind(&entry.prompt_hash)
        .bind(entry.prompt_tokens)
        .bind(entry.completion_tokens)
        .bind(entry.cost_usd)
        .bind(entry.cost_micro)
        .bind(entry.cached)
        .bind(&entry.status)
        .bind(entry.latency_ms)
        .bind(entry.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn list_request_log(&self, owner_sub: &str) -> Result<Vec<RequestLog>, StoreError> {
        let rows = sqlx::query(
            "SELECT r.id, r.api_key_id, r.model, r.prompt_hash, r.prompt_tokens, \
                    r.completion_tokens, r.cost_usd, r.cost_micro, r.cached, r.status, \
                    r.latency_ms, r.created_at \
             FROM request_log r JOIN api_keys k ON r.api_key_id = k.id \
             WHERE k.owner_sub = $1 \
             ORDER BY r.created_at DESC, r.id DESC LIMIT $2",
        )
        .bind(owner_sub)
        .bind(LOG_LIMIT as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::log_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn request_stats(&self, owner_sub: &str) -> Result<RequestStats, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS total, \
                    COUNT(*) FILTER (WHERE r.cached) AS cached, \
                    CAST(COALESCE(SUM(r.prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(r.completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(r.cost_usd), 0) AS cost_usd \
             FROM request_log r JOIN api_keys k ON r.api_key_id = k.id \
             WHERE k.owner_sub = $1",
        )
        .bind(owner_sub)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        let total: i64 = row
            .try_get("total")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let cached: i64 = row
            .try_get("cached")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let prompt_tokens: i64 = row
            .try_get("prompt_tokens")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let completion_tokens: i64 = row
            .try_get("completion_tokens")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let cost_usd: f64 = row
            .try_get("cost_usd")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(RequestStats {
            total,
            cached,
            prompt_tokens,
            completion_tokens,
            cost_usd,
        })
    }

    async fn usage_by_key(&self, owner_sub: &str) -> Result<Vec<KeyUsage>, StoreError> {
        let rows = sqlx::query(
            "SELECT r.api_key_id AS api_key_id, \
                    COUNT(*) AS requests, \
                    CAST(COALESCE(SUM(r.prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(r.completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(r.cost_usd), 0) AS cost_usd, \
                    CAST(COALESCE(SUM(r.cost_micro), 0) AS BIGINT) AS cost_micro \
             FROM request_log r JOIN api_keys k ON r.api_key_id = k.id \
             WHERE k.owner_sub = $1 \
             GROUP BY r.api_key_id ORDER BY r.api_key_id",
        )
        .bind(owner_sub)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::key_usage_from_row)
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn usage_all_keys(&self) -> Result<Vec<KeyUsage>, StoreError> {
        let rows = sqlx::query(
            "SELECT api_key_id AS api_key_id, \
                    COUNT(*) AS requests, \
                    CAST(COALESCE(SUM(prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(cost_usd), 0) AS cost_usd, \
                    CAST(COALESCE(SUM(cost_micro), 0) AS BIGINT) AS cost_micro \
             FROM request_log \
             GROUP BY api_key_id ORDER BY api_key_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::key_usage_from_row)
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn request_stats_all(&self) -> Result<RequestStats, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS total, \
                    COUNT(*) FILTER (WHERE cached) AS cached, \
                    CAST(COALESCE(SUM(prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(cost_usd), 0) AS cost_usd \
             FROM request_log",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(RequestStats {
            total: row
                .try_get("total")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
            cached: row
                .try_get("cached")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
            prompt_tokens: row
                .try_get("prompt_tokens")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
            completion_tokens: row
                .try_get("completion_tokens")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
            cost_usd: row
                .try_get("cost_usd")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
        })
    }

    async fn usage_since(&self, api_key_id: &str, since: i64) -> Result<PeriodUsage, StoreError> {
        let row = sqlx::query(
            "SELECT CAST(COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS BIGINT) AS tokens, \
                    COALESCE(SUM(cost_usd), 0) AS cost_usd \
             FROM request_log WHERE api_key_id = $1 AND created_at >= $2",
        )
        .bind(api_key_id)
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(PeriodUsage {
            tokens: row
                .try_get("tokens")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
            cost_usd: row
                .try_get("cost_usd")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
        })
    }

    async fn usage_by_key_since(&self, since: i64) -> Result<Vec<KeyUsage>, StoreError> {
        let rows = sqlx::query(
            "SELECT api_key_id AS api_key_id, \
                    COUNT(*) AS requests, \
                    CAST(COALESCE(SUM(prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(cost_usd), 0) AS cost_usd, \
                    CAST(COALESCE(SUM(cost_micro), 0) AS BIGINT) AS cost_micro \
             FROM request_log WHERE created_at >= $1 \
             GROUP BY api_key_id ORDER BY cost_micro DESC, api_key_id",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::key_usage_from_row)
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn usage_by_model_since(&self, since: i64) -> Result<Vec<ModelUsage>, StoreError> {
        let rows = sqlx::query(
            "SELECT model AS model, \
                    COUNT(*) AS requests, \
                    CAST(COALESCE(SUM(prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(cost_usd), 0) AS cost_usd, \
                    CAST(COALESCE(SUM(cost_micro), 0) AS BIGINT) AS cost_micro \
             FROM request_log WHERE created_at >= $1 \
             GROUP BY model ORDER BY cost_micro DESC, model",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(ModelUsage {
                    model: r.try_get("model")?,
                    requests: r.try_get("requests")?,
                    prompt_tokens: r.try_get("prompt_tokens")?,
                    completion_tokens: r.try_get("completion_tokens")?,
                    cost_usd: r.try_get("cost_usd")?,
                    cost_micro: r.try_get("cost_micro")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn daily_cost_since(&self, since: i64) -> Result<Vec<DailyCost>, StoreError> {
        use crate::config::DAY_SECS;
        // Bucket by whole UTC day via integer division — portable standard SQL, no date functions.
        // DAY_SECS is a trusted compile-time constant (never user input), inlined as a literal so
        // the bucket expression stays identical in SELECT and GROUP BY on any pgwire target.
        let sql = format!(
            "SELECT (created_at / {DAY_SECS}) AS day_index, \
                    CAST(COALESCE(SUM(cost_micro), 0) AS BIGINT) AS cost_micro \
             FROM request_log WHERE created_at >= $1 \
             GROUP BY (created_at / {DAY_SECS}) ORDER BY day_index"
        );
        let rows = sqlx::query(&sql)
            .bind(since)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(DailyCost {
                    day_index: r.try_get("day_index")?,
                    cost_micro: r.try_get("cost_micro")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn daily_usage_since(
        &self,
        since: i64,
        owner_sub: Option<&str>,
    ) -> Result<Vec<DailyUsage>, StoreError> {
        use crate::config::DAY_SECS;
        let sql = match owner_sub {
            Some(_) => format!(
                "SELECT (r.created_at / {DAY_SECS}) AS day_index, \
                        COUNT(*) AS requests, \
                        CAST(COALESCE(SUM(CASE WHEN r.status = 'error' THEN 1 ELSE 0 END), 0) AS BIGINT) AS errors, \
                        CAST(COALESCE(SUM(CASE WHEN r.cached THEN 1 ELSE 0 END), 0) AS BIGINT) AS cached_hits, \
                        CAST(COALESCE(SUM(r.prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                        CAST(COALESCE(SUM(r.completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                        CAST(COALESCE(SUM(r.cost_micro), 0) AS BIGINT) AS cost_micro, \
                        CAST(COALESCE(SUM(r.latency_ms), 0) AS BIGINT) AS latency_ms_sum \
                 FROM request_log r JOIN api_keys k ON k.id = r.api_key_id AND k.owner_sub = $2 \
                 WHERE r.created_at >= $1 \
                 GROUP BY (r.created_at / {DAY_SECS}) ORDER BY day_index"
            ),
            None => format!(
                "SELECT (created_at / {DAY_SECS}) AS day_index, \
                        COUNT(*) AS requests, \
                        CAST(COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) AS BIGINT) AS errors, \
                        CAST(COALESCE(SUM(CASE WHEN cached THEN 1 ELSE 0 END), 0) AS BIGINT) AS cached_hits, \
                        CAST(COALESCE(SUM(prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                        CAST(COALESCE(SUM(completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                        CAST(COALESCE(SUM(cost_micro), 0) AS BIGINT) AS cost_micro, \
                        CAST(COALESCE(SUM(latency_ms), 0) AS BIGINT) AS latency_ms_sum \
                 FROM request_log WHERE created_at >= $1 \
                 GROUP BY (created_at / {DAY_SECS}) ORDER BY day_index"
            ),
        };
        let query = sqlx::query(&sql).bind(since);
        let rows = match owner_sub {
            Some(owner) => query.bind(owner).fetch_all(&self.pool).await,
            None => query.fetch_all(&self.pool).await,
        }
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(DailyUsage {
                    day_index: r.try_get("day_index")?,
                    requests: r.try_get("requests")?,
                    errors: r.try_get("errors")?,
                    cached_hits: r.try_get("cached_hits")?,
                    prompt_tokens: r.try_get("prompt_tokens")?,
                    completion_tokens: r.try_get("completion_tokens")?,
                    cost_micro: r.try_get("cost_micro")?,
                    latency_ms_sum: r.try_get("latency_ms_sum")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn daily_model_usage_since(
        &self,
        since: i64,
        owner_sub: Option<&str>,
    ) -> Result<Vec<DailyModelUsage>, StoreError> {
        use crate::config::DAY_SECS;
        let sql = match owner_sub {
            Some(_) => format!(
                "SELECT (r.created_at / {DAY_SECS}) AS day_index, r.model AS model, \
                        COUNT(*) AS requests, \
                        CAST(COALESCE(SUM(r.prompt_tokens + r.completion_tokens), 0) AS BIGINT) AS tokens, \
                        CAST(COALESCE(SUM(r.cost_micro), 0) AS BIGINT) AS cost_micro \
                 FROM request_log r JOIN api_keys k ON k.id = r.api_key_id AND k.owner_sub = $2 \
                 WHERE r.created_at >= $1 \
                 GROUP BY (r.created_at / {DAY_SECS}), r.model ORDER BY day_index, model"
            ),
            None => format!(
                "SELECT (created_at / {DAY_SECS}) AS day_index, model AS model, \
                        COUNT(*) AS requests, \
                        CAST(COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS BIGINT) AS tokens, \
                        CAST(COALESCE(SUM(cost_micro), 0) AS BIGINT) AS cost_micro \
                 FROM request_log WHERE created_at >= $1 \
                 GROUP BY (created_at / {DAY_SECS}), model ORDER BY day_index, model"
            ),
        };
        let query = sqlx::query(&sql).bind(since);
        let rows = match owner_sub {
            Some(owner) => query.bind(owner).fetch_all(&self.pool).await,
            None => query.fetch_all(&self.pool).await,
        }
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(DailyModelUsage {
                    day_index: r.try_get("day_index")?,
                    model: r.try_get("model")?,
                    requests: r.try_get("requests")?,
                    tokens: r.try_get("tokens")?,
                    cost_micro: r.try_get("cost_micro")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn usage_for_key_since(
        &self,
        api_key_id: &str,
        since: i64,
    ) -> Result<KeyUsage, StoreError> {
        let row = sqlx::query(
            "SELECT $1 AS api_key_id, \
                    COUNT(*) AS requests, \
                    CAST(COALESCE(SUM(prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(cost_usd), 0) AS cost_usd, \
                    CAST(COALESCE(SUM(cost_micro), 0) AS BIGINT) AS cost_micro \
             FROM request_log WHERE api_key_id = $1 AND created_at >= $2",
        )
        .bind(api_key_id)
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Self::key_usage_from_row(&row).map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn list_model_prices(&self) -> Result<Vec<ModelPrice>, StoreError> {
        let rows = sqlx::query(
            "SELECT model, prompt_per_1k, completion_per_1k, enabled FROM model_prices \
             ORDER BY model ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::model_price_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn find_model_price(&self, model: &str) -> Result<Option<ModelPrice>, StoreError> {
        let row = sqlx::query(
            "SELECT model, prompt_per_1k, completion_per_1k, enabled FROM model_prices \
             WHERE model = $1",
        )
        .bind(model)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(
                Self::model_price_from_row(&r).map_err(|e| StoreError::Backend(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn upsert_model_price(&self, price: &ModelPrice) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO model_prices (model, prompt_per_1k, completion_per_1k, enabled) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (model) DO UPDATE SET prompt_per_1k = EXCLUDED.prompt_per_1k, \
             completion_per_1k = EXCLUDED.completion_per_1k, enabled = EXCLUDED.enabled",
        )
        .bind(&price.model)
        .bind(price.prompt_per_1k)
        .bind(price.completion_per_1k)
        .bind(price.enabled)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn delete_model_price(&self, model: &str) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM model_prices WHERE model = $1")
            .bind(model)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn find_user_credit(&self, owner_sub: &str) -> Result<Option<UserCredit>, StoreError> {
        let row = sqlx::query(
            "SELECT owner_sub, balance_micro, updated_at FROM user_credits WHERE owner_sub = $1",
        )
        .bind(owner_sub)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(UserCredit {
                owner_sub: r
                    .try_get("owner_sub")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
                balance_micro: r
                    .try_get("balance_micro")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
                updated_at: r
                    .try_get("updated_at")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
            })),
            None => Ok(None),
        }
    }

    async fn list_user_credits(&self) -> Result<Vec<UserCredit>, StoreError> {
        let rows = sqlx::query(
            "SELECT owner_sub, balance_micro, updated_at FROM user_credits \
             ORDER BY balance_micro DESC, owner_sub ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(UserCredit {
                    owner_sub: r.try_get("owner_sub")?,
                    balance_micro: r.try_get("balance_micro")?,
                    updated_at: r.try_get("updated_at")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn adjust_user_credit(
        &self,
        owner_sub: &str,
        delta_micro: i64,
        updated_at: i64,
    ) -> Result<i64, StoreError> {
        // Race-safe upsert: a concurrent adjust adds to the STORED balance, never clobbers it.
        let row = sqlx::query(
            "INSERT INTO user_credits (owner_sub, balance_micro, updated_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (owner_sub) DO UPDATE SET \
                 balance_micro = user_credits.balance_micro + EXCLUDED.balance_micro, \
                 updated_at = EXCLUDED.updated_at \
             RETURNING balance_micro",
        )
        .bind(owner_sub)
        .bind(delta_micro)
        .bind(updated_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        row.try_get("balance_micro")
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn deduct_user_credit(
        &self,
        owner_sub: &str,
        amount_micro: i64,
        updated_at: i64,
    ) -> Result<(), StoreError> {
        // Only decrements an EXISTING row (no upsert) — a caller with no credit row is untouched.
        sqlx::query(
            "UPDATE user_credits SET balance_micro = balance_micro - $1, updated_at = $2 \
             WHERE owner_sub = $3",
        )
        .bind(amount_micro)
        .bind(updated_at)
        .bind(owner_sub)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn decrement_token_quota(&self, id: &str, amount_micro: i64) -> Result<(), StoreError> {
        // Clamp at 0 with a portable CASE (never touch the -1 unlimited sentinel).
        sqlx::query(
            "UPDATE api_keys SET token_quota = \
                 CASE WHEN token_quota - $1 < 0 THEN 0 ELSE token_quota - $1 END \
             WHERE id = $2 AND token_quota >= 0",
        )
        .bind(amount_micro)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn create_redemption(&self, r: &Redemption) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO redemptions \
                 (code, amount_micro, created_by, redeemed_by, redeemed_at, status, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&r.code)
        .bind(r.amount_micro)
        .bind(&r.created_by)
        .bind(&r.redeemed_by)
        .bind(r.redeemed_at)
        .bind(&r.status)
        .bind(r.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn list_redemptions(&self) -> Result<Vec<Redemption>, StoreError> {
        let rows = sqlx::query(
            "SELECT code, amount_micro, created_by, redeemed_by, redeemed_at, status, created_at \
             FROM redemptions ORDER BY created_at DESC, code DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(Redemption {
                    code: r.try_get("code")?,
                    amount_micro: r.try_get("amount_micro")?,
                    created_by: r.try_get("created_by")?,
                    redeemed_by: r.try_get("redeemed_by")?,
                    redeemed_at: r.try_get("redeemed_at")?,
                    status: r.try_get("status")?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn disable_redemption(&self, code: &str) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE redemptions SET status = 'disabled' WHERE code = $1 AND status = 'active'",
        )
        .bind(code)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn redeem_code(
        &self,
        code: &str,
        redeemer_sub: &str,
        now: i64,
    ) -> Result<Option<i64>, StoreError> {
        // One transaction: the conditional UPDATE (active -> used) is the race-safe claim — only the
        // first concurrent caller flips it and sees a RETURNING row — and the credit is applied in
        // the SAME transaction, so a code can never be consumed without crediting the redeemer.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let claimed = sqlx::query(
            "UPDATE redemptions SET status = 'used', redeemed_by = $1, redeemed_at = $2 \
             WHERE code = $3 AND status = 'active' RETURNING amount_micro",
        )
        .bind(redeemer_sub)
        .bind(now)
        .bind(code)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some(row) = claimed else {
            // Missing / already used / disabled — nothing to do.
            tx.rollback()
                .await
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            return Ok(None);
        };
        let amount: i64 = row
            .try_get("amount_micro")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        sqlx::query(
            "INSERT INTO user_credits (owner_sub, balance_micro, updated_at) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (owner_sub) DO UPDATE SET \
                 balance_micro = user_credits.balance_micro + EXCLUDED.balance_micro, \
                 updated_at = EXCLUDED.updated_at",
        )
        .bind(redeemer_sub)
        .bind(amount)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Some(amount))
    }

    async fn list_group_ratios(&self) -> Result<Vec<GroupRatio>, StoreError> {
        let rows = sqlx::query(
            "SELECT group_name, multiplier_milli FROM group_ratios ORDER BY group_name ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(GroupRatio {
                    group_name: r.try_get("group_name")?,
                    multiplier_milli: r.try_get("multiplier_milli")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn find_group_ratio(&self, group_name: &str) -> Result<Option<i64>, StoreError> {
        let row = sqlx::query("SELECT multiplier_milli FROM group_ratios WHERE group_name = $1")
            .bind(group_name)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(
                r.try_get("multiplier_milli")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn upsert_group_ratio(&self, ratio: &GroupRatio) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO group_ratios (group_name, multiplier_milli) VALUES ($1, $2) \
             ON CONFLICT (group_name) DO UPDATE SET multiplier_milli = EXCLUDED.multiplier_milli",
        )
        .bind(&ratio.group_name)
        .bind(ratio.multiplier_milli)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn delete_group_ratio(&self, group_name: &str) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM group_ratios WHERE group_name = $1")
            .bind(group_name)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn list_model_aliases(&self) -> Result<Vec<ModelAlias>, StoreError> {
        let rows = sqlx::query("SELECT alias, target FROM model_aliases ORDER BY alias ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(ModelAlias {
                    alias: r.try_get("alias")?,
                    target: r.try_get("target")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn find_model_alias(&self, alias: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT target FROM model_aliases WHERE alias = $1")
            .bind(alias)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(
                r.try_get("target")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn upsert_model_alias(&self, alias: &ModelAlias) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO model_aliases (alias, target) VALUES ($1, $2) \
             ON CONFLICT (alias) DO UPDATE SET target = EXCLUDED.target",
        )
        .bind(&alias.alias)
        .bind(&alias.target)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn delete_model_alias(&self, alias: &str) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM model_aliases WHERE alias = $1")
            .bind(alias)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn usage_by_owner_since(&self, since: i64) -> Result<Vec<OwnerUsage>, StoreError> {
        let rows = sqlx::query(
            "SELECT k.owner_sub AS owner_sub, \
                    COUNT(*) AS requests, \
                    CAST(COALESCE(SUM(r.prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(r.completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    CAST(COALESCE(SUM(r.cost_micro), 0) AS BIGINT) AS cost_micro \
             FROM request_log r JOIN api_keys k ON r.api_key_id = k.id \
             WHERE r.created_at >= $1 \
             GROUP BY k.owner_sub ORDER BY cost_micro DESC, owner_sub",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(OwnerUsage {
                    owner_sub: r.try_get("owner_sub")?,
                    requests: r.try_get("requests")?,
                    prompt_tokens: r.try_get("prompt_tokens")?,
                    completion_tokens: r.try_get("completion_tokens")?,
                    cost_micro: r.try_get("cost_micro")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn query_logs(&self, filter: &LogFilter) -> Result<Vec<LogEntry>, StoreError> {
        // One parameterized query with a JOIN for owner + name. Filters are optional (a blank term
        // / model / status disables that predicate via an `OR $n = ''` guard), and the keyset cursor
        // returns rows strictly older than (cursor_created_at, cursor_id) for newest-first paging.
        // `%term%` LIKE patterns are parameterized (no injection); wildcard chars in an admin term
        // simply widen the match.
        let like_term = format!("%{}%", filter.term);
        let like_model = format!("%{}%", filter.model);
        let sql = "SELECT r.id, r.api_key_id, k.owner_sub AS owner_sub, k.name AS key_name, \
                    r.model, r.prompt_tokens, r.completion_tokens, r.cost_micro, r.latency_ms, \
                    r.status, r.cached, r.created_at \
             FROM request_log r JOIN api_keys k ON r.api_key_id = k.id \
             WHERE ($1 = '' OR r.created_at >= $2) \
               AND ($3 = '' OR r.status = $3) \
               AND ($4 = '' OR r.model LIKE $5) \
               AND ($6 = '' OR (k.owner_sub LIKE $7 OR r.api_key_id LIKE $7 OR k.name LIKE $7)) \
               AND ($8 = 0 OR r.created_at < $8 OR (r.created_at = $8 AND r.id < $9)) \
             ORDER BY r.created_at DESC, r.id DESC LIMIT $10";
        let since_guard = if filter.since > 0 { "1" } else { "" };
        let rows = sqlx::query(sql)
            .bind(since_guard)
            .bind(filter.since)
            .bind(&filter.status)
            .bind(&filter.model)
            .bind(&like_model)
            .bind(&filter.term)
            .bind(&like_term)
            .bind(filter.cursor_created_at)
            .bind(&filter.cursor_id)
            .bind(filter.limit.max(0))
            .fetch_all(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(LogEntry {
                    id: r.try_get("id")?,
                    api_key_id: r.try_get("api_key_id")?,
                    owner_sub: r.try_get("owner_sub")?,
                    key_name: r.try_get("key_name")?,
                    model: r.try_get("model")?,
                    prompt_tokens: r.try_get("prompt_tokens")?,
                    completion_tokens: r.try_get("completion_tokens")?,
                    cost_micro: r.try_get("cost_micro")?,
                    latency_ms: r.try_get("latency_ms")?,
                    status: r.try_get("status")?,
                    cached: r.try_get("cached")?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn get_cache(&self, prompt_hash: &str) -> Result<Option<CacheEntry>, StoreError> {
        let row = sqlx::query(
            "SELECT prompt_hash, model, response_body, created_at FROM cache WHERE prompt_hash = $1",
        )
        .bind(prompt_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(CacheEntry {
                prompt_hash: r
                    .try_get("prompt_hash")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
                model: r
                    .try_get("model")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
                response_body: r
                    .try_get("response_body")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
                created_at: r
                    .try_get("created_at")
                    .map_err(|e| StoreError::Backend(e.to_string()))?,
            })),
            None => Ok(None),
        }
    }

    async fn put_cache(&self, entry: &CacheEntry) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO cache (prompt_hash, model, response_body, created_at) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (prompt_hash) DO NOTHING",
        )
        .bind(&entry.prompt_hash)
        .bind(&entry.model)
        .bind(&entry.response_body)
        .bind(entry.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn delete_cache(&self, prompt_hash: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM cache WHERE prompt_hash = $1")
            .bind(prompt_hash)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn cache_size(&self) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM cache")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        row.try_get("n")
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn clear_cache_all(&self) -> Result<u64, StoreError> {
        let result = sqlx::query("DELETE FROM cache")
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected())
    }

    async fn clear_cache_by_owner(&self, owner_sub: &str) -> Result<u64, StoreError> {
        // A cache row's prompt_hash appears in the owner's request log (key -> owner join).
        let result = sqlx::query(
            "DELETE FROM cache WHERE prompt_hash IN (\
                 SELECT r.prompt_hash FROM request_log r \
                 JOIN api_keys k ON r.api_key_id = k.id \
                 WHERE k.owner_sub = $1)",
        )
        .bind(owner_sub)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected())
    }

    async fn list_channels(&self) -> Result<Vec<Channel>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, base_url, api_key, models, model_mapping, weight, priority, \
                    enabled, auto_ban, consecutive_failures, last_error, last_test_ms, \
                    last_test_at, cooldown_until, format, group_name, created_at \
             FROM channels ORDER BY priority DESC, created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(Self::channel_from_row)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn find_channel(&self, id: &str) -> Result<Option<Channel>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, base_url, api_key, models, model_mapping, weight, priority, \
                    enabled, auto_ban, consecutive_failures, last_error, last_test_ms, \
                    last_test_at, cooldown_until, format, group_name, created_at \
             FROM channels WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => Ok(Some(
                Self::channel_from_row(&r).map_err(|e| StoreError::Backend(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    async fn create_channel(&self, channel: &Channel) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO channels \
                 (id, name, base_url, api_key, models, model_mapping, weight, priority, \
                  enabled, auto_ban, consecutive_failures, last_error, last_test_ms, \
                  last_test_at, cooldown_until, format, group_name, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
        )
        .bind(&channel.id)
        .bind(&channel.name)
        .bind(&channel.base_url)
        .bind(&channel.api_key)
        .bind(&channel.models)
        .bind(&channel.model_mapping)
        .bind(channel.weight)
        .bind(channel.priority)
        .bind(channel.enabled)
        .bind(channel.auto_ban)
        .bind(channel.consecutive_failures)
        .bind(&channel.last_error)
        .bind(channel.last_test_ms)
        .bind(channel.last_test_at)
        .bind(channel.cooldown_until)
        .bind(&channel.format)
        .bind(&channel.group)
        .bind(channel.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn update_channel(&self, channel: &Channel) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE channels SET name = $1, base_url = $2, api_key = $3, models = $4, \
                 model_mapping = $5, weight = $6, priority = $7, enabled = $8, auto_ban = $9, \
                 format = $10, group_name = $11, last_test_ms = $12, last_error = $13, \
                 last_test_at = $14 \
             WHERE id = $15",
        )
        .bind(&channel.name)
        .bind(&channel.base_url)
        .bind(&channel.api_key)
        .bind(&channel.models)
        .bind(&channel.model_mapping)
        .bind(channel.weight)
        .bind(channel.priority)
        .bind(channel.enabled)
        .bind(channel.auto_ban)
        .bind(&channel.format)
        .bind(&channel.group)
        .bind(channel.last_test_ms)
        .bind(&channel.last_error)
        .bind(channel.last_test_at)
        .bind(&channel.id)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn delete_channel(&self, id: &str) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM channels WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_channel_enabled(&self, id: &str, enabled: bool) -> Result<bool, StoreError> {
        // Enabling resets the failure counter (a fresh start); disabling preserves it so the
        // admin panel can distinguish an auto-ban from a manual pause.
        let result = sqlx::query(
            "UPDATE channels SET enabled = $1, \
                 consecutive_failures = CASE WHEN $1 THEN 0 ELSE consecutive_failures END \
             WHERE id = $2",
        )
        .bind(enabled)
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }

    async fn record_channel_success(&self, id: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE channels SET consecutive_failures = 0, last_error = '' WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn record_channel_failure(&self, id: &str, error: &str) -> Result<i64, StoreError> {
        let row = sqlx::query(
            "UPDATE channels SET consecutive_failures = consecutive_failures + 1, last_error = $1 \
             WHERE id = $2 RETURNING consecutive_failures",
        )
        .bind(error)
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        match row {
            Some(r) => r
                .try_get("consecutive_failures")
                .map_err(|e| StoreError::Backend(e.to_string())),
            None => Ok(0),
        }
    }

    async fn set_channel_cooldown(&self, id: &str, until: i64) -> Result<(), StoreError> {
        sqlx::query("UPDATE channels SET cooldown_until = $1 WHERE id = $2")
            .bind(until)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn record_channel_test(&self, id: &str, ms: i64, error: &str) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE channels SET last_test_ms = $1, last_error = $2, last_test_at = $3 WHERE id = $4",
        )
        .bind(ms)
        .bind(error)
        .bind(crate::now_secs())
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn set_api_key_group(
        &self,
        id: &str,
        owner_sub: &str,
        group: &str,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE api_keys SET group_name = $1 WHERE id = $2 AND owner_sub = $3 AND revoked_at = 0",
        )
        .bind(group)
        .bind(id)
        .bind(owner_sub)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(result.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: &str, owner: &str, hash: &str) -> ApiKey {
        ApiKey {
            id: id.to_string(),
            name: "k".to_string(),
            key_hash: hash.to_string(),
            owner_sub: owner.to_string(),
            created_at: 1,
            revoked_at: 0,
            budget_tokens: 0,
            budget_usd: 0.0,
            group: String::new(),
            token_quota: -1,
            expires_at: 0,
        }
    }

    #[tokio::test]
    async fn api_key_create_find_revoke() {
        let store = InMemoryStore::new();
        store
            .create_api_key(&key("ak_1", "alice", "h1"))
            .await
            .unwrap();
        let found = store.find_api_key_by_hash("h1").await.unwrap().unwrap();
        assert_eq!(found.id, "ak_1");
        assert!(found.is_active());
        assert!(store.revoke_api_key("ak_1", "alice", 99).await.unwrap());
        // A second revoke is a no-op (already revoked).
        assert!(!store.revoke_api_key("ak_1", "alice", 100).await.unwrap());
        let after = store.find_api_key_by_hash("h1").await.unwrap().unwrap();
        assert_eq!(after.revoked_at, 99);
        assert!(!after.is_active());
        // Wrong owner cannot revoke.
        store
            .create_api_key(&key("ak_2", "bob", "h2"))
            .await
            .unwrap();
        assert!(!store.revoke_api_key("ak_2", "alice", 1).await.unwrap());
    }

    #[tokio::test]
    async fn request_log_scoped_to_owner_and_stats() {
        let store = InMemoryStore::new();
        store
            .create_api_key(&key("ak_1", "alice", "h1"))
            .await
            .unwrap();
        store
            .create_api_key(&key("ak_2", "bob", "h2"))
            .await
            .unwrap();
        for (i, (kid, cached)) in [("ak_1", false), ("ak_1", true), ("ak_2", true)]
            .into_iter()
            .enumerate()
        {
            store
                .insert_request_log(&RequestLog {
                    id: format!("rq_{i}"),
                    api_key_id: kid.to_string(),
                    model: "m".to_string(),
                    prompt_hash: "p".to_string(),
                    prompt_tokens: 1,
                    completion_tokens: 1,
                    cost_usd: 0.5,
                    cost_micro: 500_000,
                    cached,
                    status: "ok".to_string(),
                    latency_ms: 0,
                    created_at: i as i64,
                })
                .await
                .unwrap();
        }
        let rows = store.list_request_log("alice").await.unwrap();
        assert_eq!(rows.len(), 2);
        let stats = store.request_stats("alice").await.unwrap();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.cached, 1);
        assert_eq!(stats.hit_rate_pct(), 50);
        // Additive sums: alice has two requests (1+1 prompt, 1+1 completion, 0.5+0.5 cost).
        assert_eq!(stats.prompt_tokens, 2);
        assert_eq!(stats.completion_tokens, 2);
        assert!((stats.cost_usd - 1.0).abs() < 1e-9);

        // Per-key rollup: only alice's key ak_1 (bob's ak_2 is out of scope).
        let usage = store.usage_by_key("alice").await.unwrap();
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].api_key_id, "ak_1");
        assert_eq!(usage[0].requests, 2);
        assert_eq!(usage[0].prompt_tokens, 2);
        assert!((usage[0].cost_usd - 1.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn budget_set_scoped_and_usage_since_windowed() {
        let store = InMemoryStore::new();
        store
            .create_api_key(&key("ak_1", "alice", "h1"))
            .await
            .unwrap();
        // Owner-scoped: bob cannot set alice's budget; alice can.
        assert!(!store
            .set_api_key_budget("ak_1", "bob", 100, 1.0)
            .await
            .unwrap());
        assert!(store
            .set_api_key_budget("ak_1", "alice", 100, 1.0)
            .await
            .unwrap());
        let k = store.find_api_key_by_hash("h1").await.unwrap().unwrap();
        assert_eq!(k.budget_tokens, 100);
        assert!((k.budget_usd - 1.0).abs() < 1e-9);
        assert!(k.has_budget());

        // usage_since sums tokens+cost for ONE key at/after the cutoff only.
        for (i, (kid, ts)) in [("ak_1", 5), ("ak_1", 10), ("ak_1", 20)]
            .into_iter()
            .enumerate()
        {
            store
                .insert_request_log(&RequestLog {
                    id: format!("rq_{i}"),
                    api_key_id: kid.to_string(),
                    model: "m".to_string(),
                    prompt_hash: "p".to_string(),
                    prompt_tokens: 3,
                    completion_tokens: 2,
                    cost_usd: 0.5,
                    cost_micro: 500_000,
                    cached: false,
                    status: "ok".to_string(),
                    latency_ms: 0,
                    created_at: ts,
                })
                .await
                .unwrap();
        }
        // since=10 => rows at 10 and 20 count: tokens = (3+2)*2 = 10, cost = 1.0.
        let u = store.usage_since("ak_1", 10).await.unwrap();
        assert_eq!(u.tokens, 10);
        assert!((u.cost_usd - 1.0).abs() < 1e-9);
        // A different key sees none of ak_1's usage.
        assert_eq!(store.usage_since("ak_2", 0).await.unwrap().tokens, 0);
    }

    #[tokio::test]
    async fn delete_cache_evicts_row() {
        let store = InMemoryStore::new();
        let a = CacheEntry {
            prompt_hash: "ph".to_string(),
            model: "m".to_string(),
            response_body: "A".to_string(),
            created_at: 1,
        };
        store.put_cache(&a).await.unwrap();
        assert!(store.get_cache("ph").await.unwrap().is_some());
        store.delete_cache("ph").await.unwrap();
        assert!(store.get_cache("ph").await.unwrap().is_none());
        // Deleting a missing row is a no-op.
        store.delete_cache("ph").await.unwrap();
    }

    #[tokio::test]
    async fn admin_all_keys_usage_stats_and_cache_purge() {
        let store = InMemoryStore::new();
        store
            .create_api_key(&key("ak_1", "alice", "h1"))
            .await
            .unwrap();
        store
            .create_api_key(&key("ak_2", "bob", "h2"))
            .await
            .unwrap();
        // Two prompt hashes: pa produced by alice's key, pb by bob's.
        for (i, (kid, ph, cached)) in [("ak_1", "pa", false), ("ak_2", "pb", true)]
            .into_iter()
            .enumerate()
        {
            store
                .insert_request_log(&RequestLog {
                    id: format!("rq_{i}"),
                    api_key_id: kid.to_string(),
                    model: "m".to_string(),
                    prompt_hash: ph.to_string(),
                    prompt_tokens: 2,
                    completion_tokens: 3,
                    cost_usd: 0.25,
                    cost_micro: 250_000,
                    cached,
                    status: "ok".to_string(),
                    latency_ms: 0,
                    created_at: i as i64,
                })
                .await
                .unwrap();
        }
        store
            .put_cache(&CacheEntry {
                prompt_hash: "pa".to_string(),
                model: "m".to_string(),
                response_body: "A".to_string(),
                created_at: 1,
            })
            .await
            .unwrap();
        store
            .put_cache(&CacheEntry {
                prompt_hash: "pb".to_string(),
                model: "m".to_string(),
                response_body: "B".to_string(),
                created_at: 1,
            })
            .await
            .unwrap();

        // All-keys view spans both owners; find-by-id resolves a key's owner.
        assert_eq!(store.list_all_api_keys().await.unwrap().len(), 2);
        assert_eq!(
            store
                .find_api_key_by_id("ak_2")
                .await
                .unwrap()
                .unwrap()
                .owner_sub,
            "bob"
        );
        // Cross-owner usage + global stats.
        assert_eq!(store.usage_all_keys().await.unwrap().len(), 2);
        let stats = store.request_stats_all().await.unwrap();
        assert_eq!(stats.total, 2);
        assert_eq!(stats.cached, 1);
        assert_eq!(store.cache_size().await.unwrap(), 2);

        // Purge by owner removes only alice's cache row (pa); pb (bob) survives.
        assert_eq!(store.clear_cache_by_owner("alice").await.unwrap(), 1);
        assert!(store.get_cache("pa").await.unwrap().is_none());
        assert!(store.get_cache("pb").await.unwrap().is_some());
        assert_eq!(store.cache_size().await.unwrap(), 1);
        // Purge-all removes the remainder and reports the count.
        assert_eq!(store.clear_cache_all().await.unwrap(), 1);
        assert_eq!(store.cache_size().await.unwrap(), 0);
    }

    fn channel(id: &str, priority: i64) -> Channel {
        Channel {
            id: id.to_string(),
            name: format!("name-{id}"),
            base_url: "http://upstream".to_string(),
            api_key: "sk-secret".to_string(),
            models: "m1,m2".to_string(),
            model_mapping: String::new(),
            weight: 5,
            priority,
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

    #[tokio::test]
    async fn channel_crud_roundtrip() {
        let store = InMemoryStore::new();
        assert!(store.list_channels().await.unwrap().is_empty());
        store.create_channel(&channel("ch_a", 0)).await.unwrap();
        store.create_channel(&channel("ch_b", 10)).await.unwrap();

        // Listed highest priority first.
        let listed = store.list_channels().await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, "ch_b");
        assert_eq!(listed[1].id, "ch_a");

        // Find + update the operator fields (health counters untouched).
        let mut edited = store.find_channel("ch_a").await.unwrap().unwrap();
        edited.name = "renamed".to_string();
        edited.models = "m9".to_string();
        edited.priority = 99;
        edited.format = "claude".to_string();
        edited.group = "team-a".to_string();
        edited.consecutive_failures = 42; // must NOT land — runtime-owned
        assert!(store.update_channel(&edited).await.unwrap());
        let after = store.find_channel("ch_a").await.unwrap().unwrap();
        assert_eq!(after.name, "renamed");
        assert_eq!(after.models, "m9");
        assert_eq!(after.priority, 99);
        assert_eq!(after.format, "claude", "the outbound format persists");
        assert_eq!(after.group, "team-a", "the token group persists");
        assert_eq!(
            after.consecutive_failures, 0,
            "update must not touch the failure counter"
        );

        // Updating / deleting a missing id reports no change.
        assert!(!store
            .update_channel(&channel("ch_missing", 0))
            .await
            .unwrap());
        assert!(!store.delete_channel("ch_missing").await.unwrap());
        assert!(store.delete_channel("ch_b").await.unwrap());
        assert_eq!(store.list_channels().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn channel_failure_success_and_toggle_counters() {
        let store = InMemoryStore::new();
        store.create_channel(&channel("ch_a", 0)).await.unwrap();

        // Failures increment and stamp last_error; the new count is returned.
        assert_eq!(
            store
                .record_channel_failure("ch_a", "boom 1")
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .record_channel_failure("ch_a", "boom 2")
                .await
                .unwrap(),
            2
        );
        let c = store.find_channel("ch_a").await.unwrap().unwrap();
        assert_eq!(c.consecutive_failures, 2);
        assert_eq!(c.last_error, "boom 2");
        store.set_channel_cooldown("ch_a", 123).await.unwrap();
        let c = store.find_channel("ch_a").await.unwrap().unwrap();
        assert_eq!(c.cooldown_until, 123);
        assert_eq!(c.consecutive_failures, 2, "cooldown must not count as a failure");
        // A missing channel reports 0 (never trips a ban).
        assert_eq!(
            store.record_channel_failure("ch_nope", "x").await.unwrap(),
            0
        );

        // Success resets the counter and clears the error.
        store.record_channel_success("ch_a").await.unwrap();
        let c = store.find_channel("ch_a").await.unwrap().unwrap();
        assert_eq!(c.consecutive_failures, 0);
        assert!(c.last_error.is_empty());

        // Disable preserves the counter; re-enable resets it.
        store.record_channel_failure("ch_a", "boom").await.unwrap();
        assert!(store.set_channel_enabled("ch_a", false).await.unwrap());
        let c = store.find_channel("ch_a").await.unwrap().unwrap();
        assert!(!c.enabled);
        assert_eq!(c.consecutive_failures, 1);
        assert!(store.set_channel_enabled("ch_a", true).await.unwrap());
        let c = store.find_channel("ch_a").await.unwrap().unwrap();
        assert!(c.enabled);
        assert_eq!(c.consecutive_failures, 0, "re-enabling is a fresh start");
        assert!(!store.set_channel_enabled("ch_nope", true).await.unwrap());
    }

    #[tokio::test]
    async fn channel_test_result_recorded() {
        let store = InMemoryStore::new();
        store.create_channel(&channel("ch_a", 0)).await.unwrap();
        store.record_channel_test("ch_a", 123, "").await.unwrap();
        let c = store.find_channel("ch_a").await.unwrap().unwrap();
        assert_eq!(c.last_test_ms, 123);
        assert!(c.last_error.is_empty());
        store
            .record_channel_test("ch_a", 45, "connect refused")
            .await
            .unwrap();
        let c = store.find_channel("ch_a").await.unwrap().unwrap();
        assert_eq!(c.last_test_ms, 45);
        assert_eq!(c.last_error, "connect refused");
    }

    #[tokio::test]
    async fn cache_first_writer_wins() {
        let store = InMemoryStore::new();
        let a = CacheEntry {
            prompt_hash: "ph".to_string(),
            model: "m".to_string(),
            response_body: "A".to_string(),
            created_at: 1,
        };
        let b = CacheEntry {
            response_body: "B".to_string(),
            ..a.clone()
        };
        store.put_cache(&a).await.unwrap();
        store.put_cache(&b).await.unwrap();
        let got = store.get_cache("ph").await.unwrap().unwrap();
        assert_eq!(got.response_body, "A");
    }

    fn price(model: &str, p: i64, c: i64) -> ModelPrice {
        ModelPrice {
            model: model.to_string(),
            prompt_per_1k: p,
            completion_per_1k: c,
            enabled: true,
        }
    }

    #[tokio::test]
    async fn model_price_crud_roundtrip() {
        let store = InMemoryStore::new();
        assert!(store.list_model_prices().await.unwrap().is_empty());
        assert!(store.find_model_price("gpt-4o").await.unwrap().is_none());

        store
            .upsert_model_price(&price("gpt-4o", 2500, 10_000))
            .await
            .unwrap();
        store
            .upsert_model_price(&price("gpt-4o-mini", 150, 600))
            .await
            .unwrap();
        // Upsert on the SAME model key updates in place (no duplicate row).
        store
            .upsert_model_price(&price("gpt-4o", 3000, 12_000))
            .await
            .unwrap();

        let listed = store.list_model_prices().await.unwrap();
        assert_eq!(listed.len(), 2, "upsert must not duplicate a model");
        // Sorted model-ascending.
        assert_eq!(listed[0].model, "gpt-4o");
        assert_eq!(listed[0].prompt_per_1k, 3000);
        assert_eq!(listed[1].model, "gpt-4o-mini");

        let found = store.find_model_price("gpt-4o").await.unwrap().unwrap();
        assert_eq!(found.completion_per_1k, 12_000);

        assert!(store.delete_model_price("gpt-4o").await.unwrap());
        assert!(
            !store.delete_model_price("gpt-4o").await.unwrap(),
            "second delete is a no-op"
        );
        assert_eq!(store.list_model_prices().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn windowed_rollups_group_and_bucket() {
        use crate::config::DAY_SECS;
        let store = InMemoryStore::new();
        store
            .create_api_key(&key("ak_1", "alice", "h1"))
            .await
            .unwrap();
        store
            .create_api_key(&key("ak_2", "bob", "h2"))
            .await
            .unwrap();
        // Rows on day 0 and day 2 (created_at bucketed by DAY_SECS), two models, two keys.
        let rows = [
            ("ak_1", "gpt-4o", 10, 20, 300i64, 0i64),        // day 0
            ("ak_1", "gpt-4o", 5, 5, 100, DAY_SECS * 2 + 5), // day 2
            ("ak_2", "mini", 1, 1, 50, DAY_SECS * 2 + 9),    // day 2
        ];
        for (i, (kid, model, pt, ct, micro, ts)) in rows.into_iter().enumerate() {
            store
                .insert_request_log(&RequestLog {
                    id: format!("rq_{i}"),
                    api_key_id: kid.to_string(),
                    model: model.to_string(),
                    prompt_hash: "p".to_string(),
                    prompt_tokens: pt,
                    completion_tokens: ct,
                    cost_usd: micro as f64 / 1_000_000.0,
                    cost_micro: micro,
                    cached: false,
                    status: "ok".to_string(),
                    latency_ms: 0,
                    created_at: ts,
                })
                .await
                .unwrap();
        }

        // Per-key rollup from since=0 spans everything; sorted highest cost first (ak_1 = 400).
        let by_key = store.usage_by_key_since(0).await.unwrap();
        assert_eq!(by_key.len(), 2);
        assert_eq!(by_key[0].api_key_id, "ak_1");
        assert_eq!(by_key[0].requests, 2);
        assert_eq!(by_key[0].prompt_tokens, 15);
        assert_eq!(by_key[0].cost_micro, 400);

        // A window that starts on day 2 drops the day-0 row: ak_1 now only its 100-micro row.
        let recent = store.usage_by_key_since(DAY_SECS * 2).await.unwrap();
        let ak1 = recent.iter().find(|u| u.api_key_id == "ak_1").unwrap();
        assert_eq!(ak1.requests, 1);
        assert_eq!(ak1.cost_micro, 100);

        // Per-model rollup: gpt-4o (400) then mini (50).
        let by_model = store.usage_by_model_since(0).await.unwrap();
        assert_eq!(by_model[0].model, "gpt-4o");
        assert_eq!(by_model[0].cost_micro, 400);
        assert_eq!(by_model[1].model, "mini");
        assert_eq!(by_model[1].cost_micro, 50);

        // Daily buckets: day 0 = 300, day 2 = 150 (100 + 50).
        let daily = store.daily_cost_since(0).await.unwrap();
        assert_eq!(daily.len(), 2);
        assert_eq!(daily[0].day_index, 0);
        assert_eq!(daily[0].cost_micro, 300);
        assert_eq!(daily[1].day_index, 2);
        assert_eq!(daily[1].cost_micro, 150);

        // Single-key windowed rollup (the /v1/usage totals).
        let one = store.usage_for_key_since("ak_1", 0).await.unwrap();
        assert_eq!(one.requests, 2);
        assert_eq!(one.completion_tokens, 25);
        assert_eq!(one.cost_micro, 400);
        // A key with no rows in the window rolls up to zero.
        let none = store
            .usage_for_key_since("ak_2", DAY_SECS * 3)
            .await
            .unwrap();
        assert_eq!(none.requests, 0);
        assert_eq!(none.cost_micro, 0);
    }

    #[tokio::test]
    async fn daily_usage_rollups_scope_by_owner_and_model() {
        use crate::config::DAY_SECS;
        let store = InMemoryStore::new();
        store
            .create_api_key(&key("ak_1", "alice", "h1"))
            .await
            .unwrap();
        store
            .create_api_key(&key("ak_2", "bob", "h2"))
            .await
            .unwrap();
        let rows = [
            (
                "rq_1", "ak_1", "gpt-4o", 10, 20, 300, true, "ok", 11, DAY_SECS,
            ),
            (
                "rq_2",
                "ak_1",
                "mini",
                1,
                2,
                50,
                false,
                "error",
                7,
                DAY_SECS + 9,
            ),
            (
                "rq_3",
                "ak_2",
                "gpt-4o",
                4,
                6,
                200,
                false,
                "ok",
                13,
                DAY_SECS * 2,
            ),
        ];
        for (id, kid, model, pt, ct, micro, cached, status, latency, ts) in rows {
            store
                .insert_request_log(&RequestLog {
                    id: id.to_string(),
                    api_key_id: kid.to_string(),
                    model: model.to_string(),
                    prompt_hash: "p".to_string(),
                    prompt_tokens: pt,
                    completion_tokens: ct,
                    cost_usd: micro as f64 / 1_000_000.0,
                    cost_micro: micro,
                    cached,
                    status: status.to_string(),
                    latency_ms: latency,
                    created_at: ts,
                })
                .await
                .unwrap();
        }

        let global = store.daily_usage_since(DAY_SECS, None).await.unwrap();
        assert_eq!(global.len(), 2);
        assert_eq!(global[0].day_index, 1);
        assert_eq!(global[0].requests, 2);
        assert_eq!(global[0].errors, 1);
        assert_eq!(global[0].cached_hits, 1);
        assert_eq!(global[0].prompt_tokens, 11);
        assert_eq!(global[0].completion_tokens, 22);
        assert_eq!(global[0].cost_micro, 350);
        assert_eq!(global[0].latency_ms_sum, 18);

        let alice = store
            .daily_usage_since(DAY_SECS, Some("alice"))
            .await
            .unwrap();
        assert_eq!(alice.len(), 1);
        assert_eq!(alice[0].requests, 2);
        assert_eq!(alice[0].cost_micro, 350);
        let bob = store
            .daily_usage_since(DAY_SECS, Some("bob"))
            .await
            .unwrap();
        assert_eq!(bob.len(), 1);
        assert_eq!(bob[0].day_index, 2);
        assert_eq!(bob[0].cost_micro, 200);

        let by_model = store
            .daily_model_usage_since(DAY_SECS, Some("alice"))
            .await
            .unwrap();
        assert_eq!(by_model.len(), 2);
        assert_eq!(by_model[0].day_index, 1);
        assert_eq!(by_model[0].model, "gpt-4o");
        assert_eq!(by_model[0].tokens, 30);
        assert_eq!(by_model[0].cost_micro, 300);
        assert_eq!(by_model[1].model, "mini");
        assert_eq!(by_model[1].requests, 1);
        assert_eq!(by_model[1].tokens, 3);
        assert_eq!(by_model[1].cost_micro, 50);
    }

    /// A request-log row with an explicit status/model, for the asset-management tests.
    fn logrow(id: &str, kid: &str, model: &str, micro: i64, status: &str, at: i64) -> RequestLog {
        RequestLog {
            id: id.to_string(),
            api_key_id: kid.to_string(),
            model: model.to_string(),
            prompt_hash: "p".to_string(),
            prompt_tokens: 3,
            completion_tokens: 2,
            cost_usd: micro as f64 / 1_000_000.0,
            cost_micro: micro,
            cached: false,
            status: status.to_string(),
            latency_ms: 7,
            created_at: at,
        }
    }

    #[tokio::test]
    async fn user_credit_adjust_deduct_and_fallback() {
        let store = InMemoryStore::new();
        // No row => None (the caller falls back to per-key budget).
        assert!(store.find_user_credit("alice").await.unwrap().is_none());
        // First adjust CREATES the row; a second ADDS to the stored balance (race-safe).
        assert_eq!(
            store
                .adjust_user_credit("alice", 5_000_000, 10)
                .await
                .unwrap(),
            5_000_000
        );
        assert_eq!(
            store
                .adjust_user_credit("alice", -1_000_000, 20)
                .await
                .unwrap(),
            4_000_000
        );
        let c = store.find_user_credit("alice").await.unwrap().unwrap();
        assert_eq!(c.balance_micro, 4_000_000);
        assert_eq!(c.updated_at, 20);
        // Deduct only touches an EXISTING row.
        store
            .deduct_user_credit("alice", 500_000, 30)
            .await
            .unwrap();
        assert_eq!(
            store
                .find_user_credit("alice")
                .await
                .unwrap()
                .unwrap()
                .balance_micro,
            3_500_000
        );
        // Deducting a non-existent owner is a silent no-op (the fallback contract).
        store.deduct_user_credit("nobody", 999, 40).await.unwrap();
        assert!(store.find_user_credit("nobody").await.unwrap().is_none());
        // list is highest-balance first.
        store.adjust_user_credit("bob", 9_000_000, 5).await.unwrap();
        let list = store.list_user_credits().await.unwrap();
        assert_eq!(list[0].owner_sub, "bob");
        assert_eq!(list[1].owner_sub, "alice");
    }

    #[tokio::test]
    async fn token_quota_decrement_clamps_and_skips_unlimited() {
        let store = InMemoryStore::new();
        // Unlimited (-1) key is NEVER touched by a decrement (the sentinel is preserved).
        let mut unlimited = key("ak_u", "alice", "hu");
        unlimited.token_quota = -1;
        store.create_api_key(&unlimited).await.unwrap();
        store
            .decrement_token_quota("ak_u", 1_000_000)
            .await
            .unwrap();
        assert_eq!(
            store
                .find_api_key_by_id("ak_u")
                .await
                .unwrap()
                .unwrap()
                .token_quota,
            -1
        );
        // A metered key decrements, clamped at 0 (never crosses into the -1 sentinel).
        let mut capped = key("ak_c", "alice", "hc");
        capped.token_quota = 1_500_000;
        store.create_api_key(&capped).await.unwrap();
        store
            .decrement_token_quota("ak_c", 1_000_000)
            .await
            .unwrap();
        assert_eq!(
            store
                .find_api_key_by_id("ak_c")
                .await
                .unwrap()
                .unwrap()
                .token_quota,
            500_000
        );
        store
            .decrement_token_quota("ak_c", 9_000_000)
            .await
            .unwrap();
        assert_eq!(
            store
                .find_api_key_by_id("ak_c")
                .await
                .unwrap()
                .unwrap()
                .token_quota,
            0
        );
    }

    #[tokio::test]
    async fn redemption_single_use_race_safe_and_credits() {
        let store = InMemoryStore::new();
        let code = Redemption {
            code: "GIFT-1".to_string(),
            amount_micro: 2_000_000,
            created_by: "admin".to_string(),
            redeemed_by: String::new(),
            redeemed_at: 0,
            status: Redemption::ACTIVE.to_string(),
            created_at: 1,
        };
        store.create_redemption(&code).await.unwrap();
        // First redeem credits the user and returns the amount.
        assert_eq!(
            store.redeem_code("GIFT-1", "alice", 100).await.unwrap(),
            Some(2_000_000)
        );
        assert_eq!(
            store
                .find_user_credit("alice")
                .await
                .unwrap()
                .unwrap()
                .balance_micro,
            2_000_000
        );
        // Second redeem is refused (single-use) and credits nothing more.
        assert_eq!(store.redeem_code("GIFT-1", "bob", 200).await.unwrap(), None);
        assert!(store.find_user_credit("bob").await.unwrap().is_none());
        // A missing code and a disabled code both return None.
        assert_eq!(store.redeem_code("NOPE", "alice", 1).await.unwrap(), None);
        let code2 = Redemption {
            code: "GIFT-2".to_string(),
            ..code.clone()
        };
        store.create_redemption(&code2).await.unwrap();
        assert!(store.disable_redemption("GIFT-2").await.unwrap());
        assert_eq!(store.redeem_code("GIFT-2", "alice", 1).await.unwrap(), None);
        // A duplicate code cannot be created.
        assert!(store.create_redemption(&code).await.is_err());
    }

    #[tokio::test]
    async fn group_ratio_and_alias_crud() {
        let store = InMemoryStore::new();
        // Ratios: unset => None (=> 1.0x); upsert then update-in-place; delete.
        assert!(store.find_group_ratio("team-a").await.unwrap().is_none());
        store
            .upsert_group_ratio(&GroupRatio {
                group_name: "team-a".to_string(),
                multiplier_milli: 1500,
            })
            .await
            .unwrap();
        store
            .upsert_group_ratio(&GroupRatio {
                group_name: "team-a".to_string(),
                multiplier_milli: 2000,
            })
            .await
            .unwrap();
        assert_eq!(store.find_group_ratio("team-a").await.unwrap(), Some(2000));
        assert_eq!(store.list_group_ratios().await.unwrap().len(), 1);
        assert!(store.delete_group_ratio("team-a").await.unwrap());
        assert!(!store.delete_group_ratio("team-a").await.unwrap());
        // Aliases: unset => None; upsert; resolve; delete.
        assert!(store.find_model_alias("gpt-4").await.unwrap().is_none());
        store
            .upsert_model_alias(&ModelAlias {
                alias: "gpt-4".to_string(),
                target: "gpt-4o".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(
            store.find_model_alias("gpt-4").await.unwrap().as_deref(),
            Some("gpt-4o")
        );
        assert_eq!(store.list_model_aliases().await.unwrap().len(), 1);
        assert!(store.delete_model_alias("gpt-4").await.unwrap());
        assert!(store.find_model_alias("gpt-4").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn owner_rollup_and_log_query_filters_and_keyset() {
        let store = InMemoryStore::new();
        store
            .create_api_key(&key("ak_1", "alice", "h1"))
            .await
            .unwrap();
        store
            .create_api_key(&key("ak_2", "bob", "h2"))
            .await
            .unwrap();
        // alice: two ok rows (gpt-4o), bob: one error row (mini).
        store
            .insert_request_log(&logrow("rq_1", "ak_1", "gpt-4o", 300, "ok", 10))
            .await
            .unwrap();
        store
            .insert_request_log(&logrow("rq_2", "ak_1", "gpt-4o", 100, "ok", 20))
            .await
            .unwrap();
        store
            .insert_request_log(&logrow("rq_3", "ak_2", "mini", 0, "error", 30))
            .await
            .unwrap();

        // Per-owner rollup, highest cost first (alice 400 > bob 0).
        let owners = store.usage_by_owner_since(0).await.unwrap();
        assert_eq!(owners.len(), 2);
        assert_eq!(owners[0].owner_sub, "alice");
        assert_eq!(owners[0].requests, 2);
        assert_eq!(owners[0].cost_micro, 400);

        // Unfiltered newest-first.
        let all = store
            .query_logs(&LogFilter {
                limit: 10,
                ..LogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].id, "rq_3");
        assert_eq!(all[0].owner_sub, "bob");
        assert_eq!(all[0].key_name, "k");

        // Filter by owner term.
        let alice = store
            .query_logs(&LogFilter {
                term: "alice".to_string(),
                limit: 10,
                ..LogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(alice.len(), 2);
        assert!(alice.iter().all(|r| r.owner_sub == "alice"));

        // Filter by status=error.
        let errs = store
            .query_logs(&LogFilter {
                status: "error".to_string(),
                limit: 10,
                ..LogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].id, "rq_3");

        // Filter by model substring.
        let g4 = store
            .query_logs(&LogFilter {
                model: "gpt".to_string(),
                limit: 10,
                ..LogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(g4.len(), 2);

        // Keyset pagination: page size 2 then the cursor yields the 3rd (oldest) row.
        let page1 = store
            .query_logs(&LogFilter {
                limit: 2,
                ..LogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].id, "rq_3");
        assert_eq!(page1[1].id, "rq_2");
        let last = &page1[1];
        let page2 = store
            .query_logs(&LogFilter {
                limit: 2,
                cursor_created_at: last.created_at,
                cursor_id: last.id.clone(),
                ..LogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].id, "rq_1");

        // A window `since` drops older rows.
        let recent = store
            .query_logs(&LogFilter {
                since: 25,
                limit: 10,
                ..LogFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].id, "rq_3");
    }
}
