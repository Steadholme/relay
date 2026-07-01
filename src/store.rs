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
use crate::model::{ApiKey, CacheEntry, KeyUsage, PeriodUsage, RequestLog, RequestStats};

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
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id)));
        Ok(v)
    }

    async fn list_all_api_keys(&self) -> Result<Vec<ApiKey>, StoreError> {
        let mut v: Vec<ApiKey> = self
            .api_keys
            .lock()
            .expect("api_keys lock poisoned")
            .clone();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id)));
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
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.id.cmp(&a.id)));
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
        let mut by_key: std::collections::HashMap<String, KeyUsage> = std::collections::HashMap::new();
        for r in log.iter() {
            if !owned.iter().any(|id| id == &r.api_key_id) {
                continue;
            }
            let u = by_key.entry(r.api_key_id.clone()).or_insert_with(|| KeyUsage {
                api_key_id: r.api_key_id.clone(),
                ..KeyUsage::default()
            });
            u.requests += 1;
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_usd += r.cost_usd;
        }
        let mut v: Vec<KeyUsage> = by_key.into_values().collect();
        v.sort_by(|a, b| a.api_key_id.cmp(&b.api_key_id));
        Ok(v)
    }

    async fn usage_all_keys(&self) -> Result<Vec<KeyUsage>, StoreError> {
        let log = self.request_log.lock().expect("request_log lock poisoned");
        let mut by_key: std::collections::HashMap<String, KeyUsage> = std::collections::HashMap::new();
        for r in log.iter() {
            let u = by_key.entry(r.api_key_id.clone()).or_insert_with(|| KeyUsage {
                api_key_id: r.api_key_id.clone(),
                ..KeyUsage::default()
            });
            u.requests += 1;
            u.prompt_tokens += r.prompt_tokens;
            u.completion_tokens += r.completion_tokens;
            u.cost_usd += r.cost_usd;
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
        // Additive: the cost estimate column for existing deployments (idempotent; standard SQL).
        sqlx::query(
            "ALTER TABLE request_log ADD COLUMN IF NOT EXISTS cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0",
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
            cached: row.try_get("cached")?,
            created_at: row.try_get("created_at")?,
        })
    }
}

#[async_trait]
impl Store for PgStore {
    async fn create_api_key(&self, key: &ApiKey) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO api_keys \
                 (id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&key.id)
        .bind(&key.name)
        .bind(&key.key_hash)
        .bind(&key.owner_sub)
        .bind(key.created_at)
        .bind(key.revoked_at)
        .bind(key.budget_tokens)
        .bind(key.budget_usd)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn upsert_api_key(&self, key: &ApiKey) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO api_keys \
                 (id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, key_hash = EXCLUDED.key_hash, \
             owner_sub = EXCLUDED.owner_sub, revoked_at = EXCLUDED.revoked_at, \
             budget_tokens = EXCLUDED.budget_tokens, budget_usd = EXCLUDED.budget_usd",
        )
        .bind(&key.id)
        .bind(&key.name)
        .bind(&key.key_hash)
        .bind(&key.owner_sub)
        .bind(key.created_at)
        .bind(key.revoked_at)
        .bind(key.budget_tokens)
        .bind(key.budget_usd)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn list_api_keys(&self, owner_sub: &str) -> Result<Vec<ApiKey>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd \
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
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd \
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
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd \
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
            "SELECT id, name, key_hash, owner_sub, created_at, revoked_at, budget_tokens, budget_usd \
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
                  cached, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (id) DO NOTHING",
        )
        .bind(&entry.id)
        .bind(&entry.api_key_id)
        .bind(&entry.model)
        .bind(&entry.prompt_hash)
        .bind(entry.prompt_tokens)
        .bind(entry.completion_tokens)
        .bind(entry.cost_usd)
        .bind(entry.cached)
        .bind(entry.created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    async fn list_request_log(&self, owner_sub: &str) -> Result<Vec<RequestLog>, StoreError> {
        let rows = sqlx::query(
            "SELECT r.id, r.api_key_id, r.model, r.prompt_hash, r.prompt_tokens, \
                    r.completion_tokens, r.cost_usd, r.cached, r.created_at \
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
        let total: i64 = row.try_get("total").map_err(|e| StoreError::Backend(e.to_string()))?;
        let cached: i64 = row.try_get("cached").map_err(|e| StoreError::Backend(e.to_string()))?;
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
                    COALESCE(SUM(r.cost_usd), 0) AS cost_usd \
             FROM request_log r JOIN api_keys k ON r.api_key_id = k.id \
             WHERE k.owner_sub = $1 \
             GROUP BY r.api_key_id ORDER BY r.api_key_id",
        )
        .bind(owner_sub)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(KeyUsage {
                    api_key_id: r.try_get("api_key_id")?,
                    requests: r.try_get("requests")?,
                    prompt_tokens: r.try_get("prompt_tokens")?,
                    completion_tokens: r.try_get("completion_tokens")?,
                    cost_usd: r.try_get("cost_usd")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    async fn usage_all_keys(&self) -> Result<Vec<KeyUsage>, StoreError> {
        let rows = sqlx::query(
            "SELECT api_key_id AS api_key_id, \
                    COUNT(*) AS requests, \
                    CAST(COALESCE(SUM(prompt_tokens), 0) AS BIGINT) AS prompt_tokens, \
                    CAST(COALESCE(SUM(completion_tokens), 0) AS BIGINT) AS completion_tokens, \
                    COALESCE(SUM(cost_usd), 0) AS cost_usd \
             FROM request_log \
             GROUP BY api_key_id ORDER BY api_key_id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        rows.iter()
            .map(|r| {
                Ok(KeyUsage {
                    api_key_id: r.try_get("api_key_id")?,
                    requests: r.try_get("requests")?,
                    prompt_tokens: r.try_get("prompt_tokens")?,
                    completion_tokens: r.try_get("completion_tokens")?,
                    cost_usd: r.try_get("cost_usd")?,
                })
            })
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
            total: row.try_get("total").map_err(|e| StoreError::Backend(e.to_string()))?,
            cached: row.try_get("cached").map_err(|e| StoreError::Backend(e.to_string()))?,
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
            tokens: row.try_get("tokens").map_err(|e| StoreError::Backend(e.to_string()))?,
            cost_usd: row
                .try_get("cost_usd")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
        })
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
                model: r.try_get("model").map_err(|e| StoreError::Backend(e.to_string()))?,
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
        row.try_get("n").map_err(|e| StoreError::Backend(e.to_string()))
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
        }
    }

    #[tokio::test]
    async fn api_key_create_find_revoke() {
        let store = InMemoryStore::new();
        store.create_api_key(&key("ak_1", "alice", "h1")).await.unwrap();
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
        store.create_api_key(&key("ak_2", "bob", "h2")).await.unwrap();
        assert!(!store.revoke_api_key("ak_2", "alice", 1).await.unwrap());
    }

    #[tokio::test]
    async fn request_log_scoped_to_owner_and_stats() {
        let store = InMemoryStore::new();
        store.create_api_key(&key("ak_1", "alice", "h1")).await.unwrap();
        store.create_api_key(&key("ak_2", "bob", "h2")).await.unwrap();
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
                    cached,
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
        store.create_api_key(&key("ak_1", "alice", "h1")).await.unwrap();
        // Owner-scoped: bob cannot set alice's budget; alice can.
        assert!(!store.set_api_key_budget("ak_1", "bob", 100, 1.0).await.unwrap());
        assert!(store.set_api_key_budget("ak_1", "alice", 100, 1.0).await.unwrap());
        let k = store.find_api_key_by_hash("h1").await.unwrap().unwrap();
        assert_eq!(k.budget_tokens, 100);
        assert!((k.budget_usd - 1.0).abs() < 1e-9);
        assert!(k.has_budget());

        // usage_since sums tokens+cost for ONE key at/after the cutoff only.
        for (i, (kid, ts)) in [("ak_1", 5), ("ak_1", 10), ("ak_1", 20)].into_iter().enumerate() {
            store
                .insert_request_log(&RequestLog {
                    id: format!("rq_{i}"),
                    api_key_id: kid.to_string(),
                    model: "m".to_string(),
                    prompt_hash: "p".to_string(),
                    prompt_tokens: 3,
                    completion_tokens: 2,
                    cost_usd: 0.5,
                    cached: false,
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
        store.create_api_key(&key("ak_1", "alice", "h1")).await.unwrap();
        store.create_api_key(&key("ak_2", "bob", "h2")).await.unwrap();
        // Two prompt hashes: pa produced by alice's key, pb by bob's.
        for (i, (kid, ph, cached)) in
            [("ak_1", "pa", false), ("ak_2", "pb", true)].into_iter().enumerate()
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
                    cached,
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
            store.find_api_key_by_id("ak_2").await.unwrap().unwrap().owner_sub,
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
}
