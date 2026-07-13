//! The `/admin` panel — an estate-wide operator view, distinct from the per-owner console at `/`.
//!
//! Gated by [`auth::require_admin`]: every route in the `/admin` subtree returns 403 unless the
//! gateway-injected `X-Auth-Groups` places the caller in `admins` or `infra-admins`. Ordinary
//! signed-in users never see it.
//!
//! It surfaces FOUR operator capabilities across ALL owners:
//! - an all-keys view (every owner's keys with per-key usage + estimated cost),
//! - set/clear a monthly budget on ANY key (reuses the owner-scoped
//!   [`Store::set_api_key_budget`](crate::store::Store::set_api_key_budget) after resolving the
//!   key's owner),
//! - a cache admin: purge the whole response cache or just one owner's rows, plus size + hit-rate,
//! - the upstream CHANNELS table (the new-api channel scheme): create/edit/delete, enable/disable,
//!   and a per-channel "Test" that fires a 1-token completion and records the latency.
//!
//! Every state-changing POST is double-submit CSRF protected and emits an [`AuditEvent`] (a
//! `notice` for the destructive purge). All owner-supplied text is HTML-escaped on render.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::audit::AuditEvent;
use crate::auth::{self, Identity};
use crate::config::DAY_SECS;
use crate::error::AppError;
use crate::gateway::{self, ChatMessage, ChatRequest};
use crate::handlers::assets;
use crate::handlers::dashboard::{self, RankRow};
use crate::handlers::v1::window_secs;
use crate::handlers::{
    esc, fmt_ts, html_with_csrf, json_error, json_ok, page, provider_is_verified, redirect, short,
    Section,
};
use crate::model::{ApiKey, Channel, KeyUsage, ModelPrice, ModelUsage, OwnerUsage};
use crate::{now_secs, random_alnum, AppState};

// ===========================================================================
// GET /admin — estate-wide dashboard
// ===========================================================================

pub async fn index(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AdminQuery>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    let who = auth::identity(&headers);
    let theme = odyssey::resolve_theme(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
    );
    let loc = odyssey::resolve_locale(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
        headers
            .get(axum::http::header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let csrf = auth::new_csrf_token();
    Ok(render(&state, &who, theme, loc, &csrf, &q.window, &q.chart).await)
}

/// The `?window=` selector for the Usage panel (`24h` | `7d` | `30d`; default `30d`). Also drives
/// which window tab is marked active.
#[derive(Debug, Deserialize)]
pub struct AdminQuery {
    #[serde(default)]
    pub window: String,
    #[serde(default)]
    pub chart: String,
}

/// `GET /admin/providers` — focused Provider inventory and onboarding surface. All existing
/// channel mutation endpoints remain the no-JavaScript authority.
pub async fn providers(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    let who = auth::identity(&headers);
    let theme = odyssey::resolve_theme(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok()),
    );
    let locale = odyssey::resolve_locale(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok()),
        headers
            .get(axum::http::header::ACCEPT_LANGUAGE)
            .and_then(|value| value.to_str().ok()),
    );
    let csrf = auth::new_csrf_token();
    let channels = state.store.list_channels().await.unwrap_or_default();
    let body = render_providers_workspace(&channels, &csrf);
    Ok(html_with_csrf(
        StatusCode::OK,
        page(
            Section::Providers,
            "Providers",
            Some(&who.email),
            theme,
            locale,
            &body,
        ),
        &csrf,
    ))
}

/// `GET /admin/providers/new` — guided, progressively enhanced Provider onboarding. JavaScript
/// keeps the draft inside the form until Review/Publish; the no-JavaScript path shows every field
/// at once. In both cases the POST authority performs a real preflight before persistence.
pub async fn new_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    let who = auth::identity(&headers);
    let theme = odyssey::resolve_theme(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok()),
    );
    let locale = odyssey::resolve_locale(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok()),
        headers
            .get(axum::http::header::ACCEPT_LANGUAGE)
            .and_then(|value| value.to_str().ok()),
    );
    let csrf = auth::new_csrf_token();
    let first_provider = state.store.list_channels().await?.is_empty();
    let body = render_provider_onboarding(&csrf, first_provider);
    Ok(html_with_csrf(
        StatusCode::OK,
        page(
            Section::Providers,
            "Connect Provider",
            Some(&who.email),
            theme,
            locale,
            &body,
        ),
        &csrf,
    ))
}

/// `GET /admin/routing` — focused model alias, group policy, and price publication surface.
pub async fn routing(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    let who = auth::identity(&headers);
    let theme = odyssey::resolve_theme(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok()),
    );
    let locale = odyssey::resolve_locale(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|value| value.to_str().ok()),
        headers
            .get(axum::http::header::ACCEPT_LANGUAGE)
            .and_then(|value| value.to_str().ok()),
    );
    let csrf = auth::new_csrf_token();
    let channels = state.store.list_channels().await.unwrap_or_default();
    let prices = state.store.list_model_prices().await.unwrap_or_default();
    let ratios = state.store.list_group_ratios().await.unwrap_or_default();
    let aliases = state.store.list_model_aliases().await.unwrap_or_default();
    let enabled_providers = channels.iter().filter(|channel| channel.enabled).count();
    let body = format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Operations</span><h1>Routing policies</h1><p>Control the model names clients see, pricing, access groups, and provider failover.</p></div>
  <div class="rl-pagehead__meta"><span><b>{providers}</b> enabled providers</span><span><b>{aliases_count}</b> aliases</span><span><b>{prices_count}</b> prices</span></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/models">Preview catalog</a><a class="btn btn-primary" href="/admin/providers">Review providers</a></div>
</header>
<section class="rl-route-map" aria-labelledby="policy-flow-title">
  <div class="rl-route-map__head"><div><span class="eyebrow">Policy order</span><h2 id="policy-flow-title">Client model → alias → group → Provider</h2></div></div>
  <div class="rl-route-map__flow">
    <div class="rl-route-map__node"><small>Client contract</small><b>model</b><span>OpenAI-compatible name</span></div><span class="rl-route-map__edge" aria-hidden="true">→</span>
    <div class="rl-route-map__node"><small>Normalization</small><b>{aliases_count}</b><span>model aliases</span></div><span class="rl-route-map__edge" aria-hidden="true">→</span>
    <div class="rl-route-map__node"><small>Access &amp; cost</small><b>{ratios_count}</b><span>group multipliers</span></div><span class="rl-route-map__edge" aria-hidden="true">→</span>
    <div class="rl-route-map__node"><small>Execution</small><b>{providers}</b><span>enabled providers</span></div>
  </div>
</section>
{pricing}{ratios_aliases}"##,
        providers = enabled_providers,
        aliases_count = aliases.len(),
        prices_count = prices.len(),
        ratios_count = ratios.len(),
        pricing = render_pricing(&prices, &csrf),
        ratios_aliases = assets::render_ratios_aliases(&ratios, &aliases, &csrf),
    );
    Ok(html_with_csrf(
        StatusCode::OK,
        page(
            Section::Routing,
            "Routing",
            Some(&who.email),
            theme,
            locale,
            &body,
        ),
        &csrf,
    ))
}

// ===========================================================================
// POST /admin/keys/{id}/budget — set/clear a monthly budget on ANY key
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct BudgetForm {
    #[serde(default)]
    pub csrf_token: String,
    /// Monthly token budget; blank / `0` / unparseable => unlimited.
    #[serde(default)]
    pub budget_tokens: String,
    /// Monthly USD budget; blank / `0` / unparseable => unlimited.
    #[serde(default)]
    pub budget_usd: String,
}

pub async fn set_budget(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<BudgetForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    // Blank / negative / unparseable degrade to `0` = unlimited (a forgiving, boring form).
    let budget_tokens = form.budget_tokens.trim().parse::<i64>().unwrap_or(0).max(0);
    let budget_usd = form
        .budget_usd
        .trim()
        .parse::<f64>()
        .unwrap_or(0.0)
        .max(0.0);
    // Resolve the key's owner, then REUSE the owner-scoped budget setter for ANY owner's key.
    if let Some(key) = state.store.find_api_key_by_id(&id).await? {
        let changed = state
            .store
            .set_api_key_budget(&id, &key.owner_sub, budget_tokens, budget_usd)
            .await?;
        if changed {
            state.audit.emit(AuditEvent::notice(
                "relay.admin_key_budget",
                &who.email,
                &id,
                "admin updated api key budget",
            ));
        }
    }
    Ok(redirect("/admin"))
}

/// The set-group form body (CSRF + the new token group; blank clears it).
#[derive(Debug, Deserialize)]
pub struct GroupForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub group: String,
}

/// `POST /admin/keys/{id}/group` — set/clear the token GROUP on ANY owner's key (empty = any
/// channel). Resolves the key's owner then reuses the owner-scoped setter.
pub async fn set_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<GroupForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let group: String = form.group.trim().chars().take(64).collect();
    if let Some(key) = state.store.find_api_key_by_id(&id).await? {
        let changed = state
            .store
            .set_api_key_group(&id, &key.owner_sub, &group)
            .await?;
        if changed {
            state.audit.emit(AuditEvent::notice(
                "relay.admin_key_group",
                &who.email,
                &id,
                "admin updated api key token group",
            ));
        }
    }
    Ok(redirect("/admin"))
}

// ===========================================================================
// POST /admin/cache/purge — purge the whole cache, or one owner's rows
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct PurgeForm {
    #[serde(default)]
    pub csrf_token: String,
    /// Blank => purge the ENTIRE cache; otherwise purge only this owner's rows.
    #[serde(default)]
    pub owner_sub: String,
}

pub async fn purge_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PurgeForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let owner = form.owner_sub.trim();
    let (removed, target, detail) = if owner.is_empty() {
        (
            state.store.clear_cache_all().await?,
            "*".to_string(),
            "admin purged the entire response cache".to_string(),
        )
    } else {
        (
            state.store.clear_cache_by_owner(owner).await?,
            owner.to_string(),
            "admin purged an owner's response cache".to_string(),
        )
    };
    tracing::info!(
        admin = who.email,
        owner = target,
        removed,
        "admin cache purge"
    );
    // Destructive op => a `notice`-severity audit event.
    state.audit.emit(AuditEvent::notice(
        "relay.admin_cache_purge",
        &who.email,
        &target,
        &detail,
    ));
    Ok(redirect("/admin"))
}

// ===========================================================================
// Pricing: upsert / delete a per-model price (micro-USD per 1k tokens)
// ===========================================================================

/// The create/edit price form body. Rates are micro-USD per 1000 tokens; blank / negative /
/// unparseable degrade to `0` (the forgiving-form convention). `enabled` arrives as `on` when
/// ticked (absent = false).
#[derive(Debug, Deserialize)]
pub struct PriceForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub prompt_per_1k: String,
    #[serde(default)]
    pub completion_per_1k: String,
    #[serde(default)]
    pub enabled: String,
}

/// `POST /admin/prices` — insert-or-update one model's price (idempotent by `model`).
pub async fn upsert_price(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PriceForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let model = form.model.trim();
    if model.is_empty() {
        return Err(AppError::BadRequest(
            "A model name is required.".to_string(),
        ));
    }
    let price = ModelPrice {
        model: model.chars().take(200).collect(),
        prompt_per_1k: form.prompt_per_1k.trim().parse::<i64>().unwrap_or(0).max(0),
        completion_per_1k: form
            .completion_per_1k
            .trim()
            .parse::<i64>()
            .unwrap_or(0)
            .max(0),
        enabled: !form.enabled.is_empty(),
    };
    state.store.upsert_model_price(&price).await?;
    tracing::info!(
        admin = who.email,
        model = price.model,
        "model price upserted"
    );
    state.audit.emit(AuditEvent::notice(
        "relay.price_upsert",
        &who.email,
        &price.model,
        "admin set per-model price",
    ));
    Ok(redirect("/admin/routing"))
}

/// The delete-price form body (model + CSRF; `model` in the body avoids URL-encoding a `/` in a
/// model name).
#[derive(Debug, Deserialize)]
pub struct PriceDeleteForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub model: String,
}

/// `POST /admin/prices/delete` — remove a model's price (it then falls back to the flat/env cost).
pub async fn delete_price(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<PriceDeleteForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let model = form.model.trim();
    let changed = state.store.delete_model_price(model).await?;
    if changed {
        state.audit.emit(AuditEvent::notice(
            "relay.price_delete",
            &who.email,
            model,
            "admin removed per-model price",
        ));
    }
    Ok(redirect("/admin/routing"))
}

// ===========================================================================
// Channels: create / edit / delete / toggle / test (the new-api channel scheme)
// ===========================================================================

const CHANNEL_ID_LEN: usize = 16;
const MAX_PROVIDER_MODELS: usize = 500;
const MAX_PROVIDER_MODEL_ID_BYTES: usize = 200;

fn valid_provider_model_id(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MAX_PROVIDER_MODEL_ID_BYTES
        && !model
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}

/// The shared create/edit form body. Checkboxes arrive as `on` when ticked and are absent when
/// not (standard HTML forms), so presence = true.
#[derive(Debug, Deserialize)]
pub struct ChannelForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub base_url: String,
    /// On EDIT a blank key keeps the stored one (the form never redisplays the secret).
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub models: String,
    #[serde(default)]
    pub model_mapping: String,
    /// Blank defaults to `0`; malformed or out-of-range values are rejected.
    #[serde(default)]
    pub priority: String,
    #[serde(default)]
    pub weight: String,
    #[serde(default)]
    pub enabled: String,
    #[serde(default)]
    pub auto_ban: String,
    /// Outbound wire format (`openai` | `claude` | `gemini`); blank defaults to `openai`.
    #[serde(default)]
    pub format: String,
    /// Optional token group (empty = default pool).
    #[serde(default)]
    pub group: String,
    /// Required only when Publish would create the first formal Channel row and therefore switch
    /// Relay out of environment/stub fallback mode.
    #[serde(default)]
    pub confirm_channel_mode: String,
}

/// Stateless model-catalog discovery fields. Unlike Publish, discovery deliberately permits an
/// empty model allowlist so Step 3 can populate it from the upstream catalog.
#[derive(Debug, Deserialize)]
pub struct ProviderDiscoveryForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub models: String,
    #[serde(default)]
    pub model_mapping: String,
    #[serde(default)]
    pub format: String,
}

/// The validated, normalized operator-edited channel fields (shared by create + update).
struct ChannelEdits {
    name: String,
    base_url: String,
    models: String,
    model_mapping: String,
    priority: i64,
    weight: i64,
    enabled: bool,
    auto_ban: bool,
    format: String,
    group: String,
}

impl ChannelForm {
    /// Validate + normalize the operator-edited fields. Provider URLs stay explicit: Relay
    /// accepts public or internal HTTP(S) endpoints, but never URL-embedded credentials, query
    /// tokens, or fragments.
    fn validated(&self) -> Result<ChannelEdits, AppError> {
        let name = self.name.trim();
        let base_url = self.base_url.trim().trim_end_matches('/');
        if name.is_empty() || base_url.is_empty() {
            return Err(AppError::BadRequest(
                "Provider name and base URL are required.".to_string(),
            ));
        }
        if name.chars().count() > 100 {
            return Err(AppError::BadRequest(
                "Provider name cannot exceed 100 characters.".to_string(),
            ));
        }
        let mut seen_models = HashSet::new();
        let mut model_list = Vec::new();
        for model in self.models.split([',', '\n', '\r']).map(str::trim) {
            if model.is_empty() {
                continue;
            }
            if !valid_provider_model_id(model) {
                return Err(AppError::BadRequest(format!(
                    "Model IDs must be at most {MAX_PROVIDER_MODEL_ID_BYTES} bytes and contain no whitespace or control characters."
                )));
            }
            if seen_models.insert(model.to_string()) {
                model_list.push(model);
                if model_list.len() > MAX_PROVIDER_MODELS {
                    return Err(AppError::BadRequest(format!(
                        "A Provider can allowlist at most {MAX_PROVIDER_MODELS} models."
                    )));
                }
            }
        }
        let models = model_list.join(",");
        if models.is_empty() {
            return Err(AppError::BadRequest(
                "At least one client-facing model is required for preflight.".to_string(),
            ));
        }
        let parsed = reqwest::Url::parse(base_url).map_err(|_| {
            AppError::BadRequest("Provider base URL must be a valid HTTP(S) URL.".to_string())
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(AppError::BadRequest(
                "Provider base URL must use http or https.".to_string(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AppError::BadRequest(
                "Provider credentials belong in the credential field, not the URL.".to_string(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(AppError::BadRequest(
                "Provider base URL cannot contain a query string or fragment.".to_string(),
            ));
        }
        let mapping = self.model_mapping.trim();
        let mut mapping_sources = HashSet::new();
        for pair in mapping.split([',', '\n']).map(str::trim) {
            if pair.is_empty() {
                continue;
            }
            let Some((from, to)) = pair.split_once('=') else {
                return Err(AppError::BadRequest(
                    "Every model mapping must use client-model=provider-model.".to_string(),
                ));
            };
            if from.trim().is_empty() || to.trim().is_empty() {
                return Err(AppError::BadRequest(
                    "Model mapping names cannot be empty.".to_string(),
                ));
            }
            let from = from.trim();
            let to = to.trim();
            if to.contains('=') || !valid_provider_model_id(from) || !valid_provider_model_id(to) {
                return Err(AppError::BadRequest(
                    "Model mappings must contain one valid client-model=provider-model pair."
                        .to_string(),
                ));
            }
            if !mapping_sources.insert(from) {
                return Err(AppError::BadRequest(
                    "Each client model can appear only once in model mapping.".to_string(),
                ));
            }
            if mapping_sources.len() > MAX_PROVIDER_MODELS {
                return Err(AppError::BadRequest(format!(
                    "A Provider can define at most {MAX_PROVIDER_MODELS} model mappings."
                )));
            }
        }
        let priority = if self.priority.trim().is_empty() {
            0
        } else {
            self.priority
                .trim()
                .parse::<i64>()
                .map_err(|_| AppError::BadRequest("Priority must be a whole number.".to_string()))?
        };
        if !(-1000..=1000).contains(&priority) {
            return Err(AppError::BadRequest(
                "Priority must be between -1000 and 1000.".to_string(),
            ));
        }
        let weight = if self.weight.trim().is_empty() {
            0
        } else {
            self.weight
                .trim()
                .parse::<i64>()
                .map_err(|_| AppError::BadRequest("Weight must be a whole number.".to_string()))?
        };
        if !(0..=1_000_000).contains(&weight) {
            return Err(AppError::BadRequest(
                "Weight must be between 0 and 1000000.".to_string(),
            ));
        }
        let format = match self.format.trim().to_ascii_lowercase().as_str() {
            "" | "openai" => "openai",
            "claude" => "claude",
            "gemini" => "gemini",
            _ => {
                return Err(AppError::BadRequest(
                    "Adapter must be openai, claude, or gemini.".to_string(),
                ))
            }
        };
        if self.group.trim().chars().count() > 64 {
            return Err(AppError::BadRequest(
                "Routing group cannot exceed 64 characters.".to_string(),
            ));
        }
        Ok(ChannelEdits {
            name: name.to_string(),
            base_url: base_url.to_string(),
            models,
            model_mapping: mapping.to_string(),
            priority,
            weight,
            enabled: !self.enabled.is_empty(),
            auto_ban: !self.auto_ban.is_empty(),
            format: format.to_string(),
            group: self.group.trim().to_string(),
        })
    }
}

struct ProbeOutcome {
    model: String,
    endpoint: String,
    ms: i64,
    error: Option<gateway::GatewayError>,
}

impl ProbeOutcome {
    fn passed(&self) -> bool {
        self.error.is_none()
    }

    fn diagnostic(&self) -> (&'static str, String) {
        let Some(error) = &self.error else {
            return (
                "verified",
                format!("Provider answered a minimal request in {} ms.", self.ms),
            );
        };
        error.safe_diagnostic()
    }
}

fn channel_from_form(form: &ChannelForm, edits: ChannelEdits) -> Channel {
    Channel {
        id: format!("ch_{}", random_alnum(CHANNEL_ID_LEN)),
        name: edits.name,
        base_url: edits.base_url,
        api_key: form.api_key.trim().to_string(),
        models: edits.models,
        model_mapping: edits.model_mapping,
        weight: edits.weight,
        priority: edits.priority,
        enabled: edits.enabled,
        auto_ban: edits.auto_ban,
        consecutive_failures: 0,
        last_error: String::new(),
        last_test_ms: 0,
        last_test_at: 0,
        cooldown_until: 0,
        format: edits.format,
        group: edits.group,
        created_at: now_secs(),
    }
}

fn discovery_channel(form: &ProviderDiscoveryForm) -> Result<Channel, AppError> {
    let configured_models = form.models.trim();
    let validation_form = ChannelForm {
        csrf_token: form.csrf_token.clone(),
        name: "model-discovery".to_string(),
        base_url: form.base_url.clone(),
        api_key: form.api_key.clone(),
        models: if configured_models.is_empty() {
            "discovery-placeholder".to_string()
        } else {
            configured_models.to_string()
        },
        model_mapping: form.model_mapping.clone(),
        priority: "0".to_string(),
        weight: "0".to_string(),
        enabled: String::new(),
        auto_ban: String::new(),
        format: form.format.clone(),
        group: String::new(),
        confirm_channel_mode: String::new(),
    };
    let edits = validation_form.validated()?;
    let mut channel = channel_from_form(&validation_form, edits);
    if configured_models.is_empty() {
        channel.models.clear();
    }
    Ok(channel)
}

fn model_discovery_diff(
    channel: &Channel,
    discovered: &[String],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let discovered_set = discovered.iter().cloned().collect::<HashSet<_>>();
    let mapping = channel.mapping();
    let mut configured = Vec::new();
    let mut missing = Vec::new();
    let mut configured_targets = HashSet::new();
    let configured_models = channel.model_list();
    let configured_clients = configured_models.iter().cloned().collect::<HashSet<_>>();
    for model in configured_models {
        let target = mapping.get(&model).cloned().unwrap_or_else(|| model.clone());
        configured_targets.insert(target.clone());
        if discovered_set.contains(&target) {
            configured.push(model);
        } else {
            missing.push(model);
        }
    }
    let available = discovered
        .iter()
        .filter(|model| {
            !configured_targets.contains(*model) && !configured_clients.contains(*model)
        })
        .cloned()
        .collect();
    (available, configured, missing)
}

async fn probe_channel(_state: &AppState, channel: &Channel) -> Result<ProbeOutcome, AppError> {
    let Some(model) = channel.model_list().into_iter().next() else {
        return Err(AppError::BadRequest(
            "This Provider serves no models — add one before preflight.".to_string(),
        ));
    };
    let endpoint = match channel.channel_format() {
        crate::model::ChannelFormat::OpenAI => channel.chat_url(),
        crate::model::ChannelFormat::Claude => channel.claude_url(),
        crate::model::ChannelFormat::Gemini => channel.gemini_url(&model, false),
    };
    let probe = ChatRequest {
        model: model.clone(),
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
    let probe_client = gateway::build_provider_probe_client(&channel.base_url)
        .await
        .map_err(AppError::BadRequest)?;
    let started = std::time::Instant::now();
    let result = gateway::forward_channel_with_client(&probe_client, channel, &probe).await;
    Ok(ProbeOutcome {
        model,
        endpoint,
        ms: (started.elapsed().as_millis() as i64).max(1),
        error: result.err(),
    })
}

/// `POST /admin/channels` — publish a Provider only after a fresh real preflight. This is the
/// authoritative no-JavaScript path too: client-side wizard state can never bypass verification.
pub async fn create_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ChannelForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    if state.store.list_channels().await?.is_empty() && form.confirm_channel_mode.is_empty() {
        return Err(AppError::BadRequest(
            "Publishing the first Provider requires confirmation that channel mode disables environment/stub fallback."
                .to_string(),
        ));
    }
    let edits = form.validated()?;
    let mut channel = channel_from_form(&form, edits);
    // Publish is an authority action, not a checkbox preference: a formal Provider row must be
    // immediately eligible after its passing preflight. This prevents a tampered no-JS form from
    // creating a disabled first row and stranding Relay in an empty channel mode.
    channel.enabled = true;
    let outcome = probe_channel(&state, &channel).await?;
    let (code, detail) = outcome.diagnostic();
    if !outcome.passed() {
        state.audit.emit(AuditEvent::warning(
            "relay.channel_preflight",
            &who.email,
            &channel.id,
            &format!("provider preflight failed code={code}"),
        ));
        return Err(AppError::BadRequest(format!(
            "Provider preflight failed ({code}): {detail} Nothing was published."
        )));
    }
    if state.store.list_channels().await?.is_empty() && form.confirm_channel_mode.is_empty() {
        return Err(AppError::BadRequest(
            "Provider topology changed during preflight. Confirm the first-Provider channel-mode boundary and try again."
                .to_string(),
        ));
    }
    channel.last_test_ms = outcome.ms;
    channel.last_test_at = now_secs();
    state.store.create_channel(&channel).await?;
    tracing::info!(
        admin = who.email,
        channel = channel.id,
        "verified provider published"
    );
    state.audit.emit(AuditEvent::notice(
        "relay.channel_create",
        &who.email,
        &channel.id,
        &format!(
            "admin published verified provider model={} latency_ms={}",
            outcome.model, outcome.ms
        ),
    ));
    Ok(redirect("/admin/providers"))
}

/// `POST /admin/providers/preflight.json` — stateless connection validation for the enhanced
/// wizard. It never writes a Provider or credential; final Publish repeats this probe server-side.
pub async fn preflight_channel_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ChannelForm>,
) -> Response {
    if auth::require_admin(&headers).is_err() {
        return json_error(
            StatusCode::FORBIDDEN,
            "The Provider control plane requires an admin group.",
        );
    }
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let edits = match form.validated() {
        Ok(edits) => edits,
        Err(error) => return json_error(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    let who = auth::identity(&headers);
    let channel = channel_from_form(&form, edits);
    let outcome = match probe_channel(&state, &channel).await {
        Ok(outcome) => outcome,
        Err(error) => return json_error(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    let (code, detail) = outcome.diagnostic();
    let event_detail = if outcome.passed() {
        format!("provider preflight passed latency_ms={}", outcome.ms)
    } else {
        format!("provider preflight failed code={code}")
    };
    state.audit.emit(if outcome.passed() {
        AuditEvent::info(
            "relay.channel_preflight",
            &who.email,
            &channel.id,
            &event_detail,
        )
    } else {
        AuditEvent::warning(
            "relay.channel_preflight",
            &who.email,
            &channel.id,
            &event_detail,
        )
    });
    json_ok(serde_json::json!({
        "ok": true,
        "passed": outcome.passed(),
        "code": code,
        "detail": detail,
        "ms": outcome.ms,
        "model": outcome.model,
        "endpoint": outcome.endpoint,
        "format": channel.channel_format().as_str(),
        "checked_at": fmt_ts(now_secs()),
    }))
}

/// `POST /admin/providers/discover.json` — fetch a bounded Provider model catalog without writing
/// Store state. Operators explicitly apply the preview to the browser draft; Publish still
/// repeats the existing inference probe before persistence.
pub async fn discover_channel_models_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ProviderDiscoveryForm>,
) -> Response {
    if auth::require_admin(&headers).is_err() {
        return json_error(
            StatusCode::FORBIDDEN,
            "The Provider control plane requires an admin group.",
        );
    }
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let channel = match discovery_channel(&form) {
        Ok(channel) => channel,
        Err(error) => return json_error(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    let who = auth::identity(&headers);
    let catalog = match gateway::discover_provider_models(&channel).await {
        Ok(catalog) => catalog,
        Err(error) => {
            let (code, detail) = error.safe_diagnostic();
            state.audit.emit(AuditEvent::warning(
                "relay.channel_model_discovery",
                &who.email,
                "provider-draft",
                &format!("provider model discovery failed code={code}"),
            ));
            return json_error(StatusCode::BAD_REQUEST, &format!("{code}: {detail}"));
        }
    };
    let (available, configured, absent) = model_discovery_diff(&channel, &catalog.models);
    let (missing, unobserved) = if catalog.complete {
        (absent, Vec::new())
    } else {
        (Vec::new(), absent)
    };
    state.audit.emit(AuditEvent::info(
        "relay.channel_model_discovery",
        &who.email,
        "provider-draft",
        &format!(
            "provider model discovery passed adapter={} complete={} discovered={} available={} configured={} missing={} unobserved={}",
            channel.channel_format().as_str(),
            catalog.complete,
            catalog.models.len(),
            available.len(),
            configured.len(),
            missing.len(),
            unobserved.len()
        ),
    ));
    json_ok(serde_json::json!({
        "ok": true,
        "discovered": catalog.models,
        "configured": configured,
        "available": available,
        "missing": missing,
        "unobserved": unobserved,
        "complete": catalog.complete,
        "endpoint": catalog.endpoint,
        "adapter": channel.channel_format().as_str(),
        "checked_at": fmt_ts(now_secs()),
    }))
}

/// `GET /admin/channels/{id}` — the edit form for one channel.
pub async fn edit_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    let who = auth::identity(&headers);
    let theme = odyssey::resolve_theme(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
    );
    let loc = odyssey::resolve_locale(
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|v| v.to_str().ok()),
        headers
            .get(axum::http::header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok()),
    );
    let channel = state
        .store
        .find_channel(&id)
        .await?
        .ok_or_else(|| AppError::NotFound("no such channel".to_string()))?;
    let csrf = auth::new_csrf_token();
    let body = render_channel_edit(&channel, &csrf);
    Ok(html_with_csrf(
        StatusCode::OK,
        page(
            Section::Providers,
            "Edit Provider",
            Some(&who.email),
            theme,
            loc,
            &body,
        ),
        &csrf,
    ))
}

/// `POST /admin/channels/{id}` — update a channel's operator fields. A blank api_key keeps the
/// stored secret; the runtime health counters are never touched by an edit.
pub async fn update_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<ChannelForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let mut channel = state
        .store
        .find_channel(&id)
        .await?
        .ok_or_else(|| AppError::NotFound("no such channel".to_string()))?;
    let previous = channel.clone();
    let edits = form.validated()?;
    channel.name = edits.name;
    channel.base_url = edits.base_url;
    channel.models = edits.models;
    channel.model_mapping = edits.model_mapping;
    channel.priority = edits.priority;
    channel.weight = edits.weight;
    channel.enabled = edits.enabled;
    channel.auto_ban = edits.auto_ban;
    channel.format = edits.format;
    channel.group = edits.group;
    let submitted_key = form.api_key.trim();
    if !submitted_key.is_empty() {
        channel.api_key = submitted_key.to_string();
    }
    let connection_changed = previous.base_url != channel.base_url
        || previous.api_key != channel.api_key
        || previous.models != channel.models
        || previous.model_mapping != channel.model_mapping
        || previous.format != channel.format;
    if channel.enabled && (connection_changed || !previous.enabled) {
        let outcome = probe_channel(&state, &channel).await?;
        let (code, detail) = outcome.diagnostic();
        if !outcome.passed() {
            return Err(AppError::BadRequest(format!(
                "Provider verification failed ({code}): {detail} Nothing was updated."
            )));
        }
        channel.last_test_ms = outcome.ms;
        channel.last_test_at = now_secs();
        channel.last_error.clear();
    } else if connection_changed {
        channel.last_test_ms = 0;
        channel.last_test_at = now_secs();
        channel.last_error = "configuration changed; verification required".to_string();
    }
    let changed = state.store.update_channel(&channel).await?;
    if changed {
        state.audit.emit(AuditEvent::notice(
            "relay.channel_update",
            &who.email,
            &id,
            "admin updated upstream channel",
        ));
    }
    Ok(redirect("/admin/providers"))
}

/// `POST /admin/channels/{id}/delete` — remove a channel.
pub async fn delete_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let changed = state.store.delete_channel(&id).await?;
    if changed {
        state.audit.emit(AuditEvent::notice(
            "relay.channel_delete",
            &who.email,
            &id,
            "admin deleted upstream channel",
        ));
    }
    Ok(redirect("/admin/providers"))
}

/// `POST /admin/channels/{id}/toggle` — flip enabled/disabled. Re-enabling requires a fresh
/// Provider probe, then resets the consecutive-failure counter (clears an auto-ban).
pub async fn toggle_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let channel = state
        .store
        .find_channel(&id)
        .await?
        .ok_or_else(|| AppError::NotFound("no such channel".to_string()))?;
    let enable = !channel.enabled;
    if enable {
        let outcome = probe_channel(&state, &channel).await?;
        let (code, detail) = outcome.diagnostic();
        if !outcome.passed() {
            return Err(AppError::BadRequest(format!(
                "Provider verification failed ({code}): {detail} The Provider remains disabled."
            )));
        }
        state
            .store
            .record_channel_test(&id, outcome.ms, "")
            .await?;
    }
    let changed = state.store.set_channel_enabled(&id, enable).await?;
    if changed {
        let detail = if enable {
            "admin enabled upstream channel"
        } else {
            "admin disabled upstream channel"
        };
        state.audit.emit(AuditEvent::notice(
            "relay.channel_toggle",
            &who.email,
            &id,
            detail,
        ));
    }
    Ok(redirect("/admin/providers"))
}

/// `POST /admin/channels/{id}/test` — fire a 1-token chat completion at the channel's FIRST model
/// (its cheapest probe), record the round-trip latency + result, and return to the dashboard. The
/// probe rides the channel's own model_mapping, exactly like live traffic.
pub async fn test_channel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    let channel = state
        .store
        .find_channel(&id)
        .await?
        .ok_or_else(|| AppError::NotFound("no such channel".to_string()))?;
    let outcome = probe_channel(&state, &channel).await?;
    let safe_error = outcome
        .error
        .as_ref()
        .map(gateway::GatewayError::safe_record)
        .unwrap_or_default();
    let (code, _) = outcome.diagnostic();
    let detail = if outcome.passed() {
        format!("channel test ok in {}ms", outcome.ms)
    } else {
        format!("channel test failed in {}ms code={code}", outcome.ms)
    };
    state
        .store
        .record_channel_test(&id, outcome.ms, &safe_error)
        .await?;
    state.audit.emit(AuditEvent::info(
        "relay.channel_test",
        &who.email,
        &id,
        &detail,
    ));
    Ok(redirect("/admin/providers"))
}

/// A bare CSRF-token form body (delete / toggle / test buttons).
#[derive(Debug, Deserialize)]
pub struct CsrfOnlyForm {
    #[serde(default)]
    pub csrf_token: String,
}

// ===========================================================================
// JSON siblings (progressive enhancement) — same authz + CSRF + audit as the
// form routes above, but return a small JSON envelope so the browser can update
// the channels table in place (optimistic, no full-page reload). The original
// form routes are UNCHANGED, so a no-JS operator still works.
// ===========================================================================

/// `POST /admin/channels/{id}/toggle.json` — JSON sibling of [`toggle_channel`].
pub async fn toggle_channel_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if auth::require_admin(&headers).is_err() {
        return json_error(
            StatusCode::FORBIDDEN,
            "The admin panel requires an admin group.",
        );
    }
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let who = auth::identity(&headers);
    let channel = match state.store.find_channel(&id).await {
        Ok(Some(c)) => c,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "No such channel."),
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let enable = !channel.enabled;
    if enable {
        let outcome = match probe_channel(&state, &channel).await {
            Ok(outcome) => outcome,
            Err(error) => return json_error(StatusCode::BAD_REQUEST, &error.to_string()),
        };
        let (code, detail) = outcome.diagnostic();
        if !outcome.passed() {
            return json_error(
                StatusCode::BAD_REQUEST,
                &format!(
                    "Provider verification failed ({code}): {detail} The Provider remains disabled."
                ),
            );
        }
        if let Err(error) = state
            .store
            .record_channel_test(&id, outcome.ms, "")
            .await
        {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
        }
    }
    match state.store.set_channel_enabled(&id, enable).await {
        Ok(changed) => {
            if changed {
                let detail = if enable {
                    "admin enabled upstream channel"
                } else {
                    "admin disabled upstream channel"
                };
                state.audit.emit(AuditEvent::notice(
                    "relay.channel_toggle",
                    &who.email,
                    &id,
                    detail,
                ));
            }
            // Re-read for the authoritative failure counter (re-enable clears an auto-ban).
            let failures = state
                .store
                .find_channel(&id)
                .await
                .ok()
                .flatten()
                .map(|c| c.consecutive_failures)
                .unwrap_or(0);
            json_ok(serde_json::json!({ "ok": true, "enabled": enable, "failures": failures }))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// `POST /admin/channels/{id}/delete.json` — JSON sibling of [`delete_channel`].
pub async fn delete_channel_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if auth::require_admin(&headers).is_err() {
        return json_error(
            StatusCode::FORBIDDEN,
            "The admin panel requires an admin group.",
        );
    }
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let who = auth::identity(&headers);
    match state.store.delete_channel(&id).await {
        Ok(changed) => {
            if changed {
                state.audit.emit(AuditEvent::notice(
                    "relay.channel_delete",
                    &who.email,
                    &id,
                    "admin deleted upstream channel",
                ));
            }
            json_ok(serde_json::json!({ "ok": true, "deleted": changed }))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// `POST /admin/channels/{id}/test.json` — JSON sibling of [`test_channel`]: fires the same 1-token
/// probe and records latency, but returns the outcome so the button can show a spinner then a
/// pass/fail result WITHOUT a full-page reload.
pub async fn test_channel_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    if auth::require_admin(&headers).is_err() {
        return json_error(
            StatusCode::FORBIDDEN,
            "The admin panel requires an admin group.",
        );
    }
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let who = auth::identity(&headers);
    let channel = match state.store.find_channel(&id).await {
        Ok(Some(c)) => c,
        Ok(None) => return json_error(StatusCode::NOT_FOUND, "No such channel."),
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let outcome = match probe_channel(&state, &channel).await {
        Ok(outcome) => outcome,
        Err(error) => return json_error(StatusCode::BAD_REQUEST, &error.to_string()),
    };
    let safe_error = outcome
        .error
        .as_ref()
        .map(gateway::GatewayError::safe_record)
        .unwrap_or_default();
    let (code, detail) = outcome.diagnostic();
    let event_detail = if outcome.passed() {
        format!("channel test ok in {}ms", outcome.ms)
    } else {
        format!("channel test failed in {}ms code={code}", outcome.ms)
    };
    if let Err(e) = state
        .store
        .record_channel_test(&id, outcome.ms, &safe_error)
        .await
    {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    state.audit.emit(AuditEvent::info(
        "relay.channel_test",
        &who.email,
        &id,
        &event_detail,
    ));
    json_ok(serde_json::json!({
        "ok": true,
        "passed": outcome.passed(),
        "ms": outcome.ms,
        "code": code,
        "detail": detail,
        "error": safe_error,
        "checked_at": fmt_ts(now_secs()),
    }))
}

// ===========================================================================
// Rendering
// ===========================================================================

async fn render(
    state: &AppState,
    who: &Identity,
    theme: &str,
    locale: odyssey::Locale,
    csrf: &str,
    window: &str,
    chart: &str,
) -> Response {
    let body = build_dashboard(state, who, csrf, window, chart).await;
    html_with_csrf(
        StatusCode::OK,
        page(
            Section::Admin,
            "Relay Admin",
            Some(&who.email),
            theme,
            locale,
            &body,
        ),
        csrf,
    )
}

async fn build_dashboard(
    state: &AppState,
    who: &Identity,
    csrf: &str,
    window: &str,
    chart: &str,
) -> String {
    let keys = state.store.list_all_api_keys().await.unwrap_or_default();
    let usage = state.store.usage_all_keys().await.unwrap_or_default();
    let cache_size = state.store.cache_size().await.unwrap_or(0);
    let channels = state.store.list_channels().await.unwrap_or_default();
    let prices = state.store.list_model_prices().await.unwrap_or_default();

    // Windowed usage rollups (per key + per model) and dashboard daily analytics.
    let (win_label, win_secs) = window_secs(window);
    let now = now_secs();
    let since = now - win_secs;
    let chart_since = if win_label == "24h" {
        now - DAY_SECS * 7
    } else {
        since
    };
    let model_rollup = state
        .store
        .usage_by_model_since(since)
        .await
        .unwrap_or_default();
    let minute_rollup = state
        .store
        .usage_by_key_since(now - 60)
        .await
        .unwrap_or_default();
    let window_daily = state
        .store
        .daily_usage_since(since, None)
        .await
        .unwrap_or_default();
    let spark_daily = state
        .store
        .daily_usage_since(now - DAY_SECS * 14, None)
        .await
        .unwrap_or_default();
    let chart_daily_model = state
        .store
        .daily_model_usage_since(chart_since, None)
        .await
        .unwrap_or_default();

    // Asset-management sections (all empty tables => the section renders its own empty state).
    let owner_rollup = state
        .store
        .usage_by_owner_since(since)
        .await
        .unwrap_or_default();
    let credits = state.store.list_user_credits().await.unwrap_or_default();
    let redemptions = state.store.list_redemptions().await.unwrap_or_default();
    let ratios = state.store.list_group_ratios().await.unwrap_or_default();
    let aliases = state.store.list_model_aliases().await.unwrap_or_default();

    let usage_by_id: HashMap<&str, &KeyUsage> =
        usage.iter().map(|u| (u.api_key_id.as_str(), u)).collect();

    let mut metrics = dashboard::metrics_from_daily(&window_daily);
    metrics.rpm = minute_rollup.iter().map(|u| u.requests).sum();
    metrics.tpm = minute_rollup
        .iter()
        .map(|u| u.prompt_tokens + u.completion_tokens)
        .sum();
    metrics.cache_size = Some(cache_size);

    let adminbar = render_adminbar(&channels, &metrics, now);
    let stat_grid = dashboard::render_stat_tiles(win_label, &spark_daily, &metrics, now);
    let key_rows = render_all_keys(&keys, &usage_by_id, csrf);
    let cache_admin = render_cache_admin(csrf);
    let model_rows = model_rank_rows(&model_rollup);
    let consumer_rows = owner_rank_rows(&owner_rollup);
    let usage_panel = dashboard::render_analytics_panel(
        "/admin",
        win_label,
        chart,
        &chart_daily_model,
        &model_rows,
        &consumer_rows,
        now,
    );
    let analytics = assets::render_analytics(&owner_rollup);
    let credits_admin = assets::render_credits_admin(&credits, csrf);
    let redemptions_card = assets::render_redemptions(&redemptions, csrf);
    let control_plane = render_control_plane_cards(
        &channels,
        prices.len(),
        ratios.len(),
        aliases.len(),
        metrics.requests,
        cache_size,
    );

    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Operations</span><h1>Relay operations</h1><p>Monitor traffic, spend, provider health, customer credits, credentials, and cache state.</p><span class="rl-pagehead__identity">Operator · {email}</span></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/admin/logs">Audit requests</a><a class="btn btn-primary" href="/admin/providers">Review providers</a></div>
</header>
{adminbar}{control_plane}{stat_grid}
{usage_panel}
{analytics}
<div class="layout">
  {credits_admin}
  {redemptions_card}
</div>
<div class="layout">
  <section class="card">
    <div class="card__head"><h2>All API keys</h2></div>
    <div class="card__body--list">{key_rows}</div>
  </section>
  <div>
    {cache_admin}
  </div>
</div>"##,
        email = esc(&who.email),
        adminbar = adminbar,
        control_plane = control_plane,
        stat_grid = stat_grid,
        usage_panel = usage_panel,
        analytics = analytics,
        credits_admin = credits_admin,
        redemptions_card = redemptions_card,
        key_rows = key_rows,
        cache_admin = cache_admin,
    )
}

fn render_control_plane_cards(
    channels: &[Channel],
    prices: usize,
    ratios: usize,
    aliases: usize,
    requests: i64,
    cache_size: i64,
) -> String {
    let now = now_secs();
    let enabled = channels.iter().filter(|channel| channel.enabled).count();
    let verified = channels
        .iter()
        .filter(|channel| provider_is_verified(channel, now))
        .count();
    format!(
        r##"<nav class="rl-control-grid" aria-label="Operator control-plane areas">
  <a class="rl-control-card" href="/admin/providers"><span class="rl-control-card__icon" aria-hidden="true">P</span><span class="rl-control-card__meta"><small>Traffic supply</small><h2>Providers</h2><p>{verified}/{enabled} ready routes</p></span><span class="rl-control-card__metric"><b>{configured}</b><span>configured</span></span></a>
  <a class="rl-control-card" href="/admin/routing"><span class="rl-control-card__icon" aria-hidden="true">R</span><span class="rl-control-card__meta"><small>Model contract</small><h2>Routing &amp; pricing</h2><p>{aliases} aliases · {ratios} groups</p></span><span class="rl-control-card__metric"><b>{prices}</b><span>prices</span></span></a>
  <a class="rl-control-card" href="/admin/logs"><span class="rl-control-card__icon" aria-hidden="true">L</span><span class="rl-control-card__meta"><small>Request evidence</small><h2>Audit logs</h2><p>Filter by owner, key, model, or status</p></span><span class="rl-control-card__metric"><b>{requests}</b><span>requests</span></span></a>
  <a class="rl-control-card" href="#cache-admin"><span class="rl-control-card__icon" aria-hidden="true">C</span><span class="rl-control-card__meta"><small>System</small><h2>Response cache</h2><p>Owner-scoped or global purge</p></span><span class="rl-control-card__metric"><b>{cache_size}</b><span>entries</span></span></a>
</nav>"##,
        verified = verified,
        enabled = enabled,
        configured = channels.len(),
        aliases = aliases,
        ratios = ratios,
        prices = prices,
        requests = requests,
        cache_size = cache_size,
    )
}

fn model_rank_rows(usage: &[ModelUsage]) -> Vec<RankRow> {
    usage
        .iter()
        .map(|u| RankRow {
            label: u.model.clone(),
            meta: "model".to_string(),
            requests: u.requests,
            tokens: u.prompt_tokens + u.completion_tokens,
            cost_micro: u.cost_micro,
        })
        .collect()
}

fn owner_rank_rows(usage: &[OwnerUsage]) -> Vec<RankRow> {
    usage
        .iter()
        .map(|u| RankRow {
            label: u.owner_sub.clone(),
            meta: "owner".to_string(),
            requests: u.requests,
            tokens: u.prompt_tokens + u.completion_tokens,
            cost_micro: u.cost_micro,
        })
        .collect()
}

fn render_adminbar(
    channels: &[Channel],
    metrics: &dashboard::DashboardMetrics,
    now: i64,
) -> String {
    let total = channels.len();
    let healthy = channels
        .iter()
        .filter(|channel| provider_is_verified(channel, now))
        .count();
    let unready = channels
        .iter()
        .filter(|channel| channel.enabled && !provider_is_verified(channel, now))
        .count();
    let cooling = channels.iter().filter(|c| c.cooldown_until > now).count();
    let err_rate = pct(metrics.errors, metrics.requests);
    format!(
        r#"<div class="rl-adminbar"><span class="chip">channels {total}</span><span class="chip pill-ok">verified {healthy}</span><span class="chip pill-down">unready {unready}</span><span class="chip pill-warn">cooling {cooling}</span><span class="chip chip--outline">spend {spend}</span><span class="chip chip--outline">errors {err_rate}%</span></div>"#,
        spend = dashboard::usd(metrics.cost_micro),
    )
}

fn pct(part: i64, total: i64) -> i64 {
    if total <= 0 {
        0
    } else {
        (part.max(0) * 100 / total).clamp(0, 100)
    }
}

fn latency_class(ms: i64) -> &'static str {
    if ms <= 350 {
        "rl-lat--fast"
    } else if ms <= 1200 {
        "rl-lat--mid"
    } else {
        "rl-lat--slow"
    }
}

fn render_providers_workspace(channels: &[Channel], csrf: &str) -> String {
    let now = now_secs();
    let enabled = channels.iter().filter(|channel| channel.enabled).count();
    let verified = channels
        .iter()
        .filter(|channel| provider_is_verified(channel, now))
        .count();
    let unready = channels
        .iter()
        .filter(|channel| channel.enabled && !provider_is_verified(channel, now))
        .count();
    let models = channels
        .iter()
        .filter(|channel| channel.enabled)
        .flat_map(Channel::model_list)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let (health_class, health_title, health_detail) = if channels.is_empty() {
        (
            "rl-health-banner--warn",
            "Provider control plane is empty",
            "Relay is using its environment upstream or deterministic offline stub until the first Provider is published.",
        )
    } else if enabled == 0 {
        (
            "rl-health-banner--danger",
            "No Provider can receive traffic",
            "Channel mode is active, but every configured Provider is disabled.",
        )
    } else if verified == 0 {
        (
            "rl-health-banner--danger",
            "No Provider route is verified",
            "Enabled rows activate channel mode and disable stub fallback. Test or disable stale Providers before sending traffic.",
        )
    } else if verified < enabled {
        (
            "rl-health-banner--warn",
            "Provider pool is degraded",
            "At least one Provider is ready, but another enabled route is stale, failing, or has never been tested.",
        )
    } else {
        (
            "rl-health-banner--ok",
            "Provider pool is ready",
            "Every enabled Provider has a passing verification result from the last 15 minutes.",
        )
    };
    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Operations</span><h1>Providers</h1><p>Connect upstreams, verify their health, and control priority, traffic share, and failover.</p></div>
  <div class="rl-pagehead__meta"><span><b>{enabled}</b> enabled</span><span><b>{verified}</b> verified</span><span><b>{models}</b> routed models</span></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/admin/routing">Routing policies</a><a class="btn btn-primary" href="/admin/providers/new">Connect provider</a></div>
</header>
<section class="rl-health-banner {health_class}" role="status"><span class="rl-health-banner__pulse" aria-hidden="true"></span><div><strong>{health_title}</strong><span>{health_detail}</span></div><div class="rl-health-banner__metric"><b>{verified}/{enabled}</b><small>verified / enabled</small></div></section>
<div class="rl-kpi-grid rl-provider-summary">
  <div class="rl-kpi"><span class="rl-kpi__label">Configured</span><strong class="rl-kpi__val">{configured}</strong><span class="rl-kpi__sub">Provider records</span></div>
  <div class="rl-kpi"><span class="rl-kpi__label">Enabled</span><strong class="rl-kpi__val">{enabled}</strong><span class="rl-kpi__sub">eligible for routing</span></div>
  <div class="rl-kpi"><span class="rl-kpi__label">Unready</span><strong class="rl-kpi__val">{unready}</strong><span class="rl-kpi__sub">stale, unchecked, or failing</span></div>
  <div class="rl-kpi"><span class="rl-kpi__label">Models</span><strong class="rl-kpi__val">{models}</strong><span class="rl-kpi__sub">unique client names</span></div>
</div>
<section class="card"><div class="card__head"><h2>Provider inventory</h2><span class="muted">Test results are operational evidence, not decorative status.</span></div><div class="card__body">{providers}</div></section>"##,
        enabled = enabled,
        verified = verified,
        models = models,
        health_class = health_class,
        health_title = health_title,
        health_detail = health_detail,
        configured = channels.len(),
        unready = unready,
        providers = render_channels(channels, csrf),
    )
}

/// The channels table: routing facts (models, priority/weight), health (status pill, failure
/// count, last test latency), and the per-row actions (edit / test / toggle / delete). The
/// upstream api_key is MASKED — the plaintext never renders. All text is escaped.
fn render_channels(channels: &[Channel], csrf: &str) -> String {
    if channels.is_empty() {
        return r##"<div class="empty">
  <div class="empty__ico" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12h4l3 8 4-16 3 8h2"/></svg></div>
  <h3>No providers connected</h3>
  <p>Connect an upstream to route models with priority, traffic share, retry, and automatic failure handling.</p>
  <a class="btn btn-primary" href="/admin/providers/new">Connect your first provider</a>
</div>"##
            .to_string();
    }
    let rows = channels
        .iter()
        .map(|c| {
            let status = if c.enabled {
                r#"<span class="pill pill-ok">enabled</span>"#.to_string()
            } else if c.is_auto_banned() {
                r#"<span class="pill pill-down">auto-banned</span>"#.to_string()
            } else {
                r#"<span class="pill">disabled</span>"#.to_string()
            };
            let now = now_secs();
            let cooldown = if c.cooldown_until > now {
                format!(
                    r#"<span class="pill pill-warn" title="skipped by the router until the upstream rate-limit clears">cooling · {}s</span>"#,
                    c.cooldown_until - now,
                )
            } else {
                String::new()
            };
            // Live health pill (last probe outcome) + when it was last checked.
            let health = if provider_is_verified(c, now) {
                format!(r#"<span class="pill pill-ok">verified · {} ms</span>"#, c.last_test_ms)
            } else if c.last_test_at > 0 && c.last_error.is_empty() {
                format!(r#"<span class="pill pill-warn">stale · {} ms</span>"#, c.last_test_ms)
            } else if c.last_test_ms > 0 {
                format!(
                    r#"<span class="pill pill-down" title="{err}">fail · {ms} ms</span>"#,
                    err = esc(&c.last_error),
                    ms = c.last_test_ms,
                )
            } else if !c.last_error.is_empty() {
                format!(r#"<span class="pill pill-warn" title="{}">error</span>"#, esc(&c.last_error))
            } else {
                r#"<span class="pill">unchecked</span>"#.to_string()
            };
            let checked_at = if c.last_test_at > 0 {
                esc(&fmt_ts(c.last_test_at))
            } else {
                "never".to_string()
            };
            let last_test = format!(
                r#"{health}<br><span class="key-item__meta">checked {checked_at}</span>"#
            );
            // The outbound format + token-group badges under the models cell.
            let fmt = c.channel_format().as_str();
            let group_label = if c.group.is_empty() {
                "any".to_string()
            } else {
                esc(&c.group)
            };
            let tile = odyssey::letter_tile(&c.name, &c.id);
            let latency = if c.last_test_ms > 0 {
                format!(
                    r#"<span class="rl-lat {class}">{ms} ms</span>"#,
                    class = latency_class(c.last_test_ms),
                    ms = c.last_test_ms,
                )
            } else {
                String::new()
            };
            let toggle_label = if c.enabled { "Disable" } else { "Enable" };
            let model_chips = c
                .model_list()
                .into_iter()
                .map(|model| format!(r#"<span class="chip chip--outline">{}</span>"#, esc(&model)))
                .collect::<Vec<_>>()
                .join("");
            format!(
                r##"<article class="rl-provider" data-channel-row="{id}">
  <header class="rl-provider__head">
    <div class="rl-provider__identity">{tile}<div><h3>{name}</h3><p><code>{id}</code></p></div></div>
    <div class="rl-provider__status" data-channel-status>{status}{cooldown}{latency}<small><span data-channel-failures>{failures}</span> consecutive failures</small></div>
  </header>
  <div class="rl-provider__endpoint"><span>Endpoint</span><code>{base_url}</code><small>credential {masked}</small></div>
  <div class="rl-provider__models"><span>Models</span><div>{model_chips}</div></div>
  <dl class="rl-provider__facts">
    <div><dt>API format</dt><dd>{fmt}</dd></div>
    <div><dt>Routing group</dt><dd>{group_label}</dd></div>
    <div><dt>Priority</dt><dd>{priority}</dd></div>
    <div><dt>Traffic weight</dt><dd>{weight}</dd></div>
  </dl>
  <div class="rl-provider__health" data-channel-health><span>Last verification</span><div>{last_test}</div></div>
  <footer class="rl-provider__actions">
      <a class="btn btn-ghost btn-sm" href="/admin/channels/{id}">Edit</a>
      <form class="inline-form" method="post" action="/admin/channels/{id}/test" data-relay-test>
        <input type="hidden" name="csrf_token" value="{csrf}">
        <button class="btn btn-ghost btn-sm" type="submit">Test</button>
      </form>
      <form class="inline-form" method="post" action="/admin/channels/{id}/toggle" data-relay-toggle>
        <input type="hidden" name="csrf_token" value="{csrf}">
        <button class="btn btn-ghost btn-sm" type="submit" data-toggle-btn>{toggle_label}</button>
      </form>
      <form class="inline-form" method="post" action="/admin/channels/{id}/delete" data-relay-delete onsubmit="return confirm('Delete this provider? Traffic will fail over to the remaining providers.');">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <button class="btn btn-danger btn-sm" type="submit">Delete</button>
      </form>
  </footer>
</article>"##,
                tile = tile,
                name = esc(&c.name),
                id = esc(&c.id),
                base_url = esc(&c.base_url),
                masked = esc(&mask_key(&c.api_key)),
                model_chips = model_chips,
                fmt = fmt,
                group_label = group_label,
                priority = c.priority,
                weight = c.weight,
                status = status,
                cooldown = cooldown,
                latency = latency,
                failures = c.consecutive_failures,
                last_test = last_test,
                toggle_label = toggle_label,
                csrf = esc(csrf),
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(r#"<div class="rl-provider-grid">{rows}</div>"#)
}

/// Guided Provider onboarding. The secret remains only in the password input and request body;
/// Review exposes a masked marker, never a value. Without JavaScript every section remains visible
/// and the final POST still performs the authoritative server-side preflight.
fn render_provider_onboarding(csrf: &str, first_provider: bool) -> String {
    let publish_boundary = if first_provider {
        r#"<label class="check rl-onboarding__confirm"><input type="checkbox" name="confirm_channel_mode" value="on" required> I understand that publishing the first provider activates provider routing and disables environment/stub fallback.</label>"#.to_string()
    } else {
        r#"<p>Provider routing remains active. Discovery is optional; this provider joins the pool only after preflight passes.</p>"#.to_string()
    };
    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Provider setup</span><h1>Connect a Provider</h1><p>Connect an upstream, choose models, verify the route, and publish it.</p></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/admin/providers">Cancel</a></div>
</header>
<section class="rl-onboarding" aria-labelledby="provider-onboarding-title">
  <div class="rl-onboarding__rail">
    <span class="eyebrow">Publish gate</span>
    <h2 id="provider-onboarding-title">Verify before routing</h2>
    <p>A failed test never creates a provider or changes live routing.</p>
    <ol class="rl-onboarding__steps" aria-label="Provider onboarding progress">
      <li data-onboarding-marker="1" aria-current="step"><span>01</span><b>API format</b><small>Choose protocol</small></li>
      <li data-onboarding-marker="2"><span>02</span><b>Connection</b><small>Endpoint and API key</small></li>
      <li data-onboarding-marker="3"><span>03</span><b>Models &amp; policy</b><small>Allowlist and route</small></li>
      <li data-onboarding-marker="4"><span>04</span><b>Review</b><small>Preflight and publish</small></li>
    </ol>
    <div class="rl-onboarding__assurance"><b>Secret boundary</b><span>The provider API key never appears in Review, logs, or audit detail.</span></div>
  </div>
  <form class="rl-onboarding__form" method="post" action="/admin/channels" data-provider-onboarding data-preflight="/admin/providers/preflight.json" data-discover="/admin/providers/discover.json">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <section class="rl-onboarding__panel" data-onboarding-step="1" aria-labelledby="step-adapter-title">
      <span class="eyebrow">Step 1 of 4</span><h2 id="step-adapter-title">Choose an API format</h2><p class="muted">Relay translates client requests into the provider's API format.</p>
      <div class="rl-provider-templates">
        <button type="button" class="rl-provider-template" data-provider-template data-format="openai" data-base-url="https://api.openai.com"><span class="rl-provider-template__mark">O</span><b>OpenAI</b><small>OpenAI Chat Completions</small></button>
        <button type="button" class="rl-provider-template" data-provider-template data-format="claude" data-base-url="https://api.anthropic.com"><span class="rl-provider-template__mark">A</span><b>Anthropic</b><small>Claude Messages</small></button>
        <button type="button" class="rl-provider-template" data-provider-template data-format="gemini" data-base-url="https://generativelanguage.googleapis.com"><span class="rl-provider-template__mark">G</span><b>Gemini</b><small>Google generateContent</small></button>
        <button type="button" class="rl-provider-template" data-provider-template data-format="openai" data-base-url=""><span class="rl-provider-template__mark">↗</span><b>Custom</b><small>OpenAI-compatible or internal</small></button>
      </div>
      <div class="rl-onboarding__actions"><span></span><button class="btn btn-primary" type="button" data-onboarding-next>Continue</button></div>
    </section>
    <section class="rl-onboarding__panel" data-onboarding-step="2" aria-labelledby="step-connection-title">
      <span class="eyebrow">Step 2 of 4</span><h2 id="step-connection-title">Connect the provider</h2>
      <div class="rl-onboarding__fields">
        <div class="field"><label for="ch_name">Provider name</label><input type="text" id="ch_name" name="name" maxlength="100" placeholder="e.g. openai-production" autocomplete="off" required><p class="hint">A stable name for operators, not a model name.</p></div>
        <div class="field"><label for="ch_format">API format</label><select id="ch_format" name="format" required><option value="openai">OpenAI-compatible</option><option value="claude">Anthropic Claude</option><option value="gemini">Google Gemini</option></select></div>
        <div class="field rl-onboarding__wide"><label for="ch_base_url">Base URL</label><input type="url" id="ch_base_url" name="base_url" placeholder="https://api.example.com" autocomplete="url" required><p class="hint">Use HTTPS for public endpoints. Private endpoints must be allowed by deployment policy.</p></div>
        <div class="field rl-onboarding__wide"><label for="ch_api_key">Provider API key</label><input type="password" id="ch_api_key" name="api_key" placeholder="Leave blank only for an unauthenticated internal endpoint" autocomplete="new-password"><p class="hint">Saved only after a successful preflight. At-rest encryption is not enabled in this release.</p></div>
      </div>
      <div class="rl-onboarding__actions"><button class="btn btn-secondary" type="button" data-onboarding-back>Back</button><button class="btn btn-primary" type="button" data-onboarding-next>Continue</button></div>
    </section>
    <section class="rl-onboarding__panel" data-onboarding-step="3" aria-labelledby="step-policy-title">
      <span class="eyebrow">Step 3 of 4</span><h2 id="step-policy-title">Models and routing policy</h2>
      <div class="rl-onboarding__fields">
        <div class="field rl-onboarding__wide"><label for="ch_models">Client model allowlist</label><textarea id="ch_models" name="models" rows="3" placeholder="model-a, model-b" required></textarea><p class="hint">Separate models with commas or new lines. Preflight tests the first model; discovery never publishes automatically.</p><p><button class="btn btn-secondary btn-sm" type="button" data-provider-discover>Discover upstream models</button></p></div>
        <div class="field rl-onboarding__wide"><label for="ch_mapping">Model mapping <span class="key-item__meta">(optional)</span></label><textarea id="ch_mapping" name="model_mapping" rows="3" placeholder="client-model=provider-model"></textarea></div>
        <div class="field"><label for="ch_group">Routing group</label><input type="text" id="ch_group" name="group" maxlength="64" placeholder="blank = default pool" autocomplete="off"></div>
        <div class="field"><label for="ch_priority">Priority tier</label><input type="number" id="ch_priority" name="priority" value="0" step="1"><p class="hint">Higher numbers are tried first.</p></div>
        <div class="field"><label for="ch_weight">Traffic weight</label><input type="number" id="ch_weight" name="weight" value="100" min="0" step="1"><p class="hint">Within one priority tier, higher values receive more traffic.</p></div>
        <input type="hidden" name="enabled" value="on"><div class="field rl-onboarding__checks"><label class="check"><input type="checkbox" name="auto_ban" checked> Auto-disable after repeated failures</label><p class="hint">Publishing makes this provider eligible immediately. You can disable it later from the inventory.</p></div>
      </div>
      <div class="rl-provider-discovery" data-provider-discovery data-state="idle" hidden>
        <div class="rl-provider-discovery__summary" data-provider-discovery-summary role="status" aria-live="polite"><b data-provider-discovery-title>Ready to discover</b><span data-provider-discovery-detail>Fetch the provider catalog without changing the allowlist.</span></div>
        <div class="rl-provider-discovery__grid">
          <section class="rl-provider-discovery__group" aria-labelledby="discovery-available"><h3 id="discovery-available">Available to add</h3><p class="hint">Returned by the provider and not yet in the draft.</p><ul data-provider-discovery-list="available"></ul></section>
          <section class="rl-provider-discovery__group" aria-labelledby="discovery-configured"><h3 id="discovery-configured">Configured</h3><p class="hint">Already in the draft and still returned by the provider.</p><ul data-provider-discovery-list="configured"></ul></section>
          <section class="rl-provider-discovery__group" aria-labelledby="discovery-missing"><h3 id="discovery-missing" data-provider-discovery-absent-title>Not returned</h3><p class="hint" data-provider-discovery-absent-hint>Kept for review and never removed automatically.</p><ul data-provider-discovery-list="missing"></ul></section>
        </div>
        <div class="rl-provider-discovery__actions"><button class="btn btn-primary btn-sm" type="button" data-provider-discovery-apply disabled>Apply selected models</button></div>
      </div>
      <div class="rl-onboarding__actions"><button class="btn btn-secondary" type="button" data-onboarding-back>Back</button><button class="btn btn-primary" type="button" data-onboarding-next>Review</button></div>
    </section>
    <section class="rl-onboarding__panel" data-onboarding-step="4" aria-labelledby="step-review-title">
      <span class="eyebrow">Step 4 of 4</span><h2 id="step-review-title">Review, preflight, publish</h2><p class="muted">Preflight sends a fixed one-token request. Publish repeats the test before changing live routing.</p>
      <dl class="rl-onboarding__review">
        <div><dt>Name</dt><dd data-review="name">—</dd></div><div><dt>API format</dt><dd data-review="format">—</dd></div>
        <div class="rl-onboarding__wide"><dt>Base URL</dt><dd><code data-review="base_url">—</code></dd></div>
        <div><dt>Models</dt><dd data-review="models">—</dd></div><div><dt>Provider API key</dt><dd data-review="credential">not provided</dd></div>
        <div><dt>Routing group</dt><dd data-review="group">default</dd></div><div><dt>Priority / traffic weight</dt><dd><span data-review="priority">0</span> / <span data-review="weight">100</span></dd></div>
      </dl>
      <div class="rl-preflight" data-provider-preflight-status role="status" aria-live="polite"><span class="rl-preflight__dot" aria-hidden="true"></span><div><b data-provider-preflight-title>Not tested</b><span data-provider-preflight-detail>Run preflight before publishing this provider.</span></div></div>
      <div class="rl-onboarding__impact"><b>Routing impact</b>{publish_boundary}</div>
      <div class="rl-onboarding__actions"><button class="btn btn-secondary" type="button" data-onboarding-back>Back</button><span><button class="btn btn-secondary" type="button" data-provider-preflight>Run preflight</button> <button class="btn btn-primary" type="submit" data-provider-publish>Publish provider</button></span></div>
    </section>
  </form>
</section>"##,
        csrf = esc(csrf),
        publish_boundary = publish_boundary,
    )
}

/// The edit page body for one channel (same field set as create; blank key keeps the stored one).
fn render_channel_edit(channel: &Channel, csrf: &str) -> String {
    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Operations</span><h1>Edit Provider</h1><p>{name} · <code>{id}</code> · created {created}</p></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/admin/providers">Back to providers</a></div>
</header>
<section class="card">
  <div class="card__head"><h2>Provider settings</h2></div>
  <div class="card__body">
    <form method="post" action="/admin/channels/{id}">
      <input type="hidden" name="csrf_token" value="{csrf}">
      {fields}
      <div class="actions"><button class="btn btn-primary" type="submit">Save provider</button> <a class="btn btn-ghost" href="/admin/providers">Cancel</a></div>
    </form>
  </div>
</section>"##,
        name = esc(&channel.name),
        id = esc(&channel.id),
        created = esc(&fmt_ts(channel.created_at)),
        csrf = esc(csrf),
        fields = channel_form_fields(Some(channel)),
    )
}

/// The shared create/edit field set. `Some(channel)` prefills for edit (the api_key stays blank —
/// the secret never renders); `None` renders the create defaults (enabled + auto-ban checked).
fn channel_form_fields(channel: Option<&Channel>) -> String {
    let (
        name,
        base_url,
        models,
        mapping,
        priority,
        weight,
        enabled,
        auto_ban,
        key_hint,
        format,
        group,
    ) = match channel {
        Some(c) => (
            esc(&c.name),
            esc(&c.base_url),
            esc(&c.models),
            esc(&c.model_mapping),
            c.priority.to_string(),
            c.weight.to_string(),
            c.enabled,
            c.auto_ban,
            "leave blank to keep the stored key",
            c.channel_format(),
            esc(&c.group),
        ),
        None => (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            "0".to_string(),
            "0".to_string(),
            true,
            true,
            "sent as Authorization: Bearer …",
            crate::model::ChannelFormat::OpenAI,
            String::new(),
        ),
    };
    let models = models.replace(',', "\n");
    let checked = |b: bool| if b { " checked" } else { "" };
    let sel = |f: crate::model::ChannelFormat| if f == format { " selected" } else { "" };
    let format_field = format!(
        r##"<div class="field">
        <label for="ch_format">API format</label>
        <select id="ch_format" name="format">
          <option value="openai"{o}>OpenAI-compatible (default)</option>
          <option value="claude"{c}>Anthropic Claude (Messages)</option>
          <option value="gemini"{g}>Google Gemini (generateContent)</option>
        </select>
        <p class="hint">Relay translates client requests into this provider's API format.</p>
      </div>
      <div class="field">
        <label for="ch_group">Routing group <span class="key-item__meta">(optional)</span></label>
        <input type="text" id="ch_group" name="group" maxlength="64" value="{group}" placeholder="blank = default pool" autocomplete="off">
        <p class="hint">Only keys in this group route here. Blank = any key.</p>
      </div>"##,
        o = sel(crate::model::ChannelFormat::OpenAI),
        c = sel(crate::model::ChannelFormat::Claude),
        g = sel(crate::model::ChannelFormat::Gemini),
        group = group,
    );
    format!(
        r##"<div class="field">
        <label for="ch_name">Provider name</label>
        <input type="text" id="ch_name" name="name" maxlength="100" value="{name}" placeholder="e.g. openai-primary" autocomplete="off" required>
      </div>
      <div class="field">
        <label for="ch_base_url">Base URL</label>
        <input type="url" id="ch_base_url" name="base_url" value="{base_url}" placeholder="https://api.openai.com" autocomplete="off" required>
      </div>
      <div class="field">
        <label for="ch_api_key">Provider API key</label>
        <input type="password" id="ch_api_key" name="api_key" value="" placeholder="sk-…" autocomplete="off">
        <p class="hint">{key_hint}</p>
      </div>
      <div class="field">
        <label for="ch_models">Client model allowlist</label>
        <textarea id="ch_models" name="models" rows="4" placeholder="gpt-4o&#10;gpt-4o-mini">{models}</textarea>
        <p class="hint">Use one model per line. Commas are also accepted.</p>
      </div>
      <div class="field">
        <label for="ch_model_mapping">Model mapping</label>
        <textarea id="ch_model_mapping" name="model_mapping" placeholder="gpt-4o=qwen-max">{mapping}</textarea>
        <p class="hint">Optional <code>from=to</code> pairs (one per line or comma-separated) rewriting the requested model for this upstream.</p>
      </div>
      <div class="field">
        <label for="ch_priority">Priority</label>
        <input type="number" id="ch_priority" name="priority" step="1" value="{priority}" autocomplete="off">
        <p class="hint">Higher numbers are tried first.</p>
      </div>
      <div class="field">
        <label for="ch_weight">Traffic weight</label>
        <input type="number" id="ch_weight" name="weight" min="0" step="1" value="{weight}" autocomplete="off">
        <p class="hint">Within one priority tier, higher values receive more traffic.</p>
      </div>
      <div class="field">
        <label><input type="checkbox" name="enabled"{enabled_checked}> Enabled</label>
      </div>
      {format_field}
      <div class="field">
        <label><input type="checkbox" name="auto_ban"{auto_ban_checked}> Automatically disable after 3 failed checks</label>
      </div>"##,
        name = name,
        base_url = base_url,
        models = models,
        mapping = mapping,
        priority = priority,
        weight = weight,
        key_hint = key_hint,
        format_field = format_field,
        enabled_checked = checked(enabled),
        auto_ban_checked = checked(auto_ban),
    )
}

/// Mask an upstream api_key for display: first/last 4 chars for long keys, dots for short ones,
/// `(none)` when unset. The plaintext never renders in full.
fn mask_key(key: &str) -> String {
    let n = key.chars().count();
    if key.is_empty() {
        "(none)".to_string()
    } else if n <= 8 {
        "••••".to_string()
    } else {
        let tail: String = key.chars().skip(n - 4).collect();
        format!("{}…{}", short(key, 4), tail)
    }
}

/// The per-model Pricing table (CRUD): each row is an inline upsert form (rates in micro-USD per 1k
/// tokens + an enabled toggle) plus a delete form; below, an "add price" create form. Every mutation
/// is CSRF-protected and audited. All model names are HTML-escaped.
fn render_pricing(prices: &[ModelPrice], csrf: &str) -> String {
    let rows = if prices.is_empty() {
        r#"<tr><td colspan="4" class="muted">No model prices yet. Unpriced models fall back to the flat/env cost.</td></tr>"#.to_string()
    } else {
        prices
            .iter()
            .map(|p| {
                let checked = if p.enabled { " checked" } else { "" };
                let status = if p.enabled {
                    r#"<span class="pill pill-ok">enabled</span>"#
                } else {
                    r#"<span class="pill">disabled</span>"#
                };
                format!(
                    r##"<tr>
  <td colspan="4">
    <form class="rl-rate" method="post" action="/admin/prices">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="model" value="{model_attr}">
      <span><span class="strong">{model}</span> {status}</span>
      <input class="budget-input" type="number" min="0" step="1" name="prompt_per_1k" value="{p1k}" aria-label="Prompt micro-USD per 1k" autocomplete="off">
      <input class="budget-input" type="number" min="0" step="1" name="completion_per_1k" value="{c1k}" aria-label="Completion micro-USD per 1k" autocomplete="off">
      <span class="rl-rate__actions"><label class="key-item__meta"><input type="checkbox" name="enabled"{checked}> enabled</label><button class="btn btn-ghost btn-sm" type="submit">Save</button></span>
    </form>
    <form class="inline-form" method="post" action="/admin/prices/delete" onsubmit="return confirm('Delete this price? The model falls back to the flat/env cost.');">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="model" value="{model_attr}">
      <button class="btn btn-danger btn-sm" type="submit">Delete</button>
    </form>
  </td>
</tr>"##,
                    model = esc(&p.model),
                    model_attr = esc(&p.model),
                    status = status,
                    csrf = esc(csrf),
                    p1k = p.prompt_per_1k,
                    c1k = p.completion_per_1k,
                    checked = checked,
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r##"<section class="card">
  <div class="card__head"><h2>Pricing</h2></div>
  <div class="card__body--list">
    <table class="data">
      <thead><tr><th>Model</th><th>Prompt (µ$/1k)</th><th>Completion (µ$/1k)</th><th></th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="card__body">
    <p class="muted">Rates are integer micro-USD per 1000 tokens ($2.50 / 1M tokens = 2500). Cost = prompt/1000·prompt_rate + completion/1000·completion_rate. Unpriced models use the flat/env cost.</p>
    <form method="post" action="/admin/prices">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field">
        <label for="pr_model">Model</label>
        <input type="text" id="pr_model" name="model" maxlength="200" placeholder="e.g. gpt-4o" autocomplete="off" required>
      </div>
      <div class="field">
        <label for="pr_prompt">Prompt rate (µ$/1k)</label>
        <input type="number" id="pr_prompt" name="prompt_per_1k" min="0" step="1" value="0" autocomplete="off">
      </div>
      <div class="field">
        <label for="pr_completion">Completion rate (µ$/1k)</label>
        <input type="number" id="pr_completion" name="completion_per_1k" min="0" step="1" value="0" autocomplete="off">
      </div>
      <div class="field">
        <label><input type="checkbox" name="enabled" checked> Enabled</label>
      </div>
      <div class="actions"><button class="btn btn-primary" type="submit">Add price</button></div>
    </form>
  </div>
</section>"##,
        rows = rows,
        csrf = esc(csrf),
    )
}

/// The all-owners key table: each key's owner, usage, estimated cost, and (for active keys) a
/// budget form that can set/clear the monthly cap on ANY owner's key. All text is escaped.
fn render_all_keys(keys: &[ApiKey], usage: &HashMap<&str, &KeyUsage>, csrf: &str) -> String {
    if keys.is_empty() {
        return "<div class=\"log-empty\">No API keys across any owner yet.</div>".to_string();
    }
    let now = now_secs();
    keys.iter()
        .map(|k| {
            let u = usage.get(k.id.as_str());
            let (requests, ptok, ctok, cost) = match u {
                Some(u) => (u.requests, u.prompt_tokens, u.completion_tokens, u.cost_usd),
                None => (0, 0, 0, 0.0),
            };
            let state_badge = key_status_pill(k, now);
            let playground = format!(
                r#"<a class="btn btn-ghost btn-sm" href="/playground?key={id}">Playground</a>"#,
                id = esc(&k.id)
            );
            let budget = if k.is_active() {
                format!("{}{}", render_budget_form(k, csrf), render_group_form(k, csrf))
            } else {
                String::new()
            };
            format!(
                r##"<li class="key-item">
  <div class="key-item__head">
    <span class="key-item__name">{name}</span>
    {state_badge}
    {playground}
  </div>
  <span class="key-item__meta">owner <code>{owner}</code> · <code>{id}</code> · created {created}</span>
  <span class="key-item__meta">{requests} requests · {ptok} / {ctok} tokens · est. ${cost:.4}</span>
  {budget}
</li>"##,
                name = esc(&k.name),
                state_badge = state_badge,
                playground = playground,
                owner = esc(&k.owner_sub),
                id = esc(&k.id),
                created = esc(&fmt_ts(k.created_at)),
                requests = requests,
                ptok = ptok,
                ctok = ctok,
                cost = cost,
                budget = budget,
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn key_status_pill(k: &ApiKey, now: i64) -> String {
    if !k.is_active() {
        r#"<span class="pill pill-down">revoked</span>"#.to_string()
    } else if k.is_expired(now) {
        r#"<span class="pill">expired</span>"#.to_string()
    } else if k.token_quota_exhausted() {
        r#"<span class="pill pill-warn">exhausted</span>"#.to_string()
    } else {
        r#"<span class="pill pill-ok">active</span>"#.to_string()
    }
}

/// Inline "monthly budget" form for one active key (admin variant, POSTs to `/admin/...`). A
/// `0`/blank field means unlimited. CSRF-protected.
fn render_budget_form(k: &ApiKey, csrf: &str) -> String {
    let tokens_val = if k.budget_tokens > 0 {
        k.budget_tokens.to_string()
    } else {
        String::new()
    };
    let usd_val = if k.budget_usd > 0.0 {
        format!("{:.4}", k.budget_usd)
    } else {
        String::new()
    };
    let summary = if k.has_budget() {
        let t = if k.budget_tokens > 0 {
            format!("{} tokens/mo", k.budget_tokens)
        } else {
            "unlimited tokens".to_string()
        };
        let u = if k.budget_usd > 0.0 {
            format!("${:.2}/mo", k.budget_usd)
        } else {
            "unlimited $".to_string()
        };
        format!("{t} · {u}")
    } else {
        "no budget (unlimited)".to_string()
    };
    format!(
        r##"<form class="budget-form" method="post" action="/admin/keys/{id}/budget">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <span class="key-item__meta">Budget: {summary}</span>
    <input class="budget-input" type="number" min="0" step="1" name="budget_tokens" value="{tokens}" placeholder="tokens/mo" aria-label="Monthly token budget" autocomplete="off">
    <input class="budget-input" type="number" min="0" step="0.0001" name="budget_usd" value="{usd}" placeholder="$/mo" aria-label="Monthly USD budget" autocomplete="off">
    <button class="btn btn-ghost btn-sm" type="submit">Save budget</button>
  </form>"##,
        id = esc(&k.id),
        csrf = esc(csrf),
        summary = esc(&summary),
        tokens = esc(&tokens_val),
        usd = esc(&usd_val),
    )
}

/// Inline "token group" form for one active key (admin). Blank clears the group (any channel).
/// CSRF-protected.
fn render_group_form(k: &ApiKey, csrf: &str) -> String {
    let summary = if k.group.is_empty() {
        "any channel".to_string()
    } else {
        k.group.clone()
    };
    format!(
        r##"<form class="budget-form" method="post" action="/admin/keys/{id}/group">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <span class="key-item__meta">Group: {summary}</span>
    <input class="budget-input" type="text" name="group" maxlength="64" value="{group}" placeholder="blank = any" aria-label="Token group" autocomplete="off">
    <button class="btn btn-ghost btn-sm" type="submit">Save group</button>
  </form>"##,
        id = esc(&k.id),
        csrf = esc(csrf),
        summary = esc(&summary),
        group = esc(&k.group),
    )
}

/// The cache admin card: a purge-by-owner form and a purge-everything form (destructive). Both are
/// CSRF-protected and confirm before firing.
fn render_cache_admin(csrf: &str) -> String {
    format!(
        r##"<section class="card" id="cache-admin">
  <div class="card__head"><h2>Cache admin</h2></div>
  <div class="card__body">
    <p class="muted">Purge cached completions for one owner, or the entire shared response cache.</p>
    <form method="post" action="/admin/cache/purge">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field">
        <label for="owner_sub">Owner subject</label>
        <input type="text" id="owner_sub" name="owner_sub" placeholder="e.g. u_alice" autocomplete="off">
      </div>
      <div class="actions"><button class="btn btn-secondary" type="submit">Purge owner's cache</button></div>
    </form>
    <form method="post" action="/admin/cache/purge" onsubmit="return confirm('Purge the ENTIRE response cache for every owner?');">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="actions"><button class="btn btn-danger" type="submit">Purge entire cache</button></div>
    </form>
  </div>
</section>"##,
        csrf = esc(csrf),
    )
}

#[cfg(test)]
mod onboarding_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{ChannelForm, MAX_PROVIDER_MODELS};
    use crate::gateway::validate_provider_ip;

    fn form() -> ChannelForm {
        ChannelForm {
            csrf_token: "csrf".to_string(),
            name: "provider".to_string(),
            base_url: "https://api.example.com".to_string(),
            api_key: "secret".to_string(),
            models: "model-a, model-a, model-b".to_string(),
            model_mapping: "model-a=upstream-a".to_string(),
            priority: "10".to_string(),
            weight: "100".to_string(),
            enabled: "on".to_string(),
            auto_ban: "on".to_string(),
            format: "openai".to_string(),
            group: "default".to_string(),
            confirm_channel_mode: "on".to_string(),
        }
    }

    #[test]
    fn preflight_egress_policy_blocks_metadata_loopback_and_unapproved_private_targets() {
        let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let private = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 20));
        let public = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

        assert!(validate_provider_ip(metadata, false, true).is_err());
        assert!(validate_provider_ip(loopback, true, true).is_err());
        assert!(validate_provider_ip(private, true, false).is_err());
        assert!(validate_provider_ip(private, true, true).is_ok());
        assert!(validate_provider_ip(loopback, false, true).is_ok());
        assert!(validate_provider_ip(public, true, false).is_ok());
    }

    #[test]
    fn onboarding_validation_is_strict_and_normalizes_the_model_allowlist() {
        let edits = form().validated().unwrap();
        assert_eq!(edits.models, "model-a,model-b");

        let mut multiline = form();
        multiline.models = "model-a\nmodel-b\r\nmodel-a".to_string();
        assert_eq!(multiline.validated().unwrap().models, "model-a,model-b");

        let mut invalid = form();
        invalid.base_url = "https://user:password@api.example.com".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.base_url = "https://api.example.com?key=secret".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.model_mapping = "not-a-pair".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.priority = "high".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.format = "guessed-adapter".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.models = "valid-model,invalid model".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.models = (0..=MAX_PROVIDER_MODELS)
            .map(|index| format!("model-{index}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.model_mapping = "model-a=upstream-a=unexpected".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.model_mapping = "model-a=upstream-a,model-a=upstream-b".to_string();
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.name = "n".repeat(101);
        assert!(invalid.validated().is_err());

        let mut invalid = form();
        invalid.group = "g".repeat(65);
        assert!(invalid.validated().is_err());
    }
}
