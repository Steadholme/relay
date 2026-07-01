//! The `/admin` panel — an estate-wide operator view, distinct from the per-owner console at `/`.
//!
//! Gated by [`auth::require_admin`]: every route in the `/admin` subtree returns 403 unless the
//! gateway-injected `X-Auth-Groups` places the caller in `admins` or `infra-admins`. Ordinary
//! signed-in users never see it.
//!
//! It surfaces THREE operator capabilities across ALL owners:
//! - an all-keys view (every owner's keys with per-key usage + estimated cost),
//! - set/clear a monthly budget on ANY key (reuses the owner-scoped
//!   [`Store::set_api_key_budget`](crate::store::Store::set_api_key_budget) after resolving the
//!   key's owner), and
//! - a cache admin: purge the whole response cache or just one owner's rows, plus size + hit-rate.
//!
//! Every state-changing POST is double-submit CSRF protected and emits an [`AuditEvent`] (a
//! `notice` for the destructive purge). All owner-supplied text is HTML-escaped on render.

use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::audit::AuditEvent;
use crate::auth::{self, Identity};
use crate::error::AppError;
use crate::handlers::{esc, fmt_ts, html_with_csrf, page, redirect};
use crate::model::{ApiKey, KeyUsage, RequestStats};
use crate::AppState;

// ===========================================================================
// GET /admin — estate-wide dashboard
// ===========================================================================

pub async fn index(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    let who = auth::identity(&headers);
    let csrf = auth::new_csrf_token();
    Ok(render(&state, &who, &csrf).await)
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
    let budget_usd = form.budget_usd.trim().parse::<f64>().unwrap_or(0.0).max(0.0);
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
    tracing::info!(admin = who.email, owner = target, removed, "admin cache purge");
    // Destructive op => a `notice`-severity audit event.
    state
        .audit
        .emit(AuditEvent::notice("relay.admin_cache_purge", &who.email, &target, &detail));
    Ok(redirect("/admin"))
}

// ===========================================================================
// Rendering
// ===========================================================================

async fn render(state: &AppState, who: &Identity, csrf: &str) -> Response {
    let body = build_dashboard(state, who, csrf).await;
    html_with_csrf(StatusCode::OK, page("Relay Admin", Some(&who.email), &body), csrf)
}

async fn build_dashboard(state: &AppState, who: &Identity, csrf: &str) -> String {
    let keys = state.store.list_all_api_keys().await.unwrap_or_default();
    let usage = state.store.usage_all_keys().await.unwrap_or_default();
    let stats = state.store.request_stats_all().await.unwrap_or_default();
    let cache_size = state.store.cache_size().await.unwrap_or(0);

    let usage_by_id: HashMap<&str, &KeyUsage> =
        usage.iter().map(|u| (u.api_key_id.as_str(), u)).collect();

    let stat_grid = render_stats(&stats, cache_size);
    let key_rows = render_all_keys(&keys, &usage_by_id, csrf);
    let cache_admin = render_cache_admin(csrf);

    format!(
        r##"<div class="console__head">
  <h1>Relay Admin</h1>
  <p class="sub">Estate-wide operator view for {email}. Every owner's keys, usage &amp; cost, and the shared response cache. <a href="/">Back to your console</a>.</p>
</div>
{stat_grid}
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
        stat_grid = stat_grid,
        key_rows = key_rows,
        cache_admin = cache_admin,
    )
}

fn render_stats(stats: &RequestStats, cache_size: i64) -> String {
    format!(
        r##"<div class="stat-grid">
  <div class="stat"><div class="stat__num">{total}</div><div class="stat__label">Total requests</div></div>
  <div class="stat"><div class="stat__num">{cached}</div><div class="stat__label">Cache hits</div></div>
  <div class="stat"><div class="stat__num">{rate}%</div><div class="stat__meter" aria-hidden="true"><span style="width:{rate}%"></span></div><div class="stat__label">Hit rate</div></div>
  <div class="stat"><div class="stat__num">{size}</div><div class="stat__label">Cache size</div></div>
  <div class="stat"><div class="stat__num">{tokens}</div><div class="stat__label">Tokens (p+c)</div></div>
  <div class="stat"><div class="stat__num">${cost:.4}</div><div class="stat__label">Est. cost</div></div>
</div>"##,
        total = stats.total,
        cached = stats.cached,
        rate = stats.hit_rate_pct(),
        size = cache_size,
        tokens = stats.prompt_tokens + stats.completion_tokens,
        cost = stats.cost_usd,
    )
}

/// The all-owners key table: each key's owner, usage, estimated cost, and (for active keys) a
/// budget form that can set/clear the monthly cap on ANY owner's key. All text is escaped.
fn render_all_keys(keys: &[ApiKey], usage: &HashMap<&str, &KeyUsage>, csrf: &str) -> String {
    if keys.is_empty() {
        return "<div class=\"log-empty\">No API keys across any owner yet.</div>".to_string();
    }
    keys.iter()
        .map(|k| {
            let u = usage.get(k.id.as_str());
            let (requests, ptok, ctok, cost) = match u {
                Some(u) => (u.requests, u.prompt_tokens, u.completion_tokens, u.cost_usd),
                None => (0, 0, 0, 0.0),
            };
            let state_badge = if k.is_active() {
                "<span class=\"state-badge state-badge--open\">active</span>"
            } else {
                "<span class=\"state-badge state-badge--closed\">revoked</span>"
            };
            let budget = if k.is_active() {
                render_budget_form(k, csrf)
            } else {
                String::new()
            };
            format!(
                r##"<li class="key-item">
  <div class="key-item__head">
    <span class="key-item__name">{name}</span>
    {state_badge}
  </div>
  <span class="key-item__meta">owner <code>{owner}</code> · <code>{id}</code> · created {created}</span>
  <span class="key-item__meta">{requests} requests · {ptok} / {ctok} tokens · est. ${cost:.4}</span>
  {budget}
</li>"##,
                name = esc(&k.name),
                state_badge = state_badge,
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

/// The cache admin card: a purge-by-owner form and a purge-everything form (destructive). Both are
/// CSRF-protected and confirm before firing.
fn render_cache_admin(csrf: &str) -> String {
    format!(
        r##"<section class="card">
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
