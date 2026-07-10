//! The SSO web console (`ai.w33d.xyz/`): API-key management + usage at a glance.
//!
//! Mounted behind the gateway `auth=sso` route — the identity is taken from the injected
//! `X-Auth-Subject` / `X-Auth-Email` (Relay trusts these; it is internal-only). The console shows
//! the signed-in user's keys (create / revoke), recent request log, cache hit-rate, and the
//! upstream status. A freshly minted key's plaintext is shown EXACTLY ONCE; only its SHA-256 hash
//! is stored. Every POST is double-submit CSRF protected.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::audit::AuditEvent;
use crate::auth::{self, Identity};
use crate::config::{DAY_SECS, STUB_MODEL};
use crate::error::AppError;
use crate::handlers::dashboard::{self, RankRow};
use crate::handlers::rl_chart::rl_cat_index;
use crate::handlers::v1::window_secs;
use crate::handlers::{
    esc, fmt_ts, html_with_csrf, json_error, json_ok, page, redirect, short, Section,
};
use crate::model::{ApiKey, KeyUsage, RequestLog};
use crate::{now_secs, random_alnum, AppState};

const KEY_ID_LEN: usize = 16;

// ===========================================================================
// GET / — console dashboard
// ===========================================================================

pub async fn index(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DashboardQuery>,
) -> Response {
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
    render_msg(&state, &who, theme, loc, &csrf, Reveal::None, &q.window, &q.chart).await
}

#[derive(Debug, Deserialize)]
pub struct DashboardQuery {
    #[serde(default)]
    pub window: String,
    #[serde(default)]
    pub chart: String,
}

// ===========================================================================
// POST /keys — mint an API key (plaintext shown once)
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct CreateForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub name: String,
    /// Optional token GROUP scoping which channels this key may route through. Blank (the default)
    /// = unrestricted, so an omitted field is fully backward compatible.
    #[serde(default)]
    pub group: String,
    /// Optional per-token spend cap in micro-USD; blank / `-1` / unparseable => unlimited.
    #[serde(default)]
    pub quota: String,
    /// Optional expiry in DAYS from now; blank / `0` / unparseable => never expires.
    #[serde(default)]
    pub expires_days: String,
}

pub async fn create_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreateForm>,
) -> Result<Response, AppError> {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and submit again.".to_string(),
        ));
    }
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
    let name = form.name.trim();
    let csrf = auth::new_csrf_token();
    if name.is_empty() {
        return Ok(render_msg(
            &state,
            &who,
            theme,
            loc,
            &csrf,
            Reveal::Error("Key name cannot be empty."),
            "",
            "",
        )
        .await);
    }

    // Optional per-token quota: blank / negative / unparseable => -1 (unlimited).
    let token_quota = match form.quota.trim().parse::<i64>() {
        Ok(q) if q >= 0 => q,
        _ => -1,
    };
    // Optional expiry: N days from now (blank / <= 0 / unparseable => 0 = never).
    let expires_at = match form.expires_days.trim().parse::<i64>() {
        Ok(days) if days > 0 => now_secs() + days * DAY_SECS,
        _ => 0,
    };

    // Mint the secret, persist ONLY its hash, then reveal the secret exactly once.
    let secret = auth::new_api_key_secret();
    let key = ApiKey {
        id: format!("ak_{}", random_alnum(KEY_ID_LEN)),
        name: name.chars().take(100).collect(),
        key_hash: auth::hash_token(&secret),
        owner_sub: who.subject.clone(),
        created_at: now_secs(),
        revoked_at: 0,
        budget_tokens: 0,
        budget_usd: 0.0,
        group: form.group.trim().chars().take(64).collect(),
        token_quota,
        expires_at,
    };
    state.store.create_api_key(&key).await?;
    tracing::info!(owner = who.subject, key = key.id, "api key minted");
    state.audit.emit(AuditEvent::notice(
        "relay.key_create",
        &who.email,
        &key.id,
        "api key minted",
    ));

    Ok(render_msg(&state, &who, theme, loc, &csrf, Reveal::Secret(&secret), "", "").await)
}

// ===========================================================================
// POST /keys/{id}/revoke
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    #[serde(default)]
    pub csrf_token: String,
}

pub async fn revoke_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<RevokeForm>,
) -> Result<Response, AppError> {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(AppError::BadRequest(
            "Your session token expired. Reload the page and try again.".to_string(),
        ));
    }
    let who = auth::identity(&headers);
    // Ownership-scoped: a user can only revoke their own keys.
    let changed = state
        .store
        .revoke_api_key(&id, &who.subject, now_secs())
        .await?;
    if changed {
        state.audit.emit(AuditEvent::notice(
            "relay.key_revoke",
            &who.email,
            &id,
            "api key revoked",
        ));
    }
    Ok(redirect("/"))
}

/// `POST /keys/{id}/revoke.json` — JSON sibling of [`revoke_key`] (progressive enhancement). Same
/// double-submit CSRF + owner scope + audit as the form route; returns a small JSON envelope so the
/// key card can flip to "revoked" in place without a full-page reload. The form route is unchanged.
pub async fn revoke_key_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<RevokeForm>,
) -> Response {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let who = auth::identity(&headers);
    match state
        .store
        .revoke_api_key(&id, &who.subject, now_secs())
        .await
    {
        Ok(changed) => {
            if changed {
                state.audit.emit(AuditEvent::notice(
                    "relay.key_revoke",
                    &who.email,
                    &id,
                    "api key revoked",
                ));
            }
            json_ok(serde_json::json!({ "ok": true, "revoked": changed }))
        }
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

// ===========================================================================
// POST /keys/{id}/budget — set the monthly token/USD budget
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
    // Ownership-scoped: a user can only budget their own keys.
    let changed = state
        .store
        .set_api_key_budget(&id, &who.subject, budget_tokens, budget_usd)
        .await?;
    if changed {
        state.audit.emit(AuditEvent::notice(
            "relay.key_budget",
            &who.email,
            &id,
            "api key budget updated",
        ));
    }
    Ok(redirect("/"))
}

// ===========================================================================
// Rendering
// ===========================================================================

/// What (if anything) to surface in the banner above the dashboard after a POST.
enum Reveal<'a> {
    None,
    Secret(&'a str),
    Error(&'a str),
}

/// Render the dashboard with a freshly minted secret / error banner.
async fn render_msg(
    state: &AppState,
    who: &Identity,
    theme: &str,
    locale: odyssey::Locale,
    csrf: &str,
    reveal: Reveal<'_>,
    window: &str,
    chart: &str,
) -> Response {
    let status = match reveal {
        Reveal::Error(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::OK,
    };
    let body = build_dashboard(state, who, csrf, &reveal, window, chart).await;
    html_with_csrf(
        status,
        page(Section::Console, "Relay", Some(&who.email), theme, locale, &body),
        csrf,
    )
}

async fn build_dashboard(
    state: &AppState,
    who: &Identity,
    csrf: &str,
    reveal: &Reveal<'_>,
    window: &str,
    chart: &str,
) -> String {
    let keys = state
        .store
        .list_api_keys(&who.subject)
        .await
        .unwrap_or_default();
    let log = state
        .store
        .list_request_log(&who.subject)
        .await
        .unwrap_or_default();
    let usage = state
        .store
        .usage_by_key(&who.subject)
        .await
        .unwrap_or_default();
    let credit = state
        .store
        .find_user_credit(&who.subject)
        .await
        .ok()
        .flatten();

    let (win_label, win_secs) = window_secs(window);
    let now = now_secs();
    let since = now - win_secs;
    let chart_since = if win_label == "24h" {
        now - DAY_SECS * 7
    } else {
        since
    };
    let window_daily = state
        .store
        .daily_usage_since(since, Some(&who.subject))
        .await
        .unwrap_or_default();
    let spark_daily = state
        .store
        .daily_usage_since(now - DAY_SECS * 14, Some(&who.subject))
        .await
        .unwrap_or_default();
    let chart_daily_model = state
        .store
        .daily_model_usage_since(chart_since, Some(&who.subject))
        .await
        .unwrap_or_default();
    let rank_daily_model = state
        .store
        .daily_model_usage_since(since, Some(&who.subject))
        .await
        .unwrap_or_default();
    let key_rollup = usage_for_keys_since(state, &keys, since).await;
    let minute = usage_for_keys_since(state, &keys, now - 60).await;

    let mut metrics = dashboard::metrics_from_daily(&window_daily);
    metrics.rpm = minute.iter().map(|u| u.requests).sum();
    metrics.tpm = minute
        .iter()
        .map(|u| u.prompt_tokens + u.completion_tokens)
        .sum();

    let banner = render_banner(reveal);
    let stat_grid = dashboard::render_stat_tiles(win_label, &spark_daily, &metrics, now);
    let model_rows = dashboard::model_rank_rows_from_daily(&rank_daily_model);
    let consumer_rows = key_rank_rows(&key_rollup, &keys);
    let analytics_panel = dashboard::render_analytics_panel(
        "/",
        win_label,
        chart,
        &chart_daily_model,
        &model_rows,
        &consumer_rows,
        now,
    );
    let key_list = render_keys(&keys, &key_rollup, csrf);
    let log_table = render_log(&log);
    let usage_table = render_usage(&usage, &keys);
    let wallet = render_wallet(credit.as_ref(), csrf);

    let upstream = esc(&state.config.upstream_label());
    let model_hint = match &state.config.upstream {
        Some(_) => "Calls forward to the configured upstream model gateway.".to_string(),
        None => format!(
            "No upstream configured — requests are served by the deterministic <code>{}</code> \
             stub so the estate stays functional offline.",
            esc(STUB_MODEL)
        ),
    };

    let main_col = odyssey::raw(format!(
        r##"<section class="card">
  <div class="card__head"><h2>Recent requests</h2></div>
  <div class="card__body--list">{log_table}</div>
</section>
<section class="card">
  <div class="card__head"><h2>Per-key usage</h2></div>
  <div class="card__body--list">{usage_table}</div>
</section>"##,
        log_table = log_table,
        usage_table = usage_table,
    ));
    let side_col = odyssey::raw(format!(
        r##"{wallet}
<section class="card">
  <div class="card__head"><h2>Your API keys</h2></div>
  <div class="card__body">
    <ul class="key-list">{key_list}</ul>
  </div>
</section>
<section class="card">
  <div class="card__head"><h2>Create key</h2></div>
  <div class="card__body">
    <form method="post" action="/keys">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field">
        <label for="name">Key name</label>
        <input type="text" id="name" name="name" maxlength="100" placeholder="e.g. grimoire" autocomplete="off" required>
      </div>
      <details class="rl-adv">
        <summary>Advanced scope</summary>
        <div class="field">
          <label for="group">Token group <span class="key-item__meta">(optional)</span></label>
          <input type="text" id="group" name="group" maxlength="64" placeholder="blank = any channel" autocomplete="off">
          <p class="hint">Restrict this key to channels in the same group. Blank = unrestricted.</p>
        </div>
        <div class="field">
          <label for="quota">Spend cap <span class="key-item__meta">(µ$, optional)</span></label>
          <input type="number" id="quota" name="quota" min="0" step="1" placeholder="blank = unlimited" autocomplete="off">
          <p class="hint">Per-token lifetime cap in micro-USD (1 000 000 = $1). Blank = unlimited.</p>
        </div>
        <div class="field">
          <label for="expires_days">Expires in <span class="key-item__meta">(days, optional)</span></label>
          <input type="number" id="expires_days" name="expires_days" min="0" step="1" placeholder="blank = never" autocomplete="off">
          <p class="hint">Auto-expire this key after N days. Blank = never expires.</p>
        </div>
      </details>
      <div class="actions"><button class="btn btn-primary" type="submit">Create key</button></div>
    </form>
  </div>
</section>
<section class="card">
  <div class="card__head"><h2>Upstream</h2></div>
  <div class="card__body">
    <p class="upstream-line"><span class="upstream-line__label">Target</span> {upstream_chip} <code>{upstream}</code></p>
    <p class="muted">{model_hint}</p>
  </div>
</section>"##,
        wallet = wallet,
        key_list = key_list,
        csrf = esc(csrf),
        upstream = upstream,
        upstream_chip = if state.config.upstream.is_some() {
            r#"<span class="chip chip--dot pill-ok">live</span>"#.to_string()
        } else {
            r#"<span class="chip chip--dot pill-neutral">stub</span>"#.to_string()
        },
        model_hint = model_hint,
    ));
    let layout = odyssey::layout_split(main_col, side_col);

    format!(
        r##"<div class="masthead">
  <p class="masthead__eyebrow">SOVEREIGN LLM GATEWAY</p>
  <h1 class="masthead__title">Relay</h1>
  <p class="masthead__tagline">Sovereign OpenAI-compatible LLM gateway for {email}. Call <code>POST /v1/chat/completions</code> with one of your keys as <code>Authorization: Bearer …</code>.</p>
  <div class="masthead__actions"><a class="btn btn-primary" href="#name">Create key</a><button class="copy-btn" type="button" data-copy="curl -s https://relay.w33d.xyz/v1/chat/completions -H 'Authorization: Bearer relay_sk_...' -H 'Content-Type: application/json'">Copy curl</button></div>
</div>
		{banner}
		{stat_grid}
		{analytics_panel}
		{layout}"##,
        email = esc(&who.email),
        banner = banner,
        stat_grid = stat_grid,
        analytics_panel = analytics_panel,
        layout = layout,
    )
}

async fn usage_for_keys_since(state: &AppState, keys: &[ApiKey], since: i64) -> Vec<KeyUsage> {
    let mut out = Vec::new();
    for key in keys {
        match state.store.usage_for_key_since(&key.id, since).await {
            Ok(u) if u.requests > 0 => out.push(u),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, key = %key.id, "key window usage rollup failed"),
        }
    }
    out
}

fn key_rank_rows(usage: &[KeyUsage], keys: &[ApiKey]) -> Vec<RankRow> {
    let mut rows = usage
        .iter()
        .map(|u| {
            let key = keys.iter().find(|k| k.id == u.api_key_id);
            let label = key
                .map(|k| k.name.clone())
                .unwrap_or_else(|| u.api_key_id.clone());
            RankRow {
                label,
                meta: u.api_key_id.clone(),
                requests: u.requests,
                tokens: u.prompt_tokens + u.completion_tokens,
                cost_micro: u.cost_micro,
            }
        })
        .collect::<Vec<_>>();
    rows.sort_by(|a, b| {
        b.cost_micro
            .cmp(&a.cost_micro)
            .then_with(|| b.requests.cmp(&a.requests))
            .then_with(|| a.label.cmp(&b.label))
    });
    rows
}

/// The wallet card: the caller's current CREDIT balance (only when a credit row exists) and a
/// "Redeem a code" form. When no credit row exists the balance line is omitted (the user is on the
/// per-key budget path) but the redeem form still shows, so redeeming a code creates the balance.
fn render_wallet(credit: Option<&crate::model::UserCredit>, csrf: &str) -> String {
    let balance_line = match credit {
        Some(c) => format!(
            r#"<div class="rl-kpi__val"><code data-redeem-balance>${:.4}</code></div>"#,
            c.balance_micro as f64 / 1_000_000.0
        ),
        None => {
            r#"<p class="muted">No credit balance yet. Redeem a code to start one.</p>"#.to_string()
        }
    };
    format!(
        r##"<section class="card">
  <div class="card__head"><h2>Credits</h2></div>
  <div class="card__body">
    {balance_line}
    <form class="budget-form" method="post" action="/redeem" data-relay-redeem>
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field">
        <label for="code">Redeem a code</label>
        <input type="text" id="code" name="code" maxlength="64" placeholder="paste a redemption code" autocomplete="off" required>
      </div>
      <div class="actions"><button class="btn btn-secondary" type="submit">Redeem</button></div>
    </form>
  </div>
</section>"##,
        balance_line = balance_line,
        csrf = esc(csrf),
    )
}

fn render_banner(reveal: &Reveal<'_>) -> String {
    match reveal {
        Reveal::None => String::new(),
        Reveal::Error(msg) => {
            format!(
                "<div class=\"alert alert-danger\" role=\"alert\">{}</div>",
                esc(msg)
            )
        }
        Reveal::Secret(secret) => format!(
            r##"<div class="token-reveal">
  <p class="token-reveal__label">New API key — copy it now, it will not be shown again:</p>
  <code class="token-reveal__value">{secret}</code>
</div>"##,
            secret = esc(secret),
        ),
    }
}

/// Per-key usage + estimated-cost table. Key ids are mapped back to their human names from the
/// caller's key list; cost is shown only as an estimate (it is `$0.0000` until `RELAY_PRICE_MAP`
/// is configured). All text is HTML-escaped.
fn render_usage(usage: &[KeyUsage], keys: &[ApiKey]) -> String {
    if usage.is_empty() {
        return "<div class=\"log-empty\">No usage yet. Per-key token totals and estimated cost will appear here.</div>".to_string();
    }
    let name_of = |id: &str| -> String {
        keys.iter()
            .find(|k| k.id == id)
            .map(|k| k.name.clone())
            .unwrap_or_else(|| id.to_string())
    };
    let rows = usage
        .iter()
        .map(|u| {
            format!(
                r##"<tr>
  <td class="usage__key">{name} <span class="key-item__meta"><code>{id}</code></span></td>
  <td class="log__tokens">{requests}</td>
  <td class="log__tokens">{ptok} / {ctok}</td>
  <td class="usage__cost">${cost:.4}</td>
</tr>"##,
                name = esc(&name_of(&u.api_key_id)),
                id = esc(&u.api_key_id),
                requests = u.requests,
                ptok = u.prompt_tokens,
                ctok = u.completion_tokens,
                cost = u.cost_usd,
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r##"<table class="log-table">
  <thead><tr><th>Key</th><th>Requests</th><th>Tokens (p/c)</th><th>Est. cost</th></tr></thead>
  <tbody>{rows}</tbody>
</table>"##,
        rows = rows,
    )
}

fn render_keys(keys: &[ApiKey], usage: &[KeyUsage], csrf: &str) -> String {
    if keys.is_empty() {
        return "<li class=\"key-item key-item--empty\">No API keys yet. Create one to call the gateway.</li>".to_string();
    }
    let now = now_secs();
    let max_requests = usage.iter().map(|u| u.requests).max().unwrap_or(0).max(1);
    keys.iter()
        .map(|k| {
            let state_badge = key_status_pill(k, now);
            let row_usage = usage.iter().find(|u| u.api_key_id == k.id);
            let used_requests = row_usage.map(|u| u.requests).unwrap_or(0);
            let pct = (used_requests * 100 / max_requests).clamp(0, 100);
            let usage_line = row_usage
                .map(|u| {
                    format!(
                        r#"<div class="meter" title="{requests} requests"><span class="meter__fill" style="width:{pct}%"></span></div>"#,
                        requests = u.requests,
                        pct = pct,
                    )
                })
                .unwrap_or_default();
            let playground = format!(
                r#"<a class="btn btn-ghost btn-sm" href="/playground?key={id}">Playground</a>"#,
                id = esc(&k.id)
            );
            let (action, budget) = if k.is_active() {
                (
                    format!(
                        r##"<form class="inline-form" method="post" action="/keys/{id}/revoke" data-relay-revoke onsubmit="return confirm('Revoke this key? Clients using it will immediately get 401.');">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <button class="btn btn-danger btn-sm" type="submit">Revoke</button>
    </form>"##,
                        id = esc(&k.id),
                        csrf = esc(csrf),
                    ),
                    render_budget_form(k, csrf),
                )
            } else {
                (String::new(), String::new())
            };
            let revoked = if k.is_active() { "" } else { " rl-key--revoked" };
            let tile = odyssey::letter_tile(&k.name, &k.id);
            format!(
                r##"<li class="rl-key{revoked}" data-key-row="{id}">
  {tile}
  <div class="rl-key__body">
    <div class="key-item__head">
      <span class="key-item__name">{name}</span>
      {state_badge}
      {action}
      {playground}
    </div>
    <span class="rl-key__id"><span class="rl-copy"><code data-copy>{id}</code></span> · created {created}</span>
    {scope}
    {usage_line}
    {budget}
  </div>
</li>"##,
                revoked = revoked,
                tile = tile,
                name = esc(&k.name),
                state_badge = state_badge,
                action = action,
                playground = playground,
                id = esc(&k.id),
                created = esc(&fmt_ts(k.created_at)),
                scope = render_key_scope(k),
                usage_line = usage_line,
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

/// A compact meta line describing a key's per-token scope (group / spend quota / expiry). Renders
/// the empty string when all three are at their defaults, so a pre-existing key's card is unchanged.
fn render_key_scope(k: &ApiKey) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !k.group.is_empty() {
        parts.push(format!(
            r#"<span class="chip chip--outline">group {}</span>"#,
            esc(&k.group)
        ));
    }
    if k.has_token_quota() {
        parts.push(format!(
            r#"<span class="chip chip--outline">quota ${:.4}</span>"#,
            k.token_quota as f64 / 1_000_000.0
        ));
    }
    if k.expires_at != 0 {
        parts.push(format!(
            r#"<span class="chip chip--outline">expires {}</span>"#,
            esc(&fmt_ts(k.expires_at))
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="rl-key__scope">{}</div>"#, parts.join(""))
    }
}

/// Inline "monthly budget" form for one active key. Shows the current limits (or "unlimited") and
/// lets the owner set a token and/or USD cap; a `0`/blank field means unlimited. CSRF-protected.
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
        r##"<form class="budget-form" method="post" action="/keys/{id}/budget">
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

fn render_log(log: &[RequestLog]) -> String {
    if log.is_empty() {
        return "<div class=\"log-empty\">No requests yet. Calls to <code>/v1/chat/completions</code> will appear here.</div>".to_string();
    }
    let rows = log
        .iter()
        .map(|r| {
            let badge = if r.cached {
                "<span class=\"cache-badge cache-badge--hit\">cache</span>"
            } else {
                "<span class=\"cache-badge cache-badge--miss\">live</span>"
            };
            let cat = rl_cat_index(&r.model);
            format!(
                r##"<tr>
  <td class="log__when">{when}</td>
  <td class="log__model"><span class="rl-modelchip rl-cat-{cat}">{model}</span></td>
  <td>{badge}</td>
  <td class="log__tokens">{ptok} / {ctok}</td>
  <td class="log__hash"><code>{hash}</code></td>
</tr>"##,
                when = esc(&fmt_ts(r.created_at)),
                model = esc(&r.model),
                cat = cat,
                badge = badge,
                ptok = r.prompt_tokens,
                ctok = r.completion_tokens,
                hash = esc(&short(&r.prompt_hash, 12)),
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r##"<div class="rl-logwrap"><table class="log-table">
  <caption>last {count} requests</caption>
  <thead><tr><th>Time</th><th>Model</th><th>Source</th><th>Tokens (p/c)</th><th>Prompt hash</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"##,
        count = log.len(),
        rows = rows,
    )
}
