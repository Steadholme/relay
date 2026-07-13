//! Asset-management surfaces layered on top of the base gateway (the new-api "AI Asset Management"
//! core, native Rust):
//!
//! - USER: `POST /redeem` — a signed-in user redeems a gift/recharge code into their credit balance
//!   (single-use, race-safe, audited). The console (`/`) renders the balance + redeem form.
//! - ADMIN (`require_admin` on every route):
//!   - `GET  /admin/logs` — the request-log query view (owner/key + model + status filters, window,
//!     keyset pagination — one query).
//!   - `POST /admin/credits/adjust` — grant/deduct any user's balance with an audited reason.
//!   - `POST /admin/redemptions` — batch-generate N codes of amount X (shown ONCE, exportable).
//!   - `POST /admin/redemptions/disable` — disable an active code.
//!   - `POST /admin/ratios[/delete]` — per-GROUP cost multiplier CRUD.
//!   - `POST /admin/aliases[/delete]` — model ALIAS CRUD.
//!
//! Every state-changing POST is double-submit CSRF protected and emits an [`AuditEvent`]; all
//! owner/remote strings are HTML-escaped on render. All new tables empty => today's behavior.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::audit::AuditEvent;
use crate::auth;
use crate::error::AppError;
use crate::handlers::rl_chart::{rl_bar_cell, rl_cat_index, rl_rank};
use crate::handlers::v1::window_secs;
use crate::handlers::{esc, fmt_ts, html_with_csrf, json_error, json_ok, page, redirect, Section};
use crate::model::{
    GroupRatio, LogEntry, LogFilter, ModelAlias, OwnerUsage, Redemption, UserCredit,
};
use crate::{now_secs, random_alnum, AppState};

/// Rows per admin-log page (a `+1` peek fetches whether an older page exists).
const LOG_PAGE_SIZE: i64 = 50;
/// Hard cap on how many codes one batch-generate call mints.
const MAX_REDEMPTION_BATCH: i64 = 500;
/// Redemption-code length (62-symbol alphabet).
const REDEMPTION_CODE_LEN: usize = 24;

/// Micro-USD rendered as a 4-decimal USD figure.
fn usd(micro: i64) -> String {
    format!("${:.4}", micro as f64 / 1_000_000.0)
}

/// The shared "session token expired" `BadRequest` for a failed double-submit check.
fn csrf_error() -> AppError {
    AppError::BadRequest("Your session token expired. Reload the page and try again.".to_string())
}

// ===========================================================================
// USER: POST /redeem — credit a code into the caller's balance
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct RedeemForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub code: String,
}

pub async fn redeem_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RedeemForm>,
) -> Result<Response, AppError> {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
    }
    let who = auth::identity(&headers);
    let code = form.code.trim();
    if code.is_empty() {
        return Err(AppError::BadRequest("Enter a redemption code.".to_string()));
    }
    match state
        .store
        .redeem_code(code, &who.subject, now_secs())
        .await?
    {
        Some(amount) => {
            state.audit.emit(AuditEvent::notice(
                "relay.redeem",
                &who.email,
                code,
                &format!("redeemed code for {} micro-USD", amount),
            ));
            Ok(redirect("/"))
        }
        // Missing / already used / disabled — indistinguishable by design.
        None => Err(AppError::BadRequest(
            "That code is invalid, already used, or disabled.".to_string(),
        )),
    }
}

/// `POST /redeem.json` — JSON sibling of [`redeem_submit`] (progressive enhancement). Same
/// double-submit CSRF + single-use redemption + audit as the form route; returns the credited
/// amount and the new balance so the wallet updates in place (with a restrained success cue) rather
/// than reloading. The form route is unchanged (no-JS users still redeem via the POST/redirect).
pub async fn redeem_json(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RedeemForm>,
) -> Response {
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Your session token expired. Reload the page.",
        );
    }
    let who = auth::identity(&headers);
    let code = form.code.trim();
    if code.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "Enter a redemption code.");
    }
    match state
        .store
        .redeem_code(code, &who.subject, now_secs())
        .await
    {
        Ok(Some(amount)) => {
            state.audit.emit(AuditEvent::notice(
                "relay.redeem",
                &who.email,
                code,
                &format!("redeemed code for {} micro-USD", amount),
            ));
            let balance = state
                .store
                .find_user_credit(&who.subject)
                .await
                .ok()
                .flatten()
                .map(|c| c.balance_micro)
                .unwrap_or(amount);
            json_ok(serde_json::json!({
                "ok": true,
                "amount_micro": amount,
                "balance_micro": balance,
                "balance_usd": usd(balance),
            }))
        }
        // Missing / already used / disabled — indistinguishable by design.
        Ok(None) => json_error(
            StatusCode::BAD_REQUEST,
            "That code is invalid, already used, or disabled.",
        ),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

// ===========================================================================
// ADMIN: GET /admin/logs — request-log query view
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct LogQuery {
    #[serde(default)]
    pub term: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub window: String,
    /// Keyset cursor: return rows older than this created_at.
    #[serde(default)]
    pub before_ts: String,
    #[serde(default)]
    pub before_id: String,
}

pub async fn logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LogQuery>,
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

    let (win_label, win_secs) = window_secs(&q.window);
    let since = now_secs() - win_secs;
    let status = match q.status.trim() {
        "ok" => "ok",
        "error" => "error",
        _ => "",
    };
    let cursor_created_at = q.before_ts.trim().parse::<i64>().unwrap_or(0).max(0);
    let filter = LogFilter {
        term: q.term.trim().chars().take(120).collect(),
        model: q.model.trim().chars().take(120).collect(),
        status: status.to_string(),
        since,
        cursor_created_at,
        cursor_id: q.before_id.trim().to_string(),
        // Fetch one extra row to detect whether an older page exists.
        limit: LOG_PAGE_SIZE + 1,
    };
    let mut rows = state.store.query_logs(&filter).await.unwrap_or_default();
    let has_more = rows.len() as i64 > LOG_PAGE_SIZE;
    if has_more {
        rows.truncate(LOG_PAGE_SIZE as usize);
    }
    let body = render_logs_page(&filter, win_label, &rows, has_more);
    let csrf = auth::new_csrf_token();
    Ok(html_with_csrf(
        StatusCode::OK,
        page(
            Section::AdminLogs,
            "Request Logs",
            Some(&who.email),
            theme,
            loc,
            &body,
        ),
        &csrf,
    ))
}

// ===========================================================================
// ADMIN: POST /admin/credits/adjust — grant/deduct a user's balance (audited)
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct CreditForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub owner_sub: String,
    /// Signed micro-USD adjustment (may be negative to deduct).
    #[serde(default)]
    pub amount_micro: String,
    #[serde(default)]
    pub reason: String,
}

pub async fn adjust_credit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<CreditForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
    }
    let who = auth::identity(&headers);
    let owner: String = form.owner_sub.trim().chars().take(128).collect();
    if owner.is_empty() {
        return Err(AppError::BadRequest(
            "An owner subject is required.".to_string(),
        ));
    }
    let amount = form.amount_micro.trim().parse::<i64>().map_err(|_| {
        AppError::BadRequest("Enter an integer micro-USD amount (may be negative).".to_string())
    })?;
    let reason: String = form.reason.trim().chars().take(200).collect();
    let new_balance = state
        .store
        .adjust_user_credit(&owner, amount, now_secs())
        .await?;
    tracing::info!(
        admin = who.email,
        owner,
        amount,
        new_balance,
        "admin credit adjust"
    );
    state.audit.emit(AuditEvent::notice(
        "relay.credit_adjust",
        &who.email,
        &owner,
        &format!(
            "admin adjusted credit by {amount} micro-USD (new balance {new_balance}); reason: {}",
            if reason.is_empty() { "(none)" } else { &reason }
        ),
    ));
    Ok(redirect("/admin"))
}

// ===========================================================================
// ADMIN: POST /admin/redemptions — batch-generate codes (shown once)
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct RedemptionForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub count: String,
    /// Per-code amount in micro-USD.
    #[serde(default)]
    pub amount_micro: String,
}

pub async fn create_redemptions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RedemptionForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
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
    let count = form
        .count
        .trim()
        .parse::<i64>()
        .unwrap_or(0)
        .clamp(1, MAX_REDEMPTION_BATCH);
    let amount = form.amount_micro.trim().parse::<i64>().unwrap_or(0);
    if amount <= 0 {
        return Err(AppError::BadRequest(
            "Enter a positive per-code amount in micro-USD.".to_string(),
        ));
    }
    let now = now_secs();
    let mut codes: Vec<String> = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let code = random_alnum(REDEMPTION_CODE_LEN);
        let redemption = Redemption {
            code: code.clone(),
            amount_micro: amount,
            created_by: who.subject.clone(),
            redeemed_by: String::new(),
            redeemed_at: 0,
            status: Redemption::ACTIVE.to_string(),
            created_at: now,
        };
        match state.store.create_redemption(&redemption).await {
            Ok(()) => codes.push(code),
            Err(e) => tracing::warn!(error = %e, "redemption insert failed — skipped"),
        }
    }
    tracing::info!(
        admin = who.email,
        minted = codes.len(),
        amount,
        "redemption codes generated"
    );
    state.audit.emit(AuditEvent::notice(
        "relay.redemption_create",
        &who.email,
        &codes.len().to_string(),
        &format!(
            "generated {} redemption codes of {} micro-USD each",
            codes.len(),
            amount
        ),
    ));
    let csrf = auth::new_csrf_token();
    let body = render_codes_reveal(&codes, amount);
    Ok(html_with_csrf(
        StatusCode::OK,
        page(
            Section::Admin,
            "Relay Admin",
            Some(&who.email),
            theme,
            loc,
            &body,
        ),
        &csrf,
    ))
}

/// The delete/disable form body (a bare code + CSRF; code in the body avoids URL-encoding).
#[derive(Debug, Deserialize)]
pub struct RedemptionDisableForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub code: String,
}

pub async fn disable_redemption(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RedemptionDisableForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
    }
    let who = auth::identity(&headers);
    let code = form.code.trim();
    let changed = state.store.disable_redemption(code).await?;
    if changed {
        state.audit.emit(AuditEvent::notice(
            "relay.redemption_disable",
            &who.email,
            code,
            "admin disabled a redemption code",
        ));
    }
    Ok(redirect("/admin"))
}

// ===========================================================================
// ADMIN: group ratios + model aliases (POST upsert / delete)
// ===========================================================================

#[derive(Debug, Deserialize)]
pub struct RatioForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub group: String,
    /// Multiplier in thousandths (1000 = 1.0x); blank / negative / unparseable => 1000.
    #[serde(default)]
    pub multiplier_milli: String,
}

pub async fn upsert_ratio(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RatioForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
    }
    let who = auth::identity(&headers);
    let group: String = form.group.trim().chars().take(64).collect();
    if group.is_empty() {
        return Err(AppError::BadRequest(
            "A group name is required.".to_string(),
        ));
    }
    let multiplier_milli = form
        .multiplier_milli
        .trim()
        .parse::<i64>()
        .unwrap_or(GroupRatio::IDENTITY_MILLI)
        .max(0);
    state
        .store
        .upsert_group_ratio(&GroupRatio {
            group_name: group.clone(),
            multiplier_milli,
        })
        .await?;
    state.audit.emit(AuditEvent::notice(
        "relay.ratio_upsert",
        &who.email,
        &group,
        &format!("set group multiplier to {multiplier_milli} milli"),
    ));
    Ok(redirect("/admin/routing"))
}

#[derive(Debug, Deserialize)]
pub struct GroupOnlyForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub group: String,
}

pub async fn delete_ratio(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<GroupOnlyForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
    }
    let who = auth::identity(&headers);
    let group = form.group.trim();
    if state.store.delete_group_ratio(group).await? {
        state.audit.emit(AuditEvent::notice(
            "relay.ratio_delete",
            &who.email,
            group,
            "admin removed a group multiplier",
        ));
    }
    Ok(redirect("/admin/routing"))
}

#[derive(Debug, Deserialize)]
pub struct AliasForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub alias: String,
    #[serde(default)]
    pub target: String,
}

pub async fn upsert_alias(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AliasForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
    }
    let who = auth::identity(&headers);
    let alias: String = form.alias.trim().chars().take(200).collect();
    let target: String = form.target.trim().chars().take(200).collect();
    if alias.is_empty() || target.is_empty() {
        return Err(AppError::BadRequest(
            "Both an alias and a target model are required.".to_string(),
        ));
    }
    state
        .store
        .upsert_model_alias(&ModelAlias {
            alias: alias.clone(),
            target: target.clone(),
        })
        .await?;
    state.audit.emit(AuditEvent::notice(
        "relay.alias_upsert",
        &who.email,
        &alias,
        &format!("aliased model to {target}"),
    ));
    Ok(redirect("/admin/routing"))
}

#[derive(Debug, Deserialize)]
pub struct AliasDeleteForm {
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub alias: String,
}

pub async fn delete_alias(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AliasDeleteForm>,
) -> Result<Response, AppError> {
    auth::require_admin(&headers)?;
    if !auth::verify_csrf(&headers, &form.csrf_token) {
        return Err(csrf_error());
    }
    let who = auth::identity(&headers);
    let alias = form.alias.trim();
    if state.store.delete_model_alias(alias).await? {
        state.audit.emit(AuditEvent::notice(
            "relay.alias_delete",
            &who.email,
            alias,
            "admin removed a model alias",
        ));
    }
    Ok(redirect("/admin/routing"))
}

// ===========================================================================
// Rendering — sections injected into the /admin dashboard + the logs page
// ===========================================================================

/// The Analytics "top consumers" ranking (per-owner rollup over the window). GROUP BY owner —
/// one aggregate query, highest-cost first.
pub fn render_analytics(by_owner: &[OwnerUsage]) -> String {
    let max_cost = by_owner
        .iter()
        .map(|u| u.cost_micro)
        .max()
        .unwrap_or(0)
        .max(1);
    let rows = if by_owner.is_empty() {
        r#"<tr><td colspan="4" class="muted">No usage in this window.</td></tr>"#.to_string()
    } else {
        by_owner
            .iter()
            .enumerate()
            .map(|(i, u)| {
                let cat = rl_cat_index(&u.owner_sub);
                let tile = odyssey::letter_tile(&u.owner_sub, &u.owner_sub);
                format!(
                    r##"<tr><td>{rank} {tile} <code>{owner}</code></td><td class="log__tokens">{req}</td><td class="log__tokens">{pt} / {ct}</td><td class="usage__cost">{cost}{bar}</td></tr>"##,
                    rank = rl_rank(i + 1),
                    tile = tile,
                    owner = esc(&u.owner_sub),
                    req = u.requests,
                    pt = u.prompt_tokens,
                    ct = u.completion_tokens,
                    cost = usd(u.cost_micro),
                    bar = rl_bar_cell(u.cost_micro, max_cost, cat),
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r##"<section class="card">
  <div class="card__head"><h2>Analytics · top consumers</h2></div>
  <div class="card__body--list">
    <table class="data">
      <thead><tr><th>User</th><th>Requests</th><th>Tokens (p/c)</th><th>Cost</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="card__body"><p class="muted"><a href="/admin/logs">Open the request logs →</a></p></div>
</section>"##,
        rows = rows,
    )
}

/// The Credits admin card: current balances (highest first) + an adjust form (signed micro-USD +
/// audited reason). All owner strings escaped.
pub fn render_credits_admin(credits: &[UserCredit], csrf: &str) -> String {
    let rows = if credits.is_empty() {
        r#"<tr><td colspan="3" class="muted">No credit balances yet.</td></tr>"#.to_string()
    } else {
        credits
            .iter()
            .map(|c| {
                format!(
                    r##"<tr><td><code>{owner}</code></td><td class="usage__cost">{bal}</td><td class="key-item__meta">{updated}</td></tr>"##,
                    owner = esc(&c.owner_sub),
                    bal = usd(c.balance_micro),
                    updated = if c.updated_at > 0 { esc(&fmt_ts(c.updated_at)) } else { "—".to_string() },
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r##"<section class="card">
  <div class="card__head"><h2>Credits</h2><span class="countpill">{count}</span></div>
  <div class="card__body--list">
    <table class="data">
      <thead><tr><th>User</th><th>Balance</th><th>Updated</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="card__body">
    <p class="muted">Adjust a user's balance (integer micro-USD; negative deducts). 1 000 000 = $1.</p>
    <form method="post" action="/admin/credits/adjust">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field">
        <label for="cr_owner">Owner subject</label>
        <input type="text" id="cr_owner" name="owner_sub" maxlength="128" placeholder="e.g. u_alice" autocomplete="off" required>
      </div>
      <div class="field">
        <label for="cr_amount">Amount (µ$, signed)</label>
        <input type="number" id="cr_amount" name="amount_micro" step="1" placeholder="e.g. 5000000 or -1000000" autocomplete="off" required>
      </div>
      <div class="field">
        <label for="cr_reason">Reason</label>
        <input type="text" id="cr_reason" name="reason" maxlength="200" placeholder="audited note" autocomplete="off">
      </div>
      <div class="actions"><button class="btn btn-primary" type="submit">Apply adjustment</button></div>
    </form>
  </div>
</section>"##,
        rows = rows,
        count = credits.len(),
        csrf = esc(csrf),
    )
}

/// The Redemptions admin card: a batch-generate form + the code list (masked value, status pill,
/// disable button on active codes). Plaintext codes are shown ONCE on generation (see
/// [`render_codes_reveal`]); the list never re-displays a full code.
pub fn render_redemptions(redemptions: &[Redemption], csrf: &str) -> String {
    let rows = if redemptions.is_empty() {
        r#"<tr><td colspan="4" class="muted">No redemption codes yet.</td></tr>"#.to_string()
    } else {
        redemptions
            .iter()
            .map(|r| {
                let status = match r.status.as_str() {
                    Redemption::ACTIVE => r#"<span class="pill pill-ok">active</span>"#,
                    Redemption::USED => r#"<span class="pill">used</span>"#,
                    _ => r#"<span class="pill pill-warn">disabled</span>"#,
                };
                let action = if r.is_active() {
                    format!(
                        r##"<form class="inline-form" method="post" action="/admin/redemptions/disable" onsubmit="return confirm('Disable this code? It can no longer be redeemed.');">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="code" value="{code}">
      <button class="btn btn-danger btn-sm" type="submit">Disable</button>
    </form>"##,
                        csrf = esc(csrf),
                        code = esc(&r.code),
                    )
                } else {
                    String::new()
                };
                let redeemer = if r.redeemed_by.is_empty() {
                    "—".to_string()
                } else {
                    format!("{} · {}", esc(&r.redeemed_by), esc(&fmt_ts(r.redeemed_at)))
                };
                format!(
                    r##"<tr>
  <td><code>{masked}</code> {status}</td>
  <td class="usage__cost">{amount}</td>
  <td class="key-item__meta">{redeemer}</td>
  <td>{action}</td>
</tr>"##,
                    masked = esc(&mask_code(&r.code)),
                    status = status,
                    amount = usd(r.amount_micro),
                    redeemer = redeemer,
                    action = action,
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r##"<section class="card">
  <div class="card__head"><h2>Redemption codes</h2><span class="countpill">{count}</span></div>
  <div class="card__body--list">
    <table class="data">
      <thead><tr><th>Code</th><th>Amount</th><th>Redeemed by</th><th></th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="card__body">
    <p class="muted">Generate a batch of single-use codes. Values are shown ONCE on the next screen — copy them then.</p>
    <form method="post" action="/admin/redemptions">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <div class="field">
        <label for="rd_count">How many</label>
        <input type="number" id="rd_count" name="count" min="1" max="500" step="1" value="10" autocomplete="off">
      </div>
      <div class="field">
        <label for="rd_amount">Amount each (µ$)</label>
        <input type="number" id="rd_amount" name="amount_micro" min="1" step="1" placeholder="e.g. 5000000 for $5" autocomplete="off" required>
      </div>
      <div class="actions"><button class="btn btn-primary" type="submit">Generate codes</button></div>
    </form>
  </div>
</section>"##,
        rows = rows,
        count = redemptions.len(),
        csrf = esc(csrf),
    )
}

/// The per-group ratios + model-aliases card (both CRUD tables + add forms). Escaped throughout.
pub fn render_ratios_aliases(ratios: &[GroupRatio], aliases: &[ModelAlias], csrf: &str) -> String {
    let ratio_rows = if ratios.is_empty() {
        r#"<tr><td colspan="3" class="muted">No group multipliers. Every group bills at 1.0x.</td></tr>"#.to_string()
    } else {
        ratios
            .iter()
            .map(|r| {
                format!(
                    r##"<tr>
  <td><span class="strong">{group}</span></td>
  <td>{x:.3}x <span class="key-item__meta">({milli} milli)</span></td>
  <td>
    <form class="inline-form" method="post" action="/admin/ratios/delete">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="group" value="{group_attr}">
      <button class="btn btn-danger btn-sm" type="submit">Delete</button>
    </form>
  </td>
</tr>"##,
                    group = esc(&r.group_name),
                    group_attr = esc(&r.group_name),
                    x = r.multiplier_milli as f64 / 1000.0,
                    milli = r.multiplier_milli,
                    csrf = esc(csrf),
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    let alias_rows = if aliases.is_empty() {
        r#"<tr><td colspan="3" class="muted">No model aliases. Client model names route unchanged.</td></tr>"#.to_string()
    } else {
        aliases
            .iter()
            .map(|a| {
                format!(
                    r##"<tr>
  <td><code>{alias}</code></td>
  <td>&rarr; <code>{target}</code></td>
  <td>
    <form class="inline-form" method="post" action="/admin/aliases/delete">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <input type="hidden" name="alias" value="{alias_attr}">
      <button class="btn btn-danger btn-sm" type="submit">Delete</button>
    </form>
  </td>
</tr>"##,
                    alias = esc(&a.alias),
                    alias_attr = esc(&a.alias),
                    target = esc(&a.target),
                    csrf = esc(csrf),
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    format!(
        r##"<section class="card">
  <div class="card__head"><h2>Group ratios &amp; model aliases</h2></div>
  <div class="layout">
    <div>
      <div class="card__body--list">
        <table class="data">
          <thead><tr><th>Group</th><th>Multiplier</th><th></th></tr></thead>
          <tbody>{ratio_rows}</tbody>
        </table>
      </div>
      <div class="card__body">
        <form method="post" action="/admin/ratios">
          <input type="hidden" name="csrf_token" value="{csrf}">
          <div class="field">
            <label for="rt_group">Group</label>
            <input type="text" id="rt_group" name="group" maxlength="64" placeholder="e.g. team-a" autocomplete="off" required>
          </div>
          <div class="field">
            <label for="rt_mult">Multiplier (milli, 1000 = 1.0x)</label>
            <input type="number" id="rt_mult" name="multiplier_milli" min="0" step="1" value="1000" autocomplete="off">
          </div>
          <div class="actions"><button class="btn btn-primary" type="submit">Save ratio</button></div>
        </form>
      </div>
    </div>
    <div>
      <div class="card__body--list">
        <table class="data">
          <thead><tr><th>Alias</th><th>Target</th><th></th></tr></thead>
          <tbody>{alias_rows}</tbody>
        </table>
      </div>
      <div class="card__body">
        <form method="post" action="/admin/aliases">
          <input type="hidden" name="csrf_token" value="{csrf}">
          <div class="field">
            <label for="al_alias">Alias (client model)</label>
            <input type="text" id="al_alias" name="alias" maxlength="200" placeholder="e.g. gpt-4" autocomplete="off" required>
          </div>
          <div class="field">
            <label for="al_target">Target (real model)</label>
            <input type="text" id="al_target" name="target" maxlength="200" placeholder="e.g. gpt-4o" autocomplete="off" required>
          </div>
          <div class="actions"><button class="btn btn-primary" type="submit">Save alias</button></div>
        </form>
      </div>
    </div>
  </div>
</section>"##,
        ratio_rows = ratio_rows,
        alias_rows = alias_rows,
        csrf = esc(csrf),
    )
}

/// The one-time reveal page after generating codes: an exportable textarea (one code per line).
fn render_codes_reveal(codes: &[String], amount: i64) -> String {
    let list = codes.iter().map(|c| esc(c)).collect::<Vec<_>>().join("\n");
    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Operations</span><h1>Redemption codes</h1><p>{n} codes of {amount} each. Copy them now; they will not be shown again.</p></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/admin">Back to operations</a></div>
</header>
<section class="card">
  <div class="card__head"><h2>Copy &amp; export</h2></div>
  <div class="card__body">
    <div class="token-reveal">
      <p class="token-reveal__label">Each line is one single-use code:</p>
      <textarea class="token-reveal__value" rows="{rows}" readonly style="width:100%;font-family:monospace;">{list}</textarea>
    </div>
  </div>
</section>"##,
        n = codes.len(),
        amount = esc(&usd(amount)),
        rows = codes.len().clamp(3, 24),
        list = list,
    )
}

/// The dedicated `/admin/logs` page: a GET filter form (owner/key term, model, status, window), the
/// results table, and a keyset "Load older" link when more rows exist.
fn render_logs_page(
    filter: &LogFilter,
    win_label: &str,
    rows: &[LogEntry],
    has_more: bool,
) -> String {
    let sel = |opt: &str, cur: &str| if opt == cur { " selected" } else { "" };
    let win_sel = |w: &str| if w == win_label { " selected" } else { "" };

    let table = if rows.is_empty() {
        r#"<div class="empty"><h3>No matching requests</h3><p>Adjust the filters or widen the window.</p></div>"#.to_string()
    } else {
        let body = rows
            .iter()
            .map(|r| {
                let status_pill = if r.status == "error" {
                    r#"<span class="pill pill-down">error</span>"#
                } else if r.cached {
                    r#"<span class="pill pill-ok">ok · cache</span>"#
                } else {
                    r#"<span class="pill pill-ok">ok</span>"#
                };
                format!(
                    r##"<tr>
  <td class="log__when">{when}</td>
  <td><code>{owner}</code><br><span class="key-item__meta">{name} · <code>{kid}</code></span></td>
  <td><code>{model}</code></td>
  <td class="log__tokens">{pt} / {ct}</td>
  <td class="usage__cost">{cost}</td>
  <td class="log__tokens">{ms} ms</td>
  <td>{status_pill}</td>
</tr>"##,
                    when = esc(&fmt_ts(r.created_at)),
                    owner = esc(&r.owner_sub),
                    name = esc(&r.key_name),
                    kid = esc(&r.api_key_id),
                    model = esc(&r.model),
                    pt = r.prompt_tokens,
                    ct = r.completion_tokens,
                    cost = usd(r.cost_micro),
                    ms = r.latency_ms,
                    status_pill = status_pill,
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r##"<table class="data">
  <thead><tr><th>Time</th><th>User</th><th>Model</th><th>Tokens (p/c)</th><th>Cost</th><th>Latency</th><th>Status</th></tr></thead>
  <tbody>{body}</tbody>
</table>"##,
            body = body,
        )
    };

    // Keyset "Load older" link: carry the current filters + the last row's (created_at, id) cursor.
    let pager = match (has_more, rows.last()) {
        (true, Some(last)) => format!(
            r##"<div class="actions"><a class="btn btn-secondary" href="{href}">Load older →</a></div>"##,
            href = esc(&format!(
                "/admin/logs?term={term}&model={model}&status={status}&window={win}&before_ts={ts}&before_id={id}",
                term = url_enc(&filter.term),
                model = url_enc(&filter.model),
                status = url_enc(&filter.status),
                win = win_label,
                ts = last.created_at,
                id = url_enc(&last.id),
            )),
        ),
        _ => String::new(),
    };

    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Operations</span><h1>Request logs</h1><p>Review request metadata across all workspaces. Prompt and response content is never stored.</p></div>
  <div class="rl-pagehead__actions"><a class="btn btn-secondary" href="/admin">Back to operations</a></div>
</header>
<section class="card">
  <div class="card__head"><h2>Filter</h2></div>
  <div class="card__body">
    <form method="get" action="/admin/logs">
      <div class="field">
        <label for="lf_term">Owner / key</label>
        <input type="text" id="lf_term" name="term" maxlength="120" value="{term}" placeholder="owner sub, key id, or key name" autocomplete="off">
      </div>
      <div class="field">
        <label for="lf_model">Model</label>
        <input type="text" id="lf_model" name="model" maxlength="120" value="{model}" placeholder="substring, e.g. gpt-4o" autocomplete="off">
      </div>
      <div class="field">
        <label for="lf_status">Status</label>
        <select id="lf_status" name="status">
          <option value=""{any_sel}>any</option>
          <option value="ok"{ok_sel}>ok</option>
          <option value="error"{err_sel}>error</option>
        </select>
      </div>
      <div class="field">
        <label for="lf_window">Window</label>
        <select id="lf_window" name="window">
          <option value="24h"{w24}>last 24h</option>
          <option value="7d"{w7}>last 7d</option>
          <option value="30d"{w30}>last 30d</option>
        </select>
      </div>
      <div class="actions"><button class="btn btn-primary" type="submit">Apply</button> <a class="btn btn-ghost" href="/admin/logs">Reset</a></div>
    </form>
  </div>
  <div class="card__body--list">{table}</div>
  <div class="card__body">{pager}</div>
</section>"##,
        term = esc(&filter.term),
        model = esc(&filter.model),
        any_sel = sel("", &filter.status),
        ok_sel = sel("ok", &filter.status),
        err_sel = sel("error", &filter.status),
        w24 = win_sel("24h"),
        w7 = win_sel("7d"),
        w30 = win_sel("30d"),
        table = table,
        pager = pager,
    )
}

/// Mask a redemption code for the list view: first 4 + last 2 chars for long codes, dots otherwise.
fn mask_code(code: &str) -> String {
    let n = code.chars().count();
    if n <= 6 {
        "••••".to_string()
    } else {
        let head: String = code.chars().take(4).collect();
        let tail: String = code.chars().skip(n - 2).collect();
        format!("{head}…{tail}")
    }
}

/// Minimal percent-encoding for query-string values (RFC 3986 unreserved kept verbatim). Keeps the
/// keyset pager + filter round-trip safe for arbitrary owner/model/id strings.
fn url_enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_code_hides_middle() {
        assert_eq!(mask_code("abcdefghij"), "abcd…ij");
        assert_eq!(mask_code("short"), "••••");
    }

    #[test]
    fn url_enc_escapes_reserved() {
        assert_eq!(url_enc("a b/c&d"), "a%20b%2Fc%26d");
        assert_eq!(url_enc("plain-ID_1.2~x"), "plain-ID_1.2~x");
    }

    #[test]
    fn usd_formats_micro() {
        assert_eq!(usd(1_000_000), "$1.0000");
        assert_eq!(usd(2500), "$0.0025");
    }
}
