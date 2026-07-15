//! HTTP handlers + shared server-render helpers.
//!
//! - [`health`] — unauthenticated liveness probe (`/healthz`).
//! - [`console`] — the SSO web console: API-key list/create/revoke, recent request log, cache
//!   hit-rate, upstream status.
//! - [`v1`] — the OpenAI-compatible gateway (`/v1/...`) with Relay's OWN bearer-key auth.
//!
//! Odyssey canonical CSS plus Relay service CSS are embedded and inlined into every console page,
//! matching the Steadholme enterprise brand. All producer-supplied text (key names) is HTML-escaped
//! on render — the console injects NO raw HTML.

pub mod admin;
pub mod assets;
pub mod console;
pub mod dashboard;
pub mod health;
pub mod models;
pub mod playground;
pub mod rl_chart;
pub mod v1;

use std::sync::OnceLock;

use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::Json;

use crate::model::Channel;

/// A passing Provider probe is operational evidence only while it is recent. The background
/// monitor may be disabled, so a historical success must not render as permanently healthy.
pub const PROVIDER_HEALTH_FRESH_SECS: i64 = 15 * 60;

pub fn provider_is_verified(channel: &Channel, now: i64) -> bool {
    channel.enabled
        && channel.last_test_at > 0
        && channel.last_test_at <= now.saturating_add(60)
        && now.saturating_sub(channel.last_test_at) <= PROVIDER_HEALTH_FRESH_SECS
        && channel.last_error.trim().is_empty()
        && !channel.is_auto_banned()
}

/// Relay-only CSS layered after Odyssey's canonical font, tokens, and components.
pub const SERVICE_CSS: &str = include_str!("../../static/service.css");

static APP_CSS: OnceLock<String> = OnceLock::new();

/// Embedded design system, inlined into each rendered page's `<style>`.
pub fn app_css() -> &'static str {
    APP_CSS
        .get_or_init(|| {
            let mut css = String::with_capacity(odyssey::APP_CSS.len() + SERVICE_CSS.len());
            css.push_str(odyssey::APP_CSS);
            css.push_str(SERVICE_CSS);
            css
        })
        .as_str()
}

/// Embedded progressive-enhancement script, inlined into each rendered page's `<script>`. It is
/// PURELY additive: every surface works with it stripped (the original form routes still POST). It
/// upgrades high-frequency actions (toggle / revoke / delete / test / redeem) to `fetch()` + an
/// optimistic DOM update against the JSON sibling routes, and renders `.toast` feedback.
pub const APP_JS: &str = include_str!("../../static/app.js");

/// A small JSON success envelope for the additive `*.json` endpoints (fetch/optimistic path).
pub fn json_ok(value: serde_json::Value) -> Response {
    (StatusCode::OK, Json(value)).into_response()
}

/// A small JSON error envelope (`{ ok:false, error }`) for the additive `*.json` endpoints. The
/// browser rolls its optimistic update back and toasts `error` (rendered via `textContent`).
pub fn json_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": message })),
    )
        .into_response()
}

/// The Relay app-tile mark — a Lucide-style "zap" (the gateway energizes / routes calls).
pub const APP_ICON_SVG: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>"##;

/// Lucide-style line icons for the app-bar section nav + avatar menu.
const ICON_CONSOLE: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/></svg>"##;
const ICON_ADMIN: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>"##;
const ICON_GRID: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>"##;
const ICON_PLAY: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m8 5 11 7-11 7V5Z"/><path d="M4 4v16"/></svg>"##;
const ICON_KEY: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 8.8-8.8M15 8l2 2m0-4 2 2"/></svg>"##;
const ICON_USAGE: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="m7 16 4-5 3 3 5-7"/></svg>"##;
const ICON_ROUTE: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="2"/><circle cx="18" cy="18" r="2"/><path d="M8 6h3a3 3 0 0 1 3 3v6a3 3 0 0 0 3 3"/><path d="m15 15 3 3-3 3"/></svg>"##;
const ICON_LOGS: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M4 12h16M4 18h10"/><circle cx="18" cy="18" r="2"/></svg>"##;
const ICON_ACCOUNT: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>"##;
const ICON_LOGOUT: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>"##;
const ICON_CARET: &str = r##"<svg class="usermenu__caret" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>"##;

/// Cross-subdomain SSO logout (terminated at the Keystone IdP behind the gateway).
pub const LOGOUT_URL: &str = "https://sso.w33d.xyz/_gw/auth/logout";

/// Branded page + error shells.
const PAGE_HTML: &str = include_str!("../../templates/page.html");
const ERROR_HTML: &str = include_str!("../../templates/error.html");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Overview,
    Playground,
    Models,
    Keys,
    Usage,
    Admin,
    Providers,
    Routing,
    AdminLogs,
}

impl Section {
    /// Transitional source-compatible alias for handlers that still call the former Console
    /// section. New product surfaces should use [`Section::Overview`] directly.
    #[allow(non_upper_case_globals)]
    pub const Console: Self = Self::Overview;

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Playground => "Playground",
            Self::Models => "Models",
            Self::Keys => "API Keys",
            Self::Usage => "Usage",
            Self::Admin => "Control Overview",
            Self::Providers => "Providers",
            Self::Routing => "Routing",
            Self::AdminLogs => "Audit Logs",
        }
    }

    fn workspace(self) -> &'static str {
        if self.is_operator() {
            "Operations"
        } else {
            "Developer"
        }
    }

    fn is_operator(self) -> bool {
        matches!(
            self,
            Self::Admin | Self::Providers | Self::Routing | Self::AdminLogs
        )
    }
}

/// Format epoch seconds as a compact UTC timestamp `YYYY-MM-DD HH:MM:SSZ`.
pub fn fmt_ts(secs: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
            dt.year(),
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        ),
        Err(_) => secs.to_string(),
    }
}

/// First `n` characters of a hash/id, for compact display.
pub fn short(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Render the shared HTML page shell with the app-bar. `title` is the app-bar page label, `email`
/// the signed-in identity (shown when known), `theme` the resolved estate theme
/// (`light`|`dark`|`auto`) that stamps `<html>` + the `color-scheme` meta and lights the app-bar
/// switcher, `body` the already-escaped main content HTML.
pub fn page(
    section: Section,
    title: &str,
    email: Option<&str>,
    theme: &str,
    locale: odyssey::Locale,
    body: &str,
) -> String {
    let preferences = format!("{}{}", odyssey::lang_switcher(locale), themeswitch(theme));
    PAGE_HTML
        .replace("{{CSS}}", app_css())
        .replace("{{ICON}}", APP_ICON_SVG)
        .replace("{{LANG}}", locale.bcp47())
        .replace("{{TITLE}}", &esc(title))
        .replace("{{NAV}}", &nav(section))
        .replace("{{MOBILE_NAV}}", &mobile_nav(section))
        .replace("{{CONTEXT}}", section.label())
        .replace("{{WORKSPACE}}", section.workspace())
        .replace("{{PREFERENCES}}", &preferences)
        .replace(
            "{{USERBOX}}",
            &userbox_with_mobile_preferences(email, &preferences),
        )
        .replace("{{THEME}}", odyssey::html_theme_attr(theme))
        .replace("{{COLOR_SCHEME}}", odyssey::color_scheme_meta(theme))
        .replace("{{BODY}}", body)
        .replace("{{DYNAMIC}}", odyssey::WIRE_JS)
        .replace("{{SCRIPT}}", APP_JS)
}

/// The app-bar's three-state theme switcher, sitting at the head of `appbar__right` (before the
/// "All apps" waffle + avatar). Pure SSR `<a href>` links to the gateway-owned `/_gw/theme` — no
/// JS, no new route here. `__Secure-theme` is a DISPLAY-only cookie outside the gateway HMACs, so
/// this never touches auth. `current` (`light`|`dark`|`auto`) marks the active option. The
/// `.themeswitch` styles ship in Odyssey's canonical CSS (not the service sheet).
fn themeswitch(current: &str) -> String {
    let cls = |name: &str| if current == name { " is-active" } else { "" };
    let cur = |name: &str| {
        if current == name {
            " aria-current=\"true\""
        } else {
            ""
        }
    };
    format!(
        concat!(
            "<div class=\"themeswitch\" role=\"group\" aria-label=\"Theme\">",
            "<a class=\"themeswitch__opt{l}\" href=\"/_gw/theme?to=light\" title=\"Light\" aria-label=\"Light\"{lc}>",
            "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4\"/></svg></a>",
            "<a class=\"themeswitch__opt{d}\" href=\"/_gw/theme?to=dark\" title=\"Dark\" aria-label=\"Dark\"{dc}>",
            "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M12 3a6.5 6.5 0 0 0 9 9 9 9 0 1 1-9-9Z\"/></svg></a>",
            "<a class=\"themeswitch__opt{a}\" href=\"/_gw/theme?to=auto\" title=\"System\" aria-label=\"System\"{ac}>",
            "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><rect x=\"2\" y=\"3\" width=\"20\" height=\"14\" rx=\"2\"/><path d=\"M8 21h8M12 17v4\"/></svg></a>",
            "</div>",
        ),
        l = cls("light"),
        lc = cur("light"),
        d = cls("dark"),
        dc = cur("dark"),
        a = cls("auto"),
        ac = cur("auto"),
    )
}

/// Wrap a rendered page in an HTML response that also (re)sets the CSRF cookie.
pub fn html_with_csrf(status: StatusCode, body: String, csrf: &str) -> Response {
    (
        status,
        [(header::SET_COOKIE, crate::auth::csrf_cookie(csrf))],
        Html(body),
    )
        .into_response()
}

/// A `303 See Other` redirect (post/redirect/get).
pub fn redirect(location: &str) -> Response {
    (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, location.to_string())],
    )
        .into_response()
}

/// Product navigation for the Relay rail. Developer surfaces are always visible. The operator
/// group is emitted ONLY inside a control-plane section, so ordinary pages never disclose routes
/// that would return 403.
pub fn nav(section: Section) -> String {
    let developer = [
        nav_item("/", "Overview", ICON_CONSOLE, section == Section::Overview),
        nav_item(
            "/playground",
            "Playground",
            ICON_PLAY,
            section == Section::Playground,
        ),
        nav_item("/models", "Models", ICON_GRID, section == Section::Models),
        nav_item("/keys", "API Keys", ICON_KEY, section == Section::Keys),
        nav_item("/usage", "Usage", ICON_USAGE, section == Section::Usage),
    ]
    .join("");
    let operator = if section.is_operator() {
        let items = [
            nav_item("/admin", "Overview", ICON_ADMIN, section == Section::Admin),
            nav_item(
                "/admin/providers",
                "Providers",
                ICON_GRID,
                section == Section::Providers,
            ),
            nav_item(
                "/admin/routing",
                "Routing",
                ICON_ROUTE,
                section == Section::Routing,
            ),
            nav_item(
                "/admin/logs",
                "Audit Logs",
                ICON_LOGS,
                section == Section::AdminLogs,
            ),
        ]
        .join("");
        format!(
            r#"<div class="relay-rail__group relay-rail__group--operator"><p class="relay-rail__label">Operate</p>{}</div>"#,
            items,
        )
    } else {
        String::new()
    };
    format!(
        r#"<div class="relay-rail__group"><p class="relay-rail__label">Build</p>{developer}</div>{operator}"#
    )
}

fn nav_item(href: &str, label: &str, icon: &str, active: bool) -> String {
    format!(
        r#"<a class="appnav relay-nav{active}" href="{href}" title="{label}"{current}>{icon}<span>{label}</span></a>"#,
        active = if active { " is-active" } else { "" },
        current = if active { " aria-current=\"page\"" } else { "" },
    )
}

fn mobile_nav(section: Section) -> String {
    if section.is_operator() {
        return [
            nav_item("/", "Build", ICON_CONSOLE, false),
            nav_item("/admin", "Ops", ICON_ADMIN, section == Section::Admin),
            nav_item(
                "/admin/providers",
                "Provider",
                ICON_GRID,
                section == Section::Providers,
            ),
            nav_item(
                "/admin/routing",
                "Routing",
                ICON_ROUTE,
                section == Section::Routing,
            ),
            nav_item(
                "/admin/logs",
                "Logs",
                ICON_LOGS,
                section == Section::AdminLogs,
            ),
        ]
        .join("");
    }
    [
        nav_item("/", "Home", ICON_CONSOLE, section == Section::Overview),
        nav_item(
            "/playground",
            "Test",
            ICON_PLAY,
            section == Section::Playground,
        ),
        nav_item("/models", "Models", ICON_GRID, section == Section::Models),
        nav_item("/keys", "Keys", ICON_KEY, section == Section::Keys),
        nav_item("/usage", "Usage", ICON_USAGE, section == Section::Usage),
    ]
    .join("")
}

/// Compact navigation for the legacy error shell, which does not use the product rail.
fn error_nav() -> String {
    [
        nav_item("/", "Overview", ICON_CONSOLE, true),
        nav_item("/models", "Models", ICON_GRID, false),
        nav_item("/playground", "Playground", ICON_PLAY, false),
    ]
    .join("")
}

/// The right side of the app-bar: an "All apps" waffle to the apex portal, then the avatar
/// user-menu (a CSS focus-within dropdown) listing Account, All apps, and the SSO sign-out —
/// PRESERVED as the same cross-subdomain GET link to [`LOGOUT_URL`]. When no identity is known
/// the avatar falls back to a static glyph so the chrome never fails to render.
pub fn userbox(email: Option<&str>) -> String {
    userbox_with_mobile_preferences(email, "")
}

fn userbox_with_mobile_preferences(email: Option<&str>, preferences: &str) -> String {
    // `avatar` is either escaped initials (identity known) or an inline SVG glyph (unknown).
    let (avatar, name, sub) = match email {
        Some(e) if !e.is_empty() => (esc(&initials(e)), esc(&local_part(e)), esc(e)),
        _ => (
            ICON_ACCOUNT.to_string(),
            "Account".to_string(),
            "Not signed in".to_string(),
        ),
    };
    format!(
        concat!(
            "<a class=\"iconbtn\" href=\"https://w33d.xyz\" title=\"All apps\" aria-label=\"All apps\">{grid}</a>",
            "<div class=\"usermenu\">",
            "<button class=\"usermenu__btn\" type=\"button\" aria-label=\"Account and display options\">",
            "<span class=\"avatar\" aria-hidden=\"true\">{avatar}</span>",
            "<span class=\"usermenu__name\">{name}</span>{caret}",
            "</button>",
            "<div class=\"usermenu__pop\">",
            "<div class=\"usermenu__head\"><span class=\"avatar avatar--lg\" aria-hidden=\"true\">{avatar}</span>",
            "<div><b>{name}</b><span>{sub}</span></div></div>",
            "<div class=\"relay-usermenu__preferences\"><span>Display</span>{preferences}</div>",
            "<a class=\"menuitem\" href=\"https://account.w33d.xyz\">{account}<span>Account</span></a>",
            "<a class=\"menuitem\" href=\"https://w33d.xyz\">{grid}<span>All apps</span></a>",
            "<a class=\"menuitem menuitem--danger\" href=\"{logout}\">{logout_ico}<span>Log out</span></a>",
            "</div>",
            "</div>",
        ),
        grid = ICON_GRID,
        avatar = avatar,
        name = name,
        sub = sub,
        caret = ICON_CARET,
        preferences = preferences,
        account = ICON_ACCOUNT,
        logout = LOGOUT_URL,
        logout_ico = ICON_LOGOUT,
    )
}

/// Up to two uppercased initials from an email's local part, for the avatar.
fn initials(email: &str) -> String {
    let local = email.split('@').next().unwrap_or(email);
    let letters: Vec<char> = local
        .split(|c: char| !c.is_alphanumeric())
        .filter(|seg| !seg.is_empty())
        .filter_map(|seg| seg.chars().next())
        .take(2)
        .collect();
    if letters.is_empty() {
        return email
            .chars()
            .next()
            .unwrap_or('H')
            .to_uppercase()
            .to_string();
    }
    letters.into_iter().flat_map(|c| c.to_uppercase()).collect()
}

/// The local part of an email (`alice` from `alice@w33d.xyz`), for a compact display name.
fn local_part(email: &str) -> String {
    email.split('@').next().unwrap_or(email).to_string()
}

/// Render the branded error page (used by [`crate::error::AppError`]).
pub fn render_error(
    status: StatusCode,
    heading: &str,
    message: &str,
    email: Option<&str>,
) -> (StatusCode, Html<String>) {
    // Error pages render in the default LIGHT theme — byte-invariant `<html>`/meta, no cookie read.
    let body = ERROR_HTML
        .replace("{{CSS}}", app_css())
        .replace("{{ICON}}", APP_ICON_SVG)
        .replace("{{NAV}}", &error_nav())
        .replace(
            "{{USERBOX}}",
            &format!("{}{}", themeswitch("light"), userbox(email)),
        )
        .replace("{{THEME}}", odyssey::html_theme_attr("light"))
        .replace("{{COLOR_SCHEME}}", odyssey::color_scheme_meta("light"))
        .replace("{{STATUS}}", &status.as_u16().to_string())
        .replace("{{HEADING}}", &esc(heading))
        .replace("{{MESSAGE}}", &esc(message));
    (status, Html(body))
}

/// Minimal HTML escaping for text/attribute interpolation.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_metacharacters() {
        assert_eq!(esc("<script>&\"'"), "&lt;script&gt;&amp;&quot;&#x27;");
    }

    #[test]
    fn short_truncates() {
        assert_eq!(short("deadbeefcafe", 8), "deadbeef");
        assert_eq!(short("abc", 8), "abc");
    }
}
