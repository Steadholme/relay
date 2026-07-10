//! HTTP handlers + shared server-render helpers.
//!
//! - [`health`] — unauthenticated liveness probe (`/healthz`).
//! - [`console`] — the SSO web console: API-key list/create/revoke, recent request log, cache
//!   hit-rate, upstream status.
//! - [`v1`] — the OpenAI-compatible gateway (`/v1/...`) with Relay's OWN bearer-key auth.
//!
//! Odyssey canonical CSS plus Relay service CSS are embedded and inlined into every console page,
//! matching the HOLDFAST enterprise brand. All producer-supplied text (key names) is HTML-escaped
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
    Console,
    Models,
    Playground,
    Admin,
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
    PAGE_HTML
        .replace("{{CSS}}", app_css())
        .replace("{{ICON}}", APP_ICON_SVG)
        .replace("{{LANG}}", locale.bcp47())
        .replace("{{TITLE}}", &esc(title))
        .replace("{{NAV}}", &nav(section))
        .replace(
            "{{USERBOX}}",
            &format!(
                "{}{}{}",
                odyssey::lang_switcher(locale),
                themeswitch(theme),
                userbox(email)
            ),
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

/// The app-bar section nav. It offers SSO user surfaces to every signed-in user. The admin link is
/// emitted ONLY on the admin page, so ordinary users are never handed a link that would 403.
pub fn nav(section: Section) -> String {
    let console = format!(
        "<a class=\"appnav{active}\" href=\"/\">{icon}<span>Console</span></a>",
        active = if section == Section::Console {
            " is-active"
        } else {
            ""
        },
        icon = ICON_CONSOLE,
    );
    let models = format!(
        "<a class=\"appnav{active}\" href=\"/models\">{icon}<span>Models</span></a>",
        active = if section == Section::Models {
            " is-active"
        } else {
            ""
        },
        icon = ICON_GRID,
    );
    let playground = format!(
        "<a class=\"appnav{active}\" href=\"/playground\">{icon}<span>Playground</span></a>",
        active = if section == Section::Playground {
            " is-active"
        } else {
            ""
        },
        icon = ICON_CONSOLE,
    );
    let admin = if section == Section::Admin {
        format!(
            "<a class=\"appnav is-active\" href=\"/admin\">{icon}<span>Admin</span></a>",
            icon = ICON_ADMIN,
        )
    } else {
        String::new()
    };
    format!("{console}{models}{playground}{admin}")
}

/// The right side of the app-bar: an "All apps" waffle to the apex portal, then the avatar
/// user-menu (a CSS focus-within dropdown) listing Account, All apps, and the SSO sign-out —
/// PRESERVED as the same cross-subdomain GET link to [`LOGOUT_URL`]. When no identity is known
/// the avatar falls back to a static glyph so the chrome never fails to render.
pub fn userbox(email: Option<&str>) -> String {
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
            "<button class=\"usermenu__btn\" type=\"button\" aria-haspopup=\"true\" aria-expanded=\"false\">",
            "<span class=\"avatar\" aria-hidden=\"true\">{avatar}</span>",
            "<span class=\"usermenu__name\">{name}</span>{caret}",
            "</button>",
            "<div class=\"usermenu__pop\" role=\"menu\">",
            "<div class=\"usermenu__head\"><span class=\"avatar avatar--lg\" aria-hidden=\"true\">{avatar}</span>",
            "<div><b>{name}</b><span>{sub}</span></div></div>",
            "<a class=\"menuitem\" role=\"menuitem\" href=\"https://account.w33d.xyz\">{account}<span>Account</span></a>",
            "<a class=\"menuitem\" role=\"menuitem\" href=\"https://w33d.xyz\">{grid}<span>All apps</span></a>",
            "<a class=\"menuitem menuitem--danger\" role=\"menuitem\" href=\"{logout}\">{logout_ico}<span>Log out</span></a>",
            "</div>",
            "</div>",
        ),
        grid = ICON_GRID,
        avatar = avatar,
        name = name,
        sub = sub,
        caret = ICON_CARET,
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
        .replace("{{NAV}}", &nav(Section::Console))
        .replace("{{USERBOX}}", &format!("{}{}", themeswitch("light"), userbox(email)))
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
