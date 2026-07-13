use std::collections::{BTreeMap, BTreeSet};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

use crate::auth;
use crate::error::AppError;
use crate::handlers::v1::enabled_model_union;
use crate::handlers::{esc, html_with_csrf, page, Section};
use crate::model::{Channel, GroupRatio, ModelAlias, ModelPrice};
use crate::AppState;

pub async fn catalog(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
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
    let channels = state.store.list_channels().await.unwrap_or_default();
    let prices = state.store.list_model_prices().await.unwrap_or_default();
    let aliases = state.store.list_model_aliases().await.unwrap_or_default();
    let ratios = state.store.list_group_ratios().await.unwrap_or_default();

    let body = render_catalog(&channels, &prices, &aliases, &ratios);
    Ok(html_with_csrf(
        StatusCode::OK,
        page(Section::Models, "Models", Some(&who.email), theme, loc, &body),
        &csrf,
    ))
}

fn render_catalog(
    channels: &[Channel],
    prices: &[ModelPrice],
    aliases: &[ModelAlias],
    ratios: &[GroupRatio],
) -> String {
    let rows = catalog_rows(channels, prices, aliases);
    let table = if rows.is_empty() {
        r#"<div class="empty"><h3>No models available</h3><p>A provider must be enabled before models can be routed.</p></div>"#.to_string()
    } else {
        let body = rows
            .iter()
            .map(|row| render_model_row(row, ratios))
            .collect::<Vec<_>>()
            .join("");
        format!(
            r##"<div class="filterbar rl-filterbar">
  <input class="input" type="search" placeholder="Filter models" aria-label="Filter models" data-rl-model-filter>
  <div class="filterbar__right" aria-label="Format filters">
    <button class="chip chip--solid" type="button" data-rl-format-filter="all">All</button>
    <button class="chip chip--outline" type="button" data-rl-format-filter="openai">OpenAI</button>
    <button class="chip chip--outline" type="button" data-rl-format-filter="claude">Claude</button>
    <button class="chip chip--outline" type="button" data-rl-format-filter="gemini">Gemini</button>
  </div>
</div><div class="rl-catalog" data-rl-catalog>{body}</div>"##
        )
    };
    format!(
        r##"<header class="rl-pagehead">
  <div class="rl-pagehead__lead"><span class="eyebrow">Developer workspace</span><h1>Models</h1><p>Browse available model IDs, aliases, API formats, and pricing.</p></div>
  <div class="rl-pagehead__actions"><a class="btn btn-primary" href="/playground">Open Playground</a></div>
</header>
<section class="card">
  <div class="card__head"><h2>Model catalog</h2><span class="muted" data-rl-catalog-count>{count} models · from enabled providers</span></div>
  {table}
</section>
{ratios}"##,
        count = rows.len(),
        table = table,
        ratios = render_ratios_readonly(ratios),
    )
}

#[derive(Clone, Debug, Default)]
struct CatalogRow {
    model: String,
    alias_pills: Vec<String>,
    formats: BTreeSet<String>,
    prompt_per_1k: Option<i64>,
    completion_per_1k: Option<i64>,
    enabled_price: bool,
    channels: i64,
}

fn catalog_rows(
    channels: &[Channel],
    prices: &[ModelPrice],
    aliases: &[ModelAlias],
) -> Vec<CatalogRow> {
    let mut names = enabled_model_union(channels);
    for price in prices {
        names.insert(price.model.clone());
    }
    for alias in aliases {
        names.insert(alias.alias.clone());
        if !alias.target.trim().is_empty() {
            names.insert(alias.target.clone());
        }
    }

    let price_by_model: BTreeMap<String, &ModelPrice> =
        prices.iter().map(|p| (p.model.clone(), p)).collect();
    let alias_target: BTreeMap<String, String> = aliases
        .iter()
        .map(|a| (a.alias.clone(), a.target.clone()))
        .collect();

    names
        .into_iter()
        .map(|model| {
            let route_model = alias_target
                .get(&model)
                .filter(|t| !t.trim().is_empty())
                .unwrap_or(&model);
            let mut formats = BTreeSet::new();
            let mut count = 0;
            for channel in channels.iter().filter(|c| c.enabled) {
                if channel.model_list().iter().any(|m| m == route_model) {
                    count += 1;
                    formats.insert(channel.channel_format().as_str().to_string());
                }
            }
            let mut alias_pills = Vec::new();
            for alias in aliases.iter().filter(|a| a.target == model) {
                alias_pills.push(format!("alias: {}", alias.alias));
            }
            if let Some(target) = alias_target.get(&model).filter(|t| !t.trim().is_empty()) {
                alias_pills.push(format!("routes to: {target}"));
            }
            let price = price_by_model.get(&model).copied();
            CatalogRow {
                model,
                alias_pills,
                formats,
                prompt_per_1k: price.map(|p| p.prompt_per_1k),
                completion_per_1k: price.map(|p| p.completion_per_1k),
                enabled_price: price.map(|p| p.enabled).unwrap_or(false),
                channels: count,
            }
        })
        .collect()
}

fn render_model_row(row: &CatalogRow, ratios: &[GroupRatio]) -> String {
    let alias_pills = row
        .alias_pills
        .iter()
        .map(|pill| format!(r#"<span class="chip chip--dot">{}</span>"#, esc(pill)))
        .collect::<Vec<_>>()
        .join(" ");
    let formats = if row.formats.is_empty() {
        r#"<span class="chip chip--outline">unrouted</span>"#.to_string()
    } else {
        row.formats
            .iter()
            .map(|f| format!(r#"<span class="chip chip--outline">{}</span>"#, esc(f)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let prompt = price_cell(row.prompt_per_1k, row.enabled_price);
    let completion = price_cell(row.completion_per_1k, row.enabled_price);
    let availability = if row.channels > 0 {
        format!(
            r#"<span class="chip pill-ok">{} channels</span>"#,
            row.channels
        )
    } else {
        r#"<span class="chip pill-warn">0 channels</span>"#.to_string()
    };
    let details = render_cost_details(row, ratios);
    let copy_icon = odyssey::icons::icon("copy");
    let format_attr = if row.formats.is_empty() {
        "unrouted".to_string()
    } else {
        row.formats.iter().cloned().collect::<Vec<_>>().join(" ")
    };
    format!(
        r##"<article class="rl-modelcard" data-rl-model="{model_attr}" data-rl-format="{format_attr}">
  <div class="rl-modelcard__id"><code class="mono">{model}</code><button class="copy-btn" type="button" data-copy="{model_attr}" aria-label="Copy model id">{copy_icon}</button></div>
  <div class="rl-modelcard__chips">{formats} {alias_pills} {availability}</div>
  <div class="rl-price"><span><span class="rl-price__k">Prompt $/1M</span><span class="rl-price__v">{prompt}</span></span><span><span class="rl-price__k">Completion $/1M</span><span class="rl-price__v">{completion}</span></span></div>
  {details}
</article>"##,
        model = esc(&row.model),
        model_attr = esc(&row.model),
        format_attr = esc(&format_attr),
        copy_icon = copy_icon,
        alias_pills = alias_pills,
        formats = formats,
        prompt = prompt,
        completion = completion,
        availability = availability,
        details = details,
    )
}

fn price_cell(value: Option<i64>, enabled: bool) -> String {
    match (value, enabled) {
        (Some(v), true) => esc(&usd_per_1m(v)),
        _ => r#"<span class="muted">default rate</span>"#.to_string(),
    }
}

fn render_cost_details(row: &CatalogRow, ratios: &[GroupRatio]) -> String {
    let Some(prompt) = row.prompt_per_1k else {
        return r#"<details><summary>Cost example &amp; group rates</summary><p class="muted">No enabled price row; requests use the default rate.</p></details>"#.to_string();
    };
    let Some(completion) = row.completion_per_1k else {
        return r#"<details><summary>Cost example &amp; group rates</summary><p class="muted">No enabled price row; requests use the default rate.</p></details>"#.to_string();
    };
    if !row.enabled_price {
        return r#"<details><summary>Cost example &amp; group rates</summary><p class="muted">Price row is disabled; requests use the default rate.</p></details>"#.to_string();
    }
    let price = ModelPrice {
        model: row.model.clone(),
        prompt_per_1k: prompt,
        completion_per_1k: completion,
        enabled: true,
    };
    let base = price.cost_micro(1000, 1000);
    let ratios_line = if ratios.is_empty() {
        format!("default group x1.0 -> {}", micro_usd(base))
    } else {
        ratios
            .iter()
            .map(|ratio| {
                let adjusted = GroupRatio::apply(ratio.multiplier_milli, base);
                format!(
                    "group \"{}\" x{} -> {}",
                    esc(&ratio.group_name),
                    ratio_multiplier(ratio.multiplier_milli),
                    micro_usd(adjusted)
                )
            })
            .collect::<Vec<_>>()
            .join(" · ")
    };
    format!(
        r#"<details><summary>Cost example &amp; group rates</summary><p class="muted">1k prompt + 1k completion ≈ {} · {}</p></details>"#,
        micro_usd(base),
        ratios_line,
    )
}

fn render_ratios_readonly(ratios: &[GroupRatio]) -> String {
    let body = if ratios.is_empty() {
        r#"<div class="empty"><p>No group ratios configured; all groups use x1.0.</p></div>"#
            .to_string()
    } else {
        let rows = ratios
            .iter()
            .map(|r| {
                format!(
                    r#"<tr><td><code>{}</code></td><td class="num">x{}</td></tr>"#,
                    esc(&r.group_name),
                    ratio_multiplier(r.multiplier_milli)
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            r#"<div class="table-wrap"><table class="table"><thead><tr><th>Group</th><th class="num">Multiplier</th></tr></thead><tbody>{rows}</tbody></table></div>"#
        )
    };
    format!(
        r#"<section class="card"><div class="card__head"><h2>Group ratios</h2></div>{body}</section>"#
    )
}

fn usd_per_1m(per_1k_micro: i64) -> String {
    format!("${:.2}", per_1k_micro as f64 / 1000.0)
}

fn micro_usd(micro: i64) -> String {
    format!("${:.4}", micro as f64 / 1_000_000.0)
}

fn ratio_multiplier(multiplier_milli: i64) -> String {
    let whole = multiplier_milli / 1000;
    let frac = (multiplier_milli.abs() % 1000) / 100;
    if multiplier_milli % 1000 == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{frac}")
    }
}
