use std::collections::HashMap;

use crate::config::DAY_SECS;
use crate::handlers::esc;
use crate::handlers::rl_chart::{rl_bar_stack, rl_delta, rl_donut, rl_spark, ModelSeries, Slice};
use crate::model::{DailyModelUsage, DailyUsage};

#[derive(Clone, Debug, Default)]
pub struct DashboardMetrics {
    pub requests: i64,
    pub errors: i64,
    pub cached_hits: i64,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub cost_micro: i64,
    pub latency_ms_sum: i64,
    pub rpm: i64,
    pub tpm: i64,
    pub cache_size: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct RankRow {
    pub label: String,
    pub meta: String,
    pub requests: i64,
    pub tokens: i64,
    pub cost_micro: i64,
}

pub fn metrics_from_daily(daily: &[DailyUsage]) -> DashboardMetrics {
    let mut m = DashboardMetrics::default();
    for d in daily {
        m.requests += d.requests;
        m.errors += d.errors;
        m.cached_hits += d.cached_hits;
        m.prompt_tokens += d.prompt_tokens;
        m.completion_tokens += d.completion_tokens;
        m.cost_micro += d.cost_micro;
        m.latency_ms_sum += d.latency_ms_sum;
    }
    m
}

pub fn model_rank_rows_from_daily(daily: &[DailyModelUsage]) -> Vec<RankRow> {
    let mut by_model: HashMap<String, RankRow> = HashMap::new();
    for d in daily {
        let row = by_model.entry(d.model.clone()).or_insert_with(|| RankRow {
            label: d.model.clone(),
            meta: "model".to_string(),
            ..RankRow::default()
        });
        row.requests += d.requests;
        row.tokens += d.tokens;
        row.cost_micro += d.cost_micro;
    }
    let mut rows: Vec<RankRow> = by_model.into_values().collect();
    rows.sort_by(|a, b| {
        b.cost_micro
            .cmp(&a.cost_micro)
            .then_with(|| a.label.cmp(&b.label))
    });
    rows
}

pub fn render_stat_tiles(
    window_label: &str,
    spark_daily: &[DailyUsage],
    metrics: &DashboardMetrics,
    now: i64,
) -> String {
    let request_values = daily_values(spark_daily, now, |d| d.requests);
    let token_values = daily_values(spark_daily, now, |d| d.prompt_tokens + d.completion_tokens);
    let cost_values = daily_values(spark_daily, now, |d| d.cost_micro);
    let cache_values = daily_values(spark_daily, now, |d| d.cached_hits);
    let error_values = daily_values(spark_daily, now, |d| d.errors);
    let latency_values = daily_values(spark_daily, now, |d| {
        if d.requests > 0 {
            d.latency_ms_sum / d.requests
        } else {
            0
        }
    });

    let tokens = metrics.prompt_tokens + metrics.completion_tokens;
    let cache_rate = pct(metrics.cached_hits, metrics.requests);
    let error_rate = pct(metrics.errors, metrics.requests);
    let avg_latency = if metrics.requests > 0 {
        metrics.latency_ms_sum / metrics.requests
    } else {
        0
    };
    let cache_sub = match metrics.cache_size {
        Some(size) => format!(
            "{} hits · {} cached",
            format_count(metrics.cached_hits),
            format_count(size)
        ),
        None => format!("{} cache hits", format_count(metrics.cached_hits)),
    };

    let tiles = [
        render_tile(
            "rl-kpi--hero",
            ICON_REQUESTS,
            &format!("Requests · {window_label}"),
            &format_count(metrics.requests),
            &format!(
                "RPM {} · TPM {}",
                format_count(metrics.rpm),
                format_count(metrics.tpm)
            ),
            &request_values,
            true,
        ),
        render_tile(
            "rl-kpi--tokens",
            ICON_TOKENS,
            "Tokens",
            &format_count(tokens),
            &format!(
                "{} prompt · {} completion",
                format_count(metrics.prompt_tokens),
                format_count(metrics.completion_tokens)
            ),
            &token_values,
            true,
        ),
        render_tile(
            "rl-kpi--cost",
            ICON_COST,
            "Cost",
            &usd(metrics.cost_micro),
            "estimated spend",
            &cost_values,
            false,
        ),
        render_tile(
            "rl-kpi--cache",
            ICON_CACHE,
            "Cache hit",
            &format!("{cache_rate}%"),
            &cache_sub,
            &cache_values,
            true,
        ),
        render_tile(
            "rl-kpi--err",
            ICON_ERRORS,
            "Error rate",
            &format!("{error_rate}%"),
            &format!("{} errors", format_count(metrics.errors)),
            &error_values,
            false,
        ),
        render_tile(
            "rl-kpi--lat",
            ICON_LATENCY,
            "Avg latency",
            &format!("{avg_latency} ms"),
            "approx, zero-history tolerant",
            &latency_values,
            false,
        ),
    ]
    .join("");
    format!(r#"<div class="tile-grid" id="rl-stats">{tiles}</div>"#)
}

/// The Overview uses four operational signals rather than giving six metrics equal visual weight.
/// Token/cache detail remains available in the dedicated Usage Explorer.
pub fn render_overview_tiles(
    window_label: &str,
    spark_daily: &[DailyUsage],
    metrics: &DashboardMetrics,
    now: i64,
) -> String {
    let request_values = daily_values(spark_daily, now, |day| day.requests);
    let cost_values = daily_values(spark_daily, now, |day| day.cost_micro);
    let error_values = daily_values(spark_daily, now, |day| day.errors);
    let latency_values = daily_values(spark_daily, now, |day| {
        if day.requests > 0 {
            day.latency_ms_sum / day.requests
        } else {
            0
        }
    });
    let error_rate = pct(metrics.errors, metrics.requests);
    let average_latency = if metrics.requests > 0 {
        metrics.latency_ms_sum / metrics.requests
    } else {
        0
    };
    let tiles = [
        render_tile(
            "rl-kpi--hero",
            ICON_REQUESTS,
            &format!("Requests · {window_label}"),
            &format_count(metrics.requests),
            &format!(
                "RPM {} · TPM {}",
                format_count(metrics.rpm),
                format_count(metrics.tpm)
            ),
            &request_values,
            true,
        ),
        render_tile(
            "rl-kpi--cost",
            ICON_COST,
            "Estimated spend",
            &usd(metrics.cost_micro),
            "metered model cost",
            &cost_values,
            false,
        ),
        render_tile(
            "rl-kpi--err",
            ICON_ERRORS,
            "Error rate",
            &format!("{error_rate}%"),
            &format!("{} failed requests", format_count(metrics.errors)),
            &error_values,
            false,
        ),
        render_tile(
            "rl-kpi--lat",
            ICON_LATENCY,
            "Average latency",
            &format!("{average_latency} ms"),
            "end-to-end gateway time",
            &latency_values,
            false,
        ),
    ]
    .join("");
    format!(r#"<div class="rl-kpi-grid rl-kpi-grid--overview" id="rl-stats">{tiles}</div>"#)
}

pub fn render_analytics_panel(
    base_path: &str,
    window_label: &str,
    chart: &str,
    daily_model: &[DailyModelUsage],
    model_rows: &[RankRow],
    consumer_rows: &[RankRow],
    now: i64,
) -> String {
    let chart = canonical_chart(chart);
    let chart_tabs = render_chart_tabs(base_path, window_label, chart);
    let window_tabs = render_window_tabs(base_path, window_label, chart);
    let body = match chart {
        "cost" => render_meter_list("Model cost", model_rows, MeterKind::Cost),
        "share" => render_share_panel(model_rows),
        "top" => render_rankings(model_rows, consumer_rows),
        _ => render_stacked_chart(daily_model, now, window_label),
    };
    format!(
        r##"<section class="card chartcard" id="rl-analytics">
  <div class="chartcard__head">
    <h2>Usage &amp; cost</h2>
    <nav class="tabs">{chart_tabs}</nav>
    <nav class="tabs tabs--window">{window_tabs}</nav>
  </div>
  {body}
</section>"##,
        chart_tabs = chart_tabs,
        window_tabs = window_tabs,
        body = body,
    )
}

fn render_tile(
    class: &str,
    icon: &str,
    label: &str,
    value: &str,
    sub: &str,
    values: &[i64],
    up_is_good: bool,
) -> String {
    let prev: i64 = values.iter().take(7).sum();
    let curr: i64 = values.iter().skip(7).sum();
    let delta = rl_delta(prev, curr, up_is_good);
    let spark = rl_spark(values);
    let spark = if spark.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="rl-spark">{spark}</div>"#)
    };
    format!(
        r##"<div class="rl-kpi {class}">
  <div class="rl-kpi__head"><span class="rl-kpi__title"><span class="rl-kpi__ico">{icon}</span><span class="rl-kpi__label">{label}</span></span></div>
  <div class="rl-kpi__val">{value}</div>
  <div class="rl-kpi__sub">{sub}</div>
  <div class="rl-kpi__delta">{delta}<span>vs prev</span></div>
  {spark}
</div>"##,
        class = class,
        icon = icon,
        label = esc(label),
        value = esc(value),
        sub = esc(sub),
        delta = delta,
        spark = spark,
    )
}

fn daily_values<F>(daily: &[DailyUsage], now: i64, f: F) -> Vec<i64>
where
    F: Fn(&DailyUsage) -> i64,
{
    let today = now / DAY_SECS;
    let by_day: HashMap<i64, &DailyUsage> = daily.iter().map(|d| (d.day_index, d)).collect();
    (0..14)
        .map(|i| {
            by_day
                .get(&(today - 13 + i))
                .map(|d| f(d))
                .unwrap_or(0)
                .max(0)
        })
        .collect()
}

fn render_chart_tabs(base_path: &str, window_label: &str, chart: &str) -> String {
    [
        ("models", "By model"),
        ("cost", "Cost"),
        ("share", "Share"),
        ("top", "Rankings"),
    ]
    .iter()
    .map(|(id, label)| {
        let active = if *id == chart { " is-active" } else { "" };
        format!(
            r##"<a class="tab{active}" href="{href}" data-wire data-wire-target="#rl-analytics">{label}</a>"##,
            active = active,
            href = esc(&href(base_path, window_label, id)),
            label = esc(label),
        )
    })
    .collect::<Vec<_>>()
    .join("")
}

fn render_window_tabs(base_path: &str, window_label: &str, chart: &str) -> String {
    [("24h", "24h"), ("7d", "7d"), ("30d", "30d")]
        .iter()
        .map(|(id, label)| {
            let active = if *id == window_label {
                " is-active"
            } else {
                ""
            };
            format!(
                r##"<a class="tab{active}" href="{href}" data-wire data-wire-target="#rl-stats,#rl-analytics" data-wire-push>{label}</a>"##,
                active = active,
                href = esc(&href(base_path, id, chart)),
                label = esc(label),
            )
        })
        .collect::<Vec<_>>()
        .join("")
}

fn href(base_path: &str, window: &str, chart: &str) -> String {
    let base = if base_path.is_empty() { "/" } else { base_path };
    if chart == "models" {
        format!("{base}?window={window}")
    } else {
        format!("{base}?window={window}&chart={chart}")
    }
}

fn render_stacked_chart(daily_model: &[DailyModelUsage], now: i64, window_label: &str) -> String {
    let axis_days = if window_label == "30d" { 30 } else { 7 };
    let today = now / DAY_SECS;
    let days: Vec<i64> = (0..axis_days)
        .map(|i| today - axis_days as i64 + 1 + i as i64)
        .collect();
    let mut model_totals: HashMap<String, i64> = HashMap::new();
    let mut by_day_model: HashMap<(i64, String), i64> = HashMap::new();
    let mut day_totals: HashMap<i64, i64> = HashMap::new();
    for d in daily_model {
        *model_totals.entry(d.model.clone()).or_insert(0) += d.cost_micro;
        by_day_model.insert((d.day_index, d.model.clone()), d.cost_micro);
        *day_totals.entry(d.day_index).or_insert(0) += d.cost_micro;
    }
    let mut series: Vec<(String, i64)> = model_totals
        .into_iter()
        .filter(|(_, cost)| *cost > 0)
        .collect();
    series.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top: Vec<String> = series
        .iter()
        .take(5)
        .map(|(model, _)| model.clone())
        .collect();
    let has_other = series.iter().skip(5).any(|(_, cost)| *cost > 0);
    let max_day = days
        .iter()
        .map(|d| *day_totals.get(d).unwrap_or(&0))
        .max()
        .unwrap_or(0);
    if max_day <= 0 {
        return r#"<div class="chart chart--stacked"><h3 class="chart-title">Daily cost</h3><div class="empty"><p>No usage recorded in this window.</p></div></div>"#.to_string();
    }

    let mut model_series: Vec<ModelSeries> = top
        .iter()
        .enumerate()
        .map(|(i, model)| ModelSeries {
            label: model.clone(),
            idx: i + 1,
            values: days
                .iter()
                .map(|day| *by_day_model.get(&(*day, model.clone())).unwrap_or(&0))
                .collect(),
        })
        .collect();
    if has_other {
        model_series.push(ModelSeries {
            label: "other".to_string(),
            idx: 0,
            values: days
                .iter()
                .map(|day| {
                    let total = *day_totals.get(day).unwrap_or(&0);
                    let top_sum: i64 = top
                        .iter()
                        .map(|model| *by_day_model.get(&(*day, model.clone())).unwrap_or(&0))
                        .sum();
                    (total - top_sum).max(0)
                })
                .collect(),
        });
    }
    let chart = rl_bar_stack(&days, &model_series, now);
    let legend = model_series
        .iter()
        .map(|series| {
            let class = if (1..=6).contains(&series.idx) {
                format!("rl-cat-{}", series.idx)
            } else {
                "rl-cat-other".to_string()
            };
            format!(
                r#"<span class="chip chip--dot {class}">{label}</span>"#,
                class = esc(&class),
                label = esc(&series.label),
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r#"<div class="chart chart--stacked"><h3 class="chart-title">Daily cost</h3>{chart}<div class="chart-legend">{legend}</div></div>"#
    )
}

enum MeterKind {
    Cost,
    Share,
}

fn render_share_panel(rows: &[RankRow]) -> String {
    if rows.is_empty() {
        return r#"<div class="empty"><p>No usage recorded in this window.</p></div>"#.to_string();
    }
    let total_cost: i64 = rows.iter().map(|r| r.cost_micro).sum();
    let slices = rows
        .iter()
        .take(6)
        .enumerate()
        .map(|(idx, row)| Slice {
            label: row.label.clone(),
            idx: idx + 1,
            value: row.cost_micro,
        })
        .collect::<Vec<_>>();
    format!(
        r#"<div class="layout">{}<div>{}</div></div>"#,
        rl_donut(&slices, &usd(total_cost)),
        render_meter_list("Model share", rows, MeterKind::Share),
    )
}

fn render_meter_list(title: &str, rows: &[RankRow], kind: MeterKind) -> String {
    if rows.is_empty() {
        return r#"<div class="empty"><p>No usage recorded in this window.</p></div>"#.to_string();
    }
    let total_cost: i64 = rows.iter().map(|r| r.cost_micro).sum();
    let max_cost = rows.iter().map(|r| r.cost_micro).max().unwrap_or(0).max(1);
    let body = rows
        .iter()
        .take(10)
        .enumerate()
        .map(|(idx, row)| {
            let width = match kind {
                MeterKind::Cost => (row.cost_micro * 100 / max_cost).clamp(1, 100),
                MeterKind::Share => pct(row.cost_micro, total_cost).clamp(1, 100),
            };
            let share = pct(row.cost_micro, total_cost);
            format!(
                r##"<div class="meter-row">
  <span class="meter-row__label">{label}</span>
  <span class="meter"><span class="meter__fill meter__fill--{fill}" style="width:{width}%"></span></span>
  <span class="meter-row__val">{cost} · {share}%</span>
</div>"##,
                label = esc(&row.label),
                fill = (idx % 5) + 1,
                width = width,
                cost = esc(&usd(row.cost_micro)),
                share = share,
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r#"<div class="meter-list"><h3>{}</h3>{body}</div>"#,
        esc(title)
    )
}

fn render_rankings(model_rows: &[RankRow], consumer_rows: &[RankRow]) -> String {
    let models = render_rank_group("Top models", model_rows);
    let consumers = render_rank_group("Top consumers", consumer_rows);
    format!(r#"<div class="layout">{models}{consumers}</div>"#)
}

fn render_rank_group(title: &str, rows: &[RankRow]) -> String {
    if rows.is_empty() {
        return format!(
            r#"<div class="meter-list"><h3>{}</h3><div class="empty"><p>No usage recorded in this window.</p></div></div>"#,
            esc(title)
        );
    }
    let max_cost = rows.iter().map(|r| r.cost_micro).max().unwrap_or(0).max(1);
    let body = rows
        .iter()
        .take(8)
        .enumerate()
        .map(|(idx, row)| {
            let width = (row.cost_micro * 100 / max_cost).clamp(1, 100);
            format!(
                r##"<div class="meter-row">
  <span class="meter-row__label">{label}<small>{meta}</small></span>
  <span class="meter"><span class="meter__fill meter__fill--{fill}" style="width:{width}%"></span></span>
  <span class="meter-row__val">{cost} · {requests} req</span>
</div>"##,
                label = esc(&row.label),
                meta = if row.meta.is_empty() { String::new() } else { format!(" · {}", esc(&row.meta)) },
                fill = (idx % 5) + 1,
                width = width,
                cost = esc(&usd(row.cost_micro)),
                requests = format_count(row.requests),
            )
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r#"<div class="meter-list"><h3>{}</h3>{body}</div>"#,
        esc(title)
    )
}

fn canonical_chart(chart: &str) -> &'static str {
    match chart {
        "cost" => "cost",
        "share" => "share",
        "top" => "top",
        _ => "models",
    }
}

fn pct(part: i64, total: i64) -> i64 {
    if total <= 0 {
        0
    } else {
        (part.max(0) * 100 / total).clamp(0, 100)
    }
}

pub fn usd(micro: i64) -> String {
    format!("${:.4}", micro as f64 / 1_000_000.0)
}

pub fn format_count(n: i64) -> String {
    let sign = if n < 0 { "-" } else { "" };
    let digits = n.abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    let formatted: String = out.chars().rev().collect();
    format!("{sign}{formatted}")
}

const ICON_REQUESTS: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 4h16v16H4z"/><path d="M8 9h8M8 15h5"/></svg>"##;
const ICON_TOKENS: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2v20M17 5H9.5a3.5 3.5 0 0 0 0 7H14a3.5 3.5 0 0 1 0 7H6"/></svg>"##;
const ICON_COST: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M8 12h8M12 8v8"/></svg>"##;
const ICON_CACHE: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/></svg>"##;
const ICON_ERRORS: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 9v4"/><path d="M12 17h.01"/><path d="m10.3 3.9-8.5 14.7A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.4L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>"##;
const ICON_LATENCY: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>"##;
