use crate::config::DAY_SECS;
use crate::handlers::esc;

fn nice_max(v: i64) -> i64 {
    if v <= 0 {
        return 1;
    }
    let mut base = 1_i64;
    while base <= v / 10 {
        base *= 10;
    }
    let frac = (v + base - 1) / base;
    let step = if frac <= 1 {
        1
    } else if frac <= 2 {
        2
    } else if frac <= 5 {
        5
    } else {
        10
    };
    step * base
}

pub fn rl_spark(values: &[i64]) -> String {
    if values.len() < 2 {
        return String::new();
    }
    let max = values.iter().copied().max().unwrap_or(0);
    if max <= 0 {
        return String::new();
    }
    let denom = (values.len() - 1) as f64;
    let points = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = i as f64 * 100.0 / denom;
            let y = 31.0 - ((*v).max(0) as f64 * 30.0 / max.max(1) as f64);
            format!("{x:.1},{y:.1}")
        })
        .collect::<Vec<_>>();
    let area = format!("M0,32 L{} L100,32 Z", points.join(" L"));
    format!(
        r#"<svg class="rl-spark__svg" viewBox="0 0 100 32" preserveAspectRatio="none" aria-hidden="true"><path class="rl-spark__area" d="{area}"/><polyline class="rl-spark__line" points="{points}" vector-effect="non-scaling-stroke"/></svg>"#,
        area = area,
        points = points.join(" "),
    )
}

pub fn rl_delta(prev: i64, curr: i64, up_is_good: bool) -> String {
    if prev == curr {
        return r#"<span class="rl-delta rl-delta--flat">• 0%</span>"#.to_string();
    }
    let rising = curr > prev;
    let tone = if rising == up_is_good { "good" } else { "bad" };
    let arrow = if rising { "▲" } else { "▼" };
    let denom = prev.abs().max(1);
    let pct = ((curr - prev).abs() * 100 / denom).clamp(0, 999);
    format!(r#"<span class="rl-delta rl-delta--{tone}">{arrow} {pct}%</span>"#)
}

pub fn rl_cat_index(label: &str) -> usize {
    let mut hash = 0xcbf29ce484222325_u64;
    for b in label.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize % 6) + 1
}

pub struct ModelSeries {
    pub label: String,
    pub idx: usize,
    pub values: Vec<i64>,
}

pub fn rl_bar_stack(days: &[i64], series: &[ModelSeries], now: i64) -> String {
    let _today = now / DAY_SECS;
    let day_count = days.len().max(1);
    let mut day_totals = vec![0_i64; days.len()];
    for s in series {
        for (idx, v) in s.values.iter().enumerate().take(days.len()) {
            day_totals[idx] += (*v).max(0);
        }
    }
    let ymax = nice_max(day_totals.iter().copied().max().unwrap_or(0));
    let w = 1000.0_f64;
    let h = 170.0_f64;
    let slot = w / day_count as f64;
    let bar_w = (slot * 0.64).max(4.0);
    let mut svg = format!(
        r#"<svg class="rl-chart__svg" viewBox="0 0 {w:.0} {h:.0}" preserveAspectRatio="none" aria-hidden="true">"#
    );
    for q in [1_i64, 2, 3] {
        let y = h - (q as f64 / 4.0) * h;
        svg.push_str(&format!(
            r#"<line class="rl-chart__grid" x1="0" y1="{y:.1}" x2="{w:.0}" y2="{y:.1}" vector-effect="non-scaling-stroke"/>"#
        ));
    }
    for day_idx in 0..days.len() {
        let x = day_idx as f64 * slot + (slot - bar_w) / 2.0;
        let mut baseline = h;
        for s in series {
            let value = s.values.get(day_idx).copied().unwrap_or(0).max(0);
            if value <= 0 {
                continue;
            }
            let band_h = (value as f64 * h / ymax.max(1) as f64).max(1.0);
            let y = (baseline - band_h).max(0.0);
            baseline = y;
            svg.push_str(&format!(
                r#"<rect class="rl-chart__band {class}" x="{x:.1}" y="{y:.1}" width="{bar_w:.1}" height="{band_h:.1}" rx="2" vector-effect="non-scaling-stroke"><title>{title}</title></rect>"#,
                class = band_class(s.idx),
                title = esc(&format!("{} · {}", s.label, usd(value))),
            ));
        }
    }
    svg.push_str("</svg>");
    let labels = days
        .iter()
        .enumerate()
        .map(|(idx, day)| {
            let label = if days.len() == 30 && idx % 5 != 0 {
                String::new()
            } else {
                day_label(*day)
            };
            format!(r#"<span class="chart__x">{}</span>"#, esc(&label))
        })
        .collect::<Vec<_>>()
        .join("");
    format!(
        r#"<div class="rl-chart"><span class="rl-chart__ymax">{}</span>{svg}<div class="rl-chart__xaxis">{labels}</div></div>"#,
        esc(&usd(ymax)),
    )
}

pub struct Slice {
    pub label: String,
    pub idx: usize,
    pub value: i64,
}

pub fn rl_donut(slices: &[Slice], total_label: &str) -> String {
    let total: i64 = slices.iter().map(|s| s.value.max(0)).sum();
    if total <= 0 {
        return format!(
            r#"<div class="rl-donut"><svg class="rl-donut__svg" viewBox="0 0 132 132" aria-hidden="true"><circle class="rl-donut__track" cx="66" cy="66" r="48"/></svg><span class="meter-row__val">{}</span></div>"#,
            esc(total_label),
        );
    }
    let circumference = 2.0 * std::f64::consts::PI * 48.0;
    let mut offset = 0.0_f64;
    let mut svg = r#"<svg class="rl-donut__svg" viewBox="0 0 132 132" aria-hidden="true"><circle class="rl-donut__track" cx="66" cy="66" r="48"/>"#.to_string();
    for slice in slices {
        let value = slice.value.max(0);
        if value <= 0 {
            continue;
        }
        let len = circumference * value as f64 / total as f64;
        svg.push_str(&format!(
            r#"<circle class="rl-donut__slice {class}" cx="66" cy="66" r="48" stroke-dasharray="{len:.2} {gap:.2}" stroke-dashoffset="-{offset:.2}"><title>{title}</title></circle>"#,
            class = cat_class(slice.idx),
            gap = circumference - len,
            title = esc(&format!("{} · {}", slice.label, usd(value))),
        ));
        offset += len;
    }
    svg.push_str("</svg>");
    format!(
        r#"<div class="rl-donut">{svg}<span class="meter-row__val">{}</span></div>"#,
        esc(total_label),
    )
}

pub fn rl_bar_cell(value: i64, max: i64, idx: usize) -> String {
    let pct = if max <= 0 {
        0
    } else {
        (value.max(0) * 100 / max).clamp(0, 100)
    };
    format!(
        r#"<span class="rl-ibar"><span class="rl-ibar__fill {class}" style="width:{pct}%"></span></span>"#,
        class = cat_class(idx),
    )
}

pub fn rl_rank(rank: usize) -> String {
    let class = match rank {
        1..=3 => format!(" rl-rank--{rank}"),
        _ => String::new(),
    };
    format!(r#"<span class="rl-rank{class}">{rank}</span>"#)
}

fn band_class(idx: usize) -> String {
    match idx {
        1..=6 => format!("rl-chart__band--{idx}"),
        _ => "rl-chart__band--other".to_string(),
    }
}

fn cat_class(idx: usize) -> String {
    match idx {
        1..=6 => format!("rl-cat-{idx}"),
        _ => "rl-cat-other".to_string(),
    }
}

fn day_label(day_index: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(day_index * DAY_SECS) {
        Ok(dt) => format!("{}/{}", dt.month() as u8, dt.day()),
        Err(_) => day_index.to_string(),
    }
}

fn usd(micro: i64) -> String {
    format!("${:.4}", micro as f64 / 1_000_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nice_max_uses_1_2_5_steps() {
        assert_eq!(nice_max(0), 1);
        assert_eq!(nice_max(1), 1);
        assert_eq!(nice_max(2), 2);
        assert_eq!(nice_max(3), 5);
        assert_eq!(nice_max(863), 1000);
    }

    #[test]
    fn rl_delta_tones_by_polarity() {
        assert!(rl_delta(10, 20, true).contains("rl-delta--good"));
        assert!(rl_delta(10, 20, false).contains("rl-delta--bad"));
        assert!(rl_delta(20, 10, false).contains("rl-delta--good"));
        assert!(rl_delta(20, 20, true).contains("rl-delta--flat"));
    }

    #[test]
    fn rl_spark_requires_two_positive_points() {
        assert_eq!(rl_spark(&[]), "");
        assert_eq!(rl_spark(&[1]), "");
        assert_eq!(rl_spark(&[0, 0]), "");
        assert!(rl_spark(&[0, 2]).contains("rl-spark__svg"));
    }
}
