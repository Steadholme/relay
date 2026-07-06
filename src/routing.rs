//! Channel selection: priority tiers + weighted random (the new-api "channel weighted random"
//! scheme, implemented natively).
//!
//! Given the channel table, a requested model, and the channels already failed this request:
//! only ENABLED channels SERVING the model are candidates; the HIGHEST priority tier still holding
//! a candidate is chosen; within the tier one channel is picked by weighted random. Every weight
//! is smoothed by a constant (+10, the new-api factor), so a `weight=0` channel still receives a
//! share of traffic and a tier can never dead-end on all-zero weights.
//!
//! Selection is a pure function over `(channels, model, exclude, now, rng)` — the caller passes the
//! clock and RNG, so tests drive it with fixed values and production passes `now_secs()` plus
//! `rand::thread_rng()`. The retry loop lives in the handler: on an upstream failure it adds the
//! channel id to `exclude` and reselects, naturally falling through to lower priority tiers, up to
//! [`MAX_ATTEMPTS`] tries.

use std::collections::HashSet;

use rand::Rng;

use crate::model::Channel;

/// Max upstream attempts (distinct channels) for one request.
pub const MAX_ATTEMPTS: usize = 3;

/// Additive smoothing applied to every candidate's weight (new-api's `weight + 10`), so zero- and
/// low-weight channels remain selectable within their tier.
const WEIGHT_SMOOTHING: i64 = 10;

/// The candidates for `model`: enabled, serving the model, in the caller key's token group, and
/// not yet failed this request. `key_group` is the presenting key's group (empty = unrestricted),
/// gated by [`Channel::serves_group`] — an empty key group or empty channel group is the default
/// pool, so the pre-group behavior is preserved exactly.
pub fn eligible<'a>(
    channels: &'a [Channel],
    model: &str,
    key_group: &str,
    exclude: &HashSet<String>,
) -> Vec<&'a Channel> {
    channels
        .iter()
        .filter(|c| {
            c.enabled
                && c.serves_model(model)
                && c.serves_group(key_group)
                && !exclude.contains(&c.id)
        })
        .collect()
}

/// Pick the channel to serve `model` for a key in `key_group`: weighted random within the
/// highest-priority eligible tier. `None` when no enabled channel serves the model in the key's
/// group (or every candidate is excluded).
pub fn select_channel<'a, R: Rng>(
    channels: &'a [Channel],
    model: &str,
    key_group: &str,
    exclude: &HashSet<String>,
    now: i64,
    rng: &mut R,
) -> Option<&'a Channel> {
    let candidates = eligible(channels, model, key_group, exclude);
    let hot: Vec<&Channel> = candidates
        .iter()
        .copied()
        .filter(|c| !c.is_cooling_down(now))
        .collect();
    let pool = if hot.is_empty() { candidates } else { hot };
    let top = pool.iter().map(|c| c.priority).max()?;
    let tier: Vec<&Channel> = pool.into_iter().filter(|c| c.priority == top).collect();
    pick_weighted(&tier, rng)
}

/// Weighted-random pick over one priority tier. Each channel occupies a `weight + 10` slice of the
/// roll, so shares are proportional to smoothed weight.
fn pick_weighted<'a, R: Rng>(tier: &[&'a Channel], rng: &mut R) -> Option<&'a Channel> {
    let total: i64 = tier.iter().map(|c| effective_weight(c)).sum();
    if total <= 0 {
        return tier.first().copied();
    }
    let mut roll = rng.gen_range(0..total);
    for c in tier {
        roll -= effective_weight(c);
        if roll < 0 {
            return Some(c);
        }
    }
    tier.last().copied()
}

/// A channel's smoothed selection weight (negative configured weights clamp to the smoothing floor).
fn effective_weight(c: &Channel) -> i64 {
    c.weight.max(0) + WEIGHT_SMOOTHING
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn ch(id: &str, models: &str, priority: i64, weight: i64, enabled: bool) -> Channel {
        Channel {
            id: id.to_string(),
            name: id.to_string(),
            base_url: "http://upstream".to_string(),
            api_key: String::new(),
            models: models.to_string(),
            model_mapping: String::new(),
            weight,
            priority,
            enabled,
            auto_ban: true,
            consecutive_failures: 0,
            last_error: String::new(),
            last_test_ms: 0,
            last_test_at: 0,
            cooldown_until: 0,
            format: String::new(),
            group: String::new(),
            created_at: 1,
        }
    }

    /// Count how often each channel id wins over `draws` seeded selections (default/empty group).
    fn tally(channels: &[Channel], model: &str, exclude: &HashSet<String>, draws: usize, seed: u64)
        -> std::collections::HashMap<String, usize> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut counts = std::collections::HashMap::new();
        for _ in 0..draws {
            let picked = select_channel(channels, model, "", exclude, 0, &mut rng).expect("a channel");
            *counts.entry(picked.id.clone()).or_insert(0) += 1;
        }
        counts
    }

    #[test]
    fn highest_priority_tier_always_wins() {
        let channels = vec![
            ch("low", "m", 0, 100, true),
            ch("high", "m", 10, 0, true),
            ch("mid", "m", 5, 100, true),
        ];
        let counts = tally(&channels, "m", &HashSet::new(), 200, 7);
        assert_eq!(counts.get("high"), Some(&200), "only the top tier may serve: {counts:?}");
    }

    #[test]
    fn weighted_random_is_seeded_and_proportional() {
        // weight 90 vs 0 => smoothed 100 vs 10 => ~91% / ~9% of draws.
        let channels = vec![ch("heavy", "m", 1, 90, true), ch("light", "m", 1, 0, true)];
        let counts = tally(&channels, "m", &HashSet::new(), 1000, 42);
        let heavy = *counts.get("heavy").unwrap_or(&0);
        let light = *counts.get("light").unwrap_or(&0);
        assert_eq!(heavy + light, 1000);
        assert!((850..=970).contains(&heavy), "heavy share off: {heavy}");
        assert!(light > 0, "smoothing must keep the zero-weight channel reachable");
        // Same seed => byte-identical tally (the selection is a pure function of the RNG).
        assert_eq!(counts, tally(&channels, "m", &HashSet::new(), 1000, 42));
    }

    #[test]
    fn equal_weights_split_roughly_evenly() {
        let channels = vec![ch("a", "m", 1, 10, true), ch("b", "m", 1, 10, true)];
        let counts = tally(&channels, "m", &HashSet::new(), 1000, 3);
        let a = *counts.get("a").unwrap_or(&0);
        assert!((400..=600).contains(&a), "even split expected, got a={a}");
    }

    #[test]
    fn excluding_the_top_tier_falls_through_to_the_next() {
        let channels = vec![ch("high", "m", 10, 0, true), ch("low", "m", 0, 0, true)];
        let mut rng = StdRng::seed_from_u64(1);
        let mut exclude = HashSet::new();
        assert_eq!(select_channel(&channels, "m", "", &exclude, 0, &mut rng).unwrap().id, "high");
        exclude.insert("high".to_string());
        assert_eq!(select_channel(&channels, "m", "", &exclude, 0, &mut rng).unwrap().id, "low");
        exclude.insert("low".to_string());
        assert!(select_channel(&channels, "m", "", &exclude, 0, &mut rng).is_none());
    }

    #[test]
    fn cooling_channels_are_skipped_unless_every_candidate_is_cooling() {
        let mut cooling = ch("cooling", "m", 10, 0, true);
        cooling.cooldown_until = 120;
        let warm = ch("warm", "m", 0, 0, true);
        let channels = vec![cooling.clone(), warm.clone()];
        let mut rng = StdRng::seed_from_u64(1);
        assert_eq!(
            select_channel(&channels, "m", "", &HashSet::new(), 100, &mut rng)
                .unwrap()
                .id,
            "warm"
        );

        let mut rng = StdRng::seed_from_u64(1);
        assert_eq!(
            select_channel(&[cooling], "m", "", &HashSet::new(), 100, &mut rng)
                .unwrap()
                .id,
            "cooling"
        );
    }

    #[test]
    fn disabled_and_non_serving_channels_are_never_candidates() {
        let channels = vec![
            ch("off", "m", 10, 100, false),
            ch("other-model", "x,y", 10, 100, true),
            ch("ok", "m,y", 0, 0, true),
        ];
        let mut rng = StdRng::seed_from_u64(9);
        let picked = select_channel(&channels, "m", "", &HashSet::new(), 0, &mut rng).unwrap();
        assert_eq!(picked.id, "ok");
        assert!(select_channel(&channels, "zzz", "", &HashSet::new(), 0, &mut rng).is_none());
    }

    #[test]
    fn group_scoped_selection_gates_by_key_group() {
        let mut default_ch = ch("default", "m", 10, 0, true); // empty group => default pool
        let mut team_a = ch("team-a-ch", "m", 10, 0, true);
        team_a.group = "team-a".to_string();
        let mut team_b = ch("team-b-ch", "m", 10, 0, true);
        team_b.group = "team-b".to_string();
        let channels = vec![default_ch.clone(), team_a.clone(), team_b.clone()];
        let mut rng = StdRng::seed_from_u64(5);

        // An empty-group key (backward compat) can reach every channel.
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            seen.insert(select_channel(&channels, "m", "", &HashSet::new(), 0, &mut rng).unwrap().id.clone());
        }
        assert_eq!(seen.len(), 3, "empty-group key reaches all channels");

        // A team-a key only ever lands on team-a's channel or the default pool — never team-b's.
        let mut seen_a = std::collections::HashSet::new();
        for _ in 0..200 {
            seen_a.insert(select_channel(&channels, "m", "team-a", &HashSet::new(), 0, &mut rng).unwrap().id.clone());
        }
        assert!(seen_a.contains("team-a-ch"));
        assert!(seen_a.contains("default"));
        assert!(!seen_a.contains("team-b-ch"), "a grouped key must never cross into another group");

        // A key whose group has NO channel (only the default pool exists for it) still routes to default.
        default_ch.group = String::new();
        team_a.group = "x".to_string();
        team_b.group = "y".to_string();
        let only_grouped = vec![team_a, team_b];
        assert!(
            select_channel(&only_grouped, "m", "team-a", &HashSet::new(), 0, &mut rng).is_none(),
            "no channel in the key's group and no default pool => no candidate"
        );
    }

    #[test]
    fn all_zero_weights_still_select_every_candidate() {
        let channels = vec![ch("a", "m", 1, 0, true), ch("b", "m", 1, 0, true)];
        let counts = tally(&channels, "m", &HashSet::new(), 500, 11);
        assert!(counts.get("a").copied().unwrap_or(0) > 0);
        assert!(counts.get("b").copied().unwrap_or(0) > 0);
    }
}
