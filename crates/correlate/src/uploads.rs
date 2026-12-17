//! Notices when a program sends far more to one place than it ever has.
use std::collections::{BTreeMap, HashMap, HashSet};

const HOUR: u64 = 3600;
pub const KEEP_HOURS: u64 = 14 * 24;
/// An approved destination needs this much history before it can be judged.
const LEARNING_HOURS: u64 = 24;
/// How far above its busiest hour a pair must go.
const TIMES: u64 = 4;
const MAX_PAIRS: usize = 10_000;

type Pair = (String, String);

/// Bytes sent by one program to one destination within one hour since 1970.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub program: String,
    pub dest: String,
    pub hour: u64,
    pub bytes: u64,
}

#[derive(Default)]
struct History {
    hours: BTreeMap<u64, u64>,
    /// The hour last reported, and how much of it was.
    told: Option<(u64, u64)>,
}

#[derive(Default)]
pub struct Uploads {
    pairs: HashMap<Pair, History>,
    unsaved: HashSet<Pair>,
}

impl Uploads {
    pub fn load(rows: Vec<Row>) -> Self {
        let mut s = Self::default();
        for r in rows {
            s.pairs.entry((r.program, r.dest)).or_default().hours.insert(r.hour, r.bytes);
        }
        s
    }

    /// Returns bytes to report when this hour is unusual. `limit` is the least that counts, zero for never.
    pub fn add(&mut self, program: &str, dest: &str, bytes: u64, approved: bool, limit: u64, now: u64) -> Option<u64> {
        let (hour, pair) = (now / HOUR, (program.to_string(), dest.to_string()));
        if self.pairs.len() >= MAX_PAIRS && !self.pairs.contains_key(&pair) {
            let last = |h: &History| h.hours.last_key_value().map_or(0, |(hour, _)| *hour);
            let oldest = self.pairs.iter().min_by_key(|(_, h)| last(h)).map(|(p, _)| p.clone());
            if let Some(p) = oldest {
                self.pairs.remove(&p);
            }
        }
        self.unsaved.insert(pair.clone());
        let h = self.pairs.entry(pair).or_default();
        h.hours.retain(|at, _| at + KEEP_HOURS > hour);
        let total = h.hours.entry(hour).or_default();
        *total = total.saturating_add(bytes);
        let total = *total;
        let first = h.hours.first_key_value().map_or(hour, |(at, _)| *at);
        let busiest = h.hours.range(..hour).map(|(_, b)| *b).max().unwrap_or(0);
        if limit == 0 || total < limit.max(busiest.saturating_mul(TIMES)) || (approved && hour < first + LEARNING_HOURS) {
            return None;
        }
        let before = h.told.filter(|(at, _)| *at == hour).map_or(0, |(_, b)| b);
        h.told = Some((hour, total));
        Some(total - before)
    }

    /// The latest hour of every pair that changed since the last call.
    pub fn unsaved(&mut self) -> Vec<Row> {
        let latest = |p: Pair| {
            let (hour, bytes) = self.pairs.get(&p)?.hours.last_key_value()?;
            Some(Row {
                program: p.0,
                dest: p.1,
                hour: *hour,
                bytes: *bytes,
            })
        };
        std::mem::take(&mut self.unsaved).into_iter().filter_map(latest).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1 << 20;
    const DAY: u64 = 24 * HOUR;

    #[test]
    fn a_new_unapproved_destination_is_reported_at_the_limit() {
        let mut u = Uploads::default();
        assert_eq!(u.add("a", "x", 60 * MB, false, 100 * MB, 10), None);
        assert_eq!(u.add("a", "y", 60 * MB, false, 100 * MB, 20), None, "another destination");
        assert_eq!(u.add("a", "x", 60 * MB, false, 100 * MB, 30), Some(120 * MB));
        assert_eq!(u.add("a", "x", MB, false, 100 * MB, 40), Some(MB), "only what is new");
        assert_eq!(u.add("a", "x", 900 * MB, false, 0, 50), None, "switched off");
    }

    #[test]
    fn regular_backups_stay_quiet_but_a_surge_does_not() {
        let mut u = Uploads::default();
        for day in 0..10 {
            assert_eq!(u.add("backup", "s3", 500 * MB, true, 100 * MB, day * DAY), None, "day {day}");
        }
        assert_eq!(u.add("backup", "s3", 1500 * MB, true, 100 * MB, 10 * DAY), None);
        assert_eq!(u.add("backup", "s3", 9000 * MB, true, 100 * MB, 11 * DAY), Some(9000 * MB));
    }

    #[test]
    fn history_survives_a_restart() {
        let mut u = Uploads::default();
        u.add("backup", "s3", 500 * MB, true, 100 * MB, 0);
        let mut u = Uploads::load(u.unsaved());
        assert!(u.unsaved().is_empty());
        assert_eq!(u.add("backup", "s3", 600 * MB, true, 100 * MB, 2 * DAY), None);
        assert_eq!(u.add("backup", "s3", 5000 * MB, true, 100 * MB, 3 * DAY), Some(5000 * MB));
    }
}
