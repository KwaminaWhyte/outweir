//! Finds data hidden in lookups: many different names under one domain that look like encoded text.
use std::{
    collections::{HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
};

const WINDOW: u64 = 600;
const MAX_TRACKED: usize = 4096;
const MAX_NAMES: usize = 4096;

/// Who is asking. One theft may use many short-lived processes, so those share a mark.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Marked(u64),
    Program(String),
}

#[derive(Default)]
struct Track {
    since: u64,
    names: HashSet<u64>,
    any: u64,
    encoded: u64,
    reported: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub domain: String,
    /// Data that could have left since the last finding. Encoding at least halves it.
    pub bytes: u64,
}

#[derive(Default)]
pub struct Tunnels {
    tracks: HashMap<(Source, String), Track>,
}

/// The part someone registers: `evil.com`, or `evil.co.uk`. Close enough for grouping.
pub fn base_domain(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.').map(|(i, _)| i);
    let (Some(last), second) = (dots.next(), dots.next()) else {
        return name;
    };
    let Some(second) = second else { return name };
    let short = name.len() - last - 1 == 2 && last - second - 1 <= 3;
    let cut = if short { dots.next() } else { Some(second) };
    cut.map_or(name, |i| &name[i + 1..])
}

fn looks_encoded(label: &str) -> bool {
    let digits = label.bytes().filter(u8::is_ascii_digit).count();
    label.len() >= 30 || (label.len() >= 12 && digits >= 3 && digits < label.len())
}

impl Tunnels {
    /// `raw` is the size of a message that should have been a lookup but could not be read.
    pub fn check(&mut self, who: Source, name: Option<&str>, raw: u64, now: u64) -> Option<Finding> {
        let (domain, data) = match name {
            Some(n) => {
                let base = base_domain(n);
                (base, n[..n.len() - base.len()].trim_end_matches('.'))
            }
            None => ("unreadable lookups", ""),
        };
        if name.is_some() && data.is_empty() {
            return None;
        }
        let marked = matches!(who, Source::Marked(_));
        self.make_room(now);
        let t = self.tracks.entry((who, domain.to_string())).or_default();
        if now.saturating_sub(t.since) > WINDOW {
            *t = Track {
                since: now,
                ..Default::default()
            };
        }
        if name.is_some() {
            let mut h = DefaultHasher::new();
            data.hash(&mut h);
            // Asking for the same name again says nothing new.
            if t.names.len() >= MAX_NAMES || !t.names.insert(h.finish()) {
                return None;
            }
        }
        t.any += data.len() as u64 + raw;
        t.encoded += raw + data.split('.').filter(|l| looks_encoded(l)).map(|l| l.len() as u64).sum::<u64>();
        let found = if marked {
            t.encoded >= 120 || t.any >= 600
        } else {
            t.encoded >= 2000
        };
        // Once at first, then each time the total doubles.
        if !found || t.any < t.reported * 2 {
            return None;
        }
        let bytes = (t.any - t.reported) / 2;
        t.reported = t.any;
        Some(Finding {
            domain: domain.to_string(),
            bytes,
        })
    }

    fn make_room(&mut self, now: u64) {
        if self.tracks.len() < MAX_TRACKED {
            return;
        }
        self.tracks.retain(|_, t| now.saturating_sub(t.since) <= WINDOW);
        if self.tracks.len() >= MAX_TRACKED {
            // Keep whoever has sent the most; a crowd of quiet names can't push out a tunnel.
            let mut sizes: Vec<u64> = self.tracks.values().map(|t| t.any).collect();
            sizes.sort_unstable();
            let middle = sizes[sizes.len() / 2];
            let mut spare = MAX_TRACKED / 2;
            self.tracks.retain(|_, t| {
                let drop = t.any <= middle && spare > 0;
                spare -= usize::from(drop);
                !drop
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> Source {
        Source::Program("/usr/bin/app".into())
    }

    #[test]
    fn groups_by_registered_domain() {
        for (name, base) in [
            ("a.b.evil.com", "evil.com"),
            ("a.evil.co.uk", "evil.co.uk"),
            ("evil.com", "evil.com"),
            ("localhost", "localhost"),
            ("x.evil.io", "evil.io"),
        ] {
            assert_eq!(base_domain(name), base, "{name}");
        }
    }

    #[test]
    fn a_marked_program_is_caught_after_a_few_lookups() {
        let mut t = Tunnels::default();
        let found = (0..5).find_map(|i| {
            let n = format!("{i}4b5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d.evil.com");
            t.check(Source::Marked(7), Some(&n), 0, 100).map(|f| (i, f))
        });
        let (tries, f) = found.unwrap();
        assert!(tries <= 3 && f.domain == "evil.com" && f.bytes > 40, "{tries} {f:?}");
    }

    #[test]
    fn short_words_are_caught_too_when_there_are_enough() {
        let mut t = Tunnels::default();
        let hits = (0..200)
            .filter_map(|i| t.check(Source::Marked(7), Some(&format!("ab{i}cd.evil.com")), 0, 1))
            .count();
        assert!((1..5).contains(&hits), "{hits}");
    }

    #[test]
    fn ordinary_lookups_are_quiet() {
        let mut t = Tunnels::default();
        for n in [
            "s3.eu-west-1.amazonaws.com",
            "sts.amazonaws.com",
            "database-1.cluster-cxyz123456ab.eu-west-1.rds.amazonaws.com",
            "my-company-uploads.s3.eu-west-1.amazonaws.com",
        ] {
            for _ in 0..1000 {
                assert_eq!(t.check(Source::Marked(1), Some(n), 0, 5), None, "{n}");
            }
        }
        for i in 0..4000u32 {
            let [a, b, c, d] = i.to_be_bytes();
            assert_eq!(t.check(app(), Some(&format!("{d}.{c}.{b}.{a}.zen.spamhaus.org")), 0, 5), None);
        }
    }

    #[test]
    fn unmarked_programs_need_much_more() {
        let mut t = Tunnels::default();
        let first = (0..500).position(|i| t.check(app(), Some(&format!("{i:040x}.evil.com")), 0, 1).is_some());
        assert_eq!(first, Some(49));
    }

    #[test]
    fn unreadable_messages_count_in_full() {
        assert!(Tunnels::default().check(Source::Marked(1), None, 200, 1).is_some());
    }

    #[test]
    fn a_crowd_cannot_push_out_a_tunnel() {
        let mut t = Tunnels::default();
        for i in 0..48 {
            assert_eq!(t.check(app(), Some(&format!("{i:040x}.evil.com")), 0, 1), None);
        }
        for i in 0..10_000 {
            t.check(app(), Some(&format!("a.quiet{i}.com")), 0, 1);
        }
        assert!(t.tracks.len() <= MAX_TRACKED);
        assert!(t.check(app(), Some(&format!("{:080x}.evil.com", 99)), 0, 1).is_some());
    }
}
