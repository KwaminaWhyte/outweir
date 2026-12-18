//! Ask mode: blocked connections that wait for a person to decide.
use std::collections::HashSet;

use outweir_policy::suggest;
use outweir_protocol::Question;
use outweir_store::Seen;

/// A program that tries many places must not bury the person in questions.
const MAX: usize = 20;
/// Nobody tried again for this long, so the answer no longer matters.
const FORGET: u64 = 3600;

#[derive(Default)]
pub struct Questions {
    open: Vec<Question>,
    /// Answered with no. These stay blocked without asking again.
    refused: HashSet<Seen>,
    next: u64,
}

fn same(q: &Question, s: &Seen) -> bool {
    q.program == s.program && q.place == s.place && q.dest == s.dest
}

impl Questions {
    pub fn new(refused: impl IntoIterator<Item = Seen>) -> Self {
        Self {
            refused: refused.into_iter().collect(),
            ..Self::default()
        }
    }

    /// True when this was asked before, whatever the answer.
    pub fn repeats(&mut self, s: &Seen, now: u64) -> bool {
        if let Some(q) = self.open.iter_mut().find(|q| same(q, s)) {
            q.count += 1;
            q.last = now;
            return true;
        }
        self.refused.contains(s)
    }

    pub fn full(&self) -> bool {
        self.open.len() >= MAX
    }

    pub fn ask(&mut self, s: &Seen, now: u64) {
        self.next += 1;
        let cannot = match suggest(&s.program, &s.place, &s.dest) {
            None => Some("No safe rule can be written for this one.".into()),
            Some(rule) => rule.reason(),
        };
        self.open.push(Question {
            // The time keeps an old popup from answering a new question after a restart.
            id: format!("{now:x}-{}", self.next),
            program: s.program.clone(),
            place: s.place.clone(),
            dest: s.dest.clone(),
            count: 1,
            last: now,
            cannot,
        });
    }

    pub fn get(&self, id: &str) -> Option<&Question> {
        self.open.iter().find(|q| q.id == id)
    }

    pub fn refuse(&mut self, id: &str) -> Option<Seen> {
        let n = self.open.iter().position(|q| q.id == id)?;
        let q = self.open.remove(n);
        let seen = Seen {
            program: q.program,
            place: q.place,
            dest: q.dest,
        };
        self.refused.insert(seen.clone());
        Some(seen)
    }

    pub fn refused(&self, s: &Seen) -> bool {
        self.refused.contains(s)
    }

    /// What is still worth asking, oldest first.
    pub fn open(&mut self, now: u64, settled: impl Fn(&Question) -> bool) -> Vec<Question> {
        self.open.retain(|q| now.saturating_sub(q.last) < FORGET && !settled(q));
        self.open.clone()
    }

    pub fn clear(&mut self) {
        self.open.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(program: &str, n: usize) -> Seen {
        Seen {
            program: program.into(),
            place: String::new(),
            dest: format!("203.0.113.{n}:443 (tcp)"),
        }
    }

    #[test]
    fn a_no_is_remembered_and_a_retry_is_not_a_new_question() {
        let mut q = Questions::default();
        let git = seen("/usr/bin/git", 1);
        assert!(!q.repeats(&git, 10));
        q.ask(&git, 10);
        assert!(q.repeats(&git, 11));
        let list = q.open(12, |_| false);
        assert_eq!((list.len(), list[0].count, &list[0].cannot), (1, 2, &None));
        assert_eq!(q.refuse(&list[0].id), Some(git.clone()));
        assert!(q.repeats(&git, 13) && q.open(13, |_| false).is_empty());
        assert!(Questions::new([git.clone()]).refused(&git));
    }

    #[test]
    fn questions_are_limited_and_run_out() {
        let mut q = Questions::default();
        (0..MAX).for_each(|n| q.ask(&seen("/usr/bin/git", n), 10));
        assert!(q.full());
        assert_eq!(q.open(10, |x| x.dest.contains(".113.1:")).len(), MAX - 1);
        assert!(q.open(10 + FORGET, |_| false).is_empty());
    }

    #[test]
    fn a_program_anyone_can_replace_gets_no_allow_button() {
        let mut q = Questions::default();
        q.ask(&seen("/tmp/x", 1), 10);
        assert!(q.open(10, |_| false)[0].cannot.is_some());
    }
}
