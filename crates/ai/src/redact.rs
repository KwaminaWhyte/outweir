//! Replaces names that identify people and machines before anything is sent.
pub struct Redactor {
    /// Longest first, so one name inside another is still replaced whole.
    swaps: Vec<(String, String)>,
}

impl Redactor {
    pub fn new(machine: &str, users: &[String]) -> Self {
        let mut users: Vec<&String> = users.iter().filter(|u| u.len() > 1).collect();
        users.sort_unstable();
        users.dedup();
        let mut swaps: Vec<(String, String)> = users
            .into_iter()
            .enumerate()
            .map(|(i, u)| (u.clone(), format!("user{}", i + 1)))
            .collect();
        if machine.len() > 1 && machine != "localhost" {
            swaps.push((machine.into(), "this-machine".into()));
        }
        swaps.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
        Self { swaps }
    }

    pub fn clean(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (from, to) in &self.swaps {
            out = replace_word(&out, from, to);
        }
        for homes in ["/home/", "/Users/"] {
            out = hide_owner(&out, homes);
        }
        out.split_inclusive(char::is_whitespace)
            .map(|w| {
                if is_email(w.trim()) {
                    w.replace(w.trim(), "[email]")
                } else {
                    w.to_string()
                }
            })
            .collect()
    }
}

/// Covers home folders whose owner isn't an account on this machine.
fn hide_owner(text: &str, homes: &str) -> String {
    let mut parts = text.split(homes);
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let end = part.find(|c: char| c == '/' || c.is_whitespace()).unwrap_or(part.len());
        let (owner, rest) = part.split_at(end);
        let known = owner
            .strip_prefix("user")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        out.extend([homes, if known || owner.is_empty() { owner } else { "someone" }, rest]);
    }
    out
}

fn is_email(w: &str) -> bool {
    !w.contains('/') && w.split_once('@').is_some_and(|(a, b)| !a.is_empty() && b.contains('.'))
}

/// Whole words only, so a user called `al` doesn't change `/usr/local`.
fn replace_word(text: &str, from: &str, to: &str) -> String {
    let edge = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    let (mut out, mut rest, mut before) = (String::new(), text, None);
    while let Some(at) = rest.find(from) {
        let (head, tail) = (&rest[..at], &rest[at + from.len()..]);
        out.push_str(head);
        let whole = edge(head.chars().next_back().or(before)) && edge(tail.chars().next());
        out.push_str(if whole { to } else { from });
        before = from.chars().next_back();
        rest = tail;
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_whole_names_only() {
        let r = Redactor::new("web-01", &["al".into(), "ama".into(), "ama.k".into()]);
        for (from, to) in [
            ("/home/al/x /usr/local", "/home/user1/x /usr/local"),
            ("/home/ama.k/.ssh", "/home/user3/.ssh"),
            ("web-01.internal:22", "this-machine.internal:22"),
            ("mail me@example.com now", "mail [email] now"),
            ("/node_modules/@s/b.js", "/node_modules/@s/b.js"),
            ("alal al", "alal user1"),
            ("/home/gone/.aws /Users/x", "/home/someone/.aws /Users/someone"),
        ] {
            assert_eq!(r.clean(from), to);
        }
    }
}
