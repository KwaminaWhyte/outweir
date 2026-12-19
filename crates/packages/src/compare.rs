//! The version order that dpkg and rpm use. It differs from semver and between the two.
use std::cmp::Ordering::{self, Equal, Greater, Less};

/// Takes the leading characters that match, leaving the rest.
fn take<'a>(s: &mut &'a str, want: impl Fn(char) -> bool) -> &'a str {
    let end = s.find(|c| !want(c)).unwrap_or(s.len());
    let (head, rest) = s.split_at(end);
    *s = rest;
    head
}

/// Compares digits of any length without overflowing.
fn numbers(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn epoch(v: &str) -> (&str, &str) {
    v.split_once(':').unwrap_or(("0", v))
}

/// `1.2-3` is version `1.2`, release `3`.
fn release(v: &str) -> (&str, &str) {
    v.rsplit_once('-').unwrap_or((v, ""))
}

/// `~` sorts before everything, even the end. Letters sort before other signs.
fn weight(c: Option<char>) -> u32 {
    match c {
        Some('~') => 0,
        None => 1,
        Some(c) if c.is_ascii_alphabetic() => 1 + c as u32,
        Some(c) => 1000 + c as u32,
    }
}

fn dpkg_part(mut a: &str, mut b: &str) -> Ordering {
    let digit = |c: char| c.is_ascii_digit();
    while !a.is_empty() || !b.is_empty() {
        let (x, y) = (take(&mut a, |c| !digit(c)), take(&mut b, |c| !digit(c)));
        let (mut x, mut y) = (x.chars(), y.chars());
        loop {
            let (p, q) = (x.next(), y.next());
            if p.is_none() && q.is_none() {
                break;
            }
            match weight(p).cmp(&weight(q)) {
                Equal => {}
                other => return other,
            }
        }
        match numbers(take(&mut a, digit), take(&mut b, digit)) {
            Equal => {}
            other => return other,
        }
    }
    Equal
}

fn rpm_part(mut a: &str, mut b: &str) -> Ordering {
    let separator = |c: char| !c.is_ascii_alphanumeric() && c != '~' && c != '^';
    loop {
        take(&mut a, separator);
        take(&mut b, separator);
        // `~` marks something older than the end, `^` something newer than it.
        for (sign, than_end, than_more) in [('~', Less, Less), ('^', Greater, Less)] {
            match (a.starts_with(sign), b.starts_with(sign)) {
                (true, false) => return if b.is_empty() { than_end } else { than_more },
                (false, true) => return if a.is_empty() { than_end } else { than_more }.reverse(),
                _ => {}
            }
        }
        if a.starts_with(['~', '^']) {
            (a, b) = (&a[1..], &b[1..]);
            continue;
        }
        if a.is_empty() || b.is_empty() {
            return a.len().cmp(&b.len());
        }
        let digits = a.starts_with(|c: char| c.is_ascii_digit());
        let kind = |c: char| if digits { c.is_ascii_digit() } else { c.is_ascii_alphabetic() };
        let (x, y) = (take(&mut a, kind), take(&mut b, kind));
        let order = match (y.is_empty(), digits) {
            // Numbers are newer than letters.
            (true, true) => Greater,
            (true, false) => Less,
            (false, true) => numbers(x, y),
            (false, false) => x.cmp(y),
        };
        if order != Equal {
            return order;
        }
    }
}

fn whole(a: &str, b: &str, part: fn(&str, &str) -> Ordering) -> Ordering {
    let ((ea, a), (eb, b)) = (epoch(a), epoch(b));
    let ((va, ra), (vb, rb)) = (release(a), release(b));
    numbers(ea, eb).then_with(|| part(va, vb)).then_with(|| part(ra, rb))
}

pub(crate) fn dpkg(a: &str, b: &str) -> Ordering {
    whole(a, b, dpkg_part)
}

pub(crate) fn rpm(a: &str, b: &str) -> Ordering {
    whole(a, b, rpm_part)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ordered(compare: fn(&str, &str) -> Ordering, pairs: &[(&str, &str)]) {
        for (old, new) in pairs {
            assert_eq!(compare(old, new), Less, "{old} < {new}");
            assert_eq!(compare(new, old), Greater, "{new} > {old}");
            assert_eq!(compare(old, old), Equal, "{old}");
        }
    }

    #[test]
    fn odd_versions_compare_the_same_from_both_sides() {
        let good = "2:1.8.4~rc1+dfsg-1ubuntu0.22.04.1^git20260101.fc45_x";
        let versions = outweir_testkit::damaged(good, 400);
        for compare in [dpkg, rpm] {
            for (n, a) in versions.iter().enumerate() {
                assert_eq!(compare(a, a), Ordering::Equal, "{a:?}");
                let b = &versions[(n * 7 + 3) % versions.len()];
                assert_eq!(compare(a, b), compare(b, a).reverse(), "{a:?} and {b:?}");
            }
        }
    }

    #[test]
    fn debian_versions() {
        ordered(
            dpkg,
            &[
                ("3.0.15-1~deb12u1", "3.0.15-1"),
                ("3.0.9-1", "3.0.15-1~deb12u1"),
                ("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.10"),
                ("9.9", "1:1.0"),
                ("1.0~rc1", "1.0"),
                ("1.0", "1.0a"),
                ("1.0a", "1.0+b1"),
                ("2:2.8.4-2ubuntu0.2", "2:2.8.4-2ubuntu0.2+esm6"),
                ("6.8.0-49.49", "6.8.0-50.51"),
                ("1.2-3-1", "1.2-3-2"),
                ("1", "99999999999999999999999999"),
            ],
        );
        assert_eq!(dpkg("0:1.0-1", "1.0-1"), Equal);
        assert_eq!(dpkg("1.00", "1.0"), Equal);
    }

    #[test]
    fn rpm_versions() {
        ordered(
            rpm,
            &[
                ("8.30-19.el8", "8.30-20.el8_10"),
                ("0:3.14.9-1.el10", "3.14.10-1.el10_3"),
                ("9.9-1", "12:4.3.6-47.el8"),
                ("1.0~rc1-1", "1.0-1"),
                ("1.0-1", "1.0^git1-1"),
                ("1.0^git1-1", "1.0.1-1"),
                ("1.0~rc1-1", "1.0~rc2-1"),
                ("1.0a-1", "1.0.1-1"),
                ("5.14.0-503.el9", "5.14.0-503.11.1.el9_5"),
                ("2.0.1-1", "2.0.1a-1"),
            ],
        );
        assert_eq!(rpm("1.0.-1", "1.0-1"), Equal);
    }
}
