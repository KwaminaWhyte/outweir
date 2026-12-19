//! A parser for untrusted packets: it never panics, loops or follows more than a few pointers.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_JUMPS: u8 = 16;
const MAX_NAME: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The name that was asked for, in lower case.
    pub name: String,
    pub answer: bool,
    /// Addresses reached from the question, through aliases if needed.
    pub addresses: Vec<IpAddr>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// Returns the name and the position after it.
fn name(b: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut out, mut after, mut jumps) = (String::new(), None, 0);
    loop {
        let len = usize::from(*b.get(at)?);
        match len >> 6 {
            0 if len == 0 => return Some((out, after.unwrap_or(at + 1))),
            0 => {
                if !out.is_empty() {
                    out.push('.');
                }
                for c in b.get(at + 1..at + 1 + len)? {
                    // Names reach terminals and emails, so anything unusual becomes `?`.
                    let plain = c.is_ascii_alphanumeric() || b"-_*+/=".contains(c);
                    out.push(if plain { c.to_ascii_lowercase().into() } else { '?' });
                }
                if out.len() > MAX_NAME {
                    return None;
                }
                at += 1 + len;
            }
            3 => {
                after.get_or_insert(at + 2);
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return None;
                }
                at = usize::from(u16_at(b, at)? & 0x3fff);
            }
            _ => return None,
        }
    }
}

/// Answers may be cut short by the capture limit; whatever was complete is kept.
pub fn parse(b: &[u8]) -> Option<Message> {
    let flags = u16_at(b, 2)?;
    if u16_at(b, 4)? != 1 {
        return None;
    }
    let (question, mut at) = name(b, 12)?;
    u16_at(b, at + 2)?;
    at += 4;
    let answer = flags & 0x8000 != 0;
    let mut m = Message {
        name: question.clone(),
        answer,
        addresses: vec![],
    };
    if !answer || flags & 0xf != 0 {
        return Some(m);
    }
    let mut aliases = vec![question];
    for _ in 0..u16_at(b, 6)? {
        let Some((owner, next)) = name(b, at) else { break };
        let (Some(kind), Some(len)) = (u16_at(b, next), u16_at(b, next + 8)) else {
            break;
        };
        let start = next + 10;
        let Some(data) = b.get(start..start + usize::from(len)) else {
            break;
        };
        at = start + data.len();
        if !aliases.contains(&owner) {
            continue;
        }
        match kind {
            1 => m.addresses.extend(<[u8; 4]>::try_from(data).map(|a| IpAddr::V4(Ipv4Addr::from(a)))),
            28 => m
                .addresses
                .extend(<[u8; 16]>::try_from(data).map(|a| Ipv6Addr::from(a).to_canonical())),
            5 => aliases.extend(name(b, start).map(|(n, _)| n)),
            _ => {}
        }
    }
    Some(m)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn put(b: &mut Vec<u8>, n: &str) {
        for l in n.split('.') {
            b.push(l.len() as u8);
            b.extend(l.as_bytes());
        }
        b.push(0);
    }

    fn header(flags: u16, answers: u16) -> Vec<u8> {
        let mut b = vec![0, 7];
        b.extend(flags.to_be_bytes());
        b.extend([0, 1]);
        b.extend(answers.to_be_bytes());
        b.extend([0, 0, 0, 0]);
        b
    }

    fn record(b: &mut Vec<u8>, owner: &str, kind: u16, data: &[u8]) {
        put(b, owner);
        b.extend(kind.to_be_bytes());
        b.extend([0, 1, 0, 0, 0, 60]);
        b.extend((data.len() as u16).to_be_bytes());
        b.extend(data);
    }

    fn reply() -> Vec<u8> {
        let mut b = header(0x8180, 4);
        put(&mut b, "WWW.Example.com");
        b.extend([0, 1, 0, 1]);
        let mut alias = vec![];
        put(&mut alias, "cdn.example.net");
        record(&mut b, "www.example.com", 5, &alias);
        record(&mut b, "cdn.example.net", 1, &[203, 0, 113, 9]);
        // A record for a name nobody asked about must not be believed.
        record(&mut b, "github.com", 1, &[6, 6, 6, 6]);
        record(&mut b, "cdn.example.net", 1, &[203, 0, 113, 10]);
        b
    }

    #[test]
    fn follows_aliases_and_ignores_unrelated_records() {
        let m = parse(&reply()).unwrap();
        assert_eq!(m.name, "www.example.com");
        assert_eq!(m.addresses, ["203.0.113.9", "203.0.113.10"].map(|a| a.parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn pointers_work_and_loops_end() {
        let mut b = header(0x8180, 1);
        put(&mut b, "a.example");
        b.extend([0, 1, 0, 1]);
        b.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(parse(&b).unwrap().addresses.len(), 1);
        let mut b = header(0, 0);
        b.extend([0xc0, 12, 0, 1, 0, 1]);
        assert!(parse(&b).is_none());
    }

    #[test]
    fn every_cut_or_flipped_packet_is_survived() {
        let good = reply();
        for n in 0..good.len() {
            let _ = parse(&good[..n]);
            for v in [0, 0x3f, 0xc0, 0xff] {
                let mut bad = good.clone();
                bad[n] = v;
                let _ = parse(&bad);
            }
        }
    }

    #[test]
    fn damaged_packets_and_noise_are_survived() {
        for bad in outweir_testkit::damaged_bytes(&reply(), 20_000) {
            if let Some(m) = parse(&bad) {
                assert!(m.name.len() <= MAX_NAME + 1 && m.name.chars().all(|c| !c.is_control()), "{m:?}");
            }
        }
        for bad in outweir_testkit::junk(20_000, 300) {
            let _ = parse(&bad);
        }
    }

    #[test]
    fn control_characters_never_survive() {
        let mut b = header(0, 0);
        b.extend([3, 0x1b, b'[', b'm', 0, 0, 1, 0, 1]);
        assert_eq!(parse(&b).unwrap().name, "??m");
    }
}
