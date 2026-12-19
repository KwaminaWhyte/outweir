//! For tests only: damaged input, made the same way on every run so that a failure can be repeated.
//! Every parser that reads something an attacker can write is fed these, and must not panic.

/// The next number after `seed`. Good enough to spread damage around, and for nothing else.
pub fn noise(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn below(seed: &mut u64, most: usize) -> usize {
    (noise(seed) % most.max(1) as u64) as usize
}

/// `good` cut short in up to 500 places, then `count` copies with a part replaced, repeated, removed or swapped.
fn damage<T: Clone>(good: &[T], count: usize, odd: &[T]) -> Vec<Vec<T>> {
    let step = (good.len() / 500).max(1);
    let mut out: Vec<Vec<T>> = (0..good.len()).step_by(step).map(|n| good[..n].to_vec()).collect();
    let mut seed = 0x9e37_79b9_7f4a_7c15 ^ good.len() as u64;
    for _ in 0..count {
        let mut bad = good.to_vec();
        for _ in 0..1 + below(&mut seed, 3) {
            let at = below(&mut seed, bad.len());
            let len = below(&mut seed, 12).min(bad.len() - at.min(bad.len()));
            match below(&mut seed, 4) {
                0 if !bad.is_empty() => bad[at] = odd[below(&mut seed, odd.len())].clone(),
                1 => {
                    let part = bad[at..at + len].to_vec();
                    bad.splice(at..at, part);
                }
                2 => {
                    bad.drain(at..at + len);
                }
                _ if !bad.is_empty() => {
                    let other = below(&mut seed, bad.len());
                    bad.swap(at, other);
                }
                _ => {}
            }
        }
        out.push(bad);
    }
    out
}

/// Text that was once valid. Characters stay whole, so the result is always text.
pub fn damaged(good: &str, count: usize) -> Vec<String> {
    let odd: Vec<char> = "\"'{}[]<>():,;=@#/\\\n\t\0 -~^*.09aZé\u{202e}".chars().collect();
    let chars: Vec<char> = good.chars().collect();
    damage(&chars, count, &odd).into_iter().map(|c| c.into_iter().collect()).collect()
}

/// Bytes that were once valid.
pub fn damaged_bytes(good: &[u8], count: usize) -> Vec<Vec<u8>> {
    damage(good, count, &[0, 1, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xff])
}

/// `count` pieces of pure noise, each shorter than `longest`.
pub fn junk(count: usize, longest: usize) -> Vec<Vec<u8>> {
    let mut seed = 0x2545_f491_4f6c_dd1d;
    (0..count)
        .map(|_| (0..below(&mut seed, longest)).map(|_| noise(&mut seed) as u8).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damage_is_repeatable_and_really_differs() {
        let good = "name = \"value\"\n[table]\nkey = 1\n";
        let once = damaged(good, 200);
        assert_eq!(once, damaged(good, 200));
        assert!(once.iter().filter(|b| b.as_str() != good).count() > 150);
        assert!(damaged_bytes(&[], 5).iter().all(Vec::is_empty));
        assert_eq!(junk(50, 9).len(), 50);
    }
}
