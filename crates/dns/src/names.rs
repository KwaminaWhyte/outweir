//! Which name an address was last looked up as. A hint for people, never proof.
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
};

const MAX: usize = 20_000;

#[derive(Default)]
pub struct Names {
    /// Process 0 holds the latest answer for anyone.
    known: HashMap<(u32, IpAddr), String>,
    order: VecDeque<(u32, IpAddr)>,
}

impl Names {
    pub fn learn(&mut self, pid: u32, ip: IpAddr, name: &str) {
        for key in [(pid, ip), (0, ip)] {
            if self.known.insert(key, name.to_string()).is_none() {
                self.order.push_back(key);
            }
        }
        while self.known.len() > MAX {
            let Some(old) = self.order.pop_front() else { break };
            self.known.remove(&old);
        }
    }

    /// Prefers what this process asked for, since many names can share an address.
    pub fn get(&self, pid: u32, ip: IpAddr) -> Option<&str> {
        self.known.get(&(pid, ip)).or_else(|| self.known.get(&(0, ip))).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_the_asking_process_and_stays_bounded() {
        let mut n = Names::default();
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        n.learn(1, ip, "a.example");
        n.learn(2, ip, "b.example");
        assert_eq!(n.get(1, ip), Some("a.example"));
        assert_eq!(n.get(9, ip), Some("b.example"));
        for i in 0..30_000u32 {
            n.learn(3, IpAddr::from(i.to_be_bytes()), "x");
        }
        assert!(n.known.len() <= MAX && n.order.len() == n.known.len());
    }
}
