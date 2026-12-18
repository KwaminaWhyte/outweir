//! Tells whether something that was seen has a rule by now, so people aren't asked about it twice.
use std::{net::IpAddr, path::Path};

use outweir_model::{CONTAINER, POD, pod_matches};

use crate::{Config, Rule, parse_net, suggest::parts};

fn inside(ip: IpAddr, net: &str) -> bool {
    let Ok((base, prefix)) = parse_net(net) else { return false };
    let (a, b, size) = match (ip, base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u128::from(a.to_bits()), u128::from(b.to_bits()), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits(), b.to_bits(), 128),
        _ => return false,
    };
    (a ^ b).checked_shr(size - u32::from(prefix)).unwrap_or(0) == 0
}

impl Rule {
    fn covers(&self, program: &str, place: &str, dest: &str) -> bool {
        let Some((host, port, proto)) = parts(dest) else { return false };
        let exe = program.split(' ').next().unwrap_or(program);
        let container = |pattern: &String| {
            let name = place.strip_prefix(CONTAINER);
            name.is_some_and(|n| pattern.strip_suffix('*').map_or(n == pattern, |start| n.starts_with(start)))
        };
        let who = &self.who;
        let to = &self.to;
        who.exe.as_ref().is_none_or(|e| e == Path::new(exe))
            && who.unit.as_ref().is_none_or(|u| u == place)
            && who.container.as_ref().is_none_or(container)
            && who
                .pod
                .as_ref()
                .is_none_or(|p| place.strip_prefix(POD).is_some_and(|pod| pod_matches(p, pod)))
            && to.port.is_none_or(|p| p == port)
            && to.proto.is_none_or(|p| proto == if p as u8 == 6 { "tcp" } else { "udp" })
            && match (&to.host, &to.net) {
                (Some(h), _) => h == host,
                (_, Some(n)) => host.parse().is_ok_and(|ip| inside(ip, n)),
                // The address of another container changes, so this can't be told from a past event.
                _ => false,
            }
    }
}

impl Config {
    pub fn watches(&self, path: &Path) -> bool {
        let exact = glob::MatchOptions {
            require_literal_separator: true,
            ..Default::default()
        };
        let hit = |w: &crate::Watch| glob::Pattern::new(&w.path).is_ok_and(|p| p.matches_path_with(path, exact));
        self.watch.iter().any(hit)
    }

    /// When it can't tell, it says no, and the destination stays on the list.
    pub fn covers(&self, program: &str, place: &str, dest: &str) -> bool {
        self.rule.iter().any(|r| r.covers(program, place, dest))
    }
}

#[cfg(test)]
mod tests {
    use crate::{Config, suggest};

    #[test]
    fn a_suggested_rule_covers_what_it_came_from() {
        let seen = [
            ("/usr/bin/git", "", "gitlab.example.com:443 (tcp)"),
            ("/usr/bin/node a.js", "shop.service", "203.0.113.9:443 (tcp)"),
            ("/app/x", "container shop-1", "[2001:db8::1]:53 (udp)"),
            ("/app/x", "pod shop/api-7d9f8b6c5-x2k4q", "203.0.113.7:443 (tcp)"),
            ("/app/x", "pod shop/db-0", "203.0.113.7:443 (tcp)"),
        ];
        for (n, (program, place, dest)) in seen.iter().enumerate() {
            let rule = suggest(program, place, dest).unwrap().text();
            let c = Config::parse(&format!("mode = \"guard\"\n{rule}")).unwrap();
            for (m, (p, pl, d)) in seen.iter().enumerate() {
                assert_eq!(c.covers(p, pl, d), n == m, "{rule} {p}");
            }
        }
    }

    #[test]
    fn networks_and_patterns_are_understood() {
        let rule =
            |who: &str, to: &str| Config::parse(&format!("mode = \"guard\"\n[[rule]]\nname = \"t\"\nwho = {who}\nwhere = {to}")).unwrap();
        let c = rule("{ container = \"shop-*\" }", "{ net = \"10.1.0.0/16\", port = 5432 }");
        assert!(c.covers("/x", "container shop-9", "10.1.255.1:5432 (tcp)"));
        assert!(!c.covers("/x", "container shop-9", "10.2.0.1:5432 (tcp)"));
        assert!(!c.covers("/x", "container shop-9", "10.1.0.1:5433 (tcp)"));
        assert!(!c.covers("/x", "shop-9", "10.1.0.1:5432 (tcp)"));
        let pods = rule("{ pod = \"shop/api-*\" }", "{ net = \"10.1.0.0/16\" }");
        assert!(pods.covers("/x", "pod shop/api-5b7-abcde", "10.1.0.1:80 (tcp)"));
        assert!(
            !pods.covers("/x", "pod other/api-5b7-abcde", "10.1.0.1:80 (tcp)")
                && !pods.covers("/x", "container api-1", "10.1.0.1:80 (tcp)")
        );
        let all = rule("{ any = true }", "{ net = \"0.0.0.0/0\" }");
        assert!(all.covers("/x", "", "203.0.113.1:1 (udp)"));
        assert!(!all.covers("/x", "", "[2001:db8::1]:1 (udp)") && !all.covers("/x", "", outweir_model::RAW_SOCKET));
    }
}
