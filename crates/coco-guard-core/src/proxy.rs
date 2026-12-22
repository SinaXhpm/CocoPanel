//! Visitors of sites behind Cloudflare's proxy.
//!
//! nginx sees Cloudflare's servers instead of the visitors of such a site.
//! To hold a failed login against such an address would hold it against
//! everyone Cloudflare sends through it, on every site. Cloudflare names the
//! visitor in the `CF-Connecting-IP` header, but the header proves nothing
//! by itself: a Cloudflare Worker, or anyone on Cloudflare's network, can
//! send this server a request with an address of their choice. So:
//!
//! * the header counts only in requests from Cloudflare's own networks, and
//!   only for a site whose public address is Cloudflare's, which the panel
//!   looks up in DNS and confirms ([`Proxied::answer`]);
//! * whatever is decided about a request from Cloudflare's networks holds
//!   for the one site it was for, and never reaches the firewall. Someone
//!   who knows such a site's real address can still name others in the
//!   header, but only against that site.

use crate::net::{canonical_ip, IpSet};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Header with the visitor's address, as nginx passes it to the gate.
pub const FORWARDED_HEADER: &str = "X-Coco-Forwarded";

/// Cloudflare's networks, from <https://www.cloudflare.com/ips-v4> and
/// <https://www.cloudflare.com/ips-v6>, read in December 2026. They rarely
/// change; `cloudflare-networks` in guard.json adds to them.
pub const CLOUDFLARE: &str = "\
173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
103.31.4.0/22
141.101.64.0/18
108.162.192.0/18
190.93.240.0/20
188.114.96.0/20
197.234.240.0/22
198.41.128.0/17
162.158.0.0/15
104.16.0.0/13
104.24.0.0/14
172.64.0.0/13
131.0.72.0/22
2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32
";

pub fn cloudflare() -> IpSet {
    // A test parses the list.
    IpSet::parse_list(CLOUDFLARE, 100).unwrap_or_default()
}

/// How a web request reached this server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Via {
    /// The address is the visitor's own.
    Direct,
    /// Through Cloudflare, and the address is the visitor's.
    Visitor,
    /// Through Cloudflare, and the address is Cloudflare's.
    Edge,
}

/// Who a web request is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client {
    pub ip: IpAddr,
    pub via: Via,
}

impl Client {
    pub fn direct(ip: IpAddr) -> Self {
        Client {
            ip: canonical_ip(ip),
            via: Via::Direct,
        }
    }
}

/// How long a site counts as proxied after the panel found it so, and how
/// long before the end the panel is asked again.
const CONFIRMED_SECS: u64 = 24 * 3600;
const RENEW_SECS: u64 = 6 * 3600;
/// When to ask again about a site that is not proxied.
const REFUSED_SECS: u64 = 3600;
/// When to ask again if no answer came, as when DNS does not work. Other
/// sites get their turn in between.
const UNANSWERED_SECS: u64 = 300;
/// A site without requests from Cloudflare for this long is not asked about.
const SEEN_SECS: u64 = 3600;
/// Sites remembered at once.
const MAX_SITES: usize = 20_000;

#[derive(Debug, Clone, Copy, Default)]
struct Site {
    /// Proxied until then.
    until: u64,
    /// Not asked about before then.
    next: u64,
    seen: u64,
}

/// Which sites are behind the proxy.
#[derive(Debug, Default)]
pub struct Proxied {
    networks: IpSet,
    sites: HashMap<String, Site>,
}

/// A host name as sites are compared by.
pub fn site_name(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// The address in `CF-Connecting-IP`, when it can be a visitor's.
fn visitor(header: &str) -> Option<IpAddr> {
    if header.len() > 45 {
        return None;
    }
    let ip = canonical_ip(header.trim().parse().ok()?);
    let local = match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local() || a.is_broadcast(),
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local(),
    };
    let public = !(local || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast());
    public.then_some(ip)
}

impl Proxied {
    pub fn new(networks: IpSet) -> Self {
        Proxied {
            networks,
            sites: HashMap::new(),
        }
    }

    /// Whether an address is Cloudflare's own.
    pub fn covers(&self, ip: IpAddr) -> bool {
        self.networks.contains(canonical_ip(ip))
    }

    /// Who a request from `remote` to `host` is from. `header` is its
    /// `CF-Connecting-IP`.
    pub fn client(&self, remote: IpAddr, header: Option<&str>, host: &str, now: u64) -> Client {
        let remote = canonical_ip(remote);
        if !self.networks.contains(remote) {
            return Client::direct(remote);
        }
        let known = |ip| {
            self.sites
                .get(&site_name(host))
                .is_some_and(|s| s.until > now)
                .then_some(ip)
        };
        match header.and_then(visitor).and_then(known) {
            Some(ip) => Client {
                ip,
                via: Via::Visitor,
            },
            None => Client {
                ip: remote,
                via: Via::Edge,
            },
        }
    }

    /// Notes a site that may be behind the proxy. Only for requests nginx
    /// asked the gate about: it does so for sites of this server only, while
    /// its log has whatever name a request came with.
    pub fn note(&mut self, remote: IpAddr, header: Option<&str>, host: &str, now: u64) {
        if !self.networks.contains(remote) || header.and_then(visitor).is_none() {
            return;
        }
        let name = site_name(host);
        if let Some(s) = self.sites.get_mut(&name) {
            s.seen = now;
            return;
        }
        if self.sites.len() >= MAX_SITES {
            self.sites
                .retain(|_, s| s.until > now || now.saturating_sub(s.seen) <= SEEN_SECS);
            if self.sites.len() >= MAX_SITES {
                return;
            }
        }
        self.sites.insert(
            name,
            Site {
                seen: now,
                ..Site::default()
            },
        );
    }

    /// Sites the panel should look up now, at most `limit`. Each is named
    /// once, and again after a while if [`Proxied::answer`] does not follow.
    pub fn wanted(&mut self, now: u64, limit: usize) -> Vec<String> {
        let mut names: Vec<(u64, &String)> = self
            .sites
            .iter()
            .filter(|(_, s)| s.next <= now && now.saturating_sub(s.seen) <= SEEN_SECS)
            .map(|(name, s)| (s.next, name))
            .collect();
        names.sort_unstable();
        let names: Vec<String> = names
            .into_iter()
            .take(limit)
            .map(|(_, name)| name.clone())
            .collect();
        for name in &names {
            if let Some(s) = self.sites.get_mut(name) {
                s.next = now + UNANSWERED_SECS;
            }
        }
        names
    }

    /// Takes the panel's answer: every public address of the site, or none
    /// when it is not a site of this server. Returns whether it is proxied.
    pub fn answer(&mut self, host: &str, addresses: &[IpAddr], now: u64) -> bool {
        let Some(s) = self.sites.get_mut(&site_name(host)) else {
            return false;
        };
        let proxied = !addresses.is_empty() && addresses.iter().all(|a| self.networks.contains(*a));
        if proxied {
            s.until = now + CONFIRMED_SECS;
            s.next = s.until - RENEW_SECS;
        } else {
            s.until = 0;
            s.next = now + REFUSED_SECS;
        }
        proxied
    }

    /// The confirmed sites, to keep over a restart.
    pub fn confirmed(&self, now: u64) -> Vec<(String, u64)> {
        let mut v: Vec<_> = self
            .sites
            .iter()
            .filter(|(_, s)| s.until > now)
            .map(|(name, s)| (name.clone(), s.until))
            .collect();
        v.sort_unstable();
        v
    }

    pub fn restore(&mut self, sites: Vec<(String, u64)>, now: u64) {
        for (name, until) in sites.into_iter().take(MAX_SITES) {
            if until > now {
                let until = until.min(now + CONFIRMED_SECS);
                let next = until.saturating_sub(RENEW_SECS);
                self.sites.insert(
                    name,
                    Site {
                        until,
                        next,
                        seen: 0,
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EDGE: &str = "172.68.1.2";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn proxied() -> Proxied {
        Proxied::new(cloudflare())
    }

    #[test]
    fn the_list_parses() {
        let nets = IpSet::parse_list(CLOUDFLARE, 100).unwrap();
        assert_eq!(CLOUDFLARE.lines().count(), 22);
        assert!(nets.contains(ip(EDGE)) && nets.contains(ip("2606:4700::1111")));
        assert!(!nets.contains(ip("203.0.113.5")) && !nets.contains(ip("2001:db8::1")));
    }

    #[test]
    fn the_header_counts_only_from_the_proxy_and_for_its_sites() {
        let mut p = proxied();
        let at = |p: &Proxied, remote: &str, header: Option<&str>, host: &str, now: u64| {
            let c = p.client(ip(remote), header, host, now);
            (c.ip.to_string(), c.via)
        };
        let edge = (EDGE.to_string(), Via::Edge);
        let seen = Some("203.0.113.5");
        // Anyone can send the header; from elsewhere it means nothing.
        assert_eq!(
            at(&p, "198.51.100.1", seen, "shop.example", 10),
            ("198.51.100.1".into(), Via::Direct)
        );
        // Not confirmed yet: Cloudflare's own address, for this site only.
        assert_eq!(at(&p, EDGE, seen, "shop.example", 10), edge);
        p.note(ip(EDGE), seen, "Shop.Example.", 10);
        assert_eq!(p.wanted(10, 5), ["shop.example"]);
        assert!(p.wanted(11, 5).is_empty());
        assert_eq!(p.wanted(10 + UNANSWERED_SECS, 5), ["shop.example"]);

        // One address elsewhere means that visitors can come directly.
        assert!(!p.answer("shop.example", &[ip("104.16.0.1"), ip("198.51.100.9")], 10));
        assert!(p.wanted(11, 5).is_empty());
        assert_eq!(at(&p, EDGE, seen, "shop.example", 11), edge);
        p.note(ip(EDGE), seen, "shop.example", 4000);
        assert_eq!(p.wanted(4000, 5), ["shop.example"]);

        assert!(p.answer(
            "shop.example",
            &[ip("104.16.0.1"), ip("2606:4700::1")],
            4000
        ));
        let visitor = ("203.0.113.5".to_string(), Via::Visitor);
        assert_eq!(at(&p, EDGE, seen, "SHOP.example.", 4001), visitor);
        assert_eq!(at(&p, EDGE, seen, "www.shop.example", 4001), edge);
        assert_eq!(
            at(&p, EDGE, seen, "shop.example", 4000 + CONFIRMED_SECS),
            edge
        );
        // What cannot be a visitor's address.
        for odd in [
            "",
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.1",
            "fe80::1",
            "fd00::1",
            "0.0.0.0",
            "224.0.0.1",
            "203.0.113.5, 203.0.113.6",
            "shop.example",
        ] {
            assert_eq!(at(&p, EDGE, Some(odd), "shop.example", 4001), edge, "{odd}");
        }
        assert_eq!(at(&p, EDGE, None, "shop.example", 4001), edge);

        // Asked again before it ends; a site that left Cloudflare stops at once.
        let later = 4000 + CONFIRMED_SECS - RENEW_SECS;
        p.note(ip(EDGE), seen, "shop.example", later);
        assert_eq!(p.wanted(later, 5), ["shop.example"]);
        assert_eq!(at(&p, EDGE, seen, "shop.example", later), visitor);
        p.answer("shop.example", &[ip("198.51.100.9")], later);
        assert_eq!(at(&p, EDGE, seen, "shop.example", later), edge);
    }

    #[test]
    fn only_requests_with_a_visitor_are_noted_and_the_table_is_bounded() {
        let mut p = proxied();
        p.note(ip("198.51.100.1"), Some("203.0.113.5"), "a.example", 1);
        p.note(ip(EDGE), None, "a.example", 1);
        p.note(ip(EDGE), Some("x"), "a.example", 1);
        assert!(p.wanted(1, 5).is_empty());
        // An answer nobody asked for changes nothing.
        assert!(!p.answer("a.example", &[ip(EDGE)], 1));

        p.note(ip(EDGE), Some("203.0.113.5"), "keep.example", 1);
        assert!(p.answer("keep.example", &[ip(EDGE)], 1));
        for i in 0..MAX_SITES + 10 {
            p.note(ip(EDGE), Some("203.0.113.5"), &format!("s{i}.example"), 2);
        }
        assert_eq!(p.sites.len(), MAX_SITES);
        assert_eq!(p.wanted(2, 7).len(), 7);
        // Old names make room; the confirmed site stays.
        p.note(ip(EDGE), Some("203.0.113.5"), "new.example", 10_000);
        assert_eq!(p.wanted(10_000, 5), ["new.example"]);
        assert_eq!(
            p.confirmed(10_000),
            [("keep.example".into(), 1 + CONFIRMED_SECS)]
        );

        let mut fresh = proxied();
        fresh.restore(p.confirmed(10_000), 10_000);
        let c = fresh.client(ip(EDGE), Some("203.0.113.5"), "keep.example", 10_001);
        assert_eq!(c.via, Via::Visitor);
        assert!(fresh.wanted(10_001, 5).is_empty());
    }
}
