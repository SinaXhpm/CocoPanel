//! nftables rendering for the guard table.
//!
//! The guard uses its own `inet coco_guard` table, hooked before the main
//! `inet coco` firewall. Re-applying the firewall therefore never clears
//! active bans, and the guard never opens a port: `accept` in this chain only
//! ends the guard's checks, and the main firewall still decides.
//!
//! The chain is on the prerouting hook, before connection tracking (priority
//! raw, but after fragments are put together), so a flood from a banned or
//! listed address costs neither a tracking entry nor a routing lookup.
//!
//! Ban sets use kernel timeouts, so bans expire even if the daemon stops.
//! IPv6 bans cover a /64: the set stores the network address and the rule
//! masks the source before a hash lookup. Hash sets also let `destroy` ignore
//! missing elements, which interval sets do not.

use crate::engine::BanScope;
use crate::net::{IpKey, IpNet, IpSet};
use crate::Result;
use std::collections::BTreeSet;
use std::fmt::Write;

pub const TABLE: &str = "inet coco_guard";
/// Keeps the /64 network part of an IPv6 source.
const V6_MASK: &str = "ffff:ffff:ffff:ffff::";

/// Set element for a ban key: the address, or the bare /64 network address.
fn element(key: IpKey) -> String {
    match key.net() {
        IpNet::V6 { addr, .. } => std::net::Ipv6Addr::from(addr).to_string(),
        IpNet::V4 { addr, .. } => std::net::Ipv4Addr::from(addr).to_string(),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardTableSpec {
    /// Sources the guard never blocks (admin networks, the server's own addresses).
    pub allow: IpSet,
    /// Sources always dropped (admin deny list and enabled blocklists).
    pub deny: IpSet,
    /// Cloudflare's networks, which no ban keeps off the websites: one of
    /// their addresses stands for many visitors of many sites. The gate
    /// answers logins from there.
    pub proxy: IpSet,
    /// Panel listeners that stay reachable for sources with a `Services` ban.
    pub panel_ports: Vec<u16>,
}

fn elements(list: &[String]) -> String {
    if list.is_empty() {
        String::new()
    } else {
        format!(" elements = {{ {} }};", list.join(", "))
    }
}

fn panel_ports(spec: &GuardTableSpec) -> Result<String> {
    let ports: BTreeSet<u16> = spec.panel_ports.iter().copied().collect();
    if ports.is_empty() || ports.len() > 16 || ports.contains(&0) {
        return Err("guard needs 1 to 16 non-zero panel ports".into());
    }
    Ok(ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", "))
}

/// Full table definition. Replaces the table, so callers must re-add active
/// bans afterwards (see [`render_bans`]).
pub fn render_table(spec: &GuardTableSpec) -> Result<String> {
    let ports = panel_ports(spec)?;
    let mut out = String::new();
    // Creating then deleting makes the script work whether or not the table exists.
    let _ = writeln!(out, "table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{");
    for (name, ty, list) in [
        ("allow_v4", "ipv4_addr", spec.allow.nft_elements_v4()),
        ("allow_v6", "ipv6_addr", spec.allow.nft_elements_v6()),
        ("deny_v4", "ipv4_addr", spec.deny.nft_elements_v4()),
        ("deny_v6", "ipv6_addr", spec.deny.nft_elements_v6()),
        ("proxy_v4", "ipv4_addr", spec.proxy.nft_elements_v4()),
        ("proxy_v6", "ipv6_addr", spec.proxy.nft_elements_v6()),
    ] {
        let _ = writeln!(
            out,
            "    set {name} {{ type {ty}; flags interval; auto-merge;{} }}",
            elements(&list)
        );
    }
    for name in ["ban", "panel_ban"] {
        let _ = writeln!(
            out,
            "    set {name}_v4 {{ type ipv4_addr; flags timeout; }}"
        );
        let _ = writeln!(
            out,
            "    set {name}_v6 {{ type ipv6_addr; flags timeout; }}"
        );
    }
    let _ = write!(
        out,
        "    chain early {{\n\
        type filter hook prerouting priority raw - 10; policy accept;\n\
        iifname \"lo\" accept\n\
        ip saddr @allow_v4 accept\n\
        ip6 saddr @allow_v6 accept\n\
        ip saddr @deny_v4 drop\n\
        ip6 saddr @deny_v6 drop\n\
        ip saddr @proxy_v4 tcp dport {{ 80, 443 }} accept\n\
        ip6 saddr @proxy_v6 tcp dport {{ 80, 443 }} accept\n\
        ip saddr @panel_ban_v4 drop\n\
        ip6 saddr & {V6_MASK} @panel_ban_v6 drop\n\
        tcp dport {{ {ports} }} accept\n\
        ip saddr @ban_v4 drop\n\
        ip6 saddr & {V6_MASK} @ban_v6 drop\n\
        counter comment \"guard passed\"\n\
    }}\n\
}}\n"
    );
    Ok(out)
}

/// Replaces the allow and deny sets without touching active bans.
pub fn render_static_sets(spec: &GuardTableSpec) -> String {
    let mut out = String::new();
    for (name, list) in [
        ("allow_v4", spec.allow.nft_elements_v4()),
        ("allow_v6", spec.allow.nft_elements_v6()),
        ("deny_v4", spec.deny.nft_elements_v4()),
        ("deny_v6", spec.deny.nft_elements_v6()),
    ] {
        let _ = writeln!(out, "flush set {TABLE} {name}");
        // Large feeds are split so no single command line grows without bound.
        for chunk in list.chunks(2048) {
            let _ = writeln!(out, "add element {TABLE} {name} {{ {} }}", chunk.join(", "));
        }
    }
    out
}

fn set_name(key: IpKey, scope: BanScope) -> &'static str {
    match (key, scope) {
        (IpKey::V4(_), BanScope::Services) => "ban_v4",
        (IpKey::V6Prefix(_), BanScope::Services) => "ban_v6",
        (IpKey::V4(_), BanScope::All) => "panel_ban_v4",
        (IpKey::V6Prefix(_), BanScope::All) => "panel_ban_v6",
    }
}

/// Adds or refreshes bans. `destroy` (nftables 1.0.8+, Linux 6.3+) ignores
/// missing elements, so an existing ban gets its new timeout instead of
/// failing the whole batch.
pub fn render_bans(bans: &[(IpKey, BanScope, u32)]) -> String {
    let mut out = String::new();
    for &(key, scope, secs) in bans {
        let set = set_name(key, scope);
        let secs = secs.max(1);
        let e = element(key);
        let _ = writeln!(out, "destroy element {TABLE} {set} {{ {e} }}");
        let _ = writeln!(out, "add element {TABLE} {set} {{ {e} timeout {secs}s }}");
    }
    out
}

/// Removes a source from both ban scopes.
pub fn render_unban(key: IpKey) -> String {
    let mut out = String::new();
    for scope in [BanScope::Services, BanScope::All] {
        let _ = writeln!(
            out,
            "destroy element {TABLE} {} {{ {} }}",
            set_name(key, scope),
            element(key)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> GuardTableSpec {
        GuardTableSpec {
            allow: IpSet::parse_list("192.0.2.0/24\n2001:db8:aa::/48", 10).unwrap(),
            deny: IpSet::parse_list("198.51.100.7", 10).unwrap(),
            proxy: IpSet::parse_list("172.64.0.0/13\n2606:4700::/32", 10).unwrap(),
            panel_ports: vec![2087, 2083, 2096, 2083],
        }
    }

    #[test]
    fn table_has_sets_and_order() {
        let t = render_table(&spec()).unwrap();
        assert!(t.starts_with("table inet coco_guard\ndelete table inet coco_guard\n"));
        assert!(t.contains("set allow_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.0/24 }; }"));
        assert!(t.contains("set deny_v6 { type ipv6_addr; flags interval; auto-merge; }"));
        assert!(t.contains("type filter hook prerouting priority raw - 10; policy accept;"));
        assert!(!t.contains("hook input") && !t.contains("ct state"));
        assert!(t.contains("tcp dport { 2083, 2087, 2096 } accept"));
        // Allow beats deny; panel bans apply before the panel-port exception.
        let pos = |s: &str| t.find(s).unwrap();
        assert!(pos("@allow_v4 accept") < pos("@deny_v4 drop"));
        assert!(pos("@panel_ban_v4 drop") < pos("tcp dport { 2083"));
        assert!(pos("tcp dport { 2083") < pos("@ban_v4 drop"));
        // The admin's deny list beats Cloudflare's exception, no ban does.
        assert!(t.contains("set proxy_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 172.64.0.0/13 }; }"));
        for v in ["ip saddr @proxy_v4", "ip6 saddr @proxy_v6"] {
            let web = pos(&format!("{v} tcp dport {{ 80, 443 }} accept\n"));
            assert!(pos("@deny_v6 drop") < web && web < pos("@panel_ban_v4 drop"));
        }
        assert!(t.contains("set ban_v6 { type ipv6_addr; flags timeout; }"));
        assert!(t.contains("ip6 saddr & ffff:ffff:ffff:ffff:: @ban_v6 drop"));
    }

    #[test]
    fn panel_ports_are_required() {
        let mut s = spec();
        s.panel_ports.clear();
        assert!(render_table(&s).is_err());
        s.panel_ports = vec![0];
        assert!(render_table(&s).is_err());
    }

    #[test]
    fn bans_and_unbans() {
        let k4: IpKey = "203.0.113.5".parse().unwrap();
        let k6: IpKey = "2001:db8:1:2::9".parse().unwrap();
        let b = render_bans(&[(k4, BanScope::Services, 900), (k6, BanScope::All, 0)]);
        assert_eq!(
            b,
            "destroy element inet coco_guard ban_v4 { 203.0.113.5 }\n\
add element inet coco_guard ban_v4 { 203.0.113.5 timeout 900s }\n\
destroy element inet coco_guard panel_ban_v6 { 2001:db8:1:2:: }\n\
add element inet coco_guard panel_ban_v6 { 2001:db8:1:2:: timeout 1s }\n"
        );
        let u = render_unban(k4);
        assert!(u.contains("ban_v4 { 203.0.113.5 }") && u.contains("panel_ban_v4"));
    }

    #[test]
    fn static_sets_flush_and_fill() {
        let s = render_static_sets(&spec());
        assert!(s.contains("flush set inet coco_guard deny_v4\nadd element inet coco_guard deny_v4 { 198.51.100.7 }\n"));
        assert!(s.contains("flush set inet coco_guard deny_v6\n"));
        assert!(!s.contains("deny_v6 { }"));
    }
}
