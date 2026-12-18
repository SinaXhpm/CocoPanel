use crate::validate::validate_cidr;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const fn default_ssh_port() -> u16 {
    22
}
const fn default_user_panel_port() -> u16 {
    2083
}
const fn default_admin_panel_port() -> u16 {
    2087
}
const fn default_webmail_port() -> u16 {
    2096
}
const fn default_dav_port() -> u16 {
    2080
}
const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct FirewallSpec {
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    #[serde(default = "default_user_panel_port")]
    pub user_panel_port: u16,
    #[serde(default = "default_admin_panel_port")]
    pub admin_panel_port: u16,
    #[serde(default = "default_webmail_port")]
    pub webmail_port: u16,
    /// Calendars and contacts (CalDAV, CardDAV).
    #[serde(default = "default_dav_port")]
    pub dav_port: u16,
    #[serde(default)]
    pub admin_allow_cidrs: Vec<String>,
    #[serde(default)]
    pub tcp_ports: Vec<u16>,
    #[serde(default)]
    pub udp_ports: Vec<u16>,
    #[serde(default)]
    pub enable_ftp_passive: bool,
    #[serde(default = "default_true")]
    pub restrict_outbound_smtp: bool,
}

pub fn validate_and_render(spec: &FirewallSpec, postfix_uid: Option<u32>) -> Result<String> {
    if spec.ssh_port == 0
        || spec.user_panel_port == 0
        || spec.admin_panel_port == 0
        || spec.webmail_port == 0
        || spec.dav_port == 0
    {
        return Err("firewall service ports must be non-zero".into());
    }
    if spec.admin_allow_cidrs.len() > 64 || spec.tcp_ports.len() > 64 || spec.udp_ports.len() > 64 {
        return Err("firewall port or CIDR list exceeds bounds".into());
    }

    let mut tcp = BTreeSet::new();
    tcp.insert(spec.ssh_port);
    tcp.insert(spec.user_panel_port);
    tcp.insert(spec.webmail_port);
    tcp.insert(spec.dav_port);
    for &p in &spec.tcp_ports {
        if p == 0 {
            return Err("TCP port 0 is invalid".into());
        }
        tcp.insert(p);
    }

    let mut udp = BTreeSet::new();
    for &p in &spec.udp_ports {
        if p == 0 {
            return Err("UDP port 0 is invalid".into());
        }
        udp.insert(p);
    }

    let mut ipv4_cidrs = Vec::new();
    let mut ipv6_cidrs = Vec::new();
    for raw in &spec.admin_allow_cidrs {
        let norm = validate_cidr(raw)?;
        if norm.contains(':') {
            ipv6_cidrs.push(norm);
        } else {
            ipv4_cidrs.push(norm);
        }
    }

    let mut out = String::from(
        "table inet adios\n\
delete table inet adios\n\
table inet adios {\n\
    chain input {\n\
        type filter hook input priority 0; policy drop;\n\
        iifname \"lo\" accept\n\
        ct state established,related accept\n\
        ct state invalid drop\n\
        ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 20/second accept\n\
        ip6 nexthdr ipv6-icmp icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, destination-unreachable, packet-too-big, time-exceeded } limit rate 20/second accept\n",
    );

    if !tcp.is_empty() {
        let list = tcp
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("        tcp dport {{ {list} }} accept\n"));
    }
    if !udp.is_empty() {
        let list = udp
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("        udp dport {{ {list} }} accept\n"));
    }
    if spec.enable_ftp_passive {
        out.push_str("        tcp dport 49152-65534 accept\n");
    }

    if spec.admin_allow_cidrs.is_empty() {
        out.push_str(&format!(
            "        tcp dport {} accept\n",
            spec.admin_panel_port
        ));
    } else {
        if !ipv4_cidrs.is_empty() {
            out.push_str(&format!(
                "        ip saddr {{ {} }} tcp dport {} accept\n",
                ipv4_cidrs.join(", "),
                spec.admin_panel_port
            ));
        }
        if !ipv6_cidrs.is_empty() {
            out.push_str(&format!(
                "        ip6 saddr {{ {} }} tcp dport {} accept\n",
                ipv6_cidrs.join(", "),
                spec.admin_panel_port
            ));
        }
    }

    out.push_str(
        "    }\n\
    chain forward {\n\
        type filter hook forward priority 0; policy drop;\n\
    }\n\
    chain output {\n\
        type filter hook output priority 0; policy accept;\n",
    );

    if spec.restrict_outbound_smtp {
        match postfix_uid {
            Some(uid) if uid > 0 => {
                out.push_str(&format!(
                    "        meta skuid != {{ 0, {uid} }} tcp dport 25 counter reject\n"
                ));
            }
            _ => {
                out.push_str("        meta skuid != 0 tcp dport 25 counter reject\n");
            }
        }
    }

    out.push_str("    }\n}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_default_drop_nftables_with_smtp_and_admin_allowlist() {
        let spec = FirewallSpec {
            ssh_port: 22,
            user_panel_port: 2083,
            admin_panel_port: 2087,
            webmail_port: 2096,
            dav_port: 2080,
            admin_allow_cidrs: vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()],
            tcp_ports: vec![80, 443],
            udp_ports: vec![443],
            enable_ftp_passive: true,
            restrict_outbound_smtp: true,
        };
        let nft = validate_and_render(&spec, Some(107)).unwrap();
        assert!(nft.contains("policy drop;"));
        assert!(nft.contains("tcp dport { 22, 80, 443, 2080, 2083, 2096 } accept"));
        assert!(nft.contains("ip saddr { 192.0.2.0/24 } tcp dport 2087 accept"));
        assert!(nft.contains("ip6 saddr { 2001:db8::/32 } tcp dport 2087 accept"));
        assert!(nft.contains("meta skuid != { 0, 107 } tcp dport 25 counter reject"));
    }

    #[test]
    fn rejects_invalid_port_or_cidr() {
        let spec = FirewallSpec {
            ssh_port: 0,
            user_panel_port: 2083,
            admin_panel_port: 2087,
            webmail_port: 2096,
            dav_port: 2080,
            admin_allow_cidrs: vec![],
            tcp_ports: vec![],
            udp_ports: vec![],
            enable_ftp_passive: false,
            restrict_outbound_smtp: true,
        };
        assert!(validate_and_render(&spec, None).is_err());
    }
}
