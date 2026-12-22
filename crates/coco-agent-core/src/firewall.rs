//! The host firewall: the `inet coco` table (default drop, the open
//! ports, the admin panel's allow list, outgoing SMTP), country blocks in
//! their own `inet coco_geo` table, and the trial every change runs on.
//!
//! Chains run in hook and priority order and only a drop is final. Before
//! connection tracking, where a dropped packet costs least: the guard's
//! `inet coco_guard` (bans, prerouting raw - 10), then `inet coco_geo`'s
//! early chain (new TCP connections from blocked countries, raw - 5). On
//! the input hook: `inet coco_geo` again (the rest of the country blocks,
//! filter - 5), then `inet coco` (filter). Applying rules replaces these
//! two tables in one nftables transaction and never touches the guard's.

use crate::validate::validate_cidr;
use crate::Result;
pub use coco_guard_core::net::IpSet;
use coco_guard_core::net::{canonical_ip, IpNet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::IpAddr;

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
const fn default_web_disk_port() -> u16 {
    2078
}
const fn default_dav_backend_port() -> u16 {
    5232
}
const fn default_webmail_http_port() -> u16 {
    2095
}
const fn default_true() -> bool {
    true
}

/// cPanel's and WHM's plain HTTP ports. The management web server answers
/// them with nothing but a redirect to HTTPS, so that an address typed the
/// old way opens the panel instead of hanging.
const USER_PANEL_REDIRECT_PORT: u16 = 2082;
const ADMIN_PANEL_REDIRECT_PORT: u16 = 2086;
/// What a country block covers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CountryScope {
    /// Every new connection from the country.
    #[default]
    All,
    /// Everything but websites (TCP 80 and 443, UDP 443), incoming mail
    /// (TCP 25) and DNS (53): SSH, FTP, the panel, webmail and mail apps.
    Logins,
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
    /// Web Disk: an account's files over WebDAV.
    #[serde(default = "default_web_disk_port")]
    pub web_disk_port: u16,
    /// Radicale's own port on loopback, behind the management web server.
    /// Never opened to the network; hosting accounts are kept off it.
    #[serde(default = "default_dav_backend_port")]
    pub dav_backend_port: u16,
    /// Webmail without TLS on loopback, which the front web server proxies
    /// for webmail.<domain>. Never opened to the network; hosting accounts
    /// are kept off it.
    #[serde(default = "default_webmail_http_port")]
    pub webmail_http_port: u16,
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
    /// Countries (ISO 3166-1 alpha-2) whose new connections are dropped.
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub country_scope: CountryScope,
    /// Networks country blocks never touch, besides `admin_allow_cidrs`.
    #[serde(default)]
    pub country_allow_cidrs: Vec<String>,
}

/// At most this many countries are blocked at once.
pub const MAX_COUNTRIES: usize = 250;
/// At most this many address ranges go into the country sets together.
pub const MAX_GEO_RANGES: usize = 250_000;
/// Ports a `logins` country block leaves open.
const LOGINS_OPEN_TCP: [u16; 4] = [25, 53, 80, 443];
const LOGINS_OPEN_UDP: [u16; 2] = [53, 443];
/// The FTP passive range `enable_ftp_passive` opens.
const FTP_PASSIVE: (u16, u16) = (49152, 65534);
const GEO_TABLE: &str = "inet coco_geo";
/// Elements per `add element` line, so no line grows without bound.
const CHUNK: usize = 2048;

/// Removes the country table, whatever it holds.
pub const REMOVE_GEO: &str = "table inet coco_geo\ndelete table inet coco_geo\n";
/// Removes both tables: no CocoPanel firewall at all.
pub const REMOVE_ALL: &str =
    "table inet coco\ndelete table inet coco\ntable inet coco_geo\ndelete table inet coco_geo\n";

fn validate_countries(spec: &FirewallSpec) -> Result<()> {
    if spec.blocked_countries.len() > MAX_COUNTRIES {
        return Err(format!("at most {MAX_COUNTRIES} countries can be blocked").into());
    }
    let mut seen = BTreeSet::new();
    for c in &spec.blocked_countries {
        if c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()) || c == "ZZ" {
            return Err("country codes are two capital letters (ISO 3166-1)".into());
        }
        if !seen.insert(c) {
            return Err(format!("country {c} is listed twice").into());
        }
    }
    if spec.country_allow_cidrs.len() > 64 {
        return Err("the country allow list exceeds 64 networks".into());
    }
    for raw in &spec.country_allow_cidrs {
        validate_cidr(raw)?;
    }
    Ok(())
}

/// Renders the `inet coco` table. Country blocks are `render_geo`'s.
/// `account_uids` is the hosting accounts' UID range, which keeps them off
/// the services that only the panel's own users may reach over loopback.
pub fn validate_and_render(
    spec: &FirewallSpec,
    postfix_uid: Option<u32>,
    account_uids: Option<(u32, u32)>,
) -> Result<String> {
    if spec.ssh_port == 0
        || spec.user_panel_port == 0
        || spec.admin_panel_port == 0
        || spec.webmail_port == 0
        || spec.dav_port == 0
        || spec.web_disk_port == 0
        || spec.dav_backend_port == 0
        || spec.webmail_http_port == 0
    {
        return Err("firewall service ports must be non-zero".into());
    }
    if spec.dav_backend_port == spec.dav_port {
        return Err("the calendar service and its own port must differ".into());
    }
    if spec.webmail_http_port == spec.webmail_port {
        return Err("webmail's plain and encrypted ports must differ".into());
    }
    if spec.admin_allow_cidrs.len() > 64 || spec.tcp_ports.len() > 64 || spec.udp_ports.len() > 64 {
        return Err("firewall port or CIDR list exceeds bounds".into());
    }
    validate_countries(spec)?;

    let tcp = open_tcp(spec)?;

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
        "table inet coco\n\
delete table inet coco\n\
table inet coco {\n\
    chain input {\n\
        type filter hook input priority 0; policy drop;\n\
        iifname \"lo\" accept\n\
        ct state established,related accept\n\
        ct state invalid drop\n\
        ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 20/second accept\n\
        ip6 nexthdr ipv6-icmp icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, destination-unreachable, packet-too-big, time-exceeded } limit rate 20/second accept\n",
    );

    if !tcp.is_empty() {
        out.push_str(&format!(
            "        tcp dport {{ {} }} accept\n",
            port_list(tcp.iter())
        ));
    }
    if !udp.is_empty() {
        out.push_str(&format!(
            "        udp dport {{ {} }} accept\n",
            port_list(udp.iter())
        ));
    }
    if spec.enable_ftp_passive {
        out.push_str(&format!(
            "        tcp dport {}-{} accept\n",
            FTP_PASSIVE.0, FTP_PASSIVE.1
        ));
    }

    let admin_ports = format!(
        "{{ {ADMIN_PANEL_REDIRECT_PORT}, {} }}",
        spec.admin_panel_port
    );
    if spec.admin_allow_cidrs.is_empty() {
        out.push_str(&format!("        tcp dport {admin_ports} accept\n"));
    } else {
        if !ipv4_cidrs.is_empty() {
            out.push_str(&format!(
                "        ip saddr {{ {} }} tcp dport {admin_ports} accept\n",
                ipv4_cidrs.join(", "),
            ));
        }
        if !ipv6_cidrs.is_empty() {
            out.push_str(&format!(
                "        ip6 saddr {{ {} }} tcp dport {admin_ports} accept\n",
                ipv6_cidrs.join(", "),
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

    // Radicale and webmail both answer on loopback, which `iifname "lo"
    // accept` leaves open to every local user. Hosting accounts reach them
    // through the management web server on the ports below, where the guard
    // counts failed logins; on the loopback ports they could try passwords
    // unseen, and webmail's is plain HTTP besides.
    if let Some((first, last)) = account_uids {
        if first > 0 && first <= last {
            for port in [spec.dav_backend_port, spec.webmail_http_port] {
                // The users of accounts' containers have IDs of their own.
                for uids in [
                    format!("{first}-{last}"),
                    format!("{}-4294967294", crate::containers::FIRST_SUBID),
                ] {
                    out.push_str(&format!(
                        "        meta skuid {uids} tcp dport {port} counter reject\n"
                    ));
                }
            }
        }
    }

    out.push_str("    }\n}\n");
    Ok(out)
}

/// The TCP ports open to everyone.
fn open_tcp(spec: &FirewallSpec) -> Result<BTreeSet<u16>> {
    let mut tcp = BTreeSet::new();
    tcp.insert(spec.ssh_port);
    tcp.insert(spec.user_panel_port);
    tcp.insert(USER_PANEL_REDIRECT_PORT);
    tcp.insert(spec.webmail_port);
    tcp.insert(spec.dav_port);
    tcp.insert(spec.web_disk_port);
    for &p in &spec.tcp_ports {
        if p == 0 {
            return Err("TCP port 0 is invalid".into());
        }
        if p == spec.dav_backend_port || p == spec.webmail_http_port {
            return Err("a loopback-only service port cannot be opened".into());
        }
        tcp.insert(p);
    }
    Ok(tcp)
}

fn port_list<'a>(ports: impl Iterator<Item = &'a u16>) -> String {
    ports.map(u16::to_string).collect::<Vec<_>>().join(", ")
}

fn nets(list: &[String]) -> Result<Vec<IpNet>> {
    list.iter()
        .map(|raw| validate_cidr(raw)?.parse::<IpNet>().map_err(Into::into))
        .collect()
}

/// The networks country blocks never touch: the admin allow list and the
/// country allow list.
pub fn country_allow(spec: &FirewallSpec) -> Result<IpSet> {
    let mut all = nets(&spec.admin_allow_cidrs)?;
    all.extend(nets(&spec.country_allow_cidrs)?);
    Ok(IpSet::from_nets(all))
}

/// The `inet coco_geo` table for a spec, given the ranges of its blocked
/// countries. Without blocked countries the table is removed. The sets are
/// filled after the table is defined, in lines of at most 2048 elements.
///
/// The early chain knows no connections yet, so it drops only what surely
/// opens one: a TCP packet with SYN and no ACK. An answer from a blocked
/// country to a connection this server opened has both. Everything else,
/// UDP included, waits for the input chain, where connection tracking tells
/// an answer from a new flow.
pub fn render_geo(spec: &FirewallSpec, blocked: &IpSet) -> Result<String> {
    validate_countries(spec)?;
    let mut out = REMOVE_GEO.to_string();
    if spec.blocked_countries.is_empty() {
        return Ok(out);
    }
    if blocked.range_count() > MAX_GEO_RANGES {
        return Err(format!(
            "the blocked countries have {} address ranges, more than the {MAX_GEO_RANGES} the firewall takes; block fewer countries",
            blocked.range_count()
        )
        .into());
    }
    let allow = country_allow(spec)?;
    let everything = "        ip saddr @block_v4 drop\n        ip6 saddr @block_v6 drop\n";
    let (early, drops) = match spec.country_scope {
        CountryScope::All => (everything.to_string(), everything.to_string()),
        CountryScope::Logins => {
            let tcp = port_list(LOGINS_OPEN_TCP.iter());
            let udp = port_list(LOGINS_OPEN_UDP.iter());
            let tcp = format!(
                "        ip saddr @block_v4 tcp dport != {{ {tcp} }} drop\n\
        ip6 saddr @block_v6 tcp dport != {{ {tcp} }} drop\n"
            );
            let udp = format!(
                "        ip saddr @block_v4 udp dport != {{ {udp} }} drop\n\
        ip6 saddr @block_v6 udp dport != {{ {udp} }} drop\n"
            );
            (tcp.clone(), tcp + &udp)
        }
    };
    let _ = write!(
        out,
        "table {GEO_TABLE} {{\n\
    set allow_v4 {{ type ipv4_addr; flags interval; }}\n\
    set allow_v6 {{ type ipv6_addr; flags interval; }}\n\
    set block_v4 {{ type ipv4_addr; flags interval; }}\n\
    set block_v6 {{ type ipv6_addr; flags interval; }}\n\
    chain early {{\n\
        type filter hook prerouting priority raw - 5; policy accept;\n\
        meta l4proto != tcp accept\n\
        tcp flags & (fin | syn | rst | ack) != syn accept\n\
        iifname \"lo\" accept\n\
        ip saddr @allow_v4 accept\n\
        ip6 saddr @allow_v6 accept\n\
{early}    }}\n\
    chain input {{\n\
        type filter hook input priority filter - 5; policy accept;\n\
        iifname \"lo\" accept\n\
        ct state established,related accept\n\
        ip saddr @allow_v4 accept\n\
        ip6 saddr @allow_v6 accept\n\
{drops}    }}\n\
}}\n"
    );
    for (name, elements) in [
        ("allow_v4", allow.nft_elements_v4()),
        ("allow_v6", allow.nft_elements_v6()),
        ("block_v4", blocked.nft_elements_v4()),
        ("block_v6", blocked.nft_elements_v6()),
    ] {
        for chunk in elements.chunks(CHUNK) {
            let _ = writeln!(
                out,
                "add element {GEO_TABLE} {name} {{ {} }}",
                chunk.join(", ")
            );
        }
    }
    Ok(out)
}

/// Both tables of a spec, for one `nft -f`: one transaction.
pub fn render_ruleset(
    spec: &FirewallSpec,
    postfix_uid: Option<u32>,
    account_uids: Option<(u32, u32)>,
    blocked: &IpSet,
) -> Result<String> {
    let mut out = validate_and_render(spec, postfix_uid, account_uids)?;
    out.push_str(&render_geo(spec, blocked)?);
    Ok(out)
}

/// Whether the rules of `spec` let a new TCP connection from `ip` reach
/// `port`: the country table, then the main table, as nftables evaluates
/// them. The guard's bans and other firewalls are not considered.
pub fn admits(spec: &FirewallSpec, blocked: &IpSet, ip: IpAddr, port: u16) -> Result<bool> {
    let ip = canonical_ip(ip);
    if ip.is_loopback() {
        return Ok(true);
    }
    if !spec.blocked_countries.is_empty()
        && blocked.contains(ip)
        && !country_allow(spec)?.contains(ip)
        && (spec.country_scope == CountryScope::All || !LOGINS_OPEN_TCP.contains(&port))
    {
        return Ok(false);
    }
    if open_tcp(spec)?.contains(&port)
        || (spec.enable_ftp_passive && (FTP_PASSIVE.0..=FTP_PASSIVE.1).contains(&port))
    {
        return Ok(true);
    }
    if port != spec.admin_panel_port && port != ADMIN_PANEL_REDIRECT_PORT {
        return Ok(false);
    }
    if spec.admin_allow_cidrs.is_empty() {
        return Ok(true);
    }
    Ok(nets(&spec.admin_allow_cidrs)?
        .iter()
        .any(|n| n.contains(ip)))
}

/// What an admin should know before applying a spec.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Check {
    pub warnings: Vec<String>,
    /// The admin's address could not open the panel any more.
    pub lockout: bool,
}

/// Checks a spec against the address and panel port an admin uses
/// (`client`), and for closed web ports.
pub fn check(spec: &FirewallSpec, blocked: &IpSet, client: Option<(IpAddr, u16)>) -> Result<Check> {
    let mut out = Check::default();
    if let Some((ip, port)) = client {
        if !admits(spec, blocked, ip, port)? {
            out.lockout = true;
            out.warnings.push(format!(
                "Under these rules your address {ip} could not open a new connection to the panel on port {port}."
            ));
        }
        if !admits(spec, blocked, ip, spec.ssh_port)? {
            out.warnings.push(format!(
                "Under these rules your address {ip} could not reach SSH (port {}).",
                spec.ssh_port
            ));
        }
    }
    let tcp = open_tcp(spec)?;
    match (tcp.contains(&80), tcp.contains(&443)) {
        (true, true) => {}
        (false, false) => out
            .warnings
            .push("TCP ports 80 and 443 are not open: websites cannot be reached.".into()),
        (open80, _) => out.warnings.push(format!(
            "TCP port {} is not open: websites cannot be reached on it.",
            if open80 { 443 } else { 80 }
        )),
    }
    Ok(out)
}

/// How long a change stays on trial: it is undone after this unless an
/// admin confirms it.
pub const TRIAL_SECS: u64 = 120;
/// A trial still pending this long after its deadline (its timer did not
/// run) is undone by the next firewall request.
pub const OVERDUE_SECS: u64 = 30;

pub const UNDO_TIMEOUT: &str = "not confirmed in time";
pub const UNDO_RESTART: &str = "the server or the firewall service restarted during the trial";
pub const UNDO_ASKED: &str = "undone from the panel";

/// Per country: the ranges of its IPv4 and IPv6 sets.
pub type RangeCounts = BTreeMap<String, [usize; 2]>;

/// Confirmed rules: the spec, the profile they came from, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    pub spec: FirewallSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub at: u64,
    #[serde(default)]
    pub counts: RangeCounts,
    /// Why the rules in force lack their country blocks: the country data
    /// could not be used when they were last put back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_error: Option<String>,
}

/// A change in force that is undone at `deadline` unless confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trial {
    pub id: String,
    pub spec: FirewallSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub started: u64,
    pub deadline: u64,
    #[serde(default)]
    pub counts: RangeCounts,
}

/// The last change taken back, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undone {
    pub id: String,
    pub at: u64,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// The agent's record of the firewall. The rules in force are the trial's
/// while there is one, else the committed ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallState {
    #[serde(default)]
    pub committed: Option<Applied>,
    #[serde(default)]
    pub trial: Option<Trial>,
    #[serde(default)]
    pub last_undone: Option<Undone>,
}

/// Trial ids are 16 lowercase hex digits: they name a systemd unit.
pub fn valid_trial_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Profile names as the panel shows them: 1 to 64 characters, no control
/// characters.
pub fn validate_label(label: &str) -> Result<()> {
    let n = label.chars().count();
    if n == 0 || n > 64 || label.chars().any(char::is_control) || label.trim() != label {
        return Err(
            "profile names have 1 to 64 characters, without control characters or outer spaces"
                .into(),
        );
    }
    Ok(())
}

impl FirewallState {
    /// The rules that should be in force now.
    pub fn live(&self) -> Option<&FirewallSpec> {
        self.trial
            .as_ref()
            .map(|t| &t.spec)
            .or(self.committed.as_ref().map(|c| &c.spec))
    }

    /// Puts `spec` on trial. Only one change is on trial at a time.
    pub fn begin(
        &mut self,
        now: u64,
        id: &str,
        spec: FirewallSpec,
        label: Option<String>,
        counts: RangeCounts,
    ) -> std::result::Result<&Trial, String> {
        if self.trial.is_some() {
            return Err("another firewall change is on trial; confirm or undo it first".into());
        }
        if !valid_trial_id(id) {
            return Err("invalid trial id".into());
        }
        Ok(self.trial.insert(Trial {
            id: id.to_string(),
            spec,
            label,
            started: now,
            deadline: now + TRIAL_SECS,
            counts,
        }))
    }

    /// Keeps the trial `id`. `reaches` says whether its rules let the
    /// confirming address open a new connection to the panel.
    pub fn confirm(
        &mut self,
        now: u64,
        id: &str,
        reaches: bool,
    ) -> std::result::Result<(), String> {
        let Some(t) = self.trial.as_ref().filter(|t| t.id == id) else {
            return Err("this change is no longer on trial".into());
        };
        if now >= t.deadline {
            return Err("too late: the change is being undone".into());
        }
        if !reaches {
            return Err("under the new rules your address could not open a new connection to the panel; confirm from an address they let in, or let the change be undone".into());
        }
        let Some(t) = self.trial.take() else {
            return Err("this change is no longer on trial".into());
        };
        self.committed = Some(Applied {
            spec: t.spec,
            label: t.label,
            at: now,
            counts: t.counts,
            country_error: None,
        });
        Ok(())
    }

    /// Drops the trial `id` (with `None`, any trial). True when one was
    /// dropped: the committed rules must then be put back.
    pub fn undo(&mut self, now: u64, id: Option<&str>, reason: &str) -> bool {
        if !self
            .trial
            .as_ref()
            .is_some_and(|t| id.is_none_or(|id| t.id == id))
        {
            return false;
        }
        let Some(t) = self.trial.take() else {
            return false;
        };
        self.last_undone = Some(Undone {
            id: t.id,
            at: now,
            reason: reason.to_string(),
            label: t.label,
        });
        true
    }

    /// A trial whose timer should long have undone it.
    pub fn overdue(&self, now: u64) -> bool {
        self.trial
            .as_ref()
            .is_some_and(|t| now >= t.deadline.saturating_add(OVERDUE_SECS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> FirewallSpec {
        FirewallSpec {
            ssh_port: 22,
            user_panel_port: 2083,
            admin_panel_port: 2087,
            webmail_port: 2096,
            dav_port: 2080,
            web_disk_port: 2078,
            dav_backend_port: 5232,
            webmail_http_port: 2095,
            admin_allow_cidrs: vec![],
            tcp_ports: vec![25, 80, 443],
            udp_ports: vec![],
            enable_ftp_passive: false,
            restrict_outbound_smtp: true,
            blocked_countries: vec![],
            country_scope: CountryScope::All,
            country_allow_cidrs: vec![],
        }
    }

    #[test]
    fn renders_default_drop_nftables_with_smtp_and_admin_allowlist() {
        let spec = FirewallSpec {
            admin_allow_cidrs: vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()],
            tcp_ports: vec![80, 443],
            udp_ports: vec![443],
            enable_ftp_passive: true,
            ..base()
        };
        let nft = validate_and_render(&spec, Some(107), Some((40000, 49999))).unwrap();
        assert!(nft.contains("policy drop;"));
        assert!(nft.contains("tcp dport { 22, 80, 443, 2078, 2080, 2082, 2083, 2096 } accept"));
        assert!(nft.contains("udp dport { 443 } accept"));
        assert!(nft.contains("ip saddr { 192.0.2.0/24 } tcp dport { 2086, 2087 } accept"));
        assert!(nft.contains("ip6 saddr { 2001:db8::/32 } tcp dport { 2086, 2087 } accept"));
        assert!(nft.contains("tcp dport 49152-65534 accept"));
        assert!(nft.contains("meta skuid != { 0, 107 } tcp dport 25 counter reject"));
        // Radicale's own port stays off the network and off hosting accounts.
        assert!(!nft.contains("5232 accept"));
        assert!(nft.contains("meta skuid 40000-49999 tcp dport 5232 counter reject"));
        // The main table leaves the country table alone.
        assert!(!nft.contains("coco_geo"));
    }

    #[test]
    fn rejects_invalid_port_or_cidr() {
        let mut spec = base();
        spec.ssh_port = 0;
        assert!(validate_and_render(&spec, None, None).is_err());
        let mut spec = base();
        spec.admin_allow_cidrs = vec!["192.0.2.0".into()];
        assert!(validate_and_render(&spec, None, None).is_err());
        let mut spec = base();
        spec.tcp_ports = vec![0];
        assert!(validate_and_render(&spec, None, None).is_err());
    }

    #[test]
    fn the_loopback_only_service_ports_cannot_be_opened_to_the_network() {
        let mut spec = FirewallSpec {
            tcp_ports: vec![5232],
            restrict_outbound_smtp: false,
            ..base()
        };
        assert!(validate_and_render(&spec, None, None).is_err());
        spec.tcp_ports = vec![2095];
        assert!(validate_and_render(&spec, None, None).is_err());
        spec.tcp_ports = vec![];
        spec.dav_backend_port = 2080;
        assert!(validate_and_render(&spec, None, None).is_err());
        spec.dav_backend_port = 5232;
        spec.webmail_http_port = 2096;
        assert!(validate_and_render(&spec, None, None).is_err());
        // Both back where they belong: on loopback, and off the open ports.
        spec.webmail_http_port = 2095;
        let nft = validate_and_render(&spec, None, Some((40000, 49999))).unwrap();
        assert!(nft.contains("meta skuid 40000-49999 tcp dport 5232 counter reject"));
        assert!(nft.contains("meta skuid 40000-49999 tcp dport 2095 counter reject"));
        assert!(nft.contains("meta skuid 100000-4294967294 tcp dport 2095 counter reject"));
        assert!(!nft.contains("dport 2095 counter accept"));
    }

    #[test]
    fn without_hosting_accounts_no_loopback_rule_is_rendered() {
        let spec = FirewallSpec {
            tcp_ports: vec![],
            restrict_outbound_smtp: false,
            ..base()
        };
        let nft = validate_and_render(&spec, None, None).unwrap();
        assert!(!nft.contains("5232"));
        assert!(!nft.contains("2095"));
    }

    #[test]
    fn older_specs_read_and_render_as_before() {
        // A spec saved before country blocks existed.
        let old: FirewallSpec = serde_json::from_str(
            r#"{"SshPort":22,"AdminAllowCidrs":["192.0.2.0/24"],"TcpPorts":[80,443],"RestrictOutboundSmtp":true}"#,
        )
        .unwrap();
        assert!(old.blocked_countries.is_empty() && old.country_scope == CountryScope::All);
        assert_eq!(render_geo(&old, &IpSet::new()).unwrap(), REMOVE_GEO);
        assert!(serde_json::from_str::<FirewallSpec>(r#"{"Unknown":1}"#).is_err());
        assert!(serde_json::from_str::<FirewallSpec>(r#"{"CountryScope":"some"}"#).is_err());
        let back: FirewallSpec =
            serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
        assert_eq!(back, old);
        let wire = serde_json::to_value(FirewallSpec {
            blocked_countries: vec!["CN".into()],
            country_scope: CountryScope::Logins,
            ..base()
        })
        .unwrap();
        assert_eq!(wire["BlockedCountries"], serde_json::json!(["CN"]));
        assert_eq!(wire["CountryScope"], "logins");
        assert_eq!(wire["CountryAllowCidrs"], serde_json::json!([]));
    }

    #[test]
    fn checks_country_codes_and_allow_lists() {
        let ok = |codes: &[&str]| {
            let mut s = base();
            s.blocked_countries = codes.iter().map(|c| c.to_string()).collect();
            validate_and_render(&s, None, None).is_ok() && render_geo(&s, &IpSet::new()).is_ok()
        };
        assert!(ok(&["CN", "RU"]));
        for bad in [
            &["cn"][..],
            &["CHN"],
            &["ZZ"],
            &["C1"],
            &["CN", "CN"],
            &[""],
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
        let many: Vec<String> = (0..=MAX_COUNTRIES)
            .map(|i| {
                let b = [b'A' + (i / 26) as u8 % 26, b'A' + (i % 26) as u8];
                String::from_utf8(b.to_vec()).unwrap()
            })
            .collect();
        let mut s = base();
        s.blocked_countries = many;
        assert!(validate_and_render(&s, None, None).is_err());
        let mut s = base();
        s.country_allow_cidrs = vec!["198.51.100.0".into()];
        assert!(validate_and_render(&s, None, None).is_err());
        s.country_allow_cidrs = vec!["198.51.100.0/24".into(); 65];
        assert!(validate_and_render(&s, None, None).is_err());
    }

    fn blocked() -> IpSet {
        IpSet::from_ranges(
            vec![(0xCB00_7100, 0xCB00_71FF), (0x0A00_0000, 0x0A00_00FF)],
            vec![(
                0x2001_0db8_0000_0000_0000_0000_0000_0000,
                0x2001_0db8_ffff_ffff_ffff_ffff_ffff_ffff,
            )],
        )
    }

    #[test]
    fn renders_country_table_with_allowed_networks_first() {
        let mut s = base();
        s.blocked_countries = vec!["CN".into()];
        s.admin_allow_cidrs = vec!["203.0.113.7/32".into()];
        s.country_allow_cidrs = vec!["2001:db8:1::/48".into()];
        let t = render_geo(&s, &blocked()).unwrap();
        assert!(t.starts_with(
            "table inet coco_geo\ndelete table inet coco_geo\ntable inet coco_geo {\n"
        ));
        assert!(t.contains("type filter hook input priority filter - 5; policy accept;"));
        // Loopback, established connections and allowed networks pass
        // before any country rule, in both chains. The early one leaves
        // everything but the start of a TCP connection alone.
        let (early, input) = t.split_once("chain input {\n").unwrap();
        let (_, early) = early.split_once("chain early {\n").unwrap();
        assert!(early.starts_with(
            "type filter hook prerouting priority raw - 5; policy accept;\n\
             meta l4proto != tcp accept\n\
             tcp flags & (fin | syn | rst | ack) != syn accept\n"
        ));
        assert!(!early.contains("ct state"));
        for (chain, answers) in [
            (early, "!= syn accept"),
            (input, "ct state established,related accept"),
        ] {
            let pos = |x: &str| {
                chain
                    .find(x)
                    .unwrap_or_else(|| panic!("{x} missing:\n{chain}"))
            };
            assert!(pos("iifname \"lo\" accept") < pos("@block_v4 drop"));
            assert!(pos(answers) < pos("@block_v4 drop"));
            assert!(pos("ip saddr @allow_v4 accept") < pos("ip saddr @block_v4 drop"));
            assert!(pos("ip6 saddr @allow_v6 accept") < pos("ip6 saddr @block_v6 drop"));
        }
        assert!(t.contains("add element inet coco_geo allow_v4 { 203.0.113.7 }\n"));
        assert!(t.contains("add element inet coco_geo allow_v6 { 2001:db8:1::/48 }\n"));
        assert!(t.contains("add element inet coco_geo block_v4 { 10.0.0.0/24, 203.0.113.0/24 }\n"));
        assert!(t.contains("add element inet coco_geo block_v6 { 2001:db8::/32 }\n"));
        // Nothing for outgoing traffic or forwarding.
        assert!(!t.contains("hook output") && !t.contains("hook forward"));

        s.country_scope = CountryScope::Logins;
        let t = render_geo(&s, &blocked()).unwrap();
        for (rule, chains) in [
            (
                "ip saddr @block_v4 tcp dport != { 25, 53, 80, 443 } drop\n",
                2,
            ),
            (
                "ip6 saddr @block_v6 tcp dport != { 25, 53, 80, 443 } drop\n",
                2,
            ),
            // An early chain cannot tell a new UDP flow from an answer.
            ("ip saddr @block_v4 udp dport != { 53, 443 } drop\n", 1),
            ("ip6 saddr @block_v6 udp dport != { 53, 443 } drop\n", 1),
        ] {
            assert_eq!(t.matches(rule).count(), chains, "{rule}");
        }
        assert!(!t.contains("ip saddr @block_v4 drop"));

        // Both tables in one script, the main one first; neither names
        // the guard's table.
        let all = render_ruleset(&s, None, None, &blocked()).unwrap();
        assert!(all.starts_with("table inet coco\n") && all.contains("table inet coco_geo {"));
        assert!(!all.contains("coco_guard"));
    }

    #[test]
    fn country_sets_stay_bounded() {
        // The largest countries in DB-IP's data (December 2026), by their
        // IPv4 and IPv6 ranges. Their real tables come to 2.8 MB (US),
        // 1.7 MB (NL), 0.8 MB (GB) and 0.7 MB (DE) of nftables text.
        for (cc, n4, n6) in [
            ("US", 65_422u32, 33_763u128),
            ("NL", 15_142, 28_801),
            ("DE", 20_905, 11_944),
            ("GB", 24_735, 10_032),
        ] {
            let mut s = base();
            s.blocked_countries = vec![cc.into()];
            // Ranges that are not adjacent, so none merge.
            let v4: Vec<(u32, u32)> = (0..n4).map(|i| (i * 4, i * 4 + 1)).collect();
            let v6: Vec<(u128, u128)> = (0..n6).map(|i| (i << 80, (i << 80) + 5)).collect();
            let set = IpSet::from_ranges(v4, v6);
            assert_eq!(set.range_counts(), (n4 as usize, n6 as usize));
            let t = render_geo(&s, &set).unwrap();
            let lines = t.lines().filter(|l| l.starts_with("add element")).count();
            assert_eq!(
                lines,
                (n4 as usize).div_ceil(CHUNK) + (n6 as usize).div_ceil(CHUNK),
                "{cc}"
            );
            assert!(
                t.lines().all(|l| l.len() < 200_000),
                "{cc}: a line grew too long"
            );
            assert!(t.len() < 6 << 20, "{cc}: {} bytes", t.len());
        }

        let mut s = base();
        s.blocked_countries = vec!["US".into()];
        let over: Vec<(u32, u32)> = (0..(MAX_GEO_RANGES as u32 + 1))
            .map(|i| (i * 4, i * 4))
            .collect();
        assert!(render_geo(&s, &IpSet::from_ranges(over, vec![])).is_err());
    }

    #[test]
    fn admits_follows_the_rules() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut s = base();
        let set = blocked();
        // No allow list: anyone reaches the admin panel; closed ports stay closed.
        assert!(admits(&s, &set, ip("198.51.100.9"), 2087).unwrap());
        assert!(!admits(&s, &set, ip("198.51.100.9"), 3306).unwrap());
        // An allow list without the address shuts it out, IPv6 included.
        s.admin_allow_cidrs = vec!["192.0.2.0/24".into()];
        assert!(admits(&s, &set, ip("192.0.2.200"), 2087).unwrap());
        assert!(!admits(&s, &set, ip("198.51.100.9"), 2087).unwrap());
        assert!(!admits(&s, &set, ip("2001:db8:9::1"), 2087).unwrap());
        assert!(admits(&s, &set, ip("::ffff:192.0.2.1"), 2087).unwrap());
        // Loopback always gets in.
        assert!(admits(&s, &set, ip("127.0.0.1"), 2087).unwrap());
        assert!(admits(&s, &set, ip("::1"), 2087).unwrap());
        // A port opened for all wins over the allow list.
        s.tcp_ports.push(2087);
        assert!(admits(&s, &set, ip("198.51.100.9"), 2087).unwrap());
        s.tcp_ports.pop();

        // Country blocks: the blocked address is out unless allowed.
        s.admin_allow_cidrs = vec![];
        s.blocked_countries = vec!["CN".into()];
        assert!(!admits(&s, &set, ip("203.0.113.5"), 2087).unwrap());
        assert!(!admits(&s, &set, ip("203.0.113.5"), 443).unwrap());
        assert!(admits(&s, &set, ip("198.51.100.9"), 2087).unwrap());
        s.country_allow_cidrs = vec!["203.0.113.0/28".into()];
        assert!(admits(&s, &set, ip("203.0.113.5"), 2087).unwrap());
        s.country_allow_cidrs = vec![];
        s.admin_allow_cidrs = vec!["203.0.113.5/32".into()];
        assert!(admits(&s, &set, ip("203.0.113.5"), 2087).unwrap());
        s.admin_allow_cidrs = vec![];
        // `logins` leaves websites open.
        s.country_scope = CountryScope::Logins;
        assert!(admits(&s, &set, ip("203.0.113.5"), 443).unwrap());
        assert!(!admits(&s, &set, ip("203.0.113.5"), 22).unwrap());
        assert!(!admits(&s, &set, ip("2001:db8::7"), 2087).unwrap());
        // Without blocked countries the sets do not matter.
        s.blocked_countries = vec![];
        assert!(admits(&s, &set, ip("203.0.113.5"), 22).unwrap());
    }

    #[test]
    fn check_warns_before_a_lockout() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut s = base();
        let set = blocked();
        let me = Some((ip("198.51.100.9"), 2087));
        assert_eq!(check(&s, &set, me).unwrap(), Check::default());
        s.admin_allow_cidrs = vec!["192.0.2.0/24".into()];
        let c = check(&s, &set, me).unwrap();
        assert!(c.lockout && c.warnings.len() == 1, "{c:?}");
        assert!(c.warnings[0].contains("198.51.100.9"));
        // Port 2083 is open to all, so an admin there stays in.
        assert!(
            !check(&s, &set, Some((ip("198.51.100.9"), 2083)))
                .unwrap()
                .lockout
        );
        // A country block on the admin's address shuts out SSH too.
        s.admin_allow_cidrs = vec![];
        s.blocked_countries = vec!["CN".into()];
        let c = check(&s, &set, Some((ip("203.0.113.5"), 2083))).unwrap();
        assert!(c.lockout && c.warnings.len() == 2, "{c:?}");
        // Closed web ports are named; no client, no lockout.
        s.tcp_ports = vec![25];
        let c = check(&s, &set, None).unwrap();
        assert!(
            !c.lockout
                && c.warnings == ["TCP ports 80 and 443 are not open: websites cannot be reached."]
        );
        s.tcp_ports = vec![443];
        let c = check(&s, &set, None).unwrap();
        assert!(c.warnings == ["TCP port 80 is not open: websites cannot be reached on it."]);
    }

    const A: &str = "00112233445566aa";
    const B: &str = "00112233445566bb";

    fn spec_with(port: u16) -> FirewallSpec {
        FirewallSpec {
            ssh_port: port,
            ..base()
        }
    }

    fn committed_at(t: u64) -> FirewallState {
        FirewallState {
            committed: Some(Applied {
                spec: spec_with(22),
                label: Some("normal".into()),
                at: t,
                counts: RangeCounts::new(),
                country_error: None,
            }),
            ..FirewallState::default()
        }
    }

    #[test]
    fn a_confirmed_trial_becomes_the_rules() {
        let mut st = committed_at(500);
        let t = st
            .begin(
                1000,
                A,
                spec_with(2222),
                Some("maintenance".into()),
                RangeCounts::new(),
            )
            .unwrap();
        assert_eq!((t.started, t.deadline), (1000, 1000 + TRIAL_SECS));
        assert_eq!(st.live().unwrap().ssh_port, 2222);
        // Not from an address the new rules shut out.
        assert!(st.confirm(1060, A, false).is_err());
        assert!(st.trial.is_some());
        // Not someone else's trial.
        assert!(st.confirm(1060, B, true).is_err());
        st.confirm(1060, A, true).unwrap();
        let c = st.committed.as_ref().unwrap();
        assert_eq!(
            (c.spec.ssh_port, c.label.as_deref(), c.at),
            (2222, Some("maintenance"), 1060)
        );
        assert!(st.trial.is_none() && st.last_undone.is_none());
        // The timer that fires later finds nothing to undo.
        assert!(!st.undo(1000 + TRIAL_SECS, Some(A), UNDO_TIMEOUT));
        assert_eq!(st.live().unwrap().ssh_port, 2222);
        // Confirming twice does nothing more.
        assert!(st.confirm(1061, A, true).is_err());
    }

    #[test]
    fn an_unconfirmed_trial_is_undone_by_its_timer() {
        let mut st = committed_at(500);
        st.begin(1000, A, spec_with(2222), None, RangeCounts::new())
            .unwrap();
        // Too late to confirm once the deadline passed.
        assert!(st.confirm(1000 + TRIAL_SECS, A, true).is_err());
        // Another trial's timer leaves this one alone.
        assert!(!st.undo(1000 + TRIAL_SECS, Some(B), UNDO_TIMEOUT));
        assert!(st.undo(1000 + TRIAL_SECS, Some(A), UNDO_TIMEOUT));
        assert_eq!(st.live().unwrap().ssh_port, 22);
        let u = st.last_undone.as_ref().unwrap();
        assert_eq!(
            (u.id.as_str(), u.at, u.reason.as_str()),
            (A, 1120, UNDO_TIMEOUT)
        );
        assert_eq!(st.committed.as_ref().unwrap().at, 500);
        // The first change ever undone leaves no rules at all.
        let mut fresh = FirewallState::default();
        fresh
            .begin(1000, A, spec_with(2222), None, RangeCounts::new())
            .unwrap();
        assert!(fresh.undo(1120, Some(A), UNDO_TIMEOUT));
        assert!(fresh.live().is_none());
    }

    #[test]
    fn a_trial_survives_a_panel_restart() {
        // The panel holds nothing: the agent's stored state carries the
        // trial, its deadline and the timer's id across a panel restart.
        let mut st = committed_at(500);
        st.begin(1000, A, spec_with(2222), None, RangeCounts::new())
            .unwrap();
        let stored = serde_json::to_string(&st).unwrap();
        let mut back: FirewallState = serde_json::from_str(&stored).unwrap();
        assert_eq!(back, st);
        assert!(!back.overdue(1100));
        back.confirm(1100, A, true).unwrap();
        assert_eq!(back.live().unwrap().ssh_port, 2222);
        // Or, unconfirmed, its timer still undoes it.
        let mut back: FirewallState = serde_json::from_str(&stored).unwrap();
        assert!(back.undo(1120, Some(A), UNDO_TIMEOUT));
        assert_eq!(back.live().unwrap().ssh_port, 22);
    }

    #[test]
    fn a_restart_undoes_the_trial() {
        let mut st = committed_at(500);
        st.begin(1000, A, spec_with(2222), None, RangeCounts::new())
            .unwrap();
        // The firewall service at boot drops any trial.
        assert!(st.undo(1010, None, UNDO_RESTART));
        assert_eq!(st.live().unwrap().ssh_port, 22);
        assert_eq!(st.last_undone.as_ref().unwrap().reason, UNDO_RESTART);
        // The old trial can no longer be confirmed, and its timer (gone
        // with the restart anyway) changes nothing.
        assert!(st.confirm(1020, A, true).is_err());
        assert!(!st.undo(1120, Some(A), UNDO_TIMEOUT));
        assert!(!st.undo(1130, None, UNDO_RESTART));
    }

    #[test]
    fn one_change_at_a_time() {
        let mut st = committed_at(500);
        st.begin(1000, A, spec_with(2222), None, RangeCounts::new())
            .unwrap();
        let err = st
            .begin(1001, B, spec_with(2200), None, RangeCounts::new())
            .unwrap_err();
        assert!(err.contains("on trial"), "{err}");
        assert_eq!(st.trial.as_ref().unwrap().id, A);
        st.confirm(1002, A, true).unwrap();
        st.begin(1003, B, spec_with(2200), None, RangeCounts::new())
            .unwrap();
        assert_eq!(st.live().unwrap().ssh_port, 2200);
        // Ids name a systemd unit: nothing else gets through.
        let mut fresh = FirewallState::default();
        for bad in [
            "",
            "../x",
            "00112233445566AA",
            "00112233445566a",
            "0011223344556677aa",
        ] {
            assert!(
                fresh
                    .begin(1, bad, base(), None, RangeCounts::new())
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_overdue_trial_is_noticed() {
        let mut st = committed_at(500);
        assert!(!st.overdue(u64::MAX));
        st.begin(1000, A, spec_with(2222), None, RangeCounts::new())
            .unwrap();
        assert!(!st.overdue(1000 + TRIAL_SECS + OVERDUE_SECS - 1));
        assert!(st.overdue(1000 + TRIAL_SECS + OVERDUE_SECS));
    }

    #[test]
    fn labels_are_plain_names() {
        for ok in [
            "normal",
            "maintenance: SSH only from the office",
            "lockdown",
            "x",
        ] {
            assert!(validate_label(ok).is_ok(), "{ok}");
        }
        for bad in ["", " lead", "trail ", "a\nb", "tab\there", &"x".repeat(65)] {
            assert!(validate_label(bad).is_err(), "{bad:?}");
        }
    }
}
