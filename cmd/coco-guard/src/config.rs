//! Daemon configuration (`/etc/coco/guard.json`).

use coco_guard_core::engine::Policy;
use coco_guard_core::net::{IpNet, IpSet};
use coco_guard_core::nft::GuardTableSpec;
use coco_guard_core::proxy;
use serde::Deserialize;

pub type Result<T> = coco_guard_core::Result<T>;

fn default_panel_ports() -> Vec<u16> {
    vec![2083, 2087, 2096]
}
fn default_runtime_dir() -> String {
    "/run/coco-guard".into()
}
fn default_state_dir() -> String {
    "/var/lib/coco-guard".into()
}
fn default_log_dir() -> String {
    "/var/log/coco-guard".into()
}
fn default_web_group() -> String {
    "www-data".into()
}
fn default_panel_group() -> String {
    "coco-panel".into()
}
const fn default_true() -> bool {
    true
}
const fn default_wait() -> u64 {
    3
}
const fn default_gate_threads() -> usize {
    8
}

/// Units allowed to report each kind of login. `_SYSTEMD_UNIT` is set by
/// journald from the sender's cgroup, so a customer process cannot forge it,
/// while `SYSLOG_IDENTIFIER` is free text chosen by the sender.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TrustedUnits {
    #[serde(default = "units_ssh")]
    pub ssh: Vec<String>,
    #[serde(default = "units_dovecot")]
    pub dovecot: Vec<String>,
    #[serde(default = "units_radicale")]
    pub radicale: Vec<String>,
    #[serde(default = "units_postfix")]
    pub postfix: Vec<String>,
    #[serde(default = "units_ftp")]
    pub ftp: Vec<String>,
    #[serde(default = "units_webmail")]
    pub webmail: Vec<String>,
    #[serde(default = "units_panel")]
    pub panel: Vec<String>,
}

fn units(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}
fn units_ssh() -> Vec<String> {
    units(&["ssh.service"])
}
fn units_dovecot() -> Vec<String> {
    units(&["dovecot.service"])
}
fn units_radicale() -> Vec<String> {
    units(&["radicale.service"])
}
fn units_postfix() -> Vec<String> {
    units(&["postfix@-.service", "postfix.service"])
}
fn units_ftp() -> Vec<String> {
    units(&["pure-ftpd.service"])
}
fn units_webmail() -> Vec<String> {
    units(&["coco-webmail.service", "php8.4-fpm.service"])
}
fn units_panel() -> Vec<String> {
    units(&["coco-panel.service"])
}

impl Default for TrustedUnits {
    fn default() -> Self {
        TrustedUnits {
            ssh: units_ssh(),
            dovecot: units_dovecot(),
            radicale: units_radicale(),
            postfix: units_postfix(),
            ftp: units_ftp(),
            webmail: units_webmail(),
            panel: units_panel(),
        }
    }
}

/// Highest system account UID on Debian (`SYS_UID_MAX`). Customer accounts
/// start far above it.
pub const SYSTEM_UID_MAX: u32 = 999;

impl TrustedUnits {
    /// Whether a line with this syslog identifier may count.
    ///
    /// When journald knows the sender's unit, it must be on the list for that
    /// identifier. journald cannot name the unit of a process that exited
    /// before it looked (sshd-session often logs just before exiting); such a
    /// line counts only if the kernel-reported UID is a system account, which
    /// no customer process has.
    pub fn allows(&self, ident: &str, unit: Option<&str>, uid: Option<u32>) -> bool {
        let list = match ident {
            "sshd" | "sshd-session" => &self.ssh,
            "dovecot" => &self.dovecot,
            "radicale" => &self.radicale,
            "pure-ftpd" => &self.ftp,
            "roundcube" => &self.webmail,
            "coco-panel" => &self.panel,
            _ if ident.starts_with("postfix/") => &self.postfix,
            _ => return false,
        };
        match unit {
            Some(unit) => list.iter().any(|u| u == unit),
            None => uid.is_some_and(|u| u <= SYSTEM_UID_MAX),
        }
    }
}

/// Largest blocklist file accepted, in entries.
pub const MAX_LIST_ENTRIES: usize = 500_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// Networks the guard never blocks: admin offices, monitoring, the server itself.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Networks always dropped.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Blocklist files, one address or CIDR per line, also dropped.
    #[serde(default)]
    pub deny_lists: Vec<String>,
    /// Networks of Cloudflare that this version does not know yet.
    #[serde(default)]
    pub cloudflare_networks: Vec<String>,
    /// Panel listeners kept open for sources with a service ban.
    #[serde(default = "default_panel_ports")]
    pub panel_ports: Vec<u16>,
    /// Detection thresholds; the built-in defaults apply when absent.
    #[serde(default)]
    pub policy: Option<Policy>,
    #[serde(default = "default_runtime_dir")]
    pub runtime_dir: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    #[serde(default = "default_log_dir")]
    pub log_dir: String,
    /// Group of the front nginx workers, which use the gate and log sockets.
    #[serde(default = "default_web_group")]
    pub web_group: String,
    /// Group of the panel, which uses the control socket.
    #[serde(default = "default_panel_group")]
    pub panel_group: String,
    /// ModSecurity JSON audit log to follow.
    #[serde(default)]
    pub waf_audit_log: Option<String>,
    /// Apply bans with nftables. Turn off only for testing.
    #[serde(default = "default_true")]
    pub manage_firewall: bool,
    #[serde(default = "default_wait")]
    pub challenge_wait_secs: u64,
    #[serde(default = "default_gate_threads")]
    pub gate_threads: usize,
    #[serde(default)]
    pub trusted_units: TrustedUnits,
}

fn abs_path(p: &str, what: &str) -> Result<()> {
    let ok = p.starts_with('/')
        && p.len() <= 200
        && !p.contains("..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(format!("{what} must be a plain absolute path").into())
    }
}

fn group_name(g: &str) -> Result<()> {
    let ok = !g.is_empty()
        && g.len() <= 32
        && g.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!("invalid group name: {g}").into())
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let c: Config = serde_json::from_str(text)?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<()> {
        for (p, what) in [
            (&self.runtime_dir, "runtime-dir"),
            (&self.state_dir, "state-dir"),
            (&self.log_dir, "log-dir"),
        ] {
            abs_path(p, what)?;
        }
        if self.runtime_dir.len() > 80 {
            return Err("runtime-dir is too long for socket paths".into());
        }
        for p in &self.deny_lists {
            abs_path(p, "deny list")?;
        }
        if let Some(p) = &self.waf_audit_log {
            abs_path(p, "waf-audit-log")?;
        }
        group_name(&self.web_group)?;
        group_name(&self.panel_group)?;
        if self.allow.len() > 4096 || self.deny.len() > 4096 || self.deny_lists.len() > 32 {
            return Err("too many allow or deny entries".into());
        }
        if !(1..=30).contains(&self.challenge_wait_secs) {
            return Err("challenge-wait-secs must be 1 to 30".into());
        }
        if !(1..=64).contains(&self.gate_threads) {
            return Err("gate-threads must be 1 to 64".into());
        }
        if let Some(p) = &self.policy {
            p.validate()?;
        }
        if self.cloudflare_networks.len() > 256 {
            return Err("too many cloudflare-networks".into());
        }
        for net in Self::nets(&self.cloudflare_networks)? {
            // Requests from these networks name their visitor themselves.
            let broad = match net {
                IpNet::V4 { len, .. } => len < 8,
                IpNet::V6 { len, .. } => len < 16,
            };
            if broad {
                return Err("a network in cloudflare-networks is too large".into());
            }
        }
        self.allow_set()?;
        // Rendering checks the panel ports and every network.
        coco_guard_core::nft::render_table(&self.table_spec(IpSet::new())?)?;
        Ok(())
    }

    pub fn policy(&self) -> Policy {
        self.policy.clone().unwrap_or_default()
    }

    fn nets(list: &[String]) -> Result<Vec<IpNet>> {
        list.iter()
            .map(|s| s.parse::<IpNet>().map_err(|e| format!("{s}: {e}").into()))
            .collect()
    }

    pub fn allow_set(&self) -> Result<IpSet> {
        Ok(IpSet::from_nets(Self::nets(&self.allow)?))
    }

    /// Cloudflare's networks: see [`proxy`].
    pub fn proxy_set(&self) -> Result<IpSet> {
        let more = IpSet::from_nets(Self::nets(&self.cloudflare_networks)?);
        Ok(proxy::cloudflare().union(&more))
    }

    /// Firewall spec with `lists` (loaded blocklist files) merged into the deny set.
    pub fn table_spec(&self, lists: IpSet) -> Result<GuardTableSpec> {
        let deny = IpSet::from_nets(Self::nets(&self.deny)?).union(&lists);
        Ok(GuardTableSpec {
            allow: self.allow_set()?,
            deny,
            proxy: self.proxy_set()?,
            panel_ports: self.panel_ports.clone(),
        })
    }

    pub fn socket(&self, name: &str) -> String {
        format!("{}/{name}", self.runtime_dir.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let c = Config::parse(
            r#"{"allow":["192.0.2.0/24"],"waf-audit-log":"/var/log/coco/waf/audit.log"}"#,
        )
        .unwrap();
        assert_eq!(c.panel_ports, vec![2083, 2087, 2096]);
        assert_eq!(c.socket("gate.sock"), "/run/coco-guard/gate.sock");
        assert!(c
            .allow_set()
            .unwrap()
            .contains("192.0.2.9".parse().unwrap()));
        let more = Config::parse(r#"{"cloudflare-networks":["198.51.100.0/24"]}"#).unwrap();
        for (ip, known, added) in [("172.68.1.2", true, true), ("198.51.100.7", false, true)] {
            let ip = ip.parse().unwrap();
            assert_eq!(c.proxy_set().unwrap().contains(ip), known);
            assert_eq!(more.proxy_set().unwrap().contains(ip), added);
            assert_eq!(
                more.table_spec(IpSet::new()).unwrap().proxy.contains(ip),
                added
            );
        }
        assert!(Config::parse(r#"{"cloudflare-networks":["0.0.0.0/0"]}"#).is_err());
        assert!(Config::parse(r#"{"cloudflare-networks":["::/0"]}"#).is_err());
        assert!(Config::parse(r#"{"allow":["nope"]}"#).is_err());
        assert!(Config::parse(r#"{"runtime-dir":"run/x"}"#).is_err());
        assert!(Config::parse(r#"{"web-group":"www data"}"#).is_err());
        assert!(Config::parse(r#"{"panel-ports":[]}"#).is_err());
        assert!(Config::parse(r#"{"unknown":1}"#).is_err());
        assert!(Config::parse(r#"{"deny-lists":["/etc/x/../shadow"]}"#).is_err());
    }

    #[test]
    fn trusted_units_reject_forged_identifiers() {
        let t = TrustedUnits::default();
        assert!(t.allows("sshd-session", Some("ssh.service"), Some(0)));
        assert!(t.allows(
            "postfix/submission/smtpd",
            Some("postfix@-.service"),
            Some(105)
        ));
        assert!(t.allows("radicale", Some("radicale.service"), Some(110)));
        assert!(!t.allows("radicale", Some("coco-fpm-alice-84.service"), Some(0)));
        // A customer's PHP can log with identifier "sshd", but not from ssh.service.
        assert!(!t.allows("sshd", Some("coco-fpm-alice-84.service"), Some(40001)));
        // A known unit that is not trusted stays rejected even for root.
        assert!(!t.allows("sshd", Some("cron.service"), Some(0)));
        // Unit unknown (sender exited): only system UIDs count.
        assert!(t.allows("sshd-session", None, Some(0)));
        assert!(!t.allows("sshd-session", None, Some(40001)));
        assert!(!t.allows("sshd", None, None));
        assert!(!t.allows("systemd", Some("ssh.service"), Some(0)));
        let c = Config::parse(r#"{"trusted-units":{"ftp":["proftpd.service"]}}"#).unwrap();
        assert!(c
            .trusted_units
            .allows("pure-ftpd", Some("proftpd.service"), Some(0)));
        assert!(c.trusted_units.allows("sshd", Some("ssh.service"), Some(0)));
    }

    /// The installer writes guard.json.example plus the distribution's
    /// settings from deploy/platform-policy.json.
    #[test]
    fn installer_settings_for_each_platform_parse() {
        let platforms: serde_json::Value =
            serde_json::from_str(include_str!("../../../deploy/platform-policy.json")).unwrap();
        for (name, platform) in platforms.as_object().unwrap() {
            let mut cfg: serde_json::Value =
                serde_json::from_str(include_str!("../../../deploy/guard.json.example")).unwrap();
            for (key, value) in platform["guard"].as_object().unwrap() {
                cfg[key] = value.clone();
            }
            let c = Config::parse(&cfg.to_string()).unwrap_or_else(|e| panic!("{name}: {e}"));
            let (group, ssh) = if name == "el-10" {
                ("nginx", "sshd.service")
            } else {
                ("www-data", "ssh.service")
            };
            assert_eq!(c.web_group, group, "{name}");
            assert!(
                c.trusted_units.allows("sshd-session", Some(ssh), Some(0)),
                "{name}"
            );
            assert_eq!(c.trusted_units.ssh.len(), 1, "{name}");
            assert_eq!(c.trusted_units.dovecot, units_dovecot(), "{name}");
        }
    }
}
