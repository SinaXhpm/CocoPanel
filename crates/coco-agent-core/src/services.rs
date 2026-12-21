//! The service manager and process list for the panel: which system
//! services it may control, and parsers for `systemctl show` and `ps`.

use crate::policy::AgentPolicy;
use crate::Result;
use serde::Serialize;

/// Services the panel may show and control. The panel's own web server and
/// the agent are not on the list in a form that could lock the admin out:
/// see [`may_stop`].
pub fn managed_units(policy: &AgentPolicy) -> Vec<String> {
    let mut units: Vec<String> = [
        "nginx.service",
        "postfix.service",
        "dovecot.service",
        "rspamd.service",
        "postsrsd.service",
        "redis-server.service",
        "unbound.service",
        "pdns.service",
        "mariadb.service",
        "postgresql.service",
        "pure-ftpd.service",
        "radicale.service",
        policy.ssh_unit.as_str(),
        policy.cron_unit.as_str(),
        "nftables.service",
        "coco-guard.service",
    ]
    .iter()
    .map(|u| u.to_string())
    .collect();
    for u in [
        &policy.customer_nginx_unit,
        &policy.management_nginx_unit,
        &policy.webmail_php_unit,
    ] {
        if !u.is_empty() && !units.contains(u) {
            units.push(u.clone());
        }
    }
    units
}

/// Stopping the management web server or SSH would lock the admin out;
/// they may only be restarted or reloaded.
pub fn may_stop(policy: &AgentPolicy, unit: &str) -> bool {
    unit != policy.management_nginx_unit && unit != policy.ssh_unit
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ServiceState {
    pub unit: String,
    /// loaded, not-found, masked
    pub load: String,
    /// active, inactive, failed, activating, ...
    pub active: String,
    pub sub: String,
    pub since: String,
    pub memory_bytes: Option<u64>,
    pub restarts: u32,
}

/// Parses `systemctl show <units> -p Id,LoadState,ActiveState,SubState,
/// ActiveEnterTimestamp,MemoryCurrent,NRestarts`: one block per unit,
/// separated by blank lines.
pub fn parse_systemctl_show(text: &str) -> Vec<ServiceState> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let mut s = ServiceState::default();
        for line in block.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "Id" => s.unit = v.to_string(),
                "LoadState" => s.load = v.to_string(),
                "ActiveState" => s.active = v.to_string(),
                "SubState" => s.sub = v.to_string(),
                "ActiveEnterTimestamp" => s.since = v.to_string(),
                "MemoryCurrent" => s.memory_bytes = v.parse().ok(),
                "NRestarts" => s.restarts = v.parse().unwrap_or(0),
                _ => {}
            }
        }
        if !s.unit.is_empty() {
            out.push(s);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub user: String,
    pub cpu_percent: f32,
    pub mem_percent: f32,
    pub rss_kib: u64,
    pub elapsed_secs: u64,
    pub command: String,
}

/// The `ps` columns [`parse_ps`] reads.
pub const PS_FORMAT: &str = "pid=,uid=,user:32=,pcpu=,pmem=,rss=,etimes=,args=";

/// Parses `ps -eo <PS_FORMAT>`. Commands are cut to 200 characters.
pub fn parse_ps(text: &str) -> Vec<ProcessInfo> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(pid), Some(uid), Some(user), Some(cpu), Some(mem), Some(rss), Some(et)) = (
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
        ) else {
            continue;
        };
        let command: String = it.collect::<Vec<_>>().join(" ").chars().take(200).collect();
        let (Ok(pid), Ok(uid)) = (pid.parse(), uid.parse()) else {
            continue;
        };
        out.push(ProcessInfo {
            pid,
            uid,
            user: user.to_string(),
            cpu_percent: cpu.parse().unwrap_or(0.0),
            mem_percent: mem.parse().unwrap_or(0.0),
            rss_kib: rss.parse().unwrap_or(0),
            elapsed_secs: et.parse().unwrap_or(0),
            command,
        });
    }
    out
}

/// Checks a service request against the list.
pub fn check_unit(policy: &AgentPolicy, unit: &str) -> Result<()> {
    if managed_units(policy).iter().any(|u| u == unit) {
        Ok(())
    } else {
        Err("this service is not managed from the panel".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webmail_php_is_shown_only_where_it_is_installed() {
        let mut policy =
            AgentPolicy::from_json_bytes(include_bytes!("../../../deploy/agent.json.example"))
                .unwrap();
        assert_eq!(policy.webmail_php_unit, "php8.4-fpm.service");
        let units = managed_units(&policy);
        assert!(units.contains(&"php8.4-fpm.service".to_string()));
        assert!(units.contains(&"radicale.service".to_string()));
        // Accounts run a PHP pool and a unit of their own, which the panel
        // lists with the account, not here.
        assert!(!units.iter().any(|u| u.starts_with("coco-fpm-")));
        policy.webmail_php_unit = String::new();
        assert!(!managed_units(&policy)
            .iter()
            .any(|u| u.contains("fpm") || u.is_empty()));
    }

    #[test]
    fn parses_systemctl_show() {
        let text = "Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\nActiveEnterTimestamp=Fri 2026-12-18 08:00:01 UTC\nMemoryCurrent=12582912\nNRestarts=0\n\nId=pdns.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\nActiveEnterTimestamp=\nMemoryCurrent=[not set]\nNRestarts=3\n";
        let s = parse_systemctl_show(text);
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].unit.as_str(), s[0].active.as_str(), s[0].memory_bytes),
            ("nginx.service", "active", Some(12582912))
        );
        assert_eq!(
            (s[1].active.as_str(), s[1].memory_bytes, s[1].restarts),
            ("failed", None, 3)
        );
    }

    #[test]
    fn parses_ps() {
        let text = "  812  40001 alice     12.5  1.2  24576   3600 php-fpm: pool alice\n    1      0 root       0.0  0.1   9000 864000 /sbin/init splash\nbroken line\n";
        let p = parse_ps(text);
        assert_eq!(p.len(), 2);
        assert_eq!(
            (
                p[0].pid,
                p[0].uid,
                p[0].user.as_str(),
                p[0].rss_kib,
                p[0].command.as_str()
            ),
            (812, 40001, "alice", 24576, "php-fpm: pool alice")
        );
        assert!((p[0].cpu_percent - 12.5).abs() < 0.01);
        assert_eq!(p[1].command, "/sbin/init splash");
    }
}
