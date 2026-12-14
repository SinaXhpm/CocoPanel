//! State shared by the daemon's threads. All logic here is synchronous and
//! free of I/O; threads lock it briefly and do I/O outside the lock.

use adios_guard_core::engine::{Action, BanScope, Decision, Engine, Incident};
use adios_guard_core::gate::Gate;
use adios_guard_core::logparse::AuthEvent;
use adios_guard_core::net::IpKey;
use adios_guard_core::phpguard::PhpGuardEvent;
use adios_guard_core::waf::WafEvent;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;

/// Incidents kept in memory for the dashboard.
pub const INCIDENT_RING: usize = 5000;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Record {
    Auth(Incident),
    Waf {
        at: u64,
        #[serde(flatten)]
        event: WafEvent,
    },
    Php {
        at: u64,
        account: Option<String>,
        #[serde(flatten)]
        event: PhpGuardEvent,
    },
}

impl Record {
    pub fn at(&self) -> u64 {
        match self {
            Record::Auth(i) => i.at,
            Record::Waf { at, .. } | Record::Php { at, .. } => *at,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Stats {
    pub auth_events: u64,
    pub bans: u64,
    pub challenges: u64,
    pub passes: u64,
    pub waf_events: u64,
    pub php_events: u64,
    pub firewall_errors: u64,
}

/// Saved across restarts.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Persisted {
    pub decisions: Vec<(IpKey, Decision)>,
}

pub struct Shared {
    pub engine: Engine,
    pub gate: Gate,
    pub incidents: VecDeque<Record>,
    /// Incident JSON lines waiting to be appended to the log file.
    pub log_queue: Vec<String>,
    pub pending_bans: Vec<(IpKey, BanScope, u32)>,
    pub pending_unbans: Vec<IpKey>,
    pub stats: Stats,
    /// Decisions changed since the last save.
    pub dirty: bool,
}

/// Account name from a PHP-FPM unit (`adios-fpm-<account>-<tag>.service`).
pub fn account_from_unit(unit: &str) -> Option<String> {
    let rest = unit.strip_prefix("adios-fpm-")?.strip_suffix(".service")?;
    let (account, tag) = rest.rsplit_once('-')?;
    let valid = !account.is_empty()
        && account.len() <= 32
        && account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && !tag.is_empty();
    valid.then(|| account.to_string())
}

impl Shared {
    pub fn new(engine: Engine, gate: Gate) -> Self {
        Shared {
            engine,
            gate,
            incidents: VecDeque::with_capacity(INCIDENT_RING),
            log_queue: Vec::new(),
            pending_bans: Vec::new(),
            pending_unbans: Vec::new(),
            stats: Stats::default(),
            dirty: false,
        }
    }

    fn record(&mut self, r: Record) {
        if let Ok(line) = serde_json::to_string(&r) {
            self.log_queue.push(line);
        }
        if self.incidents.len() >= INCIDENT_RING {
            self.incidents.pop_front();
        }
        self.incidents.push_back(r);
    }

    pub fn on_auth(&mut self, ev: &AuthEvent<'_>, now: u64) {
        self.stats.auth_events += 1;
        let mut actions = Vec::new();
        self.engine.observe(ev, now, &mut actions);
        for a in actions {
            match a {
                Action::Ban { key, scope, secs } => {
                    self.stats.bans += 1;
                    self.pending_bans.push((key, scope, secs));
                    self.gate.revoke(key);
                    self.dirty = true;
                }
                Action::Incident(i) => {
                    // Delays and challenges change decisions too.
                    self.dirty = true;
                    self.record(Record::Auth(i));
                }
            }
        }
    }

    pub fn on_waf(&mut self, event: WafEvent, now: u64) {
        self.stats.waf_events += 1;
        self.record(Record::Waf { at: now, event });
    }

    pub fn on_php(&mut self, unit: Option<&str>, event: PhpGuardEvent, now: u64) {
        self.stats.php_events += 1;
        let account = unit.and_then(account_from_unit);
        self.record(Record::Php {
            at: now,
            account,
            event,
        });
    }

    pub fn lift(&mut self, ip: IpAddr) -> Option<Decision> {
        let d = self.engine.lift(ip);
        self.pending_unbans.push(IpKey::of(ip));
        self.dirty = true;
        d
    }

    pub fn manual_ban(
        &mut self,
        ip: IpAddr,
        secs: u32,
        scope: BanScope,
        now: u64,
    ) -> adios_guard_core::Result<Decision> {
        let (key, d) = self.engine.manual_ban(ip, secs, scope, now)?;
        self.pending_bans.push((key, scope, secs));
        self.gate.revoke(key);
        self.dirty = true;
        self.stats.bans += 1;
        Ok(d)
    }

    /// Restores saved decisions and queues their bans with the remaining time.
    pub fn restore(&mut self, p: Persisted, now: u64) {
        for (key, d) in p.decisions {
            if d.until <= now {
                continue;
            }
            self.engine.restore(key, d, now);
            if self.engine.active(now).any(|(k, _)| k == key) {
                if let adios_guard_core::engine::Step::Ban { .. } = d.step {
                    let left = (d.until - now).min(u64::from(u32::MAX)) as u32;
                    self.pending_bans.push((key, d.scope, left));
                }
            }
        }
    }

    pub fn snapshot(&self, now: u64) -> Persisted {
        Persisted {
            decisions: self.engine.active(now).collect(),
        }
    }

    pub fn incidents_since(&self, since: u64, limit: usize) -> Vec<&Record> {
        let mut v: Vec<&Record> = self
            .incidents
            .iter()
            .rev()
            .filter(|r| r.at() >= since)
            .take(limit)
            .collect();
        v.reverse();
        v
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use adios_guard_core::engine::Policy;
    use adios_guard_core::gate::GateLimits;
    use adios_guard_core::logparse::parse_sshd;
    use adios_guard_core::net::IpSet;

    pub fn shared() -> Shared {
        Shared::new(
            Engine::new(
                Policy::default(),
                IpSet::parse_list("192.0.2.0/24", 4).unwrap(),
            )
            .unwrap(),
            Gate::new(GateLimits::default()),
        )
    }

    #[test]
    fn unit_names() {
        assert_eq!(
            account_from_unit("adios-fpm-alice-84.service").as_deref(),
            Some("alice")
        );
        assert_eq!(
            account_from_unit("adios-fpm-shop-eu-83.service").as_deref(),
            Some("shop-eu")
        );
        assert_eq!(account_from_unit("php8.4-fpm.service"), None);
        assert_eq!(account_from_unit("adios-fpm-84.service"), None);
    }

    #[test]
    fn bans_are_queued_recorded_and_persisted() {
        let mut s = shared();
        let line = "Failed password for root from 203.0.113.5 port 1 ssh2";
        for _ in 0..6 {
            s.on_auth(&parse_sshd(line).unwrap(), 1000);
        }
        assert_eq!(s.pending_bans.len(), 1);
        assert_eq!(s.incidents.len(), 1);
        assert_eq!(s.log_queue.len(), 1);
        assert!(s.log_queue[0].contains("\"kind\":\"auth\""));
        let snap = s.snapshot(1000);
        let json = serde_json::to_string(&snap).unwrap();

        let mut fresh = shared();
        fresh.restore(serde_json::from_str(&json).unwrap(), 1100);
        assert_eq!(fresh.pending_bans.len(), 1);
        assert_eq!(fresh.pending_bans[0].2, 900 - 100);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(fresh.engine.decision(ip, 1100).is_some());
        assert!(fresh.lift(ip).is_some());
        assert_eq!(fresh.pending_unbans.len(), 1);
    }

    #[test]
    fn incident_ring_is_bounded() {
        let mut s = shared();
        for i in 0..(INCIDENT_RING as u64 + 10) {
            s.on_php(
                Some("adios-fpm-alice-84.service"),
                PhpGuardEvent {
                    client_ip: "203.0.113.1".into(),
                    feature: "disabled_function".into(),
                    action: "drop".into(),
                    message: "m".into(),
                    location: None,
                },
                i,
            );
        }
        assert_eq!(s.incidents.len(), INCIDENT_RING);
        let recent = s.incidents_since(INCIDENT_RING as u64 + 5, 100);
        assert_eq!(recent.len(), 5);
        assert!(serde_json::to_string(recent[0])
            .unwrap()
            .contains("\"account\":\"alice\""));
    }
}
