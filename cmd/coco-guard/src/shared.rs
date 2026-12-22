//! State shared by the daemon's threads. All logic here is synchronous and
//! free of I/O; threads lock it briefly and do I/O outside the lock.

use coco_guard_core::engine::{Action, Active, BanScope, Decision, Engine, Incident, Step};
use coco_guard_core::gate::Gate;
use coco_guard_core::logparse::AuthEvent;
use coco_guard_core::net::IpKey;
use coco_guard_core::phpguard::PhpGuardEvent;
use coco_guard_core::proxy::{Client, Proxied, Via};
use coco_guard_core::waf::WafEvent;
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
    /// Decisions for one site, about sources behind Cloudflare.
    #[serde(default)]
    pub sites: Vec<SiteDecision>,
    /// Sites behind Cloudflare, and until when they count as such.
    #[serde(default)]
    pub proxied: Vec<(String, u64)>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SiteDecision {
    pub source: IpKey,
    pub site: String,
    pub via: Via,
    pub decision: Decision,
}

pub struct Shared {
    pub engine: Engine,
    pub gate: Gate,
    pub proxied: Proxied,
    pub incidents: VecDeque<Record>,
    /// Incident JSON lines waiting to be appended to the log file.
    pub log_queue: Vec<String>,
    pub pending_bans: Vec<(IpKey, BanScope, u32)>,
    pub pending_unbans: Vec<IpKey>,
    pub stats: Stats,
    /// Decisions changed since the last save.
    pub dirty: bool,
}

/// Account name from a PHP-FPM unit (`coco-fpm-<account>-<tag>.service`).
pub fn account_from_unit(unit: &str) -> Option<String> {
    let rest = unit.strip_prefix("coco-fpm-")?.strip_suffix(".service")?;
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
    pub fn new(engine: Engine, gate: Gate, proxied: Proxied) -> Self {
        Shared {
            engine,
            gate,
            proxied,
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

    /// Who a web request is from: `remote`, or the visitor Cloudflare names
    /// in `header`. An address the admin trusts is taken as it is.
    pub fn client(&self, remote: IpAddr, header: Option<&str>, host: &str, now: u64) -> Client {
        if self.engine.trusted(remote) {
            return Client::direct(remote);
        }
        self.proxied.client(remote, header, host, now)
    }

    /// A website login, as nginx logs it.
    pub fn on_web(&mut self, mut ev: AuthEvent<'_>, now: u64) {
        let c = self.client(ev.ip, ev.forwarded, ev.host.unwrap_or(""), now);
        (ev.ip, ev.via) = (c.ip, c.via);
        self.on_auth(&ev, now);
    }

    /// The panel's answer about a site in [`Proxied::wanted`].
    pub fn proxied_answer(&mut self, host: &str, addresses: &[IpAddr], now: u64) -> bool {
        self.dirty = true;
        self.proxied.answer(host, addresses, now)
    }

    pub fn on_auth(&mut self, ev: &AuthEvent<'_>, now: u64) {
        self.stats.auth_events += 1;
        let mut actions = Vec::new();
        self.engine.observe(ev, now, &mut actions);
        for a in actions {
            match a {
                Action::Ban {
                    key,
                    site,
                    scope,
                    secs,
                } => {
                    self.stats.bans += 1;
                    // The gate enforces a site's ban; for the firewall the
                    // source is Cloudflare, or an address nobody proved.
                    if site.is_none() {
                        self.pending_bans.push((key, scope, secs));
                    }
                    self.gate.revoke(key, site.as_deref());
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
    ) -> coco_guard_core::Result<Decision> {
        let (key, d) = self.engine.manual_ban(ip, secs, scope, now)?;
        self.pending_bans.push((key, scope, secs));
        self.gate.revoke(key, None);
        self.dirty = true;
        self.stats.bans += 1;
        Ok(d)
    }

    /// Restores saved decisions and queues their bans with the remaining time.
    pub fn restore(&mut self, p: Persisted, now: u64) {
        for (key, decision) in p.decisions {
            let a = Active {
                key,
                site: None,
                decision,
            };
            if self.engine.restore(a, now) && matches!(decision.step, Step::Ban { .. }) {
                let left = (decision.until - now).min(u64::from(u32::MAX)) as u32;
                self.pending_bans.push((key, decision.scope, left));
            }
        }
        for d in &p.sites {
            let a = Active {
                key: d.source,
                site: Some((&d.site, d.via)),
                decision: d.decision,
            };
            self.engine.restore(a, now);
        }
        self.proxied.restore(p.proxied, now);
    }

    pub fn snapshot(&self, now: u64) -> Persisted {
        let mut p = Persisted {
            proxied: self.proxied.confirmed(now),
            ..Persisted::default()
        };
        for a in self.engine.active(now) {
            match a.site {
                None => p.decisions.push((a.key, a.decision)),
                Some((site, via)) => p.sites.push(SiteDecision {
                    source: a.key,
                    site: site.into(),
                    via,
                    decision: a.decision,
                }),
            }
        }
        p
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
    use coco_guard_core::engine::Policy;
    use coco_guard_core::gate::GateLimits;
    use coco_guard_core::logparse::{parse_sshd, parse_web_login};
    use coco_guard_core::net::IpSet;
    use coco_guard_core::proxy::cloudflare;

    pub fn shared() -> Shared {
        Shared::new(
            Engine::new(
                Policy::default(),
                IpSet::parse_list("192.0.2.0/24", 4).unwrap(),
            )
            .unwrap(),
            Gate::new(GateLimits::default()),
            Proxied::new(cloudflare()),
        )
    }

    #[test]
    fn unit_names() {
        assert_eq!(
            account_from_unit("coco-fpm-alice-84.service").as_deref(),
            Some("alice")
        );
        assert_eq!(
            account_from_unit("coco-fpm-shop-eu-83.service").as_deref(),
            Some("shop-eu")
        );
        assert_eq!(account_from_unit("php8.4-fpm.service"), None);
        assert_eq!(account_from_unit("coco-fpm-84.service"), None);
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

    /// Failed logins through Cloudflare, before and after the panel says
    /// that the site is behind it. The firewall hears of neither.
    #[test]
    fn logins_through_cloudflare_never_reach_the_firewall() {
        let mut s = shared();
        let edge: IpAddr = "172.68.1.2".parse().unwrap();
        let seen = Some("203.0.113.5");
        let line = "172.68.1.2\tshop.example\tPOST\t/wp-login.php\t\t200\t203.0.113.5";
        let fail = |s: &mut Shared, line: &str, now: u64| {
            for _ in 0..8 {
                s.on_web(parse_web_login(line).unwrap(), now);
            }
        };
        let steps = |s: &Shared, ip: &str, now| {
            let d = s.engine.decision(ip.parse().unwrap(), now);
            d.map(|a| {
                (
                    a.site.unwrap().1,
                    matches!(a.decision.step, Step::Ban { .. }),
                )
            })
        };
        for now in [1000, 9000, 17_000] {
            fail(&mut s, line, now);
        }
        assert_eq!(steps(&s, "172.68.1.2", 17_000), Some((Via::Edge, true)));
        assert_eq!(steps(&s, "203.0.113.5", 17_000), None);

        s.proxied.note(edge, seen, "shop.example", 17_000);
        assert!(s.proxied_answer("shop.example", &["104.16.0.1".parse().unwrap()], 17_000));
        for now in [18_000, 26_000, 34_000] {
            fail(&mut s, line, now);
        }
        assert_eq!(steps(&s, "203.0.113.5", 34_000), Some((Via::Visitor, true)));
        assert_eq!(s.stats.bans, 2);
        assert!(s.pending_bans.is_empty());

        // Both kinds and the site itself survive a restart.
        let json = serde_json::to_string(&s.snapshot(34_000)).unwrap();
        let mut fresh = shared();
        fresh.restore(serde_json::from_str(&json).unwrap(), 34_001);
        assert_eq!(
            steps(&fresh, "203.0.113.5", 34_001),
            Some((Via::Visitor, true))
        );
        assert_eq!(
            fresh.client(edge, seen, "shop.example", 34_001).via,
            Via::Visitor
        );
        assert!(fresh.pending_bans.is_empty());

        // A state file of the version before.
        let old: Persisted = serde_json::from_str(r#"{"decisions":[]}"#).unwrap();
        assert!(old.sites.is_empty() && old.proxied.is_empty());

        // The admin trusts Cloudflare's address: as before, nothing counts.
        s.engine
            .set_allow(IpSet::parse_list("172.64.0.0/13", 4).unwrap());
        assert_eq!(
            s.client(edge, seen, "shop.example", 34_001).via,
            Via::Direct
        );
        let before = s.incidents.len();
        fail(&mut s, line, 50_000);
        assert_eq!(s.incidents.len(), before);
    }

    #[test]
    fn incident_ring_is_bounded() {
        let mut s = shared();
        for i in 0..(INCIDENT_RING as u64 + 10) {
            s.on_php(
                Some("coco-fpm-alice-84.service"),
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
