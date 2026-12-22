//! Brute-force, credential-stuffing and distributed-attack detection.
//!
//! The engine is a pure state machine: callers pass events and the current
//! Unix time, and receive actions. Memory is bounded by `Policy::max_tracked`.
//!
//! Detection:
//! * **Single source:** failures per IP (IPv6 per /64) and service family
//!   inside a sliding window.
//! * **Credential stuffing:** one source trying many distinct login names.
//! * **Distributed attack:** many sources failing against one login name or
//!   one website. While a target is under attack, each source is answered at a
//!   lower threshold and web logins for that site require a browser challenge.
//!
//! Each detection is an offence. Offences escalate through the family's
//! ladder (delay, challenge, short ban, long ban) and decay after a quiet day.
//!
//! A web login that came through Cloudflare counts for the site it was for,
//! and so does the answer: see [`crate::proxy`].

use crate::logparse::{AuthEvent, Family, Outcome};
use crate::net::{canonical_ip, IpKey, IpSet};
use crate::proxy::{site_name, Client, Via};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::IpAddr;

/// What happens to a source at one rung of the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "step")]
pub enum Step {
    /// Web logins from the source get `429` until the delay ends.
    Delay { secs: u32 },
    /// Web logins from the source need a solved browser challenge.
    Challenge { secs: u32 },
    /// The firewall drops the source.
    Ban { secs: u32 },
}

impl Step {
    pub fn secs(self) -> u32 {
        match self {
            Step::Delay { secs } | Step::Challenge { secs } | Step::Ban { secs } => secs,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyPolicy {
    pub window_secs: u32,
    /// Failures inside the window that make an offence.
    pub max_failures: u32,
    /// Login attempts with unknown results that make an offence.
    pub max_attempts: u32,
    pub ladder: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub families: Vec<(Family, FamilyPolicy)>,
    /// Distinct login names from one source, inside its window, that count as credential stuffing.
    pub stuffing_users: u32,
    /// Sources failing against one target that count as a distributed attack.
    pub distributed_sources: u32,
    /// Total failures against one target that must also be reached.
    pub distributed_failures: u32,
    pub distributed_window_secs: u32,
    /// How long a target stays in under-attack mode after the last detection.
    pub under_attack_secs: u32,
    /// Per-source threshold while the target is under attack.
    pub under_attack_threshold: u32,
    /// Quiet time after which a source's offence count resets.
    pub offence_decay_secs: u32,
    /// A source that logged in successfully gets this multiplier on its thresholds.
    pub trusted_multiplier: u32,
    pub trusted_secs: u32,
    /// Upper bound on tracked sources plus targets.
    pub max_tracked: usize,
}

const MIN: u32 = 60;
const HOUR: u32 = 3600;
const DAY: u32 = 86_400;

impl Default for Policy {
    fn default() -> Self {
        let bans = vec![
            Step::Ban { secs: 15 * MIN },
            Step::Ban { secs: HOUR },
            Step::Ban { secs: DAY },
            Step::Ban { secs: 7 * DAY },
        ];
        let fp = |window_secs, max_failures, max_attempts, ladder: &Vec<Step>| FamilyPolicy {
            window_secs,
            max_failures,
            max_attempts,
            ladder: ladder.clone(),
        };
        Policy {
            families: vec![
                (Family::Ssh, fp(10 * MIN, 6, 12, &bans)),
                (Family::Mail, fp(10 * MIN, 10, 20, &bans)),
                (Family::Ftp, fp(10 * MIN, 8, 16, &bans)),
                (Family::Webmail, fp(10 * MIN, 8, 16, &bans)),
                (Family::Panel, fp(10 * MIN, 10, 20, &bans)),
                (
                    Family::CmsLogin,
                    fp(
                        5 * MIN,
                        8,
                        15,
                        &vec![
                            Step::Delay { secs: MIN },
                            Step::Challenge { secs: 30 * MIN },
                            Step::Ban { secs: HOUR },
                            Step::Ban { secs: DAY },
                        ],
                    ),
                ),
                (
                    Family::Xmlrpc,
                    fp(
                        MIN,
                        20,
                        20,
                        &vec![
                            Step::Delay { secs: 5 * MIN },
                            Step::Ban { secs: HOUR },
                            Step::Ban { secs: DAY },
                        ],
                    ),
                ),
            ],
            stuffing_users: 6,
            distributed_sources: 6,
            distributed_failures: 30,
            distributed_window_secs: 15 * MIN,
            under_attack_secs: HOUR,
            under_attack_threshold: 3,
            offence_decay_secs: DAY,
            trusted_multiplier: 2,
            trusted_secs: DAY,
            max_tracked: 262_144,
        }
    }
}

impl Policy {
    pub fn validate(&self) -> crate::Result<()> {
        for fam in Family::ALL {
            let fp = self
                .family(fam)
                .ok_or_else(|| format!("policy is missing family {}", fam.as_str()))?;
            if fp.window_secs == 0 || fp.window_secs > 7 * DAY {
                return Err(format!("{}: window out of range", fam.as_str()).into());
            }
            if fp.max_failures == 0 || fp.max_attempts == 0 {
                return Err(format!("{}: thresholds must be positive", fam.as_str()).into());
            }
            if fp.ladder.is_empty() || fp.ladder.len() > 8 {
                return Err(format!("{}: ladder needs 1 to 8 steps", fam.as_str()).into());
            }
            for s in &fp.ladder {
                if s.secs() == 0 || s.secs() > 365 * DAY {
                    return Err(format!("{}: step duration out of range", fam.as_str()).into());
                }
                if !fam.is_web() && !matches!(s, Step::Ban { .. }) {
                    return Err(format!(
                        "{}: only web families can delay or challenge",
                        fam.as_str()
                    )
                    .into());
                }
            }
        }
        if self.stuffing_users < 2
            || self.distributed_sources < 2
            || self.under_attack_threshold == 0
            || self.distributed_window_secs == 0
            || self.trusted_multiplier == 0
            || self.max_tracked < 1024
        {
            return Err("policy thresholds out of range".into());
        }
        Ok(())
    }

    fn family(&self, fam: Family) -> Option<&FamilyPolicy> {
        self.families
            .iter()
            .find(|(f, _)| *f == fam)
            .map(|(_, p)| p)
    }
}

/// Two-bucket sliding window counter.
#[derive(Debug, Clone, Copy, Default)]
struct Window {
    bucket: u64,
    cur: u32,
    prev: u32,
}

impl Window {
    fn roll(&mut self, now: u64, window: u32) {
        let b = now / u64::from(window);
        if b == self.bucket {
            return;
        }
        self.prev = if b == self.bucket + 1 { self.cur } else { 0 };
        self.cur = 0;
        self.bucket = b;
    }

    fn add(&mut self, now: u64, window: u32, n: u32) -> u32 {
        self.roll(now, window);
        self.cur = self.cur.saturating_add(n);
        self.estimate(now, window)
    }

    fn estimate(&self, now: u64, window: u32) -> u32 {
        let w = u64::from(window);
        let b = now / w;
        let (cur, prev) = if b == self.bucket {
            (self.cur, self.prev)
        } else if b == self.bucket + 1 {
            (0, self.cur)
        } else {
            (0, 0)
        };
        let remaining = w - (now % w);
        cur.saturating_add((u64::from(prev) * remaining / w) as u32)
    }
}

/// A small set of hashes that stops growing at `N` entries.
#[derive(Debug, Clone)]
struct HashSetN<const N: usize> {
    items: [u64; N],
    len: u8,
    bucket: u64,
}

impl<const N: usize> Default for HashSetN<N> {
    fn default() -> Self {
        HashSetN {
            items: [0; N],
            len: 0,
            bucket: 0,
        }
    }
}

impl<const N: usize> HashSetN<N> {
    /// Inserts `h`, clearing the set when the time bucket changes. Returns the size.
    fn insert(&mut self, h: u64, bucket: u64) -> u32 {
        if bucket != self.bucket {
            self.len = 0;
            self.bucket = bucket;
        }
        let n = usize::from(self.len);
        if !self.items[..n].contains(&h) && n < N {
            self.items[n] = h;
            self.len += 1;
        }
        u32::from(self.len)
    }
}

#[derive(Debug, Clone, Default)]
struct SourceState {
    windows: [Window; 7],
    attempts: [Window; 7],
    users: HashSetN<16>,
    offences: u8,
    last_offence: u64,
    trusted_until: u64,
    last_seen: u64,
}

#[derive(Debug, Clone, Default)]
struct TargetState {
    failures: Window,
    sources: HashSetN<32>,
    under_attack_until: u64,
    last_seen: u64,
    label: String,
}

fn fam_idx(f: Family) -> usize {
    match f {
        Family::Ssh => 0,
        Family::Mail => 1,
        Family::Ftp => 2,
        Family::Webmail => 3,
        Family::Panel => 4,
        Family::CmsLogin => 5,
        Family::Xmlrpc => 6,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BanScope {
    /// Every port except the panel listeners, so a user can still lift the ban.
    Services,
    /// The panel listeners too; used for attacks on the panel itself.
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    BruteForce,
    CredentialStuffing,
    DistributedAttack,
    /// Imposed by an administrator.
    Manual,
}

/// The active response for one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub step: Step,
    pub scope: BanScope,
    pub family: Family,
    pub reason: Reason,
    pub until: u64,
    pub offence: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Action {
    /// Add the source to the firewall ban set. With a site, the ban is that
    /// site's only, and the gate's: the firewall must not have it.
    Ban {
        key: IpKey,
        site: Option<String>,
        scope: BanScope,
        secs: u32,
    },
    /// Record an incident for the dashboard and notifications.
    Incident(Incident),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub at: u64,
    pub reason: Reason,
    pub family: Family,
    /// Source address or IPv6 /64. Empty for target-only incidents.
    pub source: String,
    /// Display-safe login name or website, when known.
    pub target: Option<String>,
    pub response: Option<Step>,
    /// Failures counted for the decision.
    pub count: u32,
    /// Set when the source came through Cloudflare. The response is then the
    /// target site's only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Via>,
}

/// Where a source is counted and answered: on the whole server, or on one
/// site when it came through Cloudflare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Who {
    key: IpKey,
    /// Hash of the site's name; 0 is the whole server.
    site: u64,
}

impl Who {
    fn server(key: IpKey) -> Self {
        Who { key, site: 0 }
    }
}

#[derive(Debug, Clone)]
struct Held {
    decision: Decision,
    site: Option<(Box<str>, Via)>,
}

/// An active response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Active<'a> {
    pub key: IpKey,
    /// The one site it holds for, and whose address `key` is.
    pub site: Option<(&'a str, Via)>,
    pub decision: Decision,
}

/// How the browser gate should answer a web request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebVerdict {
    Allow,
    /// Answer `429` for this many seconds.
    Delay(u32),
    /// Require a solved challenge.
    Challenge,
    Block,
}

pub struct Engine {
    policy: Policy,
    allow: IpSet,
    hasher: RandomState,
    sources: HashMap<Who, SourceState>,
    targets: HashMap<(Family, u64), TargetState>,
    decisions: HashMap<Who, Held>,
    dropped: u64,
}

/// Makes attacker-controlled names safe to show: printable ASCII, bounded.
pub fn display_safe(s: &str) -> String {
    s.chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

impl Engine {
    pub fn new(policy: Policy, allow: IpSet) -> crate::Result<Self> {
        policy.validate()?;
        Ok(Engine {
            policy,
            allow,
            hasher: RandomState::new(),
            sources: HashMap::new(),
            targets: HashMap::new(),
            decisions: HashMap::new(),
            dropped: 0,
        })
    }

    pub fn set_allow(&mut self, allow: IpSet) {
        self.decisions
            .retain(|w, _| w.site != 0 || !allow.contains(key_addr(w.key)));
        self.allow = allow;
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Events skipped because the tracking tables were full.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn tracked(&self) -> usize {
        self.sources.len() + self.targets.len()
    }

    fn fp(&self, fam: Family) -> &FamilyPolicy {
        // validate() guarantees every family is present.
        self.policy.family(fam).expect("validated policy")
    }

    fn room_for_one(&mut self, now: u64) -> bool {
        if self.tracked() < self.policy.max_tracked {
            return true;
        }
        self.sweep(now);
        self.tracked() < self.policy.max_tracked
    }

    fn on_site(&self, key: IpKey, host: &str) -> Who {
        Who {
            key,
            site: self.hasher.hash_one(site_name(host)).max(1),
        }
    }

    /// Feeds one event. Actions are appended to `out`.
    pub fn observe(&mut self, ev: &AuthEvent<'_>, now: u64, out: &mut Vec<Action>) {
        let ip = canonical_ip(ev.ip);
        // The site an event through Cloudflare is held to. The allow list
        // is for addresses that are certain, which such a one is not.
        let site = ev.host.filter(|_| ev.via != Via::Direct);
        if site.is_none() && (ip.is_loopback() || self.allow.contains(ip)) {
            return;
        }
        let key = IpKey::of(ip);
        let who = match site {
            Some(host) => self.on_site(key, host),
            None => Who::server(key),
        };
        let fam = ev.service.family();

        if ev.outcome == Outcome::Success {
            if let Some(s) = self.sources.get_mut(&who) {
                s.trusted_until = now + u64::from(self.policy.trusted_secs);
                s.last_seen = now;
            } else if self.room_for_one(now) {
                let s = self.sources.entry(who).or_default();
                s.trusted_until = now + u64::from(self.policy.trusted_secs);
                s.last_seen = now;
            }
            return;
        }

        // An active ban or challenge already answers this source.
        if let Some(d) = self.decisions.get(&who).map(|h| h.decision) {
            if d.until > now && matches!(d.step, Step::Ban { .. }) {
                return;
            }
        }

        let weight = ev.weight.max(1);
        let (window_secs, max_failures, max_attempts) = {
            let fp = self.fp(fam);
            (fp.window_secs, fp.max_failures, fp.max_attempts)
        };
        let target_label = match (fam.is_web(), ev.host, ev.user) {
            (true, Some(h), _) => Some(h.to_ascii_lowercase()),
            (false, _, Some(u)) => Some(u.to_string()),
            _ => None,
        };

        // Distributed detection on the target.
        let mut target_under_attack = false;
        if let Some(label) = &target_label {
            let th = self.hasher.hash_one(label.as_str());
            let tkey = (fam, th);
            let exists = self.targets.contains_key(&tkey);
            if exists || self.room_for_one(now) {
                let dwin = self.policy.distributed_window_secs;
                let t = self.targets.entry(tkey).or_default();
                if t.label.is_empty() {
                    t.label = display_safe(label);
                }
                t.last_seen = now;
                let fails = t.failures.add(now, dwin, weight);
                let src_hash = self.hasher.hash_one(key);
                let distinct = t.sources.insert(src_hash, now / u64::from(dwin));
                if distinct >= self.policy.distributed_sources
                    && fails >= self.policy.distributed_failures
                {
                    let starting = t.under_attack_until <= now;
                    t.under_attack_until = now + u64::from(self.policy.under_attack_secs);
                    if starting {
                        out.push(Action::Incident(Incident {
                            at: now,
                            reason: Reason::DistributedAttack,
                            family: fam,
                            source: String::new(),
                            target: Some(t.label.clone()),
                            response: None,
                            count: fails,
                            via: None,
                        }));
                    }
                }
                target_under_attack = t.under_attack_until > now;
            }
        }

        // Single-source counters.
        if !self.sources.contains_key(&who) && !self.room_for_one(now) {
            self.dropped += 1;
            return;
        }
        let user_hash = ev.user.map(|u| self.hasher.hash_one(u));
        let s = self.sources.entry(who).or_default();
        s.last_seen = now;
        if s.offences > 0
            && now.saturating_sub(s.last_offence) > u64::from(self.policy.offence_decay_secs)
        {
            s.offences = 0;
        }
        let i = fam_idx(fam);
        let (count, limit) = if ev.outcome == Outcome::Attempt {
            (s.attempts[i].add(now, window_secs, weight), max_attempts)
        } else {
            (s.windows[i].add(now, window_secs, weight), max_failures)
        };
        let mut limit = if s.trusted_until > now {
            limit.saturating_mul(self.policy.trusted_multiplier)
        } else {
            limit
        };
        let mut reason = Reason::BruteForce;
        if target_under_attack {
            limit = limit.min(self.policy.under_attack_threshold);
            reason = Reason::DistributedAttack;
        }
        let mut hit = count >= limit;
        if let Some(h) = user_hash {
            let distinct = s.users.insert(h, now / u64::from(window_secs));
            if distinct >= self.policy.stuffing_users {
                hit = true;
                reason = Reason::CredentialStuffing;
            }
        }
        if !hit {
            return;
        }

        // Offence: escalate and reset the counters that caused it.
        s.offences = s.offences.saturating_add(1);
        s.last_offence = now;
        s.windows[i] = Window::default();
        s.attempts[i] = Window::default();
        s.users = HashSetN::default();
        let offence = s.offences;
        let ladder = &self.policy.family(fam).expect("validated policy").ladder;
        let step = ladder[usize::from(offence - 1).min(ladder.len() - 1)];
        let scope = if fam == Family::Panel {
            BanScope::All
        } else {
            BanScope::Services
        };
        let until = now + u64::from(step.secs());
        // Keep the stronger of an existing decision and the new one.
        let replace = match self.decisions.get(&who).map(|h| h.decision) {
            Some(old) if old.until > now => step_rank(step) >= step_rank(old.step),
            _ => true,
        };
        if replace {
            let decision = Decision {
                step,
                scope,
                family: fam,
                reason,
                until,
                offence,
            };
            let site = site.map(|h| (site_name(h).into(), ev.via));
            self.decisions.insert(who, Held { decision, site });
        }
        if let Step::Ban { secs } = step {
            out.push(Action::Ban {
                key,
                site: site.map(site_name),
                scope,
                secs,
            });
        }
        out.push(Action::Incident(Incident {
            at: now,
            reason,
            family: fam,
            source: key.to_string(),
            target: target_label.as_deref().map(display_safe),
            response: Some(step),
            count,
            via: site.map(|_| ev.via),
        }));
    }

    /// Answer for a web login (`login = true`) or an ordinary request on `host`.
    pub fn web_verdict(&self, client: Client, host: &str, login: bool, now: u64) -> WebVerdict {
        let ip = canonical_ip(client.ip);
        let key = IpKey::of(ip);
        if client.via == Via::Direct && self.allow.contains(ip) {
            return WebVerdict::Allow;
        }
        // What a visitor did to the server itself holds on every site. An
        // address of Cloudflare's stands for too many others for that.
        let server = (client.via != Via::Edge).then(|| Who::server(key));
        let site = (client.via != Via::Direct).then(|| self.on_site(key, host));
        let strongest = [server, site]
            .into_iter()
            .flatten()
            .filter_map(|who| self.decisions.get(&who))
            .map(|h| h.decision)
            .filter(|d| d.until > now && (login || matches!(d.step, Step::Ban { .. })))
            .max_by_key(|d| step_rank(d.step));
        if let Some(d) = strongest {
            return match d.step {
                Step::Ban { .. } => WebVerdict::Block,
                Step::Challenge { .. } => WebVerdict::Challenge,
                Step::Delay { .. } => {
                    WebVerdict::Delay((d.until - now).min(u64::from(u32::MAX)) as u32)
                }
            };
        }
        if login && self.host_under_attack(host, now) {
            return WebVerdict::Challenge;
        }
        WebVerdict::Allow
    }

    /// Loopback and the allow list: never challenged, also not by a site
    /// in under-attack mode (the server's own requests, monitoring). For the
    /// address a connection came from, never for one named in a header.
    pub fn trusted(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        ip.is_loopback() || self.allow.contains(ip)
    }

    /// True while many sources are attacking the logins of `host`.
    pub fn host_under_attack(&self, host: &str, now: u64) -> bool {
        let label = host.to_ascii_lowercase();
        let th = self.hasher.hash_one(label.as_str());
        [Family::CmsLogin, Family::Xmlrpc].iter().any(|f| {
            self.targets
                .get(&(*f, th))
                .is_some_and(|t| t.under_attack_until > now)
        })
    }

    /// Lifts every response for the source, on the server and on single
    /// sites. Returns the decision that was removed, the server's first.
    /// The offence count is lowered by one so a lifted ban does not escalate
    /// straight to the next rung.
    pub fn lift(&mut self, ip: IpAddr) -> Option<Decision> {
        let key = IpKey::of(canonical_ip(ip));
        for (_, s) in self.sources.iter_mut().filter(|(w, _)| w.key == key) {
            s.windows = Default::default();
            s.attempts = Default::default();
            s.users = HashSetN::default();
            s.offences = s.offences.saturating_sub(1);
        }
        let mut lifted = self.decisions.remove(&Who::server(key)).map(|h| h.decision);
        self.decisions.retain(|w, h| {
            if w.key != key {
                return true;
            }
            lifted.get_or_insert(h.decision);
            false
        });
        lifted
    }

    /// Bans a source on an administrator's request. Allow-listed sources are refused.
    pub fn manual_ban(
        &mut self,
        ip: IpAddr,
        secs: u32,
        scope: BanScope,
        now: u64,
    ) -> crate::Result<(IpKey, Decision)> {
        let ip = canonical_ip(ip);
        if ip.is_loopback() || self.allow.contains(ip) {
            return Err("the address is on the allow list".into());
        }
        if secs == 0 || secs > 365 * DAY {
            return Err("ban duration out of range".into());
        }
        let key = IpKey::of(ip);
        let d = Decision {
            step: Step::Ban { secs },
            scope,
            family: Family::Panel,
            reason: Reason::Manual,
            until: now + u64::from(secs),
            offence: 0,
        };
        self.decisions.insert(
            Who::server(key),
            Held {
                decision: d,
                site: None,
            },
        );
        Ok((key, d))
    }

    /// Restores a decision saved before a restart.
    /// Returns whether it is in force.
    pub fn restore(&mut self, a: Active<'_>, now: u64) -> bool {
        let who = match a.site {
            Some((host, _)) => self.on_site(a.key, host),
            None => Who::server(a.key),
        };
        let allowed = a.site.is_none() && self.allow.contains(key_addr(a.key));
        if a.decision.until <= now || allowed {
            return false;
        }
        let site = a.site.map(|(host, via)| (host.into(), via));
        let decision = a.decision;
        self.decisions.insert(who, Held { decision, site });
        true
    }

    /// The response for an address: the server's, or else one of a site.
    pub fn decision(&self, ip: IpAddr, now: u64) -> Option<Active<'_>> {
        let key = IpKey::of(canonical_ip(ip));
        self.active(now)
            .filter(|a| a.key == key)
            .min_by_key(|a| a.site.map(|(host, _)| host))
    }

    pub fn active(&self, now: u64) -> impl Iterator<Item = Active<'_>> + '_ {
        self.decisions
            .iter()
            .filter(move |(_, h)| h.decision.until > now)
            .map(|(w, h)| Active {
                key: w.key,
                site: h.site.as_ref().map(|(host, via)| (host.as_ref(), *via)),
                decision: h.decision,
            })
    }

    /// Targets currently under a distributed attack.
    pub fn attacked_targets(&self, now: u64) -> Vec<(Family, String, u64)> {
        let mut v: Vec<_> = self
            .targets
            .iter()
            .filter(|(_, t)| t.under_attack_until > now)
            .map(|((f, _), t)| (*f, t.label.clone(), t.under_attack_until))
            .collect();
        v.sort();
        v
    }

    /// Drops idle state and expired decisions.
    pub fn sweep(&mut self, now: u64) {
        let max_window = self
            .policy
            .families
            .iter()
            .map(|(_, p)| p.window_secs)
            .max()
            .unwrap_or(HOUR);
        let idle = u64::from(max_window) * 2;
        let decay = u64::from(self.policy.offence_decay_secs);
        self.decisions.retain(|_, h| h.decision.until > now);
        let decisions = &self.decisions;
        self.sources.retain(|k, s| {
            let quiet = now.saturating_sub(s.last_seen);
            if decisions.contains_key(k) || s.trusted_until > now {
                return true;
            }
            if s.offences > 0 {
                return quiet <= decay;
            }
            quiet <= idle
        });
        let tidle = u64::from(self.policy.distributed_window_secs) * 2;
        self.targets
            .retain(|_, t| t.under_attack_until > now || now.saturating_sub(t.last_seen) <= tidle);
    }
}

fn step_rank(s: Step) -> u8 {
    match s {
        Step::Delay { .. } => 0,
        Step::Challenge { .. } => 1,
        Step::Ban { .. } => 2,
    }
}

fn key_addr(k: IpKey) -> IpAddr {
    match k {
        IpKey::V4(a) => IpAddr::V4(a.into()),
        IpKey::V6Prefix(p) => IpAddr::V6((u128::from(p) << 64).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logparse::Service;

    fn ev<'a>(
        service: Service,
        outcome: Outcome,
        ip: &str,
        user: Option<&'a str>,
        host: Option<&'a str>,
    ) -> AuthEvent<'a> {
        AuthEvent {
            service,
            outcome,
            ip: ip.parse().unwrap(),
            user,
            host,
            via: Via::Direct,
            forwarded: None,
            weight: 1,
        }
    }

    fn engine() -> Engine {
        Engine::new(
            Policy::default(),
            IpSet::parse_list("192.0.2.0/24", 10).unwrap(),
        )
        .unwrap()
    }

    fn bans(out: &[Action]) -> Vec<(IpKey, BanScope, u32)> {
        out.iter()
            .filter_map(|a| match a {
                Action::Ban {
                    key,
                    site: None,
                    scope,
                    secs,
                } => Some((*key, *scope, *secs)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn default_policy_is_valid() {
        Policy::default().validate().unwrap();
    }

    #[test]
    fn ssh_bans_escalate_and_decay() {
        let mut e = engine();
        let mut out = Vec::new();
        let mut now = 1_000_000;
        for _ in 0..5 {
            e.observe(
                &ev(
                    Service::Ssh,
                    Outcome::Failure,
                    "203.0.113.5",
                    Some("root"),
                    None,
                ),
                now,
                &mut out,
            );
        }
        assert!(bans(&out).is_empty());
        e.observe(
            &ev(
                Service::Ssh,
                Outcome::Failure,
                "203.0.113.5",
                Some("root"),
                None,
            ),
            now,
            &mut out,
        );
        let b = bans(&out);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].1, BanScope::Services);
        assert_eq!(b[0].2, 15 * MIN);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(
            e.web_verdict(Client::direct(ip), "example.com", false, now),
            WebVerdict::Block
        );

        // Second offence after the first ban expires gets a longer ban.
        now += u64::from(15 * MIN) + 1;
        out.clear();
        for _ in 0..6 {
            e.observe(
                &ev(
                    Service::Ssh,
                    Outcome::Failure,
                    "203.0.113.5",
                    Some("root"),
                    None,
                ),
                now,
                &mut out,
            );
        }
        assert_eq!(bans(&out)[0].2, HOUR);

        // After a quiet day the ladder starts again.
        now += u64::from(DAY) + u64::from(HOUR) + 10;
        out.clear();
        for _ in 0..6 {
            e.observe(
                &ev(
                    Service::Ssh,
                    Outcome::Failure,
                    "203.0.113.5",
                    Some("root"),
                    None,
                ),
                now,
                &mut out,
            );
        }
        assert_eq!(bans(&out)[0].2, 15 * MIN);
    }

    #[test]
    fn window_forgets_old_failures() {
        let mut e = engine();
        let mut out = Vec::new();
        for i in 0..5u64 {
            e.observe(
                &ev(
                    Service::Ssh,
                    Outcome::Failure,
                    "203.0.113.9",
                    Some("root"),
                    None,
                ),
                10_000 + i * 600,
                &mut out,
            );
        }
        assert!(bans(&out).is_empty(), "one failure per window must not ban");
    }

    #[test]
    fn allow_list_and_loopback_are_ignored() {
        let mut e = engine();
        let mut out = Vec::new();
        for _ in 0..50 {
            e.observe(
                &ev(
                    Service::Ssh,
                    Outcome::Failure,
                    "192.0.2.77",
                    Some("root"),
                    None,
                ),
                5,
                &mut out,
            );
            e.observe(
                &ev(
                    Service::Ssh,
                    Outcome::Failure,
                    "127.0.0.1",
                    Some("root"),
                    None,
                ),
                5,
                &mut out,
            );
            e.observe(
                &ev(Service::Ssh, Outcome::Failure, "::1", Some("root"), None),
                5,
                &mut out,
            );
        }
        assert!(out.is_empty());
    }

    #[test]
    fn credential_stuffing_triggers_before_threshold() {
        let mut e = engine();
        let mut out = Vec::new();
        let users = ["a", "b", "c", "d", "e", "f"];
        for u in users {
            e.observe(
                &ev(
                    Service::Imap,
                    Outcome::Failure,
                    "198.51.100.1",
                    Some(u),
                    None,
                ),
                100,
                &mut out,
            );
        }
        let inc: Vec<_> = out
            .iter()
            .filter_map(|a| match a {
                Action::Incident(i) => Some(i.reason),
                _ => None,
            })
            .collect();
        assert_eq!(inc, vec![Reason::CredentialStuffing]);
        assert_eq!(bans(&out).len(), 1);
    }

    #[test]
    fn distributed_attack_lowers_thresholds() {
        let mut e = engine();
        let mut out = Vec::new();
        // 6 sources x 5 failures against one mailbox: 30 failures, no single source over 10.
        for round in 0..5 {
            for s in 1..=6 {
                let ip = format!("198.51.100.{s}");
                e.observe(
                    &ev(
                        Service::Imap,
                        Outcome::Failure,
                        &ip,
                        Some("ceo@example.com"),
                        None,
                    ),
                    200 + round,
                    &mut out,
                );
            }
        }
        let attacked = e.attacked_targets(205);
        assert_eq!(attacked.len(), 1);
        assert_eq!(attacked[0].1, "ceo@example.com");
        assert!(out.iter().any(|a| matches!(a, Action::Incident(i) if i.reason == Reason::DistributedAttack && i.source.is_empty())));
        // A new source is now banned after the reduced threshold.
        out.clear();
        for _ in 0..3 {
            e.observe(
                &ev(
                    Service::Imap,
                    Outcome::Failure,
                    "203.0.113.200",
                    Some("ceo@example.com"),
                    None,
                ),
                206,
                &mut out,
            );
        }
        assert_eq!(bans(&out).len(), 1);
    }

    #[test]
    fn web_ladder_delays_then_challenges_then_bans() {
        let mut e = engine();
        let mut out = Vec::new();
        let ip: IpAddr = "203.0.113.50".parse().unwrap();
        let mut now = 50_000;
        let mut verdicts = Vec::new();
        for _ in 0..3 {
            for _ in 0..8 {
                e.observe(
                    &ev(
                        Service::Wordpress,
                        Outcome::Failure,
                        "203.0.113.50",
                        None,
                        Some("Blog.Example"),
                    ),
                    now,
                    &mut out,
                );
            }
            verdicts.push(e.web_verdict(Client::direct(ip), "blog.example", true, now));
            // Ordinary pages stay reachable during a delay or challenge.
            verdicts.push(e.web_verdict(Client::direct(ip), "blog.example", false, now));
            now += 3 * u64::from(HOUR);
        }
        assert_eq!(
            verdicts,
            vec![
                WebVerdict::Delay(60),
                WebVerdict::Allow,
                WebVerdict::Challenge,
                WebVerdict::Allow,
                WebVerdict::Block,
                WebVerdict::Block
            ]
        );
    }

    #[test]
    fn distributed_web_attack_challenges_every_login() {
        let mut e = engine();
        let mut out = Vec::new();
        for round in 0..5 {
            for s in 1..=6 {
                let ip = format!("198.51.100.{s}");
                e.observe(
                    &ev(
                        Service::Wordpress,
                        Outcome::Failure,
                        &ip,
                        None,
                        Some("shop.example"),
                    ),
                    300 + round,
                    &mut out,
                );
            }
        }
        let fresh: IpAddr = "203.0.113.99".parse().unwrap();
        assert_eq!(
            e.web_verdict(Client::direct(fresh), "SHOP.example", true, 306),
            WebVerdict::Challenge
        );
        assert_eq!(
            e.web_verdict(Client::direct(fresh), "shop.example", false, 306),
            WebVerdict::Allow
        );
        assert_eq!(
            e.web_verdict(Client::direct(fresh), "other.example", true, 306),
            WebVerdict::Allow
        );
    }

    #[test]
    fn trusted_source_gets_more_room() {
        let mut e = engine();
        let mut out = Vec::new();
        e.observe(
            &ev(
                Service::Ssh,
                Outcome::Success,
                "203.0.113.7",
                Some("dev"),
                None,
            ),
            10,
            &mut out,
        );
        for _ in 0..11 {
            e.observe(
                &ev(
                    Service::Ssh,
                    Outcome::Failure,
                    "203.0.113.7",
                    Some("dev"),
                    None,
                ),
                20,
                &mut out,
            );
        }
        assert!(bans(&out).is_empty());
        e.observe(
            &ev(
                Service::Ssh,
                Outcome::Failure,
                "203.0.113.7",
                Some("dev"),
                None,
            ),
            20,
            &mut out,
        );
        assert_eq!(bans(&out).len(), 1);
    }

    #[test]
    fn panel_attacks_ban_all_ports_and_lift_works() {
        let mut e = engine();
        let mut out = Vec::new();
        for _ in 0..10 {
            e.observe(
                &ev(
                    Service::Panel,
                    Outcome::Failure,
                    "2001:db8:1:2::5",
                    Some("admin"),
                    None,
                ),
                10,
                &mut out,
            );
        }
        let b = bans(&out);
        assert_eq!(b[0].1, BanScope::All);
        assert_eq!(b[0].0.to_string(), "2001:db8:1:2::/64");
        let other_in_64: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        assert!(e.decision(other_in_64, 11).is_some());
        assert!(e.lift(other_in_64).is_some());
        assert!(e.decision(other_in_64, 11).is_none());
    }

    #[test]
    fn manual_ban_respects_allow_list() {
        let mut e = engine();
        assert!(e
            .manual_ban("192.0.2.9".parse().unwrap(), 60, BanScope::All, 0)
            .is_err());
        let (k, d) = e
            .manual_ban("203.0.113.1".parse().unwrap(), 60, BanScope::Services, 0)
            .unwrap();
        assert_eq!(k.to_string(), "203.0.113.1");
        assert_eq!(d.reason, Reason::Manual);
        assert_eq!(
            e.web_verdict(
                Client::direct("203.0.113.1".parse().unwrap()),
                "x.example",
                false,
                30
            ),
            WebVerdict::Block
        );
        assert_eq!(
            e.web_verdict(
                Client::direct("203.0.113.1".parse().unwrap()),
                "x.example",
                false,
                61
            ),
            WebVerdict::Allow
        );
    }

    /// A login through Cloudflare counts for its site only: the firewall
    /// never hears of it, and other sites and services do not either.
    #[test]
    fn logins_through_cloudflare_stay_on_their_site() {
        let mut e = engine();
        let mut out = Vec::new();
        let via = |ip: &str, via| Client {
            ip: ip.parse().unwrap(),
            via,
        };
        let fail = |e: &mut Engine, out: &mut Vec<Action>, c: Client, host, n, now| {
            for _ in 0..n {
                let mut one = ev(
                    Service::Wordpress,
                    Outcome::Failure,
                    "::1",
                    None,
                    Some(host),
                );
                (one.ip, one.via) = (c.ip, c.via);
                e.observe(&one, now, out);
            }
        };
        // Cloudflare's own address, the visitor unknown: up the whole ladder.
        let edge = via("172.68.1.2", Via::Edge);
        let mut now = 1000;
        let mut steps = Vec::new();
        for _ in 0..4 {
            fail(&mut e, &mut out, edge, "Shop.example", 8, now);
            steps.push(e.web_verdict(edge, "shop.example.", true, now));
            now += 2 * u64::from(HOUR);
        }
        assert_eq!(steps[0], WebVerdict::Delay(60));
        assert_eq!(
            steps[1..],
            [WebVerdict::Challenge, WebVerdict::Block, WebVerdict::Block]
        );
        assert!(bans(&out).is_empty(), "a ban of Cloudflare's address");
        assert!(out
            .iter()
            .any(|a| matches!(a, Action::Ban { site: Some(s), .. } if s == "shop.example")));
        assert!(out.iter().any(|a| matches!(a, Action::Incident(i)
            if i.via == Some(Via::Edge) && i.target.as_deref() == Some("shop.example"))));
        now -= u64::from(HOUR);
        assert_eq!(
            e.web_verdict(edge, "other.example", true, now),
            WebVerdict::Allow
        );
        // The same address without the proxy is another source.
        let bare = Client::direct(edge.ip);
        assert_eq!(
            e.web_verdict(bare, "shop.example", true, now),
            WebVerdict::Allow
        );

        // A visitor: also on that site only, and also from the allow list
        // or loopback, which anyone can name in the header.
        for ip in ["203.0.113.40", "192.0.2.77", "127.0.0.1"] {
            let visitor = via(ip, Via::Visitor);
            fail(&mut e, &mut out, visitor, "blog.example", 8, now);
            assert!(matches!(
                e.web_verdict(visitor, "blog.example", true, now),
                WebVerdict::Delay(_)
            ));
            assert_eq!(
                e.web_verdict(visitor, "shop.example", true, now),
                WebVerdict::Allow
            );
            let bare = Client::direct(visitor.ip);
            assert_eq!(
                e.web_verdict(bare, "blog.example", true, now),
                WebVerdict::Allow
            );
        }
        assert!(bans(&out).is_empty());

        // What a visitor did to the server itself holds on every site, but
        // not what one did from an address of Cloudflare's.
        for ip in ["203.0.113.41", "172.68.1.3"] {
            e.manual_ban(ip.parse().unwrap(), 600, BanScope::Services, now)
                .unwrap();
        }
        let banned = via("203.0.113.41", Via::Visitor);
        assert_eq!(
            e.web_verdict(banned, "x.example", false, now),
            WebVerdict::Block
        );
        let edge = via("172.68.1.3", Via::Edge);
        assert_eq!(
            e.web_verdict(edge, "x.example", true, now),
            WebVerdict::Allow
        );

        // Lifting an address lifts it everywhere; a restart keeps both kinds.
        let kept: Vec<_> = e.active(now).collect();
        assert!(kept
            .iter()
            .any(|a| a.site == Some(("blog.example", Via::Visitor))));
        let mut fresh = engine();
        for a in &kept {
            assert!(fresh.restore(*a, now));
        }
        assert_eq!(fresh.active(now).count(), kept.len());
        let visitor: IpAddr = "203.0.113.40".parse().unwrap();
        assert_eq!(
            e.decision(visitor, now).unwrap().site,
            Some(("blog.example", Via::Visitor))
        );
        assert!(e.lift(visitor).is_some());
        assert!(e.decision(visitor, now).is_none() && e.lift(visitor).is_none());
    }

    #[test]
    fn memory_is_bounded() {
        let p = Policy {
            max_tracked: 1024,
            ..Policy::default()
        };
        let mut e = Engine::new(p, IpSet::new()).unwrap();
        let mut out = Vec::new();
        for i in 0..5000u32 {
            let ip = std::net::Ipv4Addr::from(0x0b00_0000 + i).to_string();
            let user = format!("u{i}");
            e.observe(
                &ev(Service::Ssh, Outcome::Failure, &ip, Some(&user), None),
                10,
                &mut out,
            );
        }
        assert!(e.tracked() <= 1024);
        assert!(e.dropped() > 0);
        // Idle state is reclaimed later.
        e.sweep(10 + 3 * u64::from(HOUR));
        assert_eq!(e.tracked(), 0);
    }

    #[test]
    fn display_safe_strips_control_characters() {
        assert_eq!(display_safe("a\u{1b}[31mb\n"), "a?[31mb?");
        assert_eq!(display_safe(&"x".repeat(100)).len(), 64);
    }
}
