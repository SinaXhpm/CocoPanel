//! IP addresses of an account's own (cPanel's "dedicated IP").
//!
//! The administrator gives the server the addresses; the panel assigns one
//! to an account. The account's sites then answer there beside the shared
//! address, and no other account's do. Mail leaves from the IPv4 address
//! for the domains the panel names, which it does once the address has
//! reverse DNS and the domain's SPF record lists it.
//!
//! Behind NAT these are the addresses of the server's own interfaces, not
//! the public ones: nginx and Postfix know only those.

use crate::state::{AccountRecord, AccountStatus};
use crate::validate::normalize_domain;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct AccountAddresses {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<Ipv6Addr>,
    /// Domains whose outgoing mail leaves from `ipv4`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mail_domains: Vec<String>,
    /// The name Postfix greets other servers with there: the one the
    /// address's reverse DNS has. Unset means the server's own name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helo: Option<String>,
}

impl AccountAddresses {
    pub fn is_empty(&self) -> bool {
        self.ipv4.is_none() && self.ipv6.is_none()
    }

    /// The addresses as nginx writes them in a `listen` line.
    pub fn listen_hosts(&self, ipv6: bool) -> Vec<String> {
        self.ipv4
            .iter()
            .map(|ip| ip.to_string())
            .chain(
                self.ipv6
                    .iter()
                    .filter(|_| ipv6)
                    .map(|ip| format!("[{ip}]")),
            )
            .collect()
    }

    /// Checks a request and brings its names into their usual form.
    /// `owned` are the account's domains. Those that only redirect may be
    /// named too, but send nothing (see [`mail_sources`]).
    pub fn checked(&self, owned: &[String], ipv6: bool) -> Result<AccountAddresses> {
        if let Some(ip) = self.ipv4 {
            if ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
            {
                return Err(format!("{ip} cannot be an account's address").into());
            }
        }
        if let Some(ip) = self.ipv6 {
            if ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.to_ipv4_mapped().is_some()
                || (ip.segments()[0] & 0xffc0) == 0xfe80
            {
                return Err(format!("{ip} cannot be an account's address").into());
            }
            if !ipv6 {
                return Err("sites do not answer over IPv6 on this server".into());
            }
        }
        let mut mail_domains = Vec::with_capacity(self.mail_domains.len());
        for d in &self.mail_domains {
            let d = normalize_domain(d)?;
            if !owned.contains(&d) {
                return Err(format!("{d} does not belong to the account").into());
            }
            mail_domains.push(d);
        }
        mail_domains.sort();
        mail_domains.dedup();
        if self.ipv4.is_none() && !mail_domains.is_empty() {
            return Err("mail needs an IPv4 address of the account's own".into());
        }
        Ok(AccountAddresses {
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            mail_domains,
            helo: self.helo.as_deref().map(normalize_domain).transpose()?,
        })
    }
}

/// Refuses an address that another account has.
pub fn check_addresses_free<'a>(
    accounts: impl Iterator<Item = &'a AccountRecord>,
    account: &str,
    wanted: &AccountAddresses,
) -> Result<()> {
    for r in accounts {
        if r.account == account || r.status == AccountStatus::Terminated {
            continue;
        }
        if wanted.ipv4.is_some() && wanted.ipv4 == r.addresses.ipv4
            || wanted.ipv6.is_some() && wanted.ipv6 == r.addresses.ipv6
        {
            return Err("another account has this address".into());
        }
    }
    Ok(())
}

/// The table Postfix finds a sender's service in
/// (`sender_dependent_default_transport_maps`), beside the other maps.
pub const TRANSPORT_MAP: &str = "_all.transports";

/// What the names of our services in Postfix's `master.cf` start with.
/// Every other service there belongs to someone else.
const SERVICE_PREFIX: &str = "coco-out-";

/// An account whose mail leaves from an address of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailSource {
    pub account: String,
    pub ipv4: Ipv4Addr,
    pub helo: Option<String>,
    pub domains: Vec<String>,
}

impl MailSource {
    fn service(&self) -> String {
        format!("{SERVICE_PREFIX}{}", self.account)
    }

    /// Its line in `master.cf`: Postfix's own SMTP client, bound to the
    /// address. IPv4 only, or mail to servers with IPv6 would leave from
    /// the shared address.
    fn entry(&self, chroot: &str) -> String {
        let mut e = format!(
            "{} unix - - {chroot} - - smtp -o smtp_bind_address={} -o inet_protocols=ipv4",
            self.service(),
            self.ipv4
        );
        if let Some(name) = &self.helo {
            e.push_str(&format!(" -o smtp_helo_name={name}"));
        }
        e
    }
}

/// The mail sources of all accounts, in account name order. A domain the
/// account no longer has does not count.
pub fn mail_sources<'a>(accounts: impl Iterator<Item = &'a AccountRecord>) -> Vec<MailSource> {
    let mut out: Vec<MailSource> = accounts
        .filter(|r| r.status != AccountStatus::Terminated)
        .filter_map(|r| {
            let ipv4 = r.addresses.ipv4?;
            let owned = r.mail_domains();
            let domains: Vec<String> = r
                .addresses
                .mail_domains
                .iter()
                .filter(|d| owned.contains(d))
                .cloned()
                .collect();
            (!domains.is_empty()).then(|| MailSource {
                account: r.account.clone(),
                ipv4,
                helo: r.addresses.helo.clone(),
                domains,
            })
        })
        .collect();
    out.sort_by(|a, b| a.account.cmp(&b.account));
    out
}

/// The transport table. Its comments hold the services it needs, so the
/// file changes whenever they do and tells by itself whether Postfix has to
/// be looked at.
pub fn render_transport_map(sources: &[MailSource]) -> String {
    let mut out = String::from("# CocoPanel: managed by coco-agent\n");
    for s in sources {
        out.push_str(&format!("# {}\n", s.entry("-")));
        for d in &s.domains {
            out.push_str(&format!("@{d} {}:\n", s.service()));
        }
    }
    out
}

/// What `postconf` has to change in `master.cf`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MasterChanges {
    /// Arguments of `postconf -M`, before the table names a new service.
    pub set: Vec<String>,
    /// Arguments of `postconf -MX`, after the table has let go of them.
    pub remove: Vec<String>,
}

/// Compares the services in `master.cf`, as `postconf -M` prints them, with
/// those the accounts need.
pub fn master_changes(master: &str, sources: &[MailSource]) -> MasterChanges {
    let mut chroot = "-";
    let mut have: BTreeMap<&str, String> = BTreeMap::new();
    for line in master.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] != "unix" {
            continue;
        }
        if f[0] == "smtp" {
            // Distributions differ: ours runs as Postfix's own client does.
            chroot = f[4];
        } else if f[0].starts_with(SERVICE_PREFIX) {
            have.insert(f[0], f.join(" "));
        }
    }
    let mut out = MasterChanges::default();
    for s in sources {
        let (name, entry) = (s.service(), s.entry(chroot));
        if have.remove(name.as_str()).as_deref() != Some(entry.as_str()) {
            out.set.push(format!("{name}/unix={entry}"));
        }
    }
    out.remove = have.keys().map(|name| format!("{name}/unix")).collect();
    out
}

/// The value `sender_dependent_default_transport_maps` needs so that `table`
/// is searched, or `None` when it already is. What the administrator has
/// there stays, after ours.
pub fn transport_maps_with(current: &str, table: &str) -> Option<String> {
    let current = current.trim();
    let mut have = current.split([',', ' ', '\t']).filter(|t| !t.is_empty());
    if have.any(|t| t == table) {
        None
    } else if current.is_empty() {
        Some(table.to_string())
    } else {
        Some(format!("{table}, {current}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(account: &str, ip: &str, helo: Option<&str>, domains: &[&str]) -> MailSource {
        MailSource {
            account: account.into(),
            ipv4: ip.parse().unwrap(),
            helo: helo.map(str::to_string),
            domains: domains.iter().map(|d| d.to_string()).collect(),
        }
    }

    #[test]
    fn checks_addresses_and_mail_domains() {
        let owned = vec!["alice.example".to_string(), "shop.example".to_string()];
        let of = |v: serde_json::Value| {
            serde_json::from_value::<AccountAddresses>(v)
                .map_err(|e| e.to_string())
                .and_then(|a| a.checked(&owned, true).map_err(|e| e.to_string()))
        };
        let a = of(serde_json::json!({
            "Ipv4": "203.0.113.5", "Ipv6": "2001:DB8::5",
            "MailDomains": ["Shop.Example", "alice.example", "shop.example"],
            "Helo": "Mail.Alice.Example"
        }));
        let a = a.unwrap();
        assert_eq!(a.mail_domains, ["alice.example", "shop.example"]);
        assert_eq!(a.helo.as_deref(), Some("mail.alice.example"));
        assert_eq!(a.listen_hosts(true), ["203.0.113.5", "[2001:db8::5]"]);
        assert_eq!(a.listen_hosts(false), ["203.0.113.5"]);
        // Behind NAT the server's own address is private.
        assert!(of(serde_json::json!({"Ipv4": "10.0.0.5"})).is_ok());
        assert!(of(serde_json::json!({})).unwrap().is_empty());

        for bad in [
            serde_json::json!({"Ipv4": "127.0.0.1"}),
            serde_json::json!({"Ipv4": "0.0.0.0"}),
            serde_json::json!({"Ipv4": "169.254.1.1"}),
            serde_json::json!({"Ipv4": "224.0.0.1"}),
            serde_json::json!({"Ipv4": "203.0.113.5; include /etc/x"}),
            serde_json::json!({"Ipv4": "203.0.113.5:80"}),
            serde_json::json!({"Ipv6": "::1"}),
            serde_json::json!({"Ipv6": "fe80::1"}),
            serde_json::json!({"Ipv6": "::ffff:203.0.113.5"}),
            serde_json::json!({"Ipv6": "2001:db8::5", "MailDomains": ["alice.example"]}),
            serde_json::json!({"Ipv4": "203.0.113.5", "MailDomains": ["bob.example"]}),
            serde_json::json!({"Ipv4": "203.0.113.5", "Helo": "a b"}),
            serde_json::json!({"Ipv4": "203.0.113.5", "Helo": "mail.alice.example -o x=y"}),
            serde_json::json!({"Ipv4": "203.0.113.5", "Port": 80}),
        ] {
            assert!(of(bad.clone()).is_err(), "{bad}");
        }
        let six = AccountAddresses {
            ipv6: Some("2001:db8::5".parse().unwrap()),
            ..Default::default()
        };
        assert!(six.checked(&owned, false).is_err());
    }

    #[test]
    fn renders_the_transport_table() {
        let map = render_transport_map(&[
            source(
                "alice",
                "203.0.113.5",
                Some("mail.alice.example"),
                &["alice.example", "shop.example"],
            ),
            source("bob_1", "203.0.113.6", None, &["bob.example"]),
        ]);
        assert_eq!(
            map,
            "# CocoPanel: managed by coco-agent\n\
# coco-out-alice unix - - - - - smtp -o smtp_bind_address=203.0.113.5 -o inet_protocols=ipv4 -o smtp_helo_name=mail.alice.example\n\
@alice.example coco-out-alice:\n\
@shop.example coco-out-alice:\n\
# coco-out-bob_1 unix - - - - - smtp -o smtp_bind_address=203.0.113.6 -o inet_protocols=ipv4\n\
@bob.example coco-out-bob_1:\n"
        );
        assert_eq!(
            render_transport_map(&[]),
            "# CocoPanel: managed by coco-agent\n"
        );
    }

    #[test]
    fn changes_only_its_own_services() {
        // Debian's master.cf, as `postconf -M` prints it.
        let master = "\
smtp       inet  n       -       y       -       -       smtpd\n\
smtp       unix  -       -       y       -       -       smtp\n\
relay      unix  -       -       y       -       -       smtp -o syslog_name=${multi_instance_name?{$multi_instance_name}:{postfix}}/$service_name\n\
submission inet  n       -       y       -       -       smtpd -o syslog_name=postfix/submission\n\
coco-out-alice unix - - y - - smtp -o smtp_bind_address=203.0.113.5 -o inet_protocols=ipv4\n\
coco-out-gone unix - - y - - smtp -o smtp_bind_address=203.0.113.9 -o inet_protocols=ipv4\n";
        let alice = source("alice", "203.0.113.5", None, &["alice.example"]);
        let bob = source(
            "bob",
            "203.0.113.6",
            Some("mail.bob.example"),
            &["bob.example"],
        );
        let c = master_changes(master, &[alice.clone(), bob]);
        assert_eq!(
            c.set,
            ["coco-out-bob/unix=coco-out-bob unix - - y - - smtp -o smtp_bind_address=203.0.113.6 -o inet_protocols=ipv4 -o smtp_helo_name=mail.bob.example"]
        );
        assert_eq!(c.remove, ["coco-out-gone/unix"]);

        // A new address replaces the service; without accounts all go.
        let moved = source("alice", "203.0.113.7", None, &["alice.example"]);
        assert_eq!(master_changes(master, &[moved]).set.len(), 1);
        assert_eq!(
            master_changes(master, &[]).remove,
            ["coco-out-alice/unix", "coco-out-gone/unix"]
        );
        // Without a chroot, as on AlmaLinux.
        let el = "smtp unix - - n - - smtp\n";
        assert!(master_changes(el, &[alice]).set[0].contains(" unix - - n - - smtp "));
    }

    #[test]
    fn keeps_the_administrators_transport_maps() {
        let t = "hash:/etc/postfix/coco/_all.transports";
        assert_eq!(transport_maps_with("\n", t).as_deref(), Some(t));
        assert_eq!(transport_maps_with(&format!("{t}\n"), t), None);
        assert_eq!(
            transport_maps_with("hash:/etc/postfix/own", t).unwrap(),
            format!("{t}, hash:/etc/postfix/own")
        );
        assert_eq!(
            transport_maps_with(&format!("hash:/etc/postfix/own, {t}"), t),
            None
        );
    }
}
