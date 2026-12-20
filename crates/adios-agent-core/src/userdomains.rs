//! `/etc/userdomains` and its relatives: which account has which domain, in
//! the files administrators and their scripts know from cPanel. They are
//! only for reading; nothing on this server works from them.

use crate::protocol::DomainKind;
use crate::state::{AccountRecord, AccountStatus};
use std::collections::BTreeMap;

/// The lists and their contents. Every domain is in `/etc/userdomains`,
/// each account's main one in `/etc/trueuserdomains` and
/// `/etc/domainusers`, and its reseller in `/etc/trueuserowners`.
pub fn render<'a>(
    records: impl IntoIterator<Item = &'a AccountRecord>,
) -> [(&'static str, String); 4] {
    let mut all = BTreeMap::new();
    let mut main = BTreeMap::new();
    let mut owners = BTreeMap::new();
    let mut accounts = BTreeMap::new();
    for rec in records {
        // Names with two underscores are the server's own records.
        if rec.status == AccountStatus::Terminated || rec.account.starts_with("__") {
            continue;
        }
        owners.insert(rec.account.clone(), rec.owner.clone());
        for d in rec.all_domains() {
            if d.kind == DomainKind::Main {
                main.insert(d.domain.clone(), rec.account.clone());
                accounts.insert(rec.account.clone(), d.domain.clone());
            }
            all.insert(d.domain, rec.account.clone());
        }
    }
    let lines = |m: &BTreeMap<String, String>| -> String {
        m.iter().map(|(k, v)| format!("{k}: {v}\n")).collect()
    };
    [
        ("/etc/userdomains", lines(&all) + "*: nobody\n"),
        ("/etc/trueuserdomains", lines(&main)),
        ("/etc/trueuserowners", lines(&owners)),
        ("/etc/domainusers", lines(&accounts)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(account: &str, owner: &str, status: &str) -> AccountRecord {
        serde_json::from_value(serde_json::json!({
            "account": account, "owner": owner, "uid": 40000, "project": 100000,
            "domain": format!("{account}.example.test"), "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": "8.4", "htaccess": null, "status": status, "generation": 1,
            "suspend_reason": "", "keep_dns": false,
            "extra_domains": [{"domain": format!("a-shop-{account}.example.test"), "kind": "addon", "docroot_rel": "shop"}],
        }))
        .unwrap()
    }

    #[test]
    fn lists_the_domains_of_accounts_that_exist() {
        let records = [
            record("bob", "seller", "suspended"),
            record("alice", "root", "active"),
            record("gone", "root", "terminated"),
            record("__host", "root", "active"),
        ];
        let [all, main, owners, accounts] = render(&records);
        assert_eq!(
            all,
            (
                "/etc/userdomains",
                "a-shop-alice.example.test: alice\na-shop-bob.example.test: bob\n\
                 alice.example.test: alice\nbob.example.test: bob\n*: nobody\n"
                    .to_string()
            )
        );
        assert_eq!(main.1, "alice.example.test: alice\nbob.example.test: bob\n");
        assert_eq!(owners.1, "alice: root\nbob: seller\n");
        assert_eq!(
            accounts.1,
            "alice: alice.example.test\nbob: bob.example.test\n"
        );
    }
}
