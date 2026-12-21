//! Everything an account's owner can see and set, in one answer: domains
//! with their settings, databases, cron jobs, FTP logins, and what the plan
//! allows. No password, hash or key is in it.

use crate::ftp::FtpAccountSpec;
use crate::policy::AgentPolicy;
use crate::sitesettings::{www_name, PhpKind, SiteSettings, PHP_SETTINGS};
use crate::state::AccountRecord;
use serde_json::{json, Value};

pub fn account_details(policy: &AgentPolicy, rec: &AccountRecord, ftp: &[FtpAccountSpec]) -> Value {
    let domains: Vec<Value> = rec
        .all_domains()
        .iter()
        .map(|d| {
            json!({
                "domain": d.domain,
                "kind": d.kind,
                "www": www_name(rec, d),
                "docroot": d.docroot_rel,
                "php_version": d.php_version,
                "has_tls": d.has_tls,
                "force_https": d.force_https,
                "redirect_target": d.redirect_target,
                "redirect_status": d.redirect_status,
                "settings": SiteSettings::of(rec, d),
                "protection": rec.web_settings.get(&d.domain),
                "dns_here": rec.dns_zones.contains(&d.domain),
                "dnssec": rec.dnssec_zones.contains(&d.domain),
                "mail_here": !rec.remote_mail_domains.contains(&d.domain),
            })
        })
        .collect();
    let php_settings: Vec<Value> = PHP_SETTINGS
        .iter()
        .map(|s| {
            let mut v = json!({ "name": s.name, "default": s.default });
            match s.kind {
                PhpKind::Mebibytes(min, max) => {
                    v["type"] = json!("mebibytes");
                    v["min"] = json!(min);
                    v["max"] = json!(max);
                }
                PhpKind::Number(min, max) => {
                    v["type"] = json!("number");
                    v["min"] = json!(min);
                    v["max"] = json!(max);
                }
                PhpKind::Switch => v["type"] = json!("switch"),
                PhpKind::Choice(names) => {
                    v["type"] = json!("choice");
                    v["choices"] = json!(names.iter().map(|(n, _)| *n).collect::<Vec<_>>());
                }
                PhpKind::TimeZone => v["type"] = json!("time-zone"),
            }
            v
        })
        .collect();
    json!({
        "account": rec.account,
        "home": format!("{}/{}", policy.home_base, rec.account),
        "status": rec.status,
        "plan": rec.plan,
        "limits": policy.plans.get(&rec.plan),
        // What this server has at all.
        "services": {
            "databases": policy.manage_databases,
            "ftp": policy.manage_ftp,
            "mail": policy.manage_mail,
            "dns": policy.manage_dns,
            "containers": policy.manage_containers,
        },
        "php_versions": policy.php_versions,
        "php_settings": php_settings,
        "shell": rec.shell,
        "ssh_keys_only": rec.ssh_keys_only,
        "domains": domains,
        "databases": rec.databases,
        "db_read_only": rec.db_read_only,
        "cron": rec.cron_jobs,
        "ftp": ftp.iter().map(|f| json!({
            "login": f.username, "folder": f.rel_home, "quota_mib": f.quota_mib,
            // The account's own login, with the account's password.
            "own": f.username == rec.account,
        })).collect::<Vec<_>>(),
        "mailboxes": rec.mailbox_addresses,
        "apps": rec.apps.iter().map(|a| &a.name).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;

    #[test]
    fn shows_settings_and_limits_but_no_secrets() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let rec: AccountRecord = serde_json::from_value(json!({
            "account": "alice", "owner": "seller", "uid": 40000, "project": 100000,
            "domain": "alice.example", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": "8.4", "htaccess": null,
            "databases": [{"engine": "mariadb", "db_name": "alice_wp", "db_user": "alice_wp", "host": "localhost"}],
            "cron_jobs": [{"Name": "wp", "Schedule": "*/5 * * * *", "Command": "/usr/bin/php8.4", "Args": ["wp-cron.php"]}],
            "dns_zones": ["alice.example"],
            "site_settings": {"alice.example": {"MaxUploadMiB": 512, "Php": {"memory_limit": "256M"}}},
            "status": "active", "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap();
        let ftp = [FtpAccountSpec {
            username: "deploy@alice.example".into(),
            password_hash: "$6$salt$SECRETHASH".into(),
            rel_home: "public_html".into(),
            quota_mib: 0,
        }];
        let v = account_details(&policy, &rec, &ftp);
        let d = &v["domains"][0];
        assert_eq!(d["settings"]["MaxUploadMiB"], 512);
        assert_eq!(d["settings"]["MaxSeconds"], 60);
        assert_eq!(d["settings"]["Php"]["memory_limit"], "256M");
        assert_eq!(d["www"], "www.alice.example");
        assert_eq!(
            (&d["dns_here"], &d["dnssec"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(v["home"], "/home/alice");
        assert_eq!(v["services"]["databases"], policy.manage_databases);
        assert_eq!(v["limits"]["MaxFtpAccounts"], 10);
        assert_eq!(v["ftp"][0]["login"], "deploy@alice.example");
        assert_eq!(v["cron"][0]["Schedule"], "*/5 * * * *");
        assert!(v["php_settings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "error_reporting" && s["choices"][0] == "standard"));
        assert!(!v.to_string().contains("SECRETHASH"));
    }
}
