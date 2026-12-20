//! What an account's owner can set for one of its sites (cPanel's Domains,
//! MultiPHP INI Editor, Indexes and Optimize Website): the `www` name, how
//! addresses without a file are answered, start pages, directory listings,
//! the largest upload, how long a script may run, browser caching and PHP's
//! own settings. Everything has a default that suits most sites, so a new
//! domain works without anything being set.

use crate::htaccess::plan_htaccess;
use crate::policy::PlanPolicy;
use crate::protocol::DomainKind;
use crate::state::{AccountRecord, DomainEntry};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Which of `example.com` and `www.example.com` visitors end up on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WwwMode {
    /// Both show the site.
    #[default]
    Both,
    /// `example.com` sends visitors to `www.example.com`.
    Www,
    /// `www.example.com` sends visitors to `example.com`.
    Bare,
}

/// How an address is answered that is no file of the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Rewrite {
    /// By `index.php`, when the site runs PHP and has one: what WordPress,
    /// Drupal, Joomla, Laravel and most other PHP applications expect.
    #[default]
    Auto,
    /// By `index.html`, for React, Vue, Angular and other single-page apps.
    SinglePage,
    /// With 404.
    Off,
}

pub const DEFAULT_MAX_UPLOAD_MIB: u32 = 64;
pub const DEFAULT_MAX_SECONDS: u32 = 60;
const DEFAULT_INDEX: [&str; 3] = ["index.php", "index.html", "index.htm"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default, rename_all = "PascalCase")]
pub struct SiteSettings {
    pub www: WwwMode,
    pub rewrite: Rewrite,
    /// Show the files of a folder that has no start page.
    pub directory_listing: bool,
    /// Start pages, in order.
    pub index_files: Vec<String>,
    /// The largest upload (and request) in MiB.
    #[serde(rename = "MaxUploadMiB")]
    pub max_upload_mib: u32,
    /// How long a request may take, in seconds.
    pub max_seconds: u32,
    /// How many days browsers may keep images, styles and scripts; 0 leaves
    /// it to them.
    pub cache_days: u32,
    /// Send text compressed.
    pub compress: bool,
    /// PHP settings by name; see [`PHP_SETTINGS`]. Those left out have their
    /// default.
    pub php: BTreeMap<String, String>,
}

impl Default for SiteSettings {
    fn default() -> Self {
        Self {
            www: WwwMode::Both,
            rewrite: Rewrite::Auto,
            directory_listing: false,
            index_files: DEFAULT_INDEX.iter().map(|s| s.to_string()).collect(),
            max_upload_mib: DEFAULT_MAX_UPLOAD_MIB,
            max_seconds: DEFAULT_MAX_SECONDS,
            cache_days: 0,
            compress: true,
            php: BTreeMap::new(),
        }
    }
}

/// The values a PHP setting may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhpKind {
    /// Whole MiB between two bounds, written `256M`.
    Mebibytes(u32, u32),
    Number(u32, u32),
    /// `on` or `off`.
    Switch,
    /// A name and the number PHP wants for it.
    Choice(&'static [(&'static str, &'static str)]),
    /// A time zone name such as `Europe/Berlin`.
    TimeZone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhpSetting {
    pub name: &'static str,
    pub kind: PhpKind,
    pub default: &'static str,
}

/// The PHP settings an owner may change per domain. Upload size and run time
/// are settings of the site itself, because the web servers have to agree
/// with PHP about them. The panel's list (`internal/panelapi/sitesettings.go`)
/// has the same names.
pub const PHP_SETTINGS: &[PhpSetting] = &[
    PhpSetting {
        name: "memory_limit",
        kind: PhpKind::Mebibytes(32, 8192),
        default: "128M",
    },
    PhpSetting {
        name: "max_input_vars",
        kind: PhpKind::Number(100, 100_000),
        default: "1000",
    },
    PhpSetting {
        name: "max_file_uploads",
        kind: PhpKind::Number(1, 1000),
        default: "20",
    },
    PhpSetting {
        name: "display_errors",
        kind: PhpKind::Switch,
        default: "off",
    },
    PhpSetting {
        name: "error_reporting",
        // standard is Debian's production value: everything but deprecations.
        kind: PhpKind::Choice(&[("standard", "22527"), ("all", "32767"), ("errors", "4437")]),
        default: "standard",
    },
    PhpSetting {
        name: "date.timezone",
        kind: PhpKind::TimeZone,
        default: "UTC",
    },
    PhpSetting {
        name: "session.gc_maxlifetime",
        kind: PhpKind::Number(300, 2_592_000),
        default: "1440",
    },
    PhpSetting {
        name: "allow_url_fopen",
        kind: PhpKind::Switch,
        default: "on",
    },
    PhpSetting {
        name: "short_open_tag",
        kind: PhpKind::Switch,
        default: "off",
    },
];

impl PhpSetting {
    pub fn find(name: &str) -> Option<&'static PhpSetting> {
        PHP_SETTINGS.iter().find(|s| s.name == name)
    }

    /// The value as `php.ini` wants it, or why it cannot be used.
    fn render(&self, value: &str) -> Result<String> {
        let bad = |what: String| format!("{} must be {what}", self.name);
        match self.kind {
            PhpKind::Mebibytes(min, max) => {
                let n: Option<u32> = value.strip_suffix('M').and_then(|n| n.parse().ok());
                match n {
                    Some(n) if (min..=max).contains(&n) => Ok(format!("{n}M")),
                    _ => Err(bad(format!("between {min}M and {max}M")).into()),
                }
            }
            PhpKind::Number(min, max) => match value.parse::<u32>() {
                Ok(n) if (min..=max).contains(&n) => Ok(n.to_string()),
                _ => Err(bad(format!("between {min} and {max}")).into()),
            },
            PhpKind::Switch => match value {
                "on" => Ok("1".into()),
                "off" => Ok("0".into()),
                _ => Err(bad("on or off".into()).into()),
            },
            PhpKind::Choice(names) => names
                .iter()
                .find(|(n, _)| *n == value)
                .map(|(_, v)| v.to_string())
                .ok_or_else(|| {
                    let all: Vec<&str> = names.iter().map(|(n, _)| *n).collect();
                    bad(format!("one of {}", all.join(", "))).into()
                }),
            PhpKind::TimeZone => {
                let ok = (1..=64).contains(&value.len())
                    && value.as_bytes()[0].is_ascii_alphabetic()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_+-/".contains(&b));
                if ok {
                    Ok(value.to_string())
                } else {
                    Err(bad("a time zone such as Europe/Berlin".into()).into())
                }
            }
        }
    }
}

fn valid_index(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

impl SiteSettings {
    pub fn validate(&self, plan: &PlanPolicy) -> Result<()> {
        if self.index_files.is_empty() || self.index_files.len() > 10 {
            return Err("name 1 to 10 start pages".into());
        }
        for (i, f) in self.index_files.iter().enumerate() {
            if !valid_index(f) {
                return Err(format!("{f:?} is not a start page such as index.php").into());
            }
            if self.index_files[..i].contains(f) {
                return Err(format!("{f} is named twice").into());
            }
        }
        if !(1..=2048).contains(&self.max_upload_mib) {
            return Err("the largest upload must be between 1 and 2048 MiB".into());
        }
        if !(10..=3600).contains(&self.max_seconds) {
            return Err("a request may take between 10 and 3600 seconds".into());
        }
        if self.cache_days > 365 {
            return Err("browsers may keep files for at most 365 days".into());
        }
        for (name, value) in &self.php {
            let setting =
                PhpSetting::find(name).ok_or_else(|| format!("unknown PHP setting {name:?}"))?;
            setting.render(value)?;
            if name == "memory_limit" {
                let n: u32 = value.trim_end_matches('M').parse().unwrap_or(u32::MAX);
                if n > plan.memory_max_mib {
                    return Err(format!(
                        "memory_limit can be at most {}M, the memory of your plan",
                        plan.memory_max_mib
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    /// The settings of a domain. Until the owner sets something, they are
    /// the defaults and what an imported `.htaccess` said.
    pub fn of(rec: &AccountRecord, dom: &DomainEntry) -> SiteSettings {
        if let Some(s) = rec.site_settings.get(&dom.domain) {
            return s.clone();
        }
        let mut s = SiteSettings::default();
        // It was checked when it was imported; its WordPress rules are what
        // `Rewrite::Auto` does.
        if let Ok(ht) = plan_htaccess(dom.htaccess.as_deref().unwrap_or("").as_bytes()) {
            let pages = ht
                .server
                .lines()
                .find_map(|l| l.strip_prefix("index ")?.strip_suffix(';'));
            if let Some(pages) = pages {
                s.index_files = Vec::new();
                for p in pages.split_whitespace() {
                    if valid_index(p) && !s.index_files.iter().any(|f| f == p) {
                        s.index_files.push(p.to_string());
                    }
                }
                s.index_files.truncate(10);
            }
        }
        s
    }

    /// `client_max_body_size`: the upload plus the form around it.
    pub fn body_limit_mib(&self) -> u32 {
        self.max_upload_mib + 2
    }
}

/// A change to a domain. What is left out stays as it is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, default, rename_all = "PascalCase")]
pub struct SiteChanges {
    /// The folder the site is served from, in the home.
    pub docroot_rel: Option<String>,
    /// A PHP version of the server, or `none`.
    pub php_version: Option<String>,
    pub force_https: Option<bool>,
    /// Redirect domains only.
    pub redirect_target: Option<String>,
    pub redirect_status: Option<u16>,
    pub www: Option<WwwMode>,
    pub rewrite: Option<Rewrite>,
    pub directory_listing: Option<bool>,
    pub index_files: Option<Vec<String>>,
    #[serde(rename = "MaxUploadMiB")]
    pub max_upload_mib: Option<u32>,
    pub max_seconds: Option<u32>,
    pub cache_days: Option<u32>,
    pub compress: Option<bool>,
    /// PHP settings to change; `null` returns one to its default.
    pub php: BTreeMap<String, Option<String>>,
}

impl SiteChanges {
    pub fn apply(&self, s: &mut SiteSettings) {
        fn set<T: Clone>(to: &mut T, from: &Option<T>) {
            if let Some(v) = from {
                *to = v.clone();
            }
        }
        set(&mut s.www, &self.www);
        set(&mut s.rewrite, &self.rewrite);
        set(&mut s.directory_listing, &self.directory_listing);
        set(&mut s.index_files, &self.index_files);
        set(&mut s.max_upload_mib, &self.max_upload_mib);
        set(&mut s.max_seconds, &self.max_seconds);
        set(&mut s.cache_days, &self.cache_days);
        set(&mut s.compress, &self.compress);
        for (name, value) in &self.php {
            match value {
                Some(v) => {
                    s.php.insert(name.clone(), v.clone());
                }
                None => {
                    s.php.remove(name);
                }
            }
        }
    }

    /// Settings that mean nothing for a domain that only redirects.
    pub fn touches_site(&self) -> bool {
        self.docroot_rel.is_some()
            || self.php_version.is_some()
            || self.rewrite.is_some()
            || self.directory_listing.is_some()
            || self.index_files.is_some()
            || self.max_upload_mib.is_some()
            || self.max_seconds.is_some()
            || self.cache_days.is_some()
            || self.compress.is_some()
            || !self.php.is_empty()
    }
}

/// The `www` name of a domain. Subdomains have none, and a `www` domain the
/// account added itself keeps its own settings.
pub fn www_name(rec: &AccountRecord, dom: &DomainEntry) -> Option<String> {
    if dom.kind == DomainKind::Subdomain || dom.domain.starts_with("www.") {
        return None;
    }
    let www = format!("www.{}", dom.domain);
    if www.len() > 253 || rec.all_domains().iter().any(|d| d.domain == www) {
        return None;
    }
    Some(www)
}

/// The names a domain's site answers, and one that only sends visitors to
/// the other (`from`, `to`).
pub fn site_names(
    rec: &AccountRecord,
    dom: &DomainEntry,
) -> (Vec<String>, Option<(String, String)>) {
    let bare = dom.domain.clone();
    let Some(www) = www_name(rec, dom) else {
        return (vec![bare], None);
    };
    match SiteSettings::of(rec, dom).www {
        WwwMode::Both => (vec![bare, www], None),
        WwwMode::Www => (vec![www.clone()], Some((bare, www))),
        WwwMode::Bare => (vec![bare.clone()], Some((www, bare))),
    }
}

/// nginx's `fastcgi_param PHP_VALUE` for one site. PHP-FPM keeps what one
/// request sets for the worker's later requests, also those of the
/// account's other sites on the same PHP version. So every site states
/// every setting that any of them changes, its own value or the default.
pub fn php_value(rec: &AccountRecord, dom: &DomainEntry) -> Result<String> {
    let own = SiteSettings::of(rec, dom);
    let mut changed: BTreeSet<String> = BTreeSet::new();
    for other in rec.all_domains() {
        if other.php_version == dom.php_version {
            if let Some(s) = rec.site_settings.get(&other.domain) {
                changed.extend(s.php.keys().cloned());
            }
        }
    }
    let mut lines = vec![
        format!("upload_max_filesize={}M", own.max_upload_mib),
        format!("post_max_size={}M", own.max_upload_mib + 1),
        format!("max_execution_time={}", own.max_seconds),
        format!("max_input_time={}", own.max_seconds),
    ];
    for name in changed {
        let Some(setting) = PhpSetting::find(&name) else {
            continue; // of a newer release
        };
        let value = own.php.get(&name).map_or(setting.default, String::as_str);
        lines.push(format!("{name}={}", setting.render(value)?));
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;
    use crate::policy::AgentPolicy;

    fn plan() -> PlanPolicy {
        AgentPolicy::from_json_bytes(&sample_policy_json())
            .unwrap()
            .plans["starter"]
            .clone()
    }

    fn record() -> AccountRecord {
        serde_json::from_value(serde_json::json!({
            "account": "alice", "owner": "seller", "uid": 40000, "project": 100000,
            "domain": "alice.example", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": "8.4", "htaccess": null,
            "extra_domains": [
                {"domain": "shop.example", "kind": "addon", "docroot_rel": "shop", "php_version": "8.4", "htaccess": null},
                {"domain": "blog.alice.example", "kind": "subdomain", "docroot_rel": "blog", "php_version": "8.3", "htaccess": null},
                {"domain": "old.example", "kind": "redirect", "docroot_rel": "public_html", "php_version": null, "htaccess": null, "redirect_target": "https://alice.example/"}
            ],
            "status": "active", "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap()
    }

    #[test]
    fn old_records_have_the_defaults() {
        let rec = record();
        assert!(rec.site_settings.is_empty());
        let s = SiteSettings::of(&rec, &rec.all_domains()[0]);
        assert_eq!((s.max_upload_mib, s.max_seconds), (64, 60));
        assert_eq!(s.index_files[0], "index.php");
        assert!(s.validate(&plan()).is_ok());
        // Only what differs has to be written down.
        let some: SiteSettings = serde_json::from_str(r#"{"MaxUploadMiB":512}"#).unwrap();
        assert_eq!(some.max_upload_mib, 512);
        assert!(some.compress);
        assert!(serde_json::from_str::<SiteSettings>(r#"{"Shell":"x"}"#).is_err());
    }

    #[test]
    fn an_imported_htaccess_gives_the_first_settings() {
        let mut rec = record();
        rec.htaccess =
            Some("Options -Indexes\nDirectoryIndex home.html index.php home.html\n".into());
        let main = rec.all_domains().remove(0);
        let mut s = SiteSettings::of(&rec, &main);
        assert_eq!(s.index_files, ["home.html", "index.php"]);
        assert!(s.validate(&plan()).is_ok());
        // Changing something else keeps the start page.
        SiteChanges {
            max_seconds: Some(120),
            ..Default::default()
        }
        .apply(&mut s);
        rec.site_settings.insert(main.domain.clone(), s);
        assert_eq!(
            SiteSettings::of(&rec, &main).index_files,
            ["home.html", "index.php"]
        );
    }

    #[test]
    fn refuses_values_php_or_nginx_would_choke_on() {
        let p = plan(); // 512 MiB of memory
        let with = |name: &str, value: &str| {
            let mut s = SiteSettings::default();
            s.php.insert(name.into(), value.into());
            s.validate(&p)
        };
        for (n, v) in [
            ("memory_limit", "512M"),
            ("display_errors", "on"),
            ("error_reporting", "all"),
            ("date.timezone", "America/Argentina/Buenos_Aires"),
            ("max_input_vars", "5000"),
        ] {
            assert!(with(n, v).is_ok(), "{n}={v}");
        }
        for (n, v) in [
            ("memory_limit", "513M"),
            ("memory_limit", "-1"),
            ("memory_limit", "1G"),
            ("memory_limit", "64M\nauto_prepend_file=/x"),
            ("display_errors", "1"),
            ("error_reporting", "32767"),
            ("date.timezone", "../../etc/passwd"),
            ("date.timezone", "UTC\";evil"),
            ("max_input_vars", "0"),
            ("auto_prepend_file", "/home/alice/x.php"),
            ("disable_functions", ""),
        ] {
            assert!(with(n, v).is_err(), "{n}={v}");
        }
        let mut s = SiteSettings {
            index_files: vec!["index.php; evil".into()],
            ..Default::default()
        };
        assert!(s.validate(&p).is_err());
        s.index_files = vec!["home.html".into(), "home.html".into()];
        assert!(s.validate(&p).is_err());
        for (upload, seconds, days) in [
            (0, 60, 0),
            (4096, 60, 0),
            (64, 5, 0),
            (64, 99999, 0),
            (64, 60, 9999),
        ] {
            let s = SiteSettings {
                max_upload_mib: upload,
                max_seconds: seconds,
                cache_days: days,
                ..Default::default()
            };
            assert!(s.validate(&p).is_err());
        }
    }

    /// Through the planner, with the JSON the panel sends
    /// (internal/panelapi/settings.go, ftp.go).
    #[test]
    fn plans_site_and_ftp_changes() {
        use crate::protocol::AgentRequest;
        use crate::state::{plan_mutation, StoreSnapshot};
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        fn run(
            policy: &AgentPolicy,
            store: &mut StoreSnapshot,
            json: &str,
        ) -> Result<crate::state::PlannedMutation> {
            let planned = plan_mutation(
                policy,
                store,
                &AgentRequest::parse(json.as_bytes()).unwrap(),
            )?;
            let rec = planned.next_record.clone();
            for d in rec.all_domains() {
                store.domains.insert(d.domain, rec.account.clone());
            }
            store.accounts.insert(rec.account.clone(), rec);
            Ok(planned)
        }
        // Without a PHP version named, the newest one; a domain follows its
        // account; "none" is none.
        let p = run(&policy, &mut store, r#"{"Action":"create-account","Account":"alice","Owner":"seller","UID":40000,"Project":100000,"Domain":"alice.example","Plan":"starter","Generation":1}"#).unwrap();
        assert_eq!(p.next_record.php_version.as_deref(), Some("8.4"));
        let p = run(&policy, &mut store, r#"{"Action":"add-domain","Account":"alice","Owner":"seller","Domain":"shop.example","Kind":"addon","DocrootRel":"shop","Generation":2}"#).unwrap();
        assert_eq!(
            p.next_record.extra_domains[0].php_version.as_deref(),
            Some("8.4")
        );
        let p = run(&policy, &mut store, r#"{"Action":"add-domain","Account":"alice","Owner":"seller","Domain":"old.example","Kind":"redirect","RedirectTarget":"https://alice.example/","Generation":3}"#).unwrap();
        assert!(p.next_record.extra_domains[1].php_version.is_none());
        run(&policy, &mut store, r#"{"Action":"create-account","Account":"bob","Owner":"seller","UID":40001,"Project":100001,"Domain":"bob.example","Plan":"starter","PhpVersion":"none","Generation":1}"#).unwrap();
        assert!(store.accounts["bob"].php_version.is_none());

        let site = |gen: i64, domain: &str, changes: &str| {
            format!(
                r#"{{"Action":"configure-site","Account":"alice","Owner":"seller","Domain":"{domain}","Changes":{changes},"Generation":{gen}}}"#
            )
        };
        let p = run(&policy, &mut store, &site(4, "shop.example", r#"{"MaxUploadMiB":256,"DocrootRel":"shop/public","ForceHttps":true,"Php":{"memory_limit":"256M"}}"#)).unwrap();
        let d = &p.next_record.extra_domains[0];
        assert_eq!(
            (d.docroot_rel.as_str(), d.force_https),
            ("shop/public", true)
        );
        let cfg = p.configs.as_ref().unwrap();
        assert!(cfg
            .account_nginx_conf
            .contains("client_max_body_size 258m;"));
        assert!(cfg.customer_vhost.contains("client_max_body_size 258m;"));
        assert!(cfg
            .files_socket_unit
            .contains("/run/adios-files/alice.sock"));
        // The same request again changes nothing; back to the defaults,
        // nothing is kept.
        assert!(plan_mutation(
            &policy,
            &{
                let mut s = StoreSnapshot::default();
                s.accounts = store.accounts.clone();
                s.last_ops.insert(
                    "alice".into(),
                    crate::state::RecordedOp {
                        generation: 4,
                        op: "configure-site".into(),
                        fingerprint: p.fingerprint.clone(),
                        completed: true,
                    },
                );
                s
            },
            &AgentRequest::parse(site(4, "shop.example", r#"{"MaxUploadMiB":256,"DocrootRel":"shop/public","ForceHttps":true,"Php":{"memory_limit":"256M"}}"#).as_bytes()).unwrap()
        )
        .unwrap()
        .is_idempotent_noop);
        let p = run(
            &policy,
            &mut store,
            &site(
                5,
                "shop.example",
                r#"{"MaxUploadMiB":64,"Php":{"memory_limit":null}}"#,
            ),
        )
        .unwrap();
        assert!(p.next_record.site_settings.is_empty());
        assert_eq!(p.next_record.extra_domains[0].docroot_rel, "shop/public");

        for (domain, changes) in [
            ("bob.example", r#"{"MaxUploadMiB":1}"#),
            ("old.example", r#"{"MaxUploadMiB":1}"#),
            (
                "alice.example",
                r#"{"RedirectTarget":"https://x.example/"}"#,
            ),
            ("alice.example", r#"{"DocrootRel":"mail/alice.example"}"#),
            ("alice.example", r#"{"DocrootRel":"a/.git"}"#),
            ("alice.example", r#"{"PhpVersion":"7.4"}"#),
            ("alice.example", r#"{"Php":{"memory_limit":"9999M"}}"#),
        ] {
            assert!(
                run(&policy, &mut store, &site(6, domain, changes)).is_err(),
                "{domain} {changes}"
            );
        }
        let p = run(
            &policy,
            &mut store,
            &site(
                6,
                "old.example",
                r#"{"RedirectTarget":"https://shop.example/","RedirectStatus":302}"#,
            ),
        )
        .unwrap();
        assert!(p
            .configs
            .unwrap()
            .customer_vhost
            .contains("return 302 https://shop.example/;"));

        let ftp = |account: &str, gen: i64, change: &str| {
            format!(
                r#"{{"Action":"manage-ftp","Account":"{account}","Owner":"seller","Change":{change},"Generation":{gen}}}"#
            )
        };
        let hash = format!("$6$saltsalt${}", "a".repeat(40));
        let add = format!(
            r#"{{"Username":"deploy@alice.example","PasswordHash":"{hash}","RelHome":"public_html"}}"#
        );
        let p = run(&policy, &mut store, &ftp("alice", 7, &add)).unwrap();
        assert_eq!(p.next_record.ftp_logins, ["deploy@alice.example"]);
        assert!(!p.fingerprint.contains("$6$"), "a hash in the journal");
        run(
            &policy,
            &mut store,
            &ftp(
                "alice",
                8,
                r#"{"Username":"deploy@alice.example","QuotaMiB":100}"#,
            ),
        )
        .unwrap();
        for (account, change) in [
            ("bob", add.clone()), // not bob's domain, and taken
            ("alice", r#"{"Username":"new@alice.example"}"#.to_string()),
            (
                "alice",
                r#"{"Username":"gone@alice.example","Delete":true}"#.to_string(),
            ),
            ("alice", add.replace("deploy@alice.example", "bob")),
        ] {
            assert!(
                run(&policy, &mut store, &ftp(account, 9, &change)).is_err(),
                "{account} {change}"
            );
        }
        // The whole-list action cannot take another account's name either.
        let all = format!(
            r#"{{"Action":"configure-ftp","Account":"bob","Owner":"seller","Accounts":[{{"Username":"deploy@alice.example","PasswordHash":"{hash}"}}],"Generation":2}}"#
        );
        assert!(run(&policy, &mut store, &all).is_err());
        let p = run(
            &policy,
            &mut store,
            &ftp(
                "alice",
                9,
                r#"{"Username":"deploy@alice.example","Delete":true}"#,
            ),
        )
        .unwrap();
        assert!(p.next_record.ftp_logins.is_empty());
        for (json, op) in [
            (
                r#"{"Action":"open-files","Account":"alice","Owner":"seller","Generation":9}"#,
                "open-files",
            ),
            (
                r#"{"Action":"account-details","Account":"alice","Owner":"seller","Generation":9}"#,
                "account-details",
            ),
        ] {
            let req = AgentRequest::parse(json.as_bytes()).unwrap();
            assert_eq!((req.op_name(), req.account()), (op, "alice"));
            assert!(plan_mutation(&policy, &store, &req).is_err());
        }
    }

    #[test]
    fn changes_touch_only_what_they_name() {
        let mut s = SiteSettings::default();
        s.php.insert("memory_limit".into(), "256M".into());
        s.php.insert("display_errors".into(), "on".into());
        let c: SiteChanges = serde_json::from_str(
            r#"{"Www":"bare","MaxSeconds":300,"Php":{"display_errors":null,"max_input_vars":"5000"}}"#,
        )
        .unwrap();
        assert!(c.touches_site());
        c.apply(&mut s);
        assert_eq!((s.www, s.max_seconds), (WwwMode::Bare, 300));
        assert_eq!(s.max_upload_mib, 64);
        assert_eq!(
            s.php.keys().collect::<Vec<_>>(),
            ["max_input_vars", "memory_limit"]
        );
        let only_www: SiteChanges = serde_json::from_str(r#"{"Www":"www"}"#).unwrap();
        assert!(!only_www.touches_site());
        assert!(serde_json::from_str::<SiteChanges>(r#"{"Htaccess":"x"}"#).is_err());
    }

    #[test]
    fn www_names_follow_the_domain() {
        let mut rec = record();
        let all = rec.all_domains();
        let names = |rec: &AccountRecord, i: usize| site_names(rec, &all[i]);
        assert_eq!(
            names(&rec, 0),
            (
                vec!["alice.example".into(), "www.alice.example".into()],
                None
            )
        );
        assert_eq!(names(&rec, 2).0, ["blog.alice.example"]);
        assert_eq!(names(&rec, 3).0.len(), 2);
        rec.site_settings.insert(
            "alice.example".into(),
            SiteSettings {
                www: WwwMode::Www,
                ..Default::default()
            },
        );
        assert_eq!(
            names(&rec, 0),
            (
                vec!["www.alice.example".into()],
                Some(("alice.example".into(), "www.alice.example".into()))
            )
        );
        // A www domain of its own is served by itself.
        rec.extra_domains.push(DomainEntry {
            domain: "www.alice.example".into(),
            kind: DomainKind::Subdomain,
            docroot_rel: "www".into(),
            php_version: None,
            htaccess: None,
            force_https: false,
            has_tls: false,
            redirect_target: None,
            redirect_status: 301,
        });
        assert_eq!(names(&rec, 0), (vec!["alice.example".into()], None));
    }

    #[test]
    fn sites_of_one_pool_do_not_inherit_each_others_php() {
        let mut rec = record();
        let all = rec.all_domains();
        let mut s = SiteSettings {
            max_upload_mib: 256,
            max_seconds: 300,
            ..Default::default()
        };
        s.php.insert("memory_limit".into(), "256M".into());
        s.php.insert("display_errors".into(), "on".into());
        rec.site_settings.insert("shop.example".into(), s);
        assert_eq!(
            php_value(&rec, &all[1]).unwrap(),
            "upload_max_filesize=256M\npost_max_size=257M\nmax_execution_time=300\nmax_input_time=300\ndisplay_errors=1\nmemory_limit=256M"
        );
        // The main site says its own values for both, or the worker would
        // keep the shop's.
        assert_eq!(
            php_value(&rec, &all[0]).unwrap(),
            "upload_max_filesize=64M\npost_max_size=65M\nmax_execution_time=60\nmax_input_time=60\ndisplay_errors=0\nmemory_limit=128M"
        );
        // Another PHP version has workers of its own.
        assert!(!php_value(&rec, &all[2]).unwrap().contains("memory_limit"));
    }
}
