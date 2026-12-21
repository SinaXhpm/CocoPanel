//! Account backups: the account description (`account.json`) the agent
//! writes for `coco-backup pack`, and validation of backup names.
//!
//! The JSON matches `internal/acctbackup.Bundle` in the Go code. Everything
//! here is pure; the agent reads the files and runs the jobs.

use crate::apps::{AppKind, AppSpec};
use crate::containers::{AppLimits, VolumeSpec};
use crate::db::DbEngine;
use crate::policy::ShellMode;
use crate::protocol::DomainKind;
use crate::state::AccountRecord;
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Formats the agent can write. Restores read any format coco-backup knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackupFormat {
    Coco,
    Cpanel,
    Directadmin,
}

impl BackupFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            BackupFormat::Coco => "coco",
            BackupFormat::Cpanel => "cpanel",
            BackupFormat::Directadmin => "directadmin",
        }
    }

    /// The file name each panel's restore tool expects.
    pub fn file_name(self, account: &str, owner: &str) -> String {
        match self {
            BackupFormat::Coco => format!("{account}-backup.tar.zst"),
            BackupFormat::Cpanel => format!("cpmove-{account}.tar.gz"),
            BackupFormat::Directadmin => format!("user.{owner}.{account}.tar.gz"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestoreMode {
    /// Read the backup and report what it holds. Changes nothing.
    Inspect,
    /// Put files, mail and databases back into the account.
    Unpack,
}

/// A backup is `<backup_dir>/<account>/<id>/`; the id is a UTC timestamp
/// such as `20261214-100000`, or a name the admin chose for an upload.
pub fn validate_backup_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && id.as_bytes()[0].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err("invalid backup ID".into())
    }
}

/// File endings the backup tool reads.
pub const ARCHIVE_SUFFIXES: [&str; 6] = [".tar.zst", ".tar.gz", ".tgz", ".tar.bz2", ".tar", ".zst"];

/// Returns the archive ending of `name`, if it has a known one.
pub fn archive_suffix(name: &str) -> Option<&'static str> {
    ARCHIVE_SUFFIXES.iter().copied().find(|s| name.ends_with(s))
}

/// Checks a file name in the incoming folder: one plain name, no folders.
pub fn validate_incoming_name(name: &str) -> Result<()> {
    let ok = (1..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !name.contains("..")
        && archive_suffix(name).is_some();
    if ok {
        Ok(())
    } else {
        Err("invalid incoming backup file name".into())
    }
}

/// Backup ID for a backup started at `unix_secs`.
pub fn backup_id_at(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to a calendar date (Howard Hinnant's algorithm).
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Files the agent read for one account, handed to `render_bundle`.
#[derive(Debug, Default)]
pub struct BackupInputs {
    /// The account's crypt(3) hash from /etc/shadow.
    pub account_hash: Option<String>,
    /// Dovecot passwd-file content (all accounts; filtered by UID).
    pub dovecot_passwd: String,
    /// Postfix `<account>.valias` content.
    pub valias: String,
    /// Pure-FTPd passwd content (all accounts; filtered by UID).
    pub ftp_passwd: String,
    /// (domain, BIND zone text)
    pub zones: Vec<(String, String)>,
    /// (domain, fullchain PEM, key PEM)
    pub tls: Vec<(String, String, String)>,
    /// (user, host) -> password hash, read from the database server.
    pub db_hashes: BTreeMap<(String, String), String>,
    /// Database names with a dump in the staging directory.
    pub dumped: Vec<String>,
    /// (domain, folder) -> its password file, as names and hashes.
    pub dir_passwords: BTreeMap<(String, String), BTreeMap<String, String>>,
    /// What only the panel knows: `coco-panel account-settings`.
    pub panel: Value,
}

fn kind_name(k: DomainKind) -> &'static str {
    match k {
        DomainKind::Main => "main",
        DomainKind::Addon => "addon",
        DomainKind::Subdomain => "subdomain",
        DomainKind::Alias => "alias",
        DomainKind::Redirect => "redirect",
    }
}

fn shell_name(s: ShellMode) -> &'static str {
    match s {
        ShellMode::None => "none",
        ShellMode::Sftp => "sftp",
        ShellMode::Jailed => "jailed",
    }
}

/// Converts the agent's cron jobs to crontab lines. Jobs whose schedule is a
/// systemd calendar expression have no crontab form and are reported.
fn cron_lines(rec: &AccountRecord, warnings: &mut Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for job in &rec.cron_jobs {
        let fields: Vec<&str> = job.schedule.split_whitespace().collect();
        let sched = match (fields.len(), job.schedule.as_str()) {
            (5, _) => job.schedule.clone(),
            (1, "hourly" | "daily" | "weekly" | "monthly" | "yearly" | "reboot") => {
                format!("@{}", job.schedule)
            }
            _ => {
                warnings.push(format!(
                    "cron job {} uses a systemd schedule; other panels need it re-created",
                    job.name
                ));
                continue;
            }
        };
        let mut line = format!("{sched} {}", job.command);
        for a in &job.args {
            line.push(' ');
            line.push_str(a);
        }
        out.push(line);
    }
    out
}

/// An app in the panel's form, the one of `/api/v1/apps`. `None` is written
/// as null, which the panel reads as unset.
fn app_value(a: &AppSpec) -> Value {
    let workers: Vec<Value> = a
        .workers
        .iter()
        .map(|w| json!({"name": w.name, "run": w.run, "processes": w.processes}))
        .collect();
    let volumes = |list: &[VolumeSpec]| -> Vec<Value> {
        list.iter()
            .map(|v| json!({"from": v.from, "to": v.to, "read_only": v.read_only}))
            .collect()
    };
    let limits = |l: &Option<AppLimits>| {
        l.map(|l| {
            json!({"memory_mib": l.memory_mib, "cpu_percent": l.cpu_percent, "processes": l.processes})
        })
    };
    let mut app = json!({
        "name": a.name, "kind": a.kind, "root": a.root, "startup": a.startup,
        "domain": a.domain, "path": a.path, "env": a.env, "enabled": a.enabled,
        "listen": a.listen, "args": a.args, "workers": workers, "php": a.php,
        "scheduler": a.scheduler, "websockets": a.websockets, "migrate": a.migrate,
    });
    if a.version.is_some() {
        app["version"] = json!(a.version);
    }
    if a.limits.is_some() {
        app["limits"] = json!(limits(&a.limits));
    }
    if a.kind == AppKind::Container || !a.volumes.is_empty() {
        let services: Vec<Value> = a
            .services
            .iter()
            .map(|s| {
                json!({
                    "name": s.name, "image": s.image, "args": s.args, "entrypoint": s.entrypoint,
                    "env": s.env, "user": s.user, "workdir": s.workdir,
                    "volumes": volumes(&s.volumes), "limits": limits(&s.limits),
                })
            })
            .collect();
        for (k, v) in [
            ("image", json!(a.image)),
            ("port", json!(a.port)),
            ("entrypoint", json!(a.entrypoint)),
            ("user", json!(a.user)),
            ("workdir", json!(a.workdir)),
            ("volumes", json!(volumes(&a.volumes))),
            ("services", json!(services)),
        ] {
            app[k] = v;
        }
    }
    app
}

/// The settings of every domain that has some of its own, in the panel's
/// form. Passwords of folders are hashes.
fn site_values(rec: &AccountRecord, inp: &BackupInputs, warnings: &mut Vec<String>) -> Vec<Value> {
    let mut out = Vec::new();
    for d in rec.all_domains() {
        let mut site = json!({"domain": d.domain});
        if d.kind == DomainKind::Redirect && d.redirect_status != 301 {
            site["redirect_status"] = json!(d.redirect_status);
        }
        if let Some(s) = rec.site_settings.get(&d.domain) {
            site["options"] = json!({
                "www": s.www, "rewrite": s.rewrite, "directory_listing": s.directory_listing,
                "index_files": s.index_files, "max_upload_mib": s.max_upload_mib,
                "max_seconds": s.max_seconds, "cache_days": s.cache_days,
                "compress": s.compress, "php": s.php,
            });
        }
        if let Some(w) = rec.web_settings.get(&d.domain) {
            let mut dirs = Vec::new();
            for p in &w.protected_dirs {
                let file = inp.dir_passwords.get(&(d.domain.clone(), p.path.clone()));
                let mut users = Vec::new();
                for u in &p.users {
                    match file.and_then(|f| f.get(&u.name)) {
                        Some(hash) => users.push(json!({"name": u.name, "password_hash": hash})),
                        None => warnings.push(format!(
                            "{}{}: {} has no password file entry and is not in this backup",
                            d.domain, p.path, u.name
                        )),
                    }
                }
                dirs.push(json!({"path": p.path, "realm": p.realm, "users": users}));
            }
            site["protection"] = json!({
                "protected_dirs": dirs,
                "hotlink": w.hotlink.as_ref().map(|h| json!({
                    "extensions": h.extensions, "allowed_sites": h.allowed_sites,
                    "allow_direct": h.allow_direct,
                })),
                "deny_ips": w.deny_ips,
                "error_pages": w.error_pages.iter()
                    .map(|e| json!({"code": e.code, "path": e.path}))
                    .collect::<Vec<_>>(),
            });
        }
        if site.as_object().is_some_and(|o| o.len() > 1) {
            out.push(site);
        }
    }
    out
}

/// Builds the account description in the JSON format coco-backup reads.
pub fn render_bundle(rec: &AccountRecord, inp: &BackupInputs, now: i64) -> Result<Value> {
    let mut warnings = Vec::new();
    let domains: Vec<Value> = rec
        .all_domains()
        .iter()
        .map(|d| {
            json!({
                "name": d.domain,
                "kind": kind_name(d.kind),
                "docroot_rel": d.docroot_rel,
                "php_version": d.php_version,
                "redirect_target": d.redirect_target,
                "force_https": d.force_https,
            })
        })
        .collect();

    // Dovecot: addr:{SCHEME}hash:uid:gid::home::extra... (this account's UID only)
    let mut mailboxes = Vec::new();
    for line in inp.dovecot_passwd.lines() {
        let cols: Vec<&str> = line.splitn(8, ':').collect();
        if cols.len() < 4 || cols[2] != rec.uid.to_string() {
            continue;
        }
        let quota = line
            .split_whitespace()
            .find_map(|f| f.strip_prefix("userdb_quota_storage_size="))
            .and_then(|q| q.trim_end_matches('M').parse::<u32>().ok())
            .unwrap_or(0);
        mailboxes.push(json!({"address": cols[0], "password_hash": cols[1], "quota_mib": quota}));
    }

    // Postfix aliases: "source dest, dest" (source "@domain" is a catch-all).
    let mut forwarders = Vec::new();
    for line in inp.valias.lines() {
        let Some((src, dests)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let dests: Vec<&str> = dests
            .split(',')
            .map(str::trim)
            .filter(|d| !d.is_empty() && *d != "discard:")
            .collect();
        if !dests.is_empty() {
            forwarders.push(json!({"source": src, "destinations": dests}));
        }
    }

    // Pure-FTPd: login:hash:uid:gid::dir/./:... (this account's UID only)
    let home = format!("/{}/", rec.account);
    let mut ftp = Vec::new();
    for line in inp.ftp_passwd.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        // The account's own login comes back with its password.
        if cols.len() < 6 || cols[2] != rec.uid.to_string() || cols[0] == rec.account {
            continue;
        }
        let dir = cols[5].trim_end_matches("/./").trim_end_matches('/');
        let rel = match dir.find(&home) {
            Some(i) => dir[i + home.len()..].to_string(),
            None => ".".to_string(),
        };
        let rel = if rel.is_empty() { ".".to_string() } else { rel };
        ftp.push(json!({"login": cols[0], "password_hash": cols[1].trim_start_matches('!'), "dir_rel": rel}));
    }

    let mut databases = Vec::new();
    for b in &rec.databases {
        let engine = match b.engine {
            DbEngine::MariaDb => "mysql",
            DbEngine::PostgreSql => "postgresql",
        };
        let mut users = Vec::new();
        if let Some(h) = inp.db_hashes.get(&(b.db_user.clone(), b.host.clone())) {
            users.push(json!({"name": b.db_user, "host": b.host, "password_hash": h}));
        } else {
            warnings.push(format!(
                "no password hash for database user {}; it must be reset after a restore",
                b.db_user
            ));
        }
        let dump = if inp.dumped.iter().any(|d| d == &b.db_name) {
            format!("{engine}/{}.sql", b.db_name)
        } else {
            String::new()
        };
        databases.push(json!({"engine": engine, "name": b.db_name, "users": users, "dump": dump}));
    }

    let zones: Vec<Value> = inp
        .zones
        .iter()
        .map(|(d, z)| json!({"domain": d, "zone": z}))
        .collect();
    let tls: Vec<Value> = inp
        .tls
        .iter()
        .map(|(d, c, k)| json!({"domain": d, "cert_pem": c, "key_pem": k}))
        .collect();
    let cron = cron_lines(rec, &mut warnings);
    let apps: Vec<Value> = rec.apps.iter().map(app_value).collect();
    let sites = site_values(rec, inp, &mut warnings);
    let from_panel = |key: &str| match &inp.panel[key] {
        Value::Array(list) => list.clone(),
        _ => Vec::new(),
    };

    Ok(json!({
        "format_version": 1,
        "source_product": "coco",
        "created_at": now,
        "account": rec.account,
        "owner": rec.owner,
        "plan": rec.plan,
        "primary_domain": rec.domain,
        "password_hash": inp.account_hash.clone().unwrap_or_default(),
        "shell": shell_name(rec.shell),
        "suspended": rec.status != crate::state::AccountStatus::Active,
        "php_version": rec.php_version,
        "domains": domains,
        "mailboxes": mailboxes,
        "forwarders": forwarders,
        "databases": databases,
        "dns_zones": zones,
        "tls": tls,
        "cron": cron,
        "ftp": ftp,
        "apps": apps,
        "sites": sites,
        "mail_allow": rec.mail_policy.allowlist_senders,
        "mail_block": rec.mail_policy.blocklist_senders,
        "mail_filters": from_panel("mail_filters"),
        "git_repos": from_panel("git_repos"),
        "warnings": warnings,
    }))
}

/// Picks the account's /etc/shadow hash.
pub fn shadow_hash(shadow: &str, account: &str) -> Option<String> {
    shadow.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == account).then_some(())?;
        let h = f.next()?;
        (h.starts_with('$')).then(|| h.to_string())
    })
}

/// Removes MySQL DEFINER clauses so a dump imports under the account's own
/// privileges (a definer naming another user would need SUPER).
pub fn strip_definer(line: &str) -> String {
    let mut out = line.to_string();
    while let Some(i) = out.find("DEFINER=") {
        let rest = &out[i + 8..];
        // DEFINER=`user`@`host` or 'user'@'host' or user@host
        let mut end = 0;
        let bytes = rest.as_bytes();
        let mut quote = 0u8;
        let mut at_seen = false;
        while end < bytes.len() {
            let c = bytes[end];
            if quote != 0 {
                if c == quote {
                    quote = 0;
                }
            } else if c == b'`' || c == b'\'' || c == b'"' {
                quote = c;
            } else if c == b'@' {
                at_seen = true;
            } else if c == b' ' || c == b'*' || c == b'\n' {
                break;
            }
            end += 1;
        }
        if !at_seen {
            break;
        }
        out.replace_range(i..i + 8 + end, "");
    }
    out.replace("SQL SECURITY DEFINER", "SQL SECURITY INVOKER")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cron::CronJobSpec;
    use crate::state::{AccountStatus, DatabaseBinding};

    fn rec() -> AccountRecord {
        let json = r#"{"account":"alice","owner":"seller","uid":40000,"project":100000,
            "domain":"example.com","docroot_rel":"public_html","plan":"starter","shell":"jailed",
            "php_version":"8.4","htaccess":null,"status":"active","suspend_reason":"",
            "keep_dns":false,"generation":3}"#;
        let mut r: AccountRecord = serde_json::from_str(json).unwrap();
        r.databases = vec![DatabaseBinding {
            engine: DbEngine::MariaDb,
            db_name: "alice_wp".into(),
            db_user: "alice_wpu".into(),
            host: "localhost".into(),
        }];
        r.cron_jobs = vec![
            CronJobSpec {
                name: "a".into(),
                schedule: "*/15 * * * *".into(),
                command: "/usr/bin/php8.4".into(),
                args: vec!["cron.php".into()],
            },
            CronJobSpec {
                name: "b".into(),
                schedule: "*:0/5".into(),
                command: "/bin/true".into(),
                args: vec![],
            },
        ];
        r
    }

    #[test]
    fn ids_and_names() {
        assert_eq!(backup_id_at(1_797_199_738), "20261213-220858");
        assert_eq!(backup_id_at(951_782_400), "20000229-000000"); // leap day
        assert_eq!(backup_id_at(0), "19700101-000000");
        assert!(validate_backup_id("20261214-100858").is_ok());
        for bad in ["", "../x", "-x", "a/b", &"x".repeat(65)] {
            assert!(validate_backup_id(bad).is_err(), "{bad}");
        }
        assert_eq!(
            BackupFormat::Cpanel.file_name("alice", "seller"),
            "cpmove-alice.tar.gz"
        );
        assert_eq!(
            BackupFormat::Directadmin.file_name("alice", "seller"),
            "user.seller.alice.tar.gz"
        );
    }

    #[test]
    fn bundle_from_agent_files() {
        let r = rec();
        let mut inp = BackupInputs {
            account_hash: shadow_hash("root:!:1::\nalice:$6$s$h:19000:0:99999:7:::\n", "alice"),
            dovecot_passwd: "info@example.com:{SHA512-CRYPT}$6$a$b:40000:40000::/home/alice::userdb_mail_driver=maildir userdb_mail_path=/home/alice/mail/example.com/info userdb_quota_storage_size=500M\nother@x.org:{CRYPT}$6$x$y:40001:40001::/home/bob::\n".into(),
            valias: "sales@example.com info@example.com, boss@example.org\n@example.com info@example.com\n".into(),
            ftp_passwd: "alice:$6$own$pw:40000:40000::/home/alice/./::::::::::::\ndeploy:!$6$f$g:40000:40000::/home/alice/public_html/./::::::::::::\nbobftp:$6$z$z:40001:40001::/home/bob/./::::::::::::\n".into(),
            zones: vec![("example.com".into(), "@ IN A 192.0.2.1\n".into())],
            ..Default::default()
        };
        inp.db_hashes
            .insert(("alice_wpu".into(), "localhost".into()), "*ABC".into());
        inp.dumped = vec!["alice_wp".into()];
        let b = render_bundle(&r, &inp, 1_797_199_738).unwrap();
        assert_eq!(b["account"], "alice");
        assert_eq!(b["password_hash"], "$6$s$h");
        assert_eq!(b["shell"], "jailed");
        assert_eq!(b["domains"][0]["kind"], "main");
        assert_eq!(b["mailboxes"].as_array().unwrap().len(), 1);
        assert_eq!(b["mailboxes"][0]["quota_mib"], 500);
        assert_eq!(b["forwarders"][0]["destinations"][1], "boss@example.org");
        assert_eq!(b["forwarders"][1]["source"], "@example.com");
        assert_eq!(b["ftp"].as_array().unwrap().len(), 1);
        assert_eq!(b["ftp"][0]["dir_rel"], "public_html");
        assert_eq!(b["ftp"][0]["password_hash"], "$6$f$g");
        assert_eq!(b["databases"][0]["users"][0]["password_hash"], "*ABC");
        assert_eq!(b["databases"][0]["dump"], "mysql/alice_wp.sql");
        assert_eq!(b["cron"].as_array().unwrap().len(), 1);
        assert!(b["warnings"][0]
            .as_str()
            .unwrap()
            .contains("systemd schedule"));
        let _ = AccountStatus::Active;
    }

    /// The panel reads these lines back (internal/panelapi/apps_test.go,
    /// appsInBackup).
    #[test]
    fn bundle_has_the_apps_in_the_panels_form() {
        let mut r = rec();
        r.apps = serde_json::from_str(
            r#"[{"Name":"site","Kind":"laravel","Root":"apps/site","Startup":"","Domain":"alice.example.test","Path":"/","Env":{},"Enabled":true,"Workers":[{"Name":"queue","Run":["queue:work","--tries=3"],"Processes":2}],"Php":"8.4","Scheduler":true,"Websockets":true,"Migrate":true},
            {"Name":"api","Kind":"rust","Root":"apps/api","Startup":"shop-api","Domain":"alice.example.test","Path":"/api","Env":{"KEY":"k-123"},"Enabled":false,"Listen":"socket","Args":["start"]},
            {"Name":"next","Kind":"node","Root":"apps/next","Startup":"","Domain":"alice.example.test","Path":"/next","Env":{},"Enabled":true,"Version":"24"},
            {"Name":"blog","Kind":"container","Root":"apps/blog","Startup":"","Domain":"alice.example.test","Path":"/blog","Env":{"url":"https://alice.example.test/blog"},"Enabled":true,"Args":["node","index.js"],"Image":"ghost:5","Port":2368,"Entrypoint":["docker-entrypoint.sh"],"User":"node","Workdir":"/var/lib/ghost","Volumes":[{"From":"content","To":"/var/lib/ghost/content"},{"From":"~/shared","To":"/shared","ReadOnly":true}],"Services":[{"Name":"db","Image":"mysql:8.4","Env":{"MYSQL_ROOT_PASSWORD":"s3cret"},"Volumes":[{"From":"db","To":"/var/lib/mysql"}],"Limits":{"MemoryMiB":256,"CPUPercent":0,"Processes":0}}],"Limits":{"MemoryMiB":512,"CPUPercent":50,"Processes":100}}]"#,
        )
        .unwrap();
        let b = render_bundle(&r, &BackupInputs::default(), 1).unwrap();
        let want: Value = serde_json::from_str(
            r#"[{"name":"site","kind":"laravel","root":"apps/site","startup":"","domain":"alice.example.test","path":"/","env":{},"enabled":true,"listen":null,"args":[],"workers":[{"name":"queue","run":["queue:work","--tries=3"],"processes":2}],"php":"8.4","scheduler":true,"websockets":true,"migrate":true},
            {"name":"api","kind":"rust","root":"apps/api","startup":"shop-api","domain":"alice.example.test","path":"/api","env":{"KEY":"k-123"},"enabled":false,"listen":"socket","args":["start"],"workers":[],"php":null,"scheduler":false,"websockets":false,"migrate":false},
            {"name":"next","kind":"node","root":"apps/next","startup":"","domain":"alice.example.test","path":"/next","env":{},"enabled":true,"listen":null,"args":[],"workers":[],"php":null,"scheduler":false,"websockets":false,"migrate":false,"version":"24"},
            {"name":"blog","kind":"container","root":"apps/blog","startup":"","domain":"alice.example.test","path":"/blog","env":{"url":"https://alice.example.test/blog"},"enabled":true,"listen":null,"args":["node","index.js"],"workers":[],"php":null,"scheduler":false,"websockets":false,"migrate":false,"image":"ghost:5","port":2368,"entrypoint":["docker-entrypoint.sh"],"user":"node","workdir":"/var/lib/ghost","volumes":[{"from":"content","to":"/var/lib/ghost/content","read_only":false},{"from":"~/shared","to":"/shared","read_only":true}],"services":[{"name":"db","image":"mysql:8.4","args":[],"entrypoint":[],"env":{"MYSQL_ROOT_PASSWORD":"s3cret"},"user":"","workdir":"","volumes":[{"from":"db","to":"/var/lib/mysql","read_only":false}],"limits":{"memory_mib":256,"cpu_percent":0,"processes":0}}],"limits":{"memory_mib":512,"cpu_percent":50,"processes":100}}]"#,
        )
        .unwrap();
        assert_eq!(b["apps"], want);
    }

    /// The panel puts these back (internal/panelapi/settingsrestore_test.go,
    /// settingsInBackup).
    #[test]
    fn bundle_has_the_settings_of_sites_mail_and_git() {
        let mut r = rec();
        r.extra_domains = serde_json::from_str(
            r#"[{"domain":"old.example.com","kind":"redirect","docroot_rel":"","php_version":null,"htaccess":null,"redirect_target":"https://example.com/","redirect_status":302},
                {"domain":"plain.example.com","kind":"subdomain","docroot_rel":"plain","php_version":null,"htaccess":null}]"#,
        )
        .unwrap();
        r.site_settings.insert(
            "example.com".into(),
            serde_json::from_str(r#"{"Www":"bare","Rewrite":"single-page","DirectoryListing":false,"IndexFiles":["index.html"],"MaxUploadMiB":256,"MaxSeconds":120,"CacheDays":30,"Compress":true,"Php":{"memory_limit":"256M"}}"#).unwrap(),
        );
        r.web_settings.insert(
            "example.com".into(),
            serde_json::from_str(r#"{"ProtectedDirs":[{"Path":"/admin","Realm":"Staff","Users":[{"Name":"eve"},{"Name":"lost"}]}],"Hotlink":{"Extensions":["jpg"],"AllowedSites":["partner.example"],"AllowDirect":true},"DenyIps":["192.0.2.0/24"],"ErrorPages":[{"Code":404,"Path":"/404.html"}]}"#).unwrap(),
        );
        r.mail_policy.blocklist_senders = vec!["@spam.example".into()];
        let mut inp = BackupInputs {
            panel: serde_json::json!({"mail_filters": [{"email": "info@example.com", "filters": {"Rules": []}}], "git_repos": "broken", "other": [1]}),
            ..Default::default()
        };
        inp.dir_passwords.insert(
            ("example.com".into(), "/admin".into()),
            BTreeMap::from([("eve".into(), "$6$s$h".into())]),
        );
        let b = render_bundle(&r, &inp, 1).unwrap();
        let want: Value = serde_json::from_str(
            r#"[{"domain":"example.com","options":{"www":"bare","rewrite":"single-page","directory_listing":false,"index_files":["index.html"],"max_upload_mib":256,"max_seconds":120,"cache_days":30,"compress":true,"php":{"memory_limit":"256M"}},
                 "protection":{"protected_dirs":[{"path":"/admin","realm":"Staff","users":[{"name":"eve","password_hash":"$6$s$h"}]}],"hotlink":{"extensions":["jpg"],"allowed_sites":["partner.example"],"allow_direct":true},"deny_ips":["192.0.2.0/24"],"error_pages":[{"code":404,"path":"/404.html"}]}},
                {"domain":"old.example.com","redirect_status":302}]"#,
        )
        .unwrap();
        assert_eq!(b["sites"], want);
        assert_eq!(b["mail_block"][0], "@spam.example");
        assert_eq!(b["mail_filters"][0]["email"], "info@example.com");
        assert_eq!(b["git_repos"], json!([]), "only lists are taken over");
        assert!(b.get("other").is_none());
        let said = b["warnings"].to_string();
        assert!(
            said.contains("example.com/admin: lost has no password"),
            "{said}"
        );
    }

    #[test]
    fn definer_clauses_are_removed() {
        assert_eq!(
            strip_definer("/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */"),
            "/*!50013  SQL SECURITY INVOKER */"
        );
        assert_eq!(
            strip_definer(
                "CREATE DEFINER=`cp_user`@`%` TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a=1;"
            ),
            "CREATE  TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET @a=1;"
        );
        assert_eq!(
            strip_definer("INSERT INTO t VALUES ('DEFINER=x');"),
            "INSERT INTO t VALUES ('DEFINER=x');"
        );
    }

    #[test]
    fn incoming_names_are_plain_archive_files() {
        for ok in [
            "m1-alice.tar.zst",
            "cpmove-bob.tar.gz",
            "user.admin.carol.tar.zst",
            "a.tgz",
        ] {
            assert!(validate_incoming_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "../x.tar",
            "a/b.tar",
            ".hidden.tar",
            "x.tar.zst/",
            "x..tar",
            "x.txt",
            "x y.tar",
            "/etc/shadow",
        ] {
            assert!(validate_incoming_name(bad).is_err(), "{bad}");
        }
        assert_eq!(archive_suffix("a.tar.gz"), Some(".tar.gz"));
    }
}
