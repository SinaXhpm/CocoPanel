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
    Hestia,
    Cyberpanel,
}

impl BackupFormat {
    pub const ALL: [BackupFormat; 5] = [
        BackupFormat::Coco,
        BackupFormat::Cpanel,
        BackupFormat::Directadmin,
        BackupFormat::Hestia,
        BackupFormat::Cyberpanel,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BackupFormat::Coco => "coco",
            BackupFormat::Cpanel => "cpanel",
            BackupFormat::Directadmin => "directadmin",
            BackupFormat::Hestia => "hestia",
            BackupFormat::Cyberpanel => "cyberpanel",
        }
    }

    /// The format `as_str` names.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == name)
    }

    /// The file name each panel's restore tool expects, for a backup made at
    /// `unix_secs`. `ArchiveName` in internal/acctbackup/write.go gives the
    /// same names, except that its CocoPanel backups carry the date too.
    pub fn file_name(self, rec: &AccountRecord, unix_secs: i64) -> String {
        let (y, m, d, hh, mm, ss) = utc(unix_secs);
        let account = &rec.account;
        match self {
            BackupFormat::Coco => format!("{account}-backup.tar.zst"),
            BackupFormat::Cpanel => format!("cpmove-{account}.tar.gz"),
            BackupFormat::Directadmin => format!("user.{}.{account}.tar.gz", rec.owner),
            // v-restore-user takes /backup/<user>.<date>.tar only.
            BackupFormat::Hestia => {
                format!("{account}.{y:04}-{m:02}-{d:02}_{hh:02}-{mm:02}-{ss:02}.tar")
            }
            // CyberPanel lists /home/backup/*.tar.gz, named like its own.
            BackupFormat::Cyberpanel => format!(
                "backup-{}-{m:02}.{d:02}.{y:04}_{hh:02}-{mm:02}-{ss:02}.tar.gz",
                rec.domain
            ),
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
    let (y, m, d, hh, mm, ss) = utc(unix_secs);
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}")
}

/// The UTC date and time of `unix_secs`: year, month, day, hour, minute and
/// second.
fn utc(unix_secs: i64) -> (i64, u32, u32, i64, i64, i64) {
    let secs = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(unix_secs.div_euclid(86_400));
    (y, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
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
    /// A signed zone's DNSSEC keys, or why they could not be read.
    pub dnssec: Vec<(
        String,
        std::result::Result<Vec<crate::dnssec::KeyMaterial>, String>,
    )>,
    /// (engine, user, host) -> password hash, read from the database server.
    pub db_hashes: BTreeMap<(DbEngine, String, String), String>,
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
    if a.octane {
        app["octane"] = json!(true);
    }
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
        if let Some(h) = inp
            .db_hashes
            .get(&(b.engine, b.db_user.clone(), b.host.clone()))
        {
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
    let mut dnssec = Vec::new();
    for (domain, keys) in &inp.dnssec {
        match keys {
            Ok(keys) => dnssec.push(json!({
                "domain": domain,
                "keys": keys
                    .iter()
                    .map(|k| json!({
                        "flags": k.flags,
                        "algorithm": k.algorithm,
                        "active": k.active,
                        "published": k.published,
                        "private": k.private,
                    }))
                    .collect::<Vec<_>>(),
            })),
            Err(e) => warnings.push(format!(
                "the DNSSEC keys of {domain} are not in the backup ({e}): restored from it, the zone is unsigned until DNSSEC is turned on again, with new keys whose DS record the registrar needs"
            )),
        }
    }
    let cron = cron_lines(rec, &mut warnings);
    let apps: Vec<Value> = rec.apps.iter().map(app_value).collect();
    let sites = site_values(rec, inp, &mut warnings);
    let from_panel = |key: &str| match &inp.panel[key] {
        Value::Array(list) => list.clone(),
        _ => Vec::new(),
    };

    let mut bundle = json!({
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
        "dnssec": dnssec,
        "tls": tls,
        "cron": cron,
        "ftp": ftp,
        "apps": apps,
        "sites": sites,
        "mail_allow": rec.mail_policy.allowlist_senders,
        "mail_block": rec.mail_policy.blocklist_senders,
        "mail_filters": from_panel("mail_filters"),
        "git_repos": from_panel("git_repos"),
        "web_disks": from_panel("web_disks"),
        "warnings": warnings,
    });
    // The file manager's preferences, when the account changed any.
    if let Value::Object(_) = &inp.panel["file_settings"] {
        bundle["file_settings"] = inp.panel["file_settings"].clone();
    }
    Ok(bundle)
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

/// Numbers the rules coco-backup uses to find holds; equals `CheckVersion`
/// in internal/acctbackup. A check made under an older number must be made
/// again before a restore.
pub const CHECK_VERSION: u64 = 2;

/// How many holds are listed with a backup; `hold_count` counts them all.
pub const LISTED_HOLDS: usize = 20;

/// Text from a backup made safe to show: control, direction and line
/// separator characters become spaces, and it is cut at 500 bytes.
pub fn clean_note(s: &str) -> String {
    let mut out: String = s
        .trim()
        .chars()
        .map(|c| {
            let hidden = matches!(
                c,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}'
            ) || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c);
            if c.is_control() || hidden {
                ' '
            } else {
                c
            }
        })
        .collect();
    if out.len() > 500 {
        let mut end = 500;
        while !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        out.push_str("...");
    }
    out
}

/// What a backup's check found: the holds that stop a restore into
/// `account`, from the report of `coco-backup inspect --account`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckSummary {
    pub version: u64,
    pub account: String,
    pub hold_count: usize,
    pub holds: Vec<String>,
}

impl CheckSummary {
    /// Reads the check from an inspect report; None for reports without one
    /// (made before checks existed) or with an unreadable one.
    pub fn from_report(report: &Value) -> Option<CheckSummary> {
        let c = report.get("check")?;
        let all = c.get("holds")?.as_array()?;
        let counted = c.get("hold_count").and_then(Value::as_u64).unwrap_or(0);
        Some(CheckSummary {
            version: c.get("version")?.as_u64()?,
            account: c.get("account")?.as_str()?.to_string(),
            hold_count: usize::try_from(counted)
                .unwrap_or(usize::MAX)
                .max(all.len()),
            holds: all
                .iter()
                .take(LISTED_HOLDS)
                .map(|h| clean_note(h.as_str().unwrap_or("a hold that could not be read")))
                .collect(),
        })
    }
}

/// The parts of a job's status file the restore rule reads.
#[derive(Debug, Clone, Copy)]
pub struct JobTimes<'a> {
    pub state: &'a str,
    pub started: i64,
    pub finished: Option<i64>,
}

/// Why a backup may not be restored yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreBlock {
    /// The backup is still being made, or making it failed.
    Incomplete,
    /// Never checked, or the check failed or is out of date: made before
    /// the backup was finished, under older rules or for another account.
    CheckNeeded,
    CheckRunning,
    Held(usize),
}

impl RestoreBlock {
    /// A short name for the panel: what has to happen before a restore.
    pub fn code(&self) -> &'static str {
        match self {
            RestoreBlock::Incomplete => "incomplete",
            RestoreBlock::CheckNeeded => "check-needed",
            RestoreBlock::CheckRunning => "check-running",
            RestoreBlock::Held(_) => "held",
        }
    }

    pub fn message(&self) -> String {
        match self {
            RestoreBlock::Incomplete => "the backup is not complete".into(),
            RestoreBlock::CheckNeeded => {
                "the backup needs a current check before it is restored".into()
            }
            RestoreBlock::CheckRunning => "the backup's check is still running".into(),
            RestoreBlock::Held(n) => {
                format!("the backup's check found {n} hold(s); restore refused")
            }
        }
    }
}

/// The restore rule: a backup is restored into `account` only when it is
/// complete (`backup` is status.json, absent for an archive put there by
/// hand) and its check (inspect.json and the summary of its report) was made
/// after it, under the current rules, for this account, and found no holds.
pub fn restore_block(
    backup: Option<JobTimes<'_>>,
    check: Option<(JobTimes<'_>, Option<&CheckSummary>)>,
    account: &str,
) -> Option<RestoreBlock> {
    if backup.is_some_and(|b| b.state != "done") {
        return Some(RestoreBlock::Incomplete);
    }
    let (job, summary) = match check {
        None => return Some(RestoreBlock::CheckNeeded),
        Some((j, _)) if j.state == "queued" || j.state == "running" => {
            return Some(RestoreBlock::CheckRunning)
        }
        Some((j, Some(s))) if j.state == "done" => (j, s),
        Some(_) => return Some(RestoreBlock::CheckNeeded),
    };
    let finished = backup.and_then(|b| b.finished).unwrap_or(i64::MIN);
    if job.started < finished || summary.version < CHECK_VERSION || summary.account != account {
        return Some(RestoreBlock::CheckNeeded);
    }
    (summary.hold_count > 0).then_some(RestoreBlock::Held(summary.hold_count))
}

/// The restore rule's answer as the backup list gives it for each backup:
/// `restorable`, and `restore_refused` when not. The panel reads these
/// fields (restoreAllowed in internal/panelapi/backups.go).
pub fn restore_fields(block: Option<&RestoreBlock>) -> Value {
    match block {
        None => json!({"restorable": true}),
        Some(b) => json!({
            "restorable": false,
            "restore_refused": {"code": b.code(), "message": b.message()},
        }),
    }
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
        // The same moment as TestHestiaArchiveLayout and
        // TestCyberPanelArchiveLayout in internal/acctbackup.
        let r = rec();
        let names: Vec<String> = BackupFormat::ALL
            .iter()
            .map(|f| f.file_name(&r, 1_765_000_000))
            .collect();
        assert_eq!(
            names,
            [
                "alice-backup.tar.zst",
                "cpmove-alice.tar.gz",
                "user.seller.alice.tar.gz",
                "alice.2025-12-06_05-46-40.tar",
                "backup-example.com-12.06.2025_05-46-40.tar.gz",
            ]
        );
        for (f, name) in BackupFormat::ALL.iter().zip(&names) {
            assert_eq!(BackupFormat::from_name(f.as_str()), Some(*f));
            // The job finds the archive by its ending, and an upload of it
            // has a valid name.
            assert!(archive_suffix(name).is_some(), "{name}");
            assert!(validate_incoming_name(name).is_ok(), "{name}");
            let json = serde_json::to_value(f).unwrap();
            assert_eq!(json, f.as_str());
        }
        assert_eq!(BackupFormat::from_name("plesk"), None);
    }

    #[test]
    fn bundle_from_agent_files() {
        let mut r = rec();
        r.databases.push(DatabaseBinding {
            engine: DbEngine::PostgreSql,
            db_name: "alice_pg".into(),
            db_user: "alice_wpu".into(),
            host: "localhost".into(),
        });
        let mut inp = BackupInputs {
            account_hash: shadow_hash("root:!:1::\nalice:$6$s$h:19000:0:99999:7:::\n", "alice"),
            dovecot_passwd: "info@example.com:{SHA512-CRYPT}$6$a$b:40000:40000::/home/alice::userdb_mail_driver=maildir userdb_mail_path=/home/alice/mail/example.com/info userdb_quota_storage_size=500M\nother@x.org:{CRYPT}$6$x$y:40001:40001::/home/bob::\n".into(),
            valias: "sales@example.com info@example.com, boss@example.org\n@example.com info@example.com\n".into(),
            ftp_passwd: "alice:$6$own$pw:40000:40000::/home/alice/./::::::::::::\ndeploy:!$6$f$g:40000:40000::/home/alice/public_html/./::::::::::::\nbobftp:$6$z$z:40001:40001::/home/bob/./::::::::::::\n".into(),
            zones: vec![("example.com".into(), "@ IN A 192.0.2.1\n".into())],
            ..Default::default()
        };
        inp.db_hashes.insert(
            (DbEngine::MariaDb, "alice_wpu".into(), "localhost".into()),
            "*ABC".into(),
        );
        // A PostgreSQL user of the same name keeps its own hash.
        inp.db_hashes.insert(
            (DbEngine::PostgreSql, "alice_wpu".into(), "localhost".into()),
            "SCRAM-SHA-256$4096:x".into(),
        );
        inp.dumped = vec!["alice_wp".into(), "alice_pg".into()];
        let b = render_bundle(&r, &inp, 1_797_199_738).unwrap();
        assert_eq!(b["databases"][1]["engine"], "postgresql");
        assert_eq!(
            b["databases"][1]["users"][0]["password_hash"],
            "SCRAM-SHA-256$4096:x"
        );
        assert_eq!(b["databases"][1]["dump"], "postgresql/alice_pg.sql");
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
        assert_eq!(b["dnssec"].as_array().unwrap().len(), 0);
        let _ = AccountStatus::Active;

        // Signed zones bring their keys; one whose keys could not be read
        // says so.
        let key = crate::dnssec::KeyMaterial {
            flags: 257,
            algorithm: 13,
            active: true,
            published: true,
            private: "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: x\n"
                .into(),
        };
        inp.dnssec = vec![
            ("example.com".into(), Ok(vec![key])),
            (
                "shop.example.com".into(),
                Err("key 4 is missing or defunct".into()),
            ),
        ];
        let b = render_bundle(&r, &inp, 1_797_199_738).unwrap();
        assert_eq!(b["dnssec"].as_array().unwrap().len(), 1);
        assert_eq!(b["dnssec"][0]["domain"], "example.com");
        assert_eq!(b["dnssec"][0]["keys"][0]["flags"], 257);
        assert_eq!(b["dnssec"][0]["keys"][0]["active"], true);
        assert!(b["dnssec"][0]["keys"][0]["private"]
            .as_str()
            .unwrap()
            .starts_with("Private-key-format: v1.2\n"));
        assert!(b["warnings"].as_array().unwrap().iter().any(|w| w
            .as_str()
            .unwrap()
            .contains("DNSSEC keys of shop.example.com")));
    }

    /// The panel reads these lines back (internal/panelapi/apps_test.go,
    /// appsInBackup).
    #[test]
    fn bundle_has_the_apps_in_the_panels_form() {
        let mut r = rec();
        r.apps = serde_json::from_str(
            r#"[{"Name":"site","Kind":"laravel","Root":"apps/site","Startup":"","Domain":"alice.example.test","Path":"/","Env":{},"Enabled":true,"Workers":[{"Name":"queue","Run":["queue:work","--tries=3"],"Processes":2}],"Php":"8.4","Scheduler":true,"Websockets":true,"Migrate":true,"Octane":true},
            {"Name":"api","Kind":"rust","Root":"apps/api","Startup":"shop-api","Domain":"alice.example.test","Path":"/api","Env":{"KEY":"k-123"},"Enabled":false,"Listen":"socket","Args":["start"]},
            {"Name":"next","Kind":"node","Root":"apps/next","Startup":"","Domain":"alice.example.test","Path":"/next","Env":{},"Enabled":true,"Version":"24"},
            {"Name":"blog","Kind":"container","Root":"apps/blog","Startup":"","Domain":"alice.example.test","Path":"/blog","Env":{"url":"https://alice.example.test/blog"},"Enabled":true,"Args":["node","index.js"],"Image":"ghost:5","Port":2368,"Entrypoint":["docker-entrypoint.sh"],"User":"node","Workdir":"/var/lib/ghost","Volumes":[{"From":"content","To":"/var/lib/ghost/content"},{"From":"~/shared","To":"/shared","ReadOnly":true}],"Services":[{"Name":"db","Image":"mysql:8.4","Env":{"MYSQL_ROOT_PASSWORD":"s3cret"},"Volumes":[{"From":"db","To":"/var/lib/mysql"}],"Limits":{"MemoryMiB":256,"CPUPercent":0,"Processes":0}}],"Limits":{"MemoryMiB":512,"CPUPercent":50,"Processes":100}}]"#,
        )
        .unwrap();
        let b = render_bundle(&r, &BackupInputs::default(), 1).unwrap();
        let want: Value = serde_json::from_str(
            r#"[{"name":"site","kind":"laravel","root":"apps/site","startup":"","domain":"alice.example.test","path":"/","env":{},"enabled":true,"listen":null,"args":[],"workers":[{"name":"queue","run":["queue:work","--tries=3"],"processes":2}],"php":"8.4","scheduler":true,"websockets":true,"migrate":true,"octane":true},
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
        assert_eq!(b["web_disks"], json!([]));
        assert!(b.get("other").is_none());
        assert!(b.get("file_settings").is_none(), "none changed");
        let said = b["warnings"].to_string();
        assert!(
            said.contains("example.com/admin: lost has no password"),
            "{said}"
        );

        inp.panel = json!({"web_disks": [{"name": "laptop", "digest": "ab"}], "file_settings": {"show_hidden": true}});
        let b = render_bundle(&r, &inp, 1).unwrap();
        assert_eq!(b["web_disks"][0]["name"], "laptop");
        assert_eq!(b["file_settings"], json!({"show_hidden": true}));
        inp.panel = json!({"file_settings": "broken"});
        assert!(render_bundle(&r, &inp, 1)
            .unwrap()
            .get("file_settings")
            .is_none());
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

    #[test]
    fn check_summaries_are_bounded_and_clean() {
        let holds: Vec<String> = (0..25)
            .map(|i| format!("hold {i}\u{1b}[2J\u{202e}\u{2028}\r\n"))
            .collect();
        let report = json!({"product": "cpanel", "check": {"version": 1, "account": "alice", "hold_count": 30, "holds": holds}});
        let s = CheckSummary::from_report(&report).unwrap();
        assert_eq!(
            (s.version, s.account.as_str(), s.hold_count, s.holds.len()),
            (1, "alice", 30, LISTED_HOLDS)
        );
        for h in &s.holds {
            assert!(
                !h.contains(['\u{1b}', '\u{202e}', '\u{2028}', '\r', '\n']),
                "{h:?}"
            );
        }
        // A count below the list is not believed; a hold that is not text
        // still counts.
        let s = CheckSummary::from_report(
            &json!({"check": {"version": 1, "account": "alice", "hold_count": 0, "holds": [7, "x"]}}),
        )
        .unwrap();
        assert_eq!(
            (s.hold_count, s.holds[0].as_str()),
            (2, "a hold that could not be read")
        );
        // Reports from before checks, or with a broken one, have none.
        for bad in [
            json!({"product": "cpanel"}),
            json!({"check": {"version": 1, "account": "alice"}}),
            json!({"check": {"version": "1", "account": "alice", "holds": []}}),
            json!({"check": {"version": 1, "holds": []}}),
        ] {
            assert!(CheckSummary::from_report(&bad).is_none(), "{bad}");
        }
        let long = clean_note(&"é".repeat(400));
        assert!(long.len() <= 503 && long.ends_with("..."));
    }

    fn job(state: &'static str, started: i64, finished: Option<i64>) -> JobTimes<'static> {
        JobTimes {
            state,
            started,
            finished,
        }
    }

    fn checked(s: &CheckSummary) -> Option<(JobTimes<'static>, Option<&CheckSummary>)> {
        Some((job("done", 300, Some(310)), Some(s)))
    }

    #[test]
    fn restore_needs_a_current_check_without_holds() {
        let clean = CheckSummary {
            version: CHECK_VERSION,
            account: "alice".into(),
            hold_count: 0,
            holds: vec![],
        };
        let done = Some(job("done", 100, Some(200)));
        assert_eq!(restore_block(done, checked(&clean), "alice"), None);
        // An archive put in place by hand has no status file.
        assert_eq!(restore_block(None, checked(&clean), "alice"), None);
        let held = CheckSummary {
            hold_count: 2,
            holds: vec!["a".into(), "b".into()],
            ..clean.clone()
        };
        assert_eq!(
            restore_block(done, checked(&held), "alice"),
            Some(RestoreBlock::Held(2))
        );
        let old = CheckSummary {
            version: CHECK_VERSION - 1,
            ..clean.clone()
        };
        for (backup, check, account, want) in [
            (
                Some(job("running", 100, None)),
                checked(&clean),
                "alice",
                RestoreBlock::Incomplete,
            ),
            (
                Some(job("failed", 100, Some(200))),
                checked(&clean),
                "alice",
                RestoreBlock::Incomplete,
            ),
            (done, None, "alice", RestoreBlock::CheckNeeded),
            (
                done,
                Some((job("queued", 300, None), None)),
                "alice",
                RestoreBlock::CheckRunning,
            ),
            (
                done,
                Some((job("running", 300, None), Some(&clean))),
                "alice",
                RestoreBlock::CheckRunning,
            ),
            (
                done,
                Some((job("failed", 300, Some(310)), None)),
                "alice",
                RestoreBlock::CheckNeeded,
            ),
            // Done by an coco-backup from before checks.
            (
                done,
                Some((job("done", 300, Some(310)), None)),
                "alice",
                RestoreBlock::CheckNeeded,
            ),
            // Started before the backup was finished.
            (
                done,
                Some((job("done", 150, Some(310)), Some(&clean))),
                "alice",
                RestoreBlock::CheckNeeded,
            ),
            (done, checked(&old), "alice", RestoreBlock::CheckNeeded),
            (done, checked(&clean), "bob", RestoreBlock::CheckNeeded),
        ] {
            assert_eq!(restore_block(backup, check, account), Some(want));
        }
        assert_eq!(
            RestoreBlock::Held(2).message(),
            "the backup's check found 2 hold(s); restore refused"
        );
        assert_eq!(
            [
                RestoreBlock::Incomplete,
                RestoreBlock::CheckNeeded,
                RestoreBlock::CheckRunning,
                RestoreBlock::Held(1),
            ]
            .map(|b| b.code()),
            ["incomplete", "check-needed", "check-running", "held"]
        );
    }

    /// The exact fields internal/panelapi/backups_test.go gives the panel
    /// (TestRestoreRefusedWhileHeld).
    #[test]
    fn backup_list_restore_fields() {
        let held = restore_fields(Some(&RestoreBlock::Held(3)));
        assert_eq!(
            held.to_string(),
            r#"{"restorable":false,"restore_refused":{"code":"held","message":"the backup's check found 3 hold(s); restore refused"}}"#
        );
        let unchecked = restore_fields(Some(&RestoreBlock::CheckNeeded));
        assert_eq!(
            unchecked.to_string(),
            r#"{"restorable":false,"restore_refused":{"code":"check-needed","message":"the backup needs a current check before it is restored"}}"#
        );
        assert_eq!(restore_fields(None).to_string(), r#"{"restorable":true}"#);
    }
}
