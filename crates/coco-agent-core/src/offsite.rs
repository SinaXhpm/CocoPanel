//! Scheduled off-server backups with restic.
//!
//! Every night the agent packs each account the same way as a manual
//! backup (as the account's own user, without network), but uncompressed,
//! and streams the tar into one restic repository, which encrypts,
//! deduplicates and compresses it. Snapshots carry the account in a tag and
//! this server's name as the restic host, so each account has its own
//! history and sees only its own.
//!
//! Everything here is pure: checking the admin's settings, the repository
//! string and the restic arguments, and reading restic's JSON. The agent
//! writes the files and runs restic.

use crate::validate::validate_abs_clean_path;
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Tag of an account's snapshots.
pub fn account_tag(account: &str) -> String {
    format!("coco-account:{account}")
}

/// Extra tag of the snapshots of an account whose name an earlier, deleted
/// account had on this server. Only such accounts get it, so the tags, and
/// with them the retention groups, of all other accounts stay as they were.
pub fn uid_tag(uid: u32) -> String {
    format!("coco-uid:{uid}")
}

/// Name of the backup stream inside a snapshot (`restic dump <id> /<name>`).
pub fn stdin_file(account: &str) -> String {
    format!("{account}-backup.tar")
}

/// The admin's settings, as the panel sends them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct OffsiteSpec {
    pub enabled: bool,
    /// local, sftp or s3
    #[serde(default)]
    pub kind: String,
    /// Local folder, SFTP folder, or S3 prefix.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    /// S3 endpoint host, for example s3.eu-central-1.amazonaws.com.
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub secret_key: String,
    /// The restic repository password.
    #[serde(default)]
    pub password: String,
    /// Restic host name of this server's snapshots; empty uses the hostname.
    /// Set it to the old server's name to restore after moving servers.
    #[serde(default)]
    pub server_name: String,
    /// Daily start time, HH:MM in the server's time zone.
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub keep_daily: u32,
    #[serde(default)]
    pub keep_weekly: u32,
    #[serde(default)]
    pub keep_monthly: u32,
    /// CPU cap for the nightly run in percent of one core (0: 50).
    #[serde(default)]
    pub cpu_percent: u32,
}

impl OffsiteSpec {
    /// Every setting except the password and keys, for the agent's journal.
    pub fn public_fields(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.enabled,
            self.kind,
            self.path,
            self.host,
            self.port,
            self.user,
            self.endpoint,
            self.bucket,
            self.region,
            self.server_name,
            self.time,
            self.keep_daily,
            self.keep_weekly,
            self.keep_monthly,
            self.cpu_percent
        )
    }
}

/// What the agent stores (root-only) and runs restic with. The password is
/// kept apart, in its own file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct OffsiteConfig {
    pub enabled: bool,
    pub kind: String,
    /// `restic -r` value.
    pub repository: String,
    /// `restic -o` values.
    pub options: Vec<String>,
    /// Extra environment for restic (S3 keys).
    pub env: Vec<(String, String)>,
    pub server_name: String,
    pub time: String,
    pub keep_daily: u32,
    pub keep_weekly: u32,
    pub keep_monthly: u32,
    pub cpu_percent: u32,
    /// Where backups go, without secrets, for the admin.
    pub location: String,
}

impl OffsiteConfig {
    /// Settings an admin may see again: no keys, no password.
    pub fn summary(&self) -> Value {
        json!({
            "enabled": self.enabled, "kind": self.kind, "location": self.location,
            "server_name": self.server_name, "time": self.time,
            "keep_daily": self.keep_daily, "keep_weekly": self.keep_weekly,
            "keep_monthly": self.keep_monthly, "cpu_percent": self.cpu_percent,
        })
    }

    /// `restic forget` arguments for the retention policy, for this server's
    /// snapshots only: other servers may share the repository.
    pub fn forget_args(&self) -> Vec<String> {
        let mut a: Vec<String> = [
            "forget",
            "--host",
            self.server_name.as_str(),
            "--group-by",
            "host,tags",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for (flag, n) in [
            ("--keep-daily", self.keep_daily),
            ("--keep-weekly", self.keep_weekly),
            ("--keep-monthly", self.keep_monthly),
        ] {
            if n > 0 {
                a.push(flag.into());
                a.push(n.to_string());
            }
        }
        a.push("--prune".into());
        a
    }

    /// systemd drop-in for the timer: the admin's start time.
    pub fn timer_dropin(&self) -> String {
        format!(
            "# Managed by CocoPanel.\n[Timer]\nOnCalendar=\nOnCalendar=*-*-* {}:00\n",
            self.time
        )
    }

    /// systemd drop-in for the nightly service: the CPU cap.
    pub fn service_dropin(&self) -> String {
        format!(
            "# Managed by CocoPanel.\n[Service]\nCPUQuota={}%\n",
            self.cpu_percent
        )
    }
}

fn is_printable_token(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// A DNS name or an IP address.
pub fn validate_host(h: &str) -> Result<()> {
    if h.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let ok = (1..=253).contains(&h.len())
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        });
    if ok {
        Ok(())
    } else {
        Err(format!("{h:?} is not a host name").into())
    }
}

/// A host with an optional port, for an S3 endpoint.
fn validate_endpoint(e: &str) -> Result<()> {
    if e.contains("://") || e.contains('/') {
        return Err("the S3 endpoint must be a host name, without https:// or folders".into());
    }
    let (host, port) = match e.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (e, None),
    };
    if let Some(p) = port {
        if p.parse::<u16>().map_or(true, |n| n == 0) {
            return Err("the S3 endpoint has an invalid port".into());
        }
    }
    validate_host(host).map_err(|_| "the S3 endpoint must be a host name, without https://".into())
}

/// Folder names below a bucket or on an SFTP server: plain segments only.
fn validate_rel_path(p: &str, what: &str) -> Result<()> {
    let ok = p.len() <= 200
        && p.split('/').enumerate().all(|(i, seg)| {
            // An SFTP path may start with "/" (absolute) or "~".
            (i == 0 && seg.is_empty())
                || (!seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b)))
        });
    if ok {
        Ok(())
    } else {
        Err(format!("the {what} may use letters, digits and . _ - ~ / only").into())
    }
}

fn validate_bucket(b: &str) -> Result<()> {
    let ok = (3..=63).contains(&b.len())
        && b.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
        && b.as_bytes()[0].is_ascii_alphanumeric()
        && b.as_bytes()[b.len() - 1].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err("the bucket name must be 3 to 63 lowercase letters, digits, dots or dashes".into())
    }
}

/// Folders a local repository must not be in: system folders, homes, and
/// the panel's own backup and state folders.
fn validate_local_repo(path: &str, forbidden: &[&str]) -> Result<()> {
    validate_abs_clean_path(path)?;
    let system = [
        "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/proc", "/root", "/run",
        "/sbin", "/sys", "/tmp", "/usr", "/var/tmp",
    ];
    let inside = |base: &str| path == base || path.starts_with(&format!("{base}/"));
    if path.matches('/').count() < 2 {
        return Err("use a folder at least two levels deep, for example /srv/backup".into());
    }
    if let Some(b) = system.iter().chain(forbidden.iter()).find(|b| inside(b)) {
        return Err(format!("backups cannot be kept in {b}").into());
    }
    if path.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("the folder name cannot contain spaces".into());
    }
    Ok(())
}

fn validate_time(t: &str) -> Result<()> {
    let ok = t.len() == 5
        && t.as_bytes()[2] == b':'
        && t[..2].parse::<u8>().is_ok_and(|h| h < 24)
        && t[3..].parse::<u8>().is_ok_and(|m| m < 60)
        && t.bytes()
            .enumerate()
            .all(|(i, b)| i == 2 || b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err("the start time must look like 02:30".into())
    }
}

/// Checks the admin's settings and turns them into the agent's config.
/// `ssh_dir` holds the server's SSH key for SFTP; `hostname` is the default
/// server name; `forbidden` lists folders a local repository cannot be in.
pub fn render(
    spec: &OffsiteSpec,
    ssh_dir: &str,
    hostname: &str,
    forbidden: &[&str],
) -> Result<OffsiteConfig> {
    let server_name = if spec.server_name.is_empty() {
        hostname
    } else {
        &spec.server_name
    };
    let name_ok = (1..=64).contains(&server_name.len())
        && server_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b));
    if !name_ok {
        return Err("the server name may use letters, digits, dots, dashes and underscores".into());
    }
    let mut cfg = OffsiteConfig {
        enabled: spec.enabled,
        kind: spec.kind.clone(),
        server_name: server_name.to_string(),
        time: if spec.time.is_empty() {
            "02:30".into()
        } else {
            spec.time.clone()
        },
        keep_daily: if spec.keep_daily == 0 {
            7
        } else {
            spec.keep_daily
        },
        keep_weekly: spec.keep_weekly,
        keep_monthly: spec.keep_monthly,
        cpu_percent: if spec.cpu_percent == 0 {
            50
        } else {
            spec.cpu_percent
        },
        ..Default::default()
    };
    validate_time(&cfg.time)?;
    if cfg.keep_daily > 366 || cfg.keep_weekly > 520 || cfg.keep_monthly > 240 {
        return Err("keep at most 366 daily, 520 weekly and 240 monthly backups".into());
    }
    if !(10..=800).contains(&cfg.cpu_percent) {
        return Err("the CPU cap must be between 10 and 800 percent".into());
    }
    if !spec.enabled && spec.kind.is_empty() {
        return Ok(cfg);
    }
    if !(16..=256).contains(&spec.password.len()) || !is_printable_token(&spec.password) {
        return Err("the repository password must be 16 to 256 characters without spaces".into());
    }
    match spec.kind.as_str() {
        "local" => {
            validate_local_repo(&spec.path, forbidden)?;
            cfg.repository = spec.path.clone();
            cfg.location = format!("this server, in {}", spec.path);
        }
        "sftp" => {
            validate_host(&spec.host)?;
            let user_ok = (1..=32).contains(&spec.user.len())
                && !spec.user.starts_with('-')
                && spec
                    .user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
            if !user_ok {
                return Err(
                    "the SFTP user name may use letters, digits, dots, dashes and underscores"
                        .into(),
                );
            }
            if spec.path.is_empty() {
                return Err("enter the folder on the SFTP server".into());
            }
            validate_rel_path(&spec.path, "SFTP folder")?;
            let port = if spec.port == 0 { 22 } else { spec.port };
            if ssh_dir.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err("the SSH key folder cannot contain spaces".into());
            }
            // restic ignores the host in the URL when sftp.command is set; an
            // IPv6 address would not parse there, so it gets a placeholder.
            let url_host = if spec.host.contains(':') {
                "backup-target"
            } else {
                &spec.host
            };
            cfg.repository = format!("sftp:{}@{url_host}:{}", spec.user, spec.path);
            cfg.options.push(format!(
                "sftp.command=ssh -i {ssh_dir}/id_ed25519 -o UserKnownHostsFile={ssh_dir}/known_hosts \
-o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=20 \
-o ServerAliveInterval=30 -o ServerAliveCountMax=4 -p {port} {}@{} -s sftp",
                spec.user, spec.host
            ));
            cfg.location = format!(
                "SFTP {}@{}:{} (port {port})",
                spec.user, spec.host, spec.path
            );
        }
        "s3" => {
            validate_endpoint(&spec.endpoint)?;
            validate_bucket(&spec.bucket)?;
            if !spec.path.is_empty() {
                if spec.path.starts_with('/') {
                    return Err("the S3 folder must not start with /".into());
                }
                validate_rel_path(&spec.path, "S3 folder")?;
            }
            let key_ok = (1..=128).contains(&spec.access_key.len())
                && spec
                    .access_key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b));
            if !key_ok {
                return Err("the S3 access key is not valid".into());
            }
            if !(1..=256).contains(&spec.secret_key.len()) || !is_printable_token(&spec.secret_key)
            {
                return Err("the S3 secret key is not valid".into());
            }
            let region_ok = spec.region.len() <= 32
                && spec
                    .region
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !region_ok {
                return Err("the S3 region may use lowercase letters, digits and dashes".into());
            }
            let mut where_ = format!("{}/{}", spec.endpoint, spec.bucket);
            if !spec.path.is_empty() {
                where_ = format!("{where_}/{}", spec.path);
            }
            cfg.repository = format!("s3:https://{where_}");
            cfg.env = vec![
                ("AWS_ACCESS_KEY_ID".into(), spec.access_key.clone()),
                ("AWS_SECRET_ACCESS_KEY".into(), spec.secret_key.clone()),
            ];
            if !spec.region.is_empty() {
                cfg.env
                    .push(("AWS_DEFAULT_REGION".into(), spec.region.clone()));
            }
            cfg.location = format!("S3 https://{where_}");
        }
        "" => return Err("choose where backups go: local, sftp or s3".into()),
        other => return Err(format!("unknown backup target {other:?}").into()),
    }
    Ok(cfg)
}

/// A restic snapshot ID, full or short.
pub fn validate_snapshot_id(id: &str) -> Result<()> {
    if (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err("invalid snapshot ID".into())
    }
}

/// An account's snapshots from `restic snapshots --json`, newest first.
/// Only snapshots of this server with the account's tag are kept, even if
/// restic was asked for exactly those. With `uid` (an account whose name was
/// used before on this server), only snapshots with its [`uid_tag`] are kept:
/// the others belong to the deleted accounts of that name.
pub fn parse_snapshots(
    raw: &[u8],
    account: &str,
    uid: Option<u32>,
    server: &str,
) -> Result<Vec<Value>> {
    let all: Vec<Value> =
        serde_json::from_slice(raw).map_err(|_| "restic returned invalid JSON")?;
    let tag = account_tag(account);
    let own = uid.map(uid_tag);
    let path = format!("/{}", stdin_file(account));
    let has = |s: &Value, want: &str| {
        s["tags"]
            .as_array()
            .is_some_and(|t| t.iter().any(|x| x == want))
    };
    let mut out: Vec<Value> = all
        .iter()
        .filter(|s| {
            s["hostname"] == server
                && has(s, &tag)
                && own.as_deref().is_none_or(|own| has(s, own))
                && s["paths"]
                    .as_array()
                    .is_some_and(|p| p.iter().any(|x| x == path.as_str()))
                && s["id"]
                    .as_str()
                    .is_some_and(|id| validate_snapshot_id(id).is_ok())
        })
        .map(|s| {
            json!({
                "id": s["id"], "short_id": s["short_id"], "time": s["time"],
                "bytes": s["summary"]["total_bytes_processed"],
                "added": added(&s["summary"]),
            })
        })
        .collect();
    out.sort_by(|a, b| b["time"].as_str().cmp(&a["time"].as_str()));
    Ok(out)
}

/// Bytes a backup added to the repository, after compression when restic
/// reports it.
fn added(summary: &Value) -> Value {
    match &summary["data_added_packed"] {
        Value::Null => summary["data_added"].clone(),
        v => v.clone(),
    }
}

/// The summary line of `restic backup --json`.
pub fn parse_backup_summary(stdout: &str) -> Option<Value> {
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["message_type"] == "summary")
        .map(|v| {
            json!({
                "snapshot": v["snapshot_id"], "bytes": v["total_bytes_processed"],
                "added": added(&v), "seconds": v["total_duration"],
            })
        })
}

/// Plain words for restic's exit codes (restic 0.17 and later).
pub fn explain_exit(code: Option<i32>) -> Option<&'static str> {
    match code? {
        10 => Some("there is no restic repository at the backup target"),
        11 => Some("another job holds the repository lock; try again later"),
        12 => Some("the repository password is wrong"),
        _ => None,
    }
}

/// The oldest restic the agent works with. Accounts are backed up from a pipe
/// (`backup --stdin-from-command`), and exit code 10 tells that a target has
/// no repository yet; both came with restic 0.17.0.
pub const MIN_RESTIC: (u32, u32, u32) = (0, 17, 0);

/// Why off-server backups cannot run with the restic at `bin`, or None when
/// they can. `version` is what `restic version` printed, None when there is
/// no restic there or it did not run.
pub fn restic_problem(bin: &str, version: Option<&str>) -> Option<String> {
    let need = format!(
        "off-server backups need restic {}.{} or later",
        MIN_RESTIC.0, MIN_RESTIC.1
    );
    let Some(out) = version else {
        return Some(format!(
            "There is no restic at {bin}, or it does not run; {need}."
        ));
    };
    match restic_version(out) {
        Some(v) if v >= MIN_RESTIC => None,
        Some((a, b, c)) => Some(format!("{bin} is restic {a}.{b}.{c}; {need}.")),
        None => Some(format!("{bin} did not report a restic version; {need}.")),
    }
}

/// `restic 0.16.4 compiled with go1.22.2 on linux/amd64` gives (0, 16, 4); a
/// development build's `0.17.0-dev` counts as 0.17.0.
fn restic_version(out: &str) -> Option<(u32, u32, u32)> {
    let word = out
        .trim_start()
        .strip_prefix("restic ")?
        .split_whitespace()
        .next()?;
    let mut parts = word.split(['-', '+']).next()?.split('.');
    let mut next = || parts.next().map(str::parse::<u32>);
    match (next(), next(), next(), next()) {
        (Some(Ok(a)), Some(Ok(b)), Some(Ok(c)), None) => Some((a, b, c)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restic_versions() {
        let bin = "/usr/bin/restic";
        for ok in [
            "restic 0.17.0 compiled with go1.22.5 on linux/amd64",
            "restic 0.18.1 compiled with go1.24.4 on linux/arm64\n",
            "restic 0.17.0-dev (compiled manually) compiled with go1.22.1 on linux/amd64",
            "restic 1.0.0 compiled with go1.30.0 on linux/amd64",
        ] {
            assert_eq!(restic_problem(bin, Some(ok)), None, "{ok}");
        }
        // Ubuntu 24.04's and 22.04's.
        assert_eq!(
            restic_problem(
                bin,
                Some("restic 0.16.4 compiled with go1.22.2 on linux/amd64")
            )
            .unwrap(),
            "/usr/bin/restic is restic 0.16.4; off-server backups need restic 0.17 or later."
        );
        assert!(restic_problem(
            bin,
            Some("restic 0.12.1 compiled with go1.18.1 on linux/amd64")
        )
        .unwrap()
        .contains("is restic 0.12.1;"));
        for odd in [
            "",
            "restic",
            "rustic 0.9.5",
            "restic 0.17",
            "restic 0.17.x",
            "restic 0.17.0.1",
        ] {
            let why = restic_problem(bin, Some(odd)).unwrap();
            assert!(why.contains("did not report a restic version"), "{odd}");
        }
        assert_eq!(
            restic_problem(bin, None).unwrap(),
            "There is no restic at /usr/bin/restic, or it does not run; off-server backups need restic 0.17 or later."
        );
    }

    fn spec(kind: &str) -> OffsiteSpec {
        OffsiteSpec {
            enabled: true,
            kind: kind.into(),
            password: "correct-horse-battery-staple".into(),
            time: "03:15".into(),
            keep_daily: 7,
            keep_weekly: 4,
            keep_monthly: 6,
            ..Default::default()
        }
    }

    #[test]
    fn renders_each_target() {
        let mut s = spec("s3");
        s.endpoint = "s3.eu-central-1.amazonaws.com".into();
        s.bucket = "acme-backups".into();
        s.path = "server1".into();
        s.region = "eu-central-1".into();
        s.access_key = "AKIAEXAMPLE".into();
        s.secret_key = "s3cr3t/Key+=".into();
        let c = render(&s, "/etc/coco/backup/ssh", "web1", &[]).unwrap();
        assert_eq!(
            c.repository,
            "s3:https://s3.eu-central-1.amazonaws.com/acme-backups/server1"
        );
        assert_eq!(
            c.env[1],
            ("AWS_SECRET_ACCESS_KEY".into(), "s3cr3t/Key+=".into())
        );
        assert_eq!(c.server_name, "web1");
        // Secrets never reach what an admin sees again.
        let shown = c.summary().to_string();
        assert!(!shown.contains("s3cr3t") && !shown.contains("AKIA") && !shown.contains("horse"));

        let mut s = spec("sftp");
        s.host = "backup.example.net".into();
        s.user = "u123".into();
        s.port = 23;
        s.path = "./restic".into();
        assert!(
            render(&s, "/etc/coco/backup/ssh", "web1", &[]).is_err(),
            "./ is not a plain path"
        );
        s.path = "restic/web1".into();
        let c = render(&s, "/etc/coco/backup/ssh", "web1", &[]).unwrap();
        assert_eq!(c.repository, "sftp:u123@backup.example.net:restic/web1");
        assert!(c.options[0].starts_with("sftp.command=ssh -i /etc/coco/backup/ssh/id_ed25519 "));
        assert!(c.options[0].ends_with(" -p 23 u123@backup.example.net -s sftp"));
        assert!(c.options[0].contains("StrictHostKeyChecking=accept-new"));
        s.host = "2001:db8::7".into();
        let c = render(&s, "/etc/coco/backup/ssh", "web1", &[]).unwrap();
        assert_eq!(c.repository, "sftp:u123@backup-target:restic/web1");

        let mut s = spec("local");
        s.path = "/srv/backup/restic".into();
        let c = render(&s, "/x", "web1", &["/var/backups/coco"]).unwrap();
        assert_eq!(
            (c.repository.as_str(), c.env.len()),
            ("/srv/backup/restic", 0)
        );
        assert_eq!(
            c.timer_dropin(),
            "# Managed by CocoPanel.\n[Timer]\nOnCalendar=\nOnCalendar=*-*-* 03:15:00\n"
        );
        assert_eq!(
            c.service_dropin(),
            "# Managed by CocoPanel.\n[Service]\nCPUQuota=50%\n"
        );
        assert_eq!(
            c.forget_args().join(" "),
            "forget --host web1 --group-by host,tags --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune"
        );
    }

    #[test]
    fn refuses_unsafe_settings() {
        let local = |p: &str| {
            let mut s = spec("local");
            s.path = p.into();
            render(
                &s,
                "/x",
                "web1",
                &["/var/backups/coco", "/var/lib/coco-agent"],
            )
        };
        for bad in [
            "/home/alice/r",
            "/etc/restic",
            "/var/backups/coco/x",
            "/var/lib/coco-agent",
            "/tmp/r",
            "relative",
            "/srv/../etc",
            "/backup",
        ] {
            assert!(local(bad).is_err(), "{bad}");
        }
        assert!(local("/mnt/usb").is_ok());

        let mut s = spec("sftp");
        s.host = "backup.example.net".into();
        s.path = "restic".into();
        for user in ["", "-oProxyCommand=x", "a b", "u;rm"] {
            s.user = user.into();
            assert!(render(&s, "/x", "web1", &[]).is_err(), "{user}");
        }
        s.user = "u1".into();
        for host in ["-oProxyCommand=x", "a b", "", "bad_host!"] {
            s.host = host.into();
            assert!(render(&s, "/x", "web1", &[]).is_err(), "{host}");
        }
        s.host = "backup.example.net".into();
        for path in ["a b", "../x", "x/../y", "a;b"] {
            s.path = path.into();
            assert!(render(&s, "/x", "web1", &[]).is_err(), "{path}");
        }

        let mut s = spec("s3");
        s.endpoint = "https://s3.example.com".into();
        s.bucket = "b1x".into();
        s.access_key = "k".into();
        s.secret_key = "s".into();
        assert!(
            render(&s, "/x", "web1", &[]).is_err(),
            "endpoint with scheme"
        );
        s.endpoint = "minio.example.com:9000".into();
        assert!(render(&s, "/x", "web1", &[]).is_ok());
        s.bucket = "Bad_Bucket".into();
        assert!(render(&s, "/x", "web1", &[]).is_err());

        let mut s = spec("local");
        s.path = "/srv/backup".into();
        s.password = "short".into();
        assert!(render(&s, "/x", "web1", &[]).is_err());
        s.password = "has a space inside it".into();
        assert!(render(&s, "/x", "web1", &[]).is_err());
        s.password = "correct-horse-battery-staple".into();
        for t in ["24:00", "2:30", "02-30", "aa:bb"] {
            s.time = t.into();
            assert!(render(&s, "/x", "web1", &[]).is_err(), "{t}");
        }
        s.time = "23:59".into();
        s.server_name = "web 1".into();
        assert!(render(&s, "/x", "web1", &[]).is_err());
        s.server_name = String::new();
        s.cpu_percent = 5;
        assert!(render(&s, "/x", "web1", &[]).is_err());

        // Turned off without a target is fine and needs no password.
        let off = OffsiteSpec::default();
        let c = render(&off, "/x", "web1", &[]).unwrap();
        assert!(!c.enabled && c.repository.is_empty());
    }

    #[test]
    fn parses_restic_output() {
        let raw = br#"[
          {"time":"2026-12-15T02:30:05Z","hostname":"web1","tags":["coco-account:alice"],"paths":["/alice-backup.tar"],
           "id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","short_id":"aaaaaaaa",
           "summary":{"total_bytes_processed":1048576,"data_added_packed":2048}},
          {"time":"2026-12-16T02:30:05Z","hostname":"web1","tags":["coco-account:alice"],"paths":["/alice-backup.tar"],
           "id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","short_id":"bbbbbbbb"},
          {"time":"2026-12-16T02:31:00Z","hostname":"web2","tags":["coco-account:alice"],"paths":["/alice-backup.tar"],
           "id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","short_id":"cccccccc"},
          {"time":"2026-12-16T02:32:00Z","hostname":"web1","tags":["coco-account:alicia"],"paths":["/alicia-backup.tar"],
           "id":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","short_id":"dddddddd"}
        ]"#;
        let s = parse_snapshots(raw, "alice", None, "web1").unwrap();
        assert_eq!(s.len(), 2, "other servers and other accounts are left out");
        assert_eq!(s[0]["short_id"], "bbbbbbbb", "newest first");
        assert_eq!(s[1]["bytes"], 1048576);

        // A later account named alice sees only its own snapshots.
        let reused = br#"[
          {"time":"2026-12-15T02:30:05Z","hostname":"web1","tags":["coco-account:alice"],"paths":["/alice-backup.tar"],
           "id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","short_id":"aaaaaaaa"},
          {"time":"2026-12-16T02:30:05Z","hostname":"web1","tags":["coco-account:alice","coco-uid:40000"],"paths":["/alice-backup.tar"],
           "id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","short_id":"bbbbbbbb"},
          {"time":"2026-12-17T02:30:05Z","hostname":"web1","tags":["coco-account:alice","coco-uid:40007"],"paths":["/alice-backup.tar"],
           "id":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","short_id":"cccccccc"},
          {"time":"2026-12-18T02:30:05Z","hostname":"web1","tags":["coco-account:bob","coco-uid:40007"],"paths":["/bob-backup.tar"],
           "id":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","short_id":"dddddddd"}
        ]"#;
        let s = parse_snapshots(reused, "alice", Some(40007), "web1").unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0]["short_id"], "cccccccc");
        assert_eq!(uid_tag(40007), "coco-uid:40007");

        let out = "{\"message_type\":\"verbose_status\"}\n{\"message_type\":\"summary\",\"snapshot_id\":\"abc\",\"total_bytes_processed\":10,\"data_added_packed\":3,\"total_duration\":1.5}\n";
        let sum = parse_backup_summary(out).unwrap();
        assert_eq!(
            (sum["snapshot"].as_str(), sum["added"].as_u64()),
            (Some("abc"), Some(3))
        );
        assert!(parse_backup_summary("nothing").is_none());

        assert!(validate_snapshot_id("bbbbbbbb").is_ok());
        for bad in ["", "bbbb", "BBBBBBBB", "bbbbbbbb/../x", "latest"] {
            assert!(validate_snapshot_id(bad).is_err(), "{bad}");
        }
        assert_eq!(
            explain_exit(Some(12)),
            Some("the repository password is wrong")
        );
        assert_eq!(explain_exit(Some(1)), None);
    }
}
