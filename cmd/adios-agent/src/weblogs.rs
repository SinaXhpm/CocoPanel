//! An account's web logs: viewer, visitor statistics and daily rotation.
//! Everything that opens files in the account's folder runs as the
//! account's own user, so a symbolic link there can never make root read
//! or rotate a file the account could not.

use crate::exec::run_output;
use crate::tx::ConfigTransaction;
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::protocol::DomainKind;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::AccountRecord;
use adios_agent_core::weblogs::{
    day_string, history_stats, log_file, logrotate_conf, merge_history, site_stats, summarize,
    StatsHistory, HISTORY_DAYS,
};
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The access log read at most (its newest part).
const MAX_LOG: &str = "134217728";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The account's statistics history, kept by root.
pub fn history_path(policy: &AgentPolicy, account: &str) -> String {
    format!("{}/{account}.json", policy.web_stats_dir)
}

fn load_history(policy: &AgentPolicy, account: &str) -> StatsHistory {
    crate::fs_ops::read_optional_regular_bounded(
        Path::new(&history_path(policy, account)),
        64 << 20,
    )
    .ok()
    .filter(|b| !b.is_empty())
    .and_then(|b| serde_json::from_slice(&b).ok())
    .unwrap_or_default()
}

/// The account's websites, for the statistics.
fn site_domains(rec: &AccountRecord) -> Vec<String> {
    rec.all_domains()
        .into_iter()
        .filter(|d| d.kind != DomainKind::Redirect)
        .map(|d| d.domain)
        .collect()
}

/// The current access log, read as the account's user.
fn current_log(paths: &AccountPaths, rec: &AccountRecord) -> String {
    let path = format!("{}/nginx-access.log", paths.logs_dir);
    as_user(rec, &["/usr/bin/tail", "-c", MAX_LOG, "--", &path])
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

/// Sums the log about to be rotated into the account's history.
fn archive_day(policy: &AgentPolicy, rec: &AccountRecord, paths: &AccountPaths) -> Result<()> {
    let text = current_log(paths, rec);
    if text.is_empty() {
        return Ok(());
    }
    let mut history = load_history(policy, &rec.account);
    merge_history(
        &mut history,
        &summarize(text.lines(), &site_domains(rec)),
        &day_string(now(), HISTORY_DAYS),
    );
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&policy.web_stats_dir)?;
    ConfigTransaction::default().write_atomic(
        history_path(policy, &rec.account),
        serde_json::to_string(&history)?.as_bytes(),
        0o600,
    )
}

/// Runs a command as the account's user and returns its output, or an
/// error when it fails.
fn as_user(rec: &AccountRecord, cmd: &[&str]) -> Result<Vec<u8>> {
    let mut args = vec!["-u", rec.account.as_str(), "--"];
    args.extend_from_slice(cmd);
    let out = run_output(
        Instant::now() + Duration::from_secs(30),
        "/usr/sbin/runuser",
        &args,
        None,
    )?;
    Ok(out.stdout)
}

/// The last `lines` lines (at most 1000) of an access, error or PHP log.
pub fn logs(policy: &AgentPolicy, rec: &AccountRecord, kind: &str, lines: u32) -> Result<Value> {
    let paths = AccountPaths::for_account(policy, rec);
    let names: Vec<String> = if kind == "php" {
        String::from_utf8_lossy(&as_user(
            rec,
            &["/usr/bin/ls", "-1", "--", &paths.logs_dir],
        )?)
        .lines()
        .map(String::from)
        .collect()
    } else {
        Vec::new()
    };
    let file = log_file(kind, &names)?;
    let n = lines.clamp(1, 1000).to_string();
    let path = format!("{}/{file}", paths.logs_dir);
    let text = match as_user(rec, &["/usr/bin/tail", "-n", &n, "--", &path]) {
        Ok(out) => String::from_utf8_lossy(&out).into_owned(),
        Err(_) => String::new(), // no such log yet
    };
    Ok(json!({ "kind": kind, "file": file, "log": text }))
}

/// Visitor statistics: with `days`, from the history (up to 400 days) and
/// the current log; without, from the access log and the one before it
/// (at most 64 MiB of each, the newest part).
pub fn stats(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    domain: Option<&str>,
    days: u32,
) -> Result<Value> {
    let paths = AccountPaths::for_account(policy, rec);
    if days > 0 {
        let days = i64::from(days.min(HISTORY_DAYS as u32));
        let live = summarize(current_log(&paths, rec).lines(), &site_domains(rec));
        let domain = domain.map(|d| d.to_ascii_lowercase());
        return Ok(serde_json::to_value(history_stats(
            &load_history(policy, &rec.account),
            &live,
            domain.as_deref(),
            &day_string(now(), days - 1),
        ))?);
    }
    let mut text = String::new();
    for name in ["nginx-access.log.1", "nginx-access.log"] {
        let path = format!("{}/{name}", paths.logs_dir);
        if let Ok(out) = as_user(rec, &["/usr/bin/tail", "-c", "67108864", "--", &path]) {
            text.push_str(&String::from_utf8_lossy(&out));
        }
    }
    let domain = domain.map(|d| d.to_ascii_lowercase());
    Ok(serde_json::to_value(site_stats(
        text.lines(),
        domain.as_deref(),
    ))?)
}

/// Rotates every account's logs as that account's user (daily, from the
/// timer). Returns the accounts whose rotation failed.
pub fn rotate_all(policy: &AgentPolicy, accounts: &[AccountRecord]) -> Vec<String> {
    let conf_dir = "/run/adios-logrotate";
    if fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(conf_dir)
        .is_err()
    {
        return accounts.iter().map(|r| r.account.clone()).collect();
    }
    let mut failed = Vec::new();
    for rec in accounts {
        let paths = AccountPaths::for_account(policy, rec);
        // The day's visits go into the history before the log moves on.
        if let Err(e) = archive_day(policy, rec, &paths) {
            eprintln!("{}: statistics history: {e}", rec.account);
        }
        let conf = format!("{conf_dir}/{}.conf", rec.account);
        let state = format!("{}/.logrotate-state", paths.logs_dir);
        let ok = fs::write(&conf, logrotate_conf(&paths.logs_dir)).is_ok()
            && fs::set_permissions(&conf, fs::Permissions::from_mode(0o644)).is_ok()
            && as_user(rec, &["/usr/sbin/logrotate", "-s", &state, &conf]).is_ok();
        let _ = fs::remove_file(&conf);
        if !ok {
            failed.push(rec.account.clone());
        }
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "2026-12-17" as nginx writes it: "17/Dec/2026".
    fn nginx_day(day: &str) -> String {
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let (y, rest) = day.split_once('-').unwrap();
        let (m, d) = rest.split_once('-').unwrap();
        format!("{d}/{}/{y}", months[m.parse::<usize>().unwrap() - 1])
    }

    /// The nightly archive and the history view, reading the log as an
    /// ordinary user (root on Linux only).
    #[test]
    fn archives_a_day_and_reads_it_back() {
        if !nix::unistd::Uid::effective().is_root()
            || nix::unistd::User::from_name("nobody")
                .ok()
                .flatten()
                .is_none()
        {
            return;
        }
        let base = std::env::temp_dir().join(format!("adios-stats-{}", std::process::id()));
        let logs = base.join("home/nobody/logs");
        fs::create_dir_all(&logs).unwrap();
        for p in [
            base.clone(),
            base.join("home"),
            base.join("home/nobody"),
            logs.clone(),
        ] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let policy: AgentPolicy = serde_json::from_value(json!({
            "PanelUID": 65534, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {},
            "HomeBase": base.join("home").to_str().unwrap(),
            "WebStatsDir": base.join("stats").to_str().unwrap()
        }))
        .unwrap();
        let rec: AccountRecord = serde_json::from_value(json!({
            "account": "nobody", "owner": "root", "uid": 65534, "project": 100000,
            "domain": "site.example.test", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": null, "htaccess": null, "force_https": false,
            "has_tls": false, "status": "active", "suspend_reason": "", "keep_dns": false,
            "generation": 1
        }))
        .unwrap();
        let paths = AccountPaths::for_account(&policy, &rec);
        let yesterday = nginx_day(&day_string(now(), 1));
        let today = nginx_day(&day_string(now(), 0));
        let line = |day: &str, ip: &str, path: &str| {
            format!("site.example.test {ip} - - [{day}:10:00:00 +0000] \"GET {path} HTTP/1.1\" 200 100 \"-\" \"x\"\n")
        };
        let log = logs.join("nginx-access.log");
        fs::write(
            &log,
            line(&yesterday, "192.0.2.1", "/a") + &line(&yesterday, "192.0.2.2", "/a"),
        )
        .unwrap();
        archive_day(&policy, &rec, &paths).unwrap();
        let hist = history_path(&policy, "nobody");
        assert_eq!(
            fs::metadata(&hist).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Rotation empties the log; today's visits arrive.
        fs::write(&log, line(&today, "192.0.2.3", "/b")).unwrap();
        let v = stats(&policy, &rec, Some("site.example.test"), 30).unwrap();
        let hits: Vec<u64> = v["days"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["hits"].as_u64().unwrap())
            .collect();
        assert_eq!(hits, vec![2, 1], "{v}");
        assert_eq!(v["top_pages"][0][0], "/a");
        // A second night adds, and a link in the logs folder changes nothing.
        archive_day(&policy, &rec, &paths).unwrap();
        let h: StatsHistory = serde_json::from_slice(&fs::read(&hist).unwrap()).unwrap();
        assert_eq!(
            h["site.example.test"].values().map(|d| d.hits).sum::<u64>(),
            3
        );
        fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink("/etc/shadow", &log).unwrap();
        archive_day(&policy, &rec, &paths).unwrap();
        let after: StatsHistory = serde_json::from_slice(&fs::read(&hist).unwrap()).unwrap();
        assert_eq!(after, h, "root's files must not reach the statistics");
        fs::remove_dir_all(&base).unwrap();
    }
}
