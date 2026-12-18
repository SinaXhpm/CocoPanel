//! An account's web logs: viewer, visitor statistics and daily rotation.
//! Everything that opens files in the account's folder runs as the
//! account's own user, so a symbolic link there can never make root read
//! or rotate a file the account could not.

use crate::exec::run_output;
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::AccountRecord;
use adios_agent_core::weblogs::{log_file, logrotate_conf, site_stats};
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::time::{Duration, Instant};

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

/// Visitor statistics from the access log and the one before it (at most
/// 64 MiB of each, the newest part).
pub fn stats(policy: &AgentPolicy, rec: &AccountRecord, domain: Option<&str>) -> Result<Value> {
    let paths = AccountPaths::for_account(policy, rec);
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
