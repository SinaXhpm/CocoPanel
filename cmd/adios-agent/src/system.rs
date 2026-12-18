//! The service manager and process list (see `adios_agent_core::services`).

use crate::exec::run_timeout;
use crate::offsite::run_with_error;
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::protocol::ServiceVerb;
use adios_agent_core::services::{
    check_unit, managed_units, may_stop, parse_ps, parse_systemctl_show, PS_FORMAT,
};
use adios_agent_core::state::{AccountRecord, StoreSnapshot};
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::fs;
use std::time::{Duration, Instant};

const SHOW: &str = "Id,LoadState,ActiveState,SubState,ActiveEnterTimestamp,MemoryCurrent,NRestarts";

fn show(units: &[String]) -> Result<Vec<adios_agent_core::services::ServiceState>> {
    let mut args = vec!["show"];
    args.extend(units.iter().map(String::as_str));
    args.extend(["-p", SHOW]);
    let out = run_timeout(
        Instant::now() + Duration::from_secs(15),
        "/usr/bin/systemctl",
        &args,
        None,
    )?;
    Ok(parse_systemctl_show(&out))
}

pub fn status(policy: &AgentPolicy) -> Result<Value> {
    Ok(json!({ "services": show(&managed_units(policy))? }))
}

/// Runs one verb on a managed service. nginx configurations are checked
/// first, so a broken file never takes a running server down.
pub fn action(policy: &AgentPolicy, unit: &str, verb: ServiceVerb) -> Result<Value> {
    check_unit(policy, unit)?;
    if verb == ServiceVerb::Stop && !may_stop(policy, unit) {
        return Err("stopping this service would lock you out; restart it instead".into());
    }
    let conf = if unit == policy.management_nginx_unit {
        Some(policy.management_nginx_conf.as_str())
    } else if unit == policy.customer_nginx_unit {
        Some(policy.customer_nginx_conf.as_str())
    } else {
        None
    };
    if let (Some(conf), true) = (conf, verb != ServiceVerb::Stop) {
        run_with_error(
            "/usr/sbin/nginx",
            &["-t", "-q", "-c", conf],
            Duration::from_secs(20),
        )?;
    }
    let v = match verb {
        ServiceVerb::Start => "start",
        ServiceVerb::Stop => "stop",
        ServiceVerb::Restart => "restart",
        ServiceVerb::Reload => "reload-or-restart",
    };
    run_with_error("/usr/bin/systemctl", &[v, unit], Duration::from_secs(90))?;
    Ok(json!({ "services": show(&[unit.to_string()])? }))
}

/// A managed service's last log lines (at most 500 and 256 KiB).
pub fn logs(policy: &AgentPolicy, unit: &str, lines: u32) -> Result<Value> {
    check_unit(policy, unit)?;
    let n = lines.clamp(1, 500).to_string();
    let out = run_timeout(
        Instant::now() + Duration::from_secs(20),
        "/usr/bin/journalctl",
        &["-u", unit, "-n", &n, "--no-pager", "-o", "short-iso"],
        None,
    )?;
    let text = if out.len() > 256 << 10 {
        let cut = out.len() - (256 << 10);
        let start = out[cut..].find('\n').map_or(cut, |i| cut + i + 1);
        out[start..].to_string()
    } else {
        out
    };
    Ok(json!({ "unit": unit, "log": text }))
}

/// The account whose user a UID is.
fn account_of(snapshot: &StoreSnapshot, uid: u32) -> Option<&AccountRecord> {
    snapshot.accounts.values().find(|r| r.uid == uid)
}

/// The busiest processes (at most 100): one account's, or all with the
/// account named for tenant processes.
pub fn processes(snapshot: &StoreSnapshot, account: Option<&AccountRecord>) -> Result<Value> {
    let out = run_timeout(
        Instant::now() + Duration::from_secs(15),
        "/usr/bin/ps",
        &["-eo", PS_FORMAT, "--sort=-pcpu"],
        None,
    )?;
    let mut list = parse_ps(&out);
    if let Some(rec) = account {
        list.retain(|p| p.uid == rec.uid);
    }
    list.truncate(100);
    let rows: Vec<Value> = list
        .iter()
        .map(|p| {
            let mut v = serde_json::to_value(p).unwrap_or(Value::Null);
            if let Some(rec) = account_of(snapshot, p.uid) {
                v["account"] = json!(rec.account);
            }
            v
        })
        .collect();
    Ok(json!({ "processes": rows }))
}

/// The real UID of a running process.
fn process_uid(pid: u32) -> Result<u32> {
    let status =
        fs::read_to_string(format!("/proc/{pid}/status")).map_err(|_| "no such process")?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "cannot read the process owner".into())
}

/// Stops (SIGTERM) a process of a hosting account: the given account's, or
/// any account's for the admin. System processes are never touched.
pub fn kill_process(
    snapshot: &StoreSnapshot,
    account: Option<&AccountRecord>,
    pid: u32,
) -> Result<Value> {
    if pid <= 1 {
        return Err("not a process that can be stopped here".into());
    }
    let uid = process_uid(pid)?;
    let owner =
        account_of(snapshot, uid).ok_or("only processes of hosting accounts can be stopped")?;
    if let Some(rec) = account {
        if rec.uid != uid {
            return Err("the process belongs to another account".into());
        }
    }
    run_timeout(
        Instant::now() + Duration::from_secs(10),
        "/usr/bin/kill",
        &["-TERM", &pid.to_string()],
        None,
    )?;
    Ok(json!({ "pid": pid, "account": owner.account, "signal": "TERM" }))
}
