//! The file manager's units (see `coco_agent_core::filesvc`), and commands
//! run in an account's slice as its own user.

use crate::exec::run_timeout;
use crate::tx::ConfigTransaction;
use crate::units;
use coco_agent_core::filesvc::{render_files_service, render_files_socket};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::render::AccountPaths;
use coco_agent_core::state::{AccountRecord, AccountStatus, RenderedConfigs};
use coco_agent_core::Result;
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Writes one unit and tells whether it changed.
fn write_unit(tx: &mut ConfigTransaction, path: &str, body: &str) -> Result<bool> {
    if fs::read_to_string(path).is_ok_and(|have| have == body) {
        return Ok(false);
    }
    tx.write_atomic(path, body.as_bytes(), 0o644)?;
    Ok(true)
}

/// Writes the account's file manager units; true when one is new.
pub fn write_units(tx: &mut ConfigTransaction, cfg: &RenderedConfigs) -> Result<bool> {
    let socket = write_unit(tx, &cfg.paths.files_socket_path, &cfg.files_socket_unit)?;
    let service = write_unit(tx, &cfg.paths.files_service_path, &cfg.files_service_unit)?;
    Ok(socket || service)
}

fn systemctl(deadline: Instant, args: &[&str]) -> Result<()> {
    run_timeout(deadline, "/usr/bin/systemctl", args, None).map(|_| ())
}

/// Opens the account's file manager socket, now and after every reboot. True
/// when the latter is new, and systemd has to reload to know. With `fresh`,
/// it is closed first: a changed unit, or one that failed, only counts for a
/// new start.
pub fn open(deadline: Instant, paths: &AccountPaths, fresh: bool) -> Result<bool> {
    let (socket, service) = (
        paths.files_socket_name.as_str(),
        paths.files_service_name.as_str(),
    );
    if fresh {
        let _ = systemctl(deadline, &["stop", socket, service]);
        let _ = systemctl(deadline, &["reset-failed", socket, service]);
    }
    let linked = units::enable(deadline, &[socket])?;
    systemctl(deadline, &["start", socket])?;
    Ok(linked)
}

/// Makes the file manager answer again, when the panel cannot reach it:
/// after an upgrade, or when its service failed too often.
pub fn reopen(policy: &AgentPolicy, rec: &AccountRecord) -> Result<Value> {
    if rec.status != AccountStatus::Active {
        return Err("the account is suspended".into());
    }
    if !Path::new(&policy.files_bin).is_file() {
        return Err("the file manager is not installed on this server".into());
    }
    let paths = AccountPaths::for_account(policy, rec);
    let mut tx = ConfigTransaction::default();
    for (path, body) in [
        (
            &paths.files_socket_path,
            render_files_socket(&paths, rec, policy.panel_uid),
        ),
        (
            &paths.files_service_path,
            render_files_service(&paths, rec, &policy.files_bin),
        ),
    ] {
        write_unit(&mut tx, path, &body)?;
    }
    if policy.manage_services {
        let deadline = Instant::now() + Duration::from_secs(30);
        units::reload(deadline)?;
        if open(deadline, &paths, true)? {
            units::reload(deadline)?;
        }
    }
    Ok(serde_json::json!({ "socket": paths.files_socket }))
}

/// Runs a command as the account's user in its slice, with the system
/// read-only, other homes hidden and only the home writable, for at most 50
/// seconds. `network` allows outside connections (git). A failure carries
/// the command's last error line.
pub fn run_in_slice(
    rec: &AccountRecord,
    paths: &AccountPaths,
    network: bool,
    env: &[(&str, &str)],
    cmd: &[String],
    stdin_data: &[u8],
) -> Result<Vec<u8>> {
    let mut args: Vec<String> = vec![
        "--quiet".into(),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        format!("--uid={}", rec.uid),
        format!("--gid={}", rec.uid),
        format!("--slice={}", paths.slice_name),
        format!("--working-directory={}", paths.home_dir),
        format!("--setenv=HOME={}", paths.home_dir),
        "--property=NoNewPrivileges=yes".into(),
        // git runs what the account's repositories tell it to.
        paths.tenant_users.run_property().into(),
        format!(
            "--property=PrivateNetwork={}",
            if network { "no" } else { "yes" }
        ),
        "--property=PrivateTmp=yes".into(),
        "--property=ProtectSystem=strict".into(),
        "--property=ProtectHome=tmpfs".into(),
        format!("--property=BindPaths={}", paths.home_dir),
        "--property=RuntimeMaxSec=50".into(),
    ];
    for (k, v) in env {
        args.push(format!("--setenv={k}={v}"));
    }
    args.push("--".into());
    args.extend(cmd.iter().cloned());
    let mut child = Command::new("/usr/bin/systemd-run")
        .args(&args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_data)?;
    }
    let mut out = Vec::new();
    if let Some(o) = child.stdout.take() {
        o.take(2 << 20).read_to_end(&mut out)?;
    }
    let mut err = String::new();
    if let Some(e) = child.stderr.take() {
        let _ = e.take(16 << 10).read_to_string(&mut err);
    }
    if !child.wait()?.success() {
        let line = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("the operation failed")
            .trim();
        return Err(line.to_string().into());
    }
    Ok(out)
}
