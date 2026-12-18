//! The file manager: one operation of `adios-files` in the account's home,
//! run as the account's user in its own slice, with the rest of the system
//! read-only and other homes hidden. It can only do what the customer could
//! over SFTP, and heavy work (archives) counts against the account's limits.

use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::{AccountRecord, AccountStatus};
use adios_agent_core::Result;
use serde_json::Value;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

const OPS: [&str; 9] = [
    "list", "read", "write", "mkdir", "rename", "delete", "chmod", "extract", "compress",
];

fn valid_path(p: &str) -> bool {
    p.len() <= 4096 && !p.contains('\0') && !p.starts_with('-')
}

#[allow(clippy::too_many_arguments)]
pub fn file_op(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    op: &str,
    path: &str,
    to: Option<&str>,
    mode: Option<&str>,
    offset: u64,
    append: bool,
    content_b64: Option<&str>,
) -> Result<Value> {
    if rec.status != AccountStatus::Active {
        return Err("the account is suspended".into());
    }
    if !OPS.contains(&op) || !valid_path(path) || to.is_some_and(|t| !valid_path(t)) {
        return Err("invalid file operation".into());
    }
    if mode.is_some_and(|m| {
        m.is_empty() || m.len() > 4 || !m.bytes().all(|b| (b'0'..=b'7').contains(&b))
    }) {
        return Err("mode must be octal permissions such as 0644".into());
    }
    // The helper decodes the data; here only its size and alphabet count.
    let data = content_b64.unwrap_or("").as_bytes();
    if data.len() > 350_000
        || !data
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b))
    {
        return Err("send at most 256 KiB of base64 data at a time".into());
    }
    let paths = AccountPaths::for_account(policy, rec);
    let mut args: Vec<String> = vec![
        policy.files_bin.clone(),
        op.into(),
        "--home".into(),
        paths.home_dir.clone(),
        "--path".into(),
        path.into(),
    ];
    if let Some(t) = to {
        args.extend(["--to".into(), t.into()]);
    }
    if let Some(m) = mode {
        args.extend(["--mode".into(), m.into()]);
    }
    if offset > 0 {
        args.extend(["--offset".into(), offset.to_string()]);
    }
    if append {
        args.push("--append".into());
    }
    if content_b64.is_some() {
        args.push("--b64".into());
    }
    let out = run_in_slice(rec, &paths, false, &[], &args, data)?;
    Ok(serde_json::from_slice(&out)?)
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
