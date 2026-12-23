//! Host health and alert mail for the panel (see `coco_agent_core::health`).

use crate::fs_ops::read_optional_regular_bounded;
use coco_agent_core::health::{
    count_queue, from_header, parse_failed_units, percent, render_alert_mail, validate_alert_mail,
    HostStats,
};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::Result;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn hostname() -> String {
    let h = read_optional_regular_bounded(Path::new("/proc/sys/kernel/hostname"), 256)
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default();
    if !h.is_empty()
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    {
        h
    } else {
        "localhost".into()
    }
}

/// The server's full name: the kernel's name when it has dots, else what
/// `hostname -f` finds (often from /etc/hosts).
fn fqdn(short: &str) -> String {
    if short.contains('.') {
        return short.to_ascii_lowercase();
    }
    tool("/usr/bin/hostname", &["-f"], 5, 512)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            s.contains('.')
                && s.len() <= 253
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        })
        .unwrap_or_else(|| short.to_string())
}

/// Runs a tool with a time limit and returns its output, or None.
fn tool(program: &str, args: &[&str], secs: u32, max: u64) -> Option<String> {
    if !Path::new(program).exists() {
        return None;
    }
    let mut child = Command::new("/usr/bin/timeout")
        .arg("--signal=KILL")
        .arg(secs.to_string())
        .arg(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut out = String::new();
    child
        .stdout
        .take()?
        .take(max)
        .read_to_string(&mut out)
        .ok()?;
    child.wait().ok()?.success().then_some(out)
}

/// Counts the mail queue line by line, so a huge queue costs no memory.
fn mail_queue() -> Option<Value> {
    let program = "/usr/sbin/postqueue";
    if !Path::new(program).exists() {
        return None;
    }
    let mut child = Command::new("/usr/bin/timeout")
        .args(["--signal=KILL", "20", program, "-j"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (mut total, mut deferred) = (0u64, 0u64);
    for line in BufReader::new(child.stdout.take()?).lines() {
        let Ok(line) = line else { break };
        let (t, d) = count_queue(&line);
        total += t;
        deferred += d;
    }
    child
        .wait()
        .ok()?
        .success()
        .then(|| json!({"total": total, "deferred": deferred}))
}

/// Disk use of the filesystems that matter, each once.
// statvfs field types differ between platforms; the casts are no-ops on 64-bit Linux.
#[allow(clippy::unnecessary_cast)]
fn disks(policy: &AgentPolicy) -> Vec<Value> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for path in ["/", &policy.home_base, "/var", &policy.backup_dir] {
        let Ok(st) = nix::sys::statvfs::statvfs(path) else {
            continue;
        };
        if seen.contains(&st.filesystem_id()) {
            continue;
        }
        seen.push(st.filesystem_id());
        let frag = st.fragment_size() as u64;
        let used = (st.blocks() as u64).saturating_sub(st.blocks_free() as u64);
        let avail = st.blocks_available() as u64;
        let inodes = st.files() as u64;
        let inodes_used = inodes.saturating_sub(st.files_free() as u64);
        out.push(json!({
            "path": path,
            "total_bytes": (used + avail) * frag,
            "free_bytes": avail * frag,
            "used_percent": percent(used, used + avail),
            "inodes_used_percent": percent(inodes_used, inodes),
        }));
    }
    out
}

/// What the panel's alerts look at.
pub fn host_health(policy: &AgentPolicy) -> Result<Value> {
    let failed = tool(
        "/usr/bin/systemctl",
        &[
            "list-units",
            "--state=failed",
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
        10,
        1 << 20,
    )
    .map(|o| parse_failed_units(&o));
    let host = hostname();
    Ok(json!({
        "fqdn": fqdn(&host),
        "hostname": host,
        "disks": disks(policy),
        "failed_units": failed,
        "mail_queue": mail_queue(),
        "stats": host_stats(),
    }))
}

/// Load, CPU, memory and network from /proc.
fn host_stats() -> HostStats {
    let read = |p: &str| {
        read_optional_regular_bounded(Path::new(p), 1 << 20)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    };
    let mut st = HostStats::default();
    st.read_loadavg(&read("/proc/loadavg"));
    st.read_stat(&read("/proc/stat"));
    st.read_meminfo(&read("/proc/meminfo"));
    st.read_net_dev(&read("/proc/net/dev"));
    st
}

/// Hands one alert message to the local mail system.
pub fn send_alert_mail(from_name: &str, to: &[String], subject: &str, body: &str) -> Result<Value> {
    validate_alert_mail(from_name, to, subject, body)?;
    let sendmail = "/usr/sbin/sendmail";
    if !Path::new(sendmail).exists() {
        return Err("this server has no mail system; use an SMTP server for alerts".into());
    }
    let host = hostname();
    let from = if host.contains('.') {
        format!("coco-alerts@{host}")
    } else {
        "coco-alerts".to_string()
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut rnd = [0u8; 8];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut rnd)?;
    let id: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let message = render_alert_mail(
        &from_header(from_name, &from),
        to,
        subject,
        body,
        now,
        &format!("{now}.{id}@{host}"),
    );
    let mut child = Command::new("/usr/bin/timeout")
        .args(["--signal=KILL", "30", sendmail, "-i", "-f", &from, "--"])
        .args(to)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(message.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "sendmail failed: {}",
            err.lines().last().unwrap_or("").trim()
        )
        .into());
    }
    Ok(json!({"sent": to.len()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_this_host() {
        let policy: AgentPolicy = serde_json::from_value(json!({
            "PanelUID": 65534, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {}
        }))
        .unwrap();
        let h = host_health(&policy).unwrap();
        let root = &h["disks"][0];
        assert_eq!(root["path"], "/");
        assert!(root["total_bytes"].as_u64().unwrap() > 0);
        assert!(root["used_percent"].as_u64().unwrap() <= 100);
        assert!(h["hostname"].as_str().is_some_and(|s| !s.is_empty()));
        // The server history's numbers come from this machine's /proc.
        let st = &h["stats"];
        assert!(st["cpus"].as_u64().unwrap() > 0, "{st}");
        assert!(st["cpu_total_ticks"].as_u64().unwrap() > st["cpu_busy_ticks"].as_u64().unwrap());
        assert!(
            st["mem_total_bytes"].as_u64().unwrap() >= st["mem_available_bytes"].as_u64().unwrap()
        );
        assert!(
            st["mem_available_bytes"].as_u64().unwrap() > 0 && st["tasks"].as_u64().unwrap() > 0
        );
        // A message that could add headers is refused before sendmail runs.
        assert!(send_alert_mail("", &["a@b.example".into()], "x\nBcc: c@d.example", "y").is_err());
    }
}
