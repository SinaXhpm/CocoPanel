use crate::exec::run_timeout;
use adios_agent_core::Result;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

const MAX_MESSAGE: u64 = 8 << 20;
const MAX_ENVELOPE: u64 = 128 << 10;

// postcat output can include arbitrary message bytes. Keep it bounded and
// private, and discard diagnostics that could include header or body content.
fn postcat(deadline: Instant, args: &[&str], input: Option<File>, limit: u64) -> Result<Vec<u8>> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("training timed out")?;
    let mut child = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            &format!("{:.6}", remaining.as_secs_f64().max(0.000001)),
            "/usr/sbin/postcat",
        ])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(input.map_or_else(Stdio::null, Stdio::from))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut buf = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or("postcat pipe unavailable")?
        .take(limit + 1)
        .read_to_end(&mut buf);
    let status = child.wait()?;
    read?;
    if !status.success() || buf.is_empty() || buf.len() as u64 > limit {
        return Err("unavailable or oversized Postfix message".into());
    }
    Ok(buf)
}

fn held_path(envelope: &[u8], id: &str) -> Result<PathBuf> {
    let line = std::str::from_utf8(envelope.split(|b| *b == b'\n').next().unwrap_or_default())?;
    let path = line
        .strip_prefix("*** ENVELOPE RECORDS ")
        .and_then(|v| v.strip_suffix(" ***"))
        .ok_or("missing Postfix envelope")?;
    let Some(tail) = path.strip_prefix("hold/") else {
        return Err("message is not held".into());
    };
    let mut parts = tail.split('/').collect::<Vec<_>>();
    if parts.pop() != Some(id)
        || parts.len() > 5
        || !parts
            .iter()
            .all(|s| s.len() == 1 && s.as_bytes()[0].is_ascii_alphanumeric())
    {
        return Err("unexpected Postfix hold queue path".into());
    }
    Ok(PathBuf::from(path))
}

fn check_recipients(envelope: &[u8], domain: &str) -> Result<()> {
    let mut found = false;
    for line in envelope.split(|b| *b == b'\n') {
        if let Some(value) = line.strip_prefix(b"recipient: ") {
            let recipient = std::str::from_utf8(value)?;
            if !recipient
                .rsplit_once('@')
                .is_some_and(|(local, dom)| !local.is_empty() && dom.eq_ignore_ascii_case(domain))
            {
                return Err("message recipients exceed selected domain".into());
            }
            found = true;
        }
    }
    if !found {
        return Err("no current envelope recipient".into());
    }
    Ok(())
}

pub fn check_held_domain(deadline: Instant, id: &str, domain: &str) -> Result<()> {
    let envelope = postcat(deadline, &["-eq", id], None, MAX_ENVELOPE)?;
    held_path(&envelope, id)?;
    check_recipients(&envelope, domain)
}

pub fn train(deadline: Instant, id: &str, domain: &str, spam: bool) -> Result<()> {
    if !(4..=20).contains(&id.len())
        || !id.bytes().all(|b| b.is_ascii_alphanumeric())
        || domain.is_empty()
    {
        return Err("queued message and domain required".into());
    }
    let root = run_timeout(
        deadline,
        "/usr/sbin/postconf",
        &["-h", "queue_directory"],
        None,
    )?;
    if !Path::new(&root).is_absolute() {
        return Err("invalid queue directory".into());
    }
    let discovery = postcat(deadline, &["-eq", id], None, MAX_ENVELOPE)?;
    let path = Path::new(&root).join(held_path(&discovery, id)?);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_MESSAGE + MAX_ENVELOPE {
        return Err("invalid or oversized held message".into());
    }
    // Both reads open the same inode via stdin; a reused queue ID cannot
    // substitute another message between the envelope check and body read.
    let envelope = postcat(
        deadline,
        &["-e", "/dev/stdin"],
        Some(file.try_clone()?),
        MAX_ENVELOPE,
    )?;
    check_recipients(&envelope, domain)?;
    let message = postcat(deadline, &["-bh", "/dev/stdin"], Some(file), MAX_MESSAGE)?;
    let command = if spam { "learn_spam" } else { "learn_ham" };
    let reply = run_timeout(
        deadline,
        "/usr/bin/rspamc",
        &["--connect", "127.0.0.1:11334", "--json", command],
        Some(&message),
    )?;
    let ack: serde_json::Value = serde_json::from_str(&reply)?;
    if ack.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return Err("Rspamd did not confirm learning".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_to_current_held_envelope() {
        assert!(held_path(b"*** ENVELOPE RECORDS hold/A/AB12 ***\n", "AB12").is_ok());
        assert!(held_path(b"*** ENVELOPE RECORDS deferred/A/AB12 ***\n", "AB12").is_err());
        assert!(held_path(b"*** ENVELOPE RECORDS hold/AB13 ***\n", "AB12").is_err());
        assert!(check_recipients(b"recipient: x@EXAMPLE.test\n", "example.test").is_ok());
        assert!(check_recipients(b"original_recipient: x@example.test\n", "example.test").is_err());
        assert!(check_recipients(
            b"recipient: x@example.test\nrecipient: y@other.test\n",
            "example.test"
        )
        .is_err());
    }

    #[test]
    #[ignore = "requires two synthetic, held messages and a disposable Postfix/Rspamd/Redis installation"]
    fn learns_real_held_messages() {
        let ham = std::env::var("ADIOS_TEST_HAM_ID").unwrap();
        let spam = std::env::var("ADIOS_TEST_SPAM_ID").unwrap();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        assert!(train(deadline, &ham, "neighbor.example.test", false).is_err());
        train(deadline, &ham, "training.example.test", false).unwrap();
        train(deadline, &spam, "training.example.test", true).unwrap();
    }
}
