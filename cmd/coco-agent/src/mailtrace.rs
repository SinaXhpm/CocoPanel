//! Mail Doctor: collects the mail logs for a time window and hands them to
//! the pure parser in coco-agent-core. Read-only; output is bounded. The
//! usage report's count of sent mail reads the same journal.

use coco_agent_core::mailcount::{accumulate_mail, MailLedger, MAIL_IDENTS};
use coco_agent_core::mailtrace::{build_report, parse_journal_json, parse_rspamd_log};
use coco_agent_core::state::StoreSnapshot;
use coco_agent_core::Result;
use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Most journal text read for one trace.
const JOURNAL_CAP: usize = 48 << 20;
/// Most journal text read for one count of sent mail.
const COUNT_CAP: usize = 32 << 20;
/// Most of Rspamd's log read, from its end.
const RSPAMD_TAIL: u64 = 16 << 20;
const RSPAMD_LOG: &str = "/var/log/rspamd/rspamd.log";
const MAX_MESSAGES: usize = 50;

/// Runs a program under `timeout` and reads at most `cap` bytes of its
/// output. Returns the text and whether it was cut short.
fn bounded_output(program: &str, args: &[&str], cap: usize, secs: u32) -> Result<(String, bool)> {
    let mut child = Command::new("/usr/bin/timeout")
        .arg("--signal=KILL")
        .arg(secs.to_string())
        .arg(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut buf = Vec::with_capacity(1 << 20);
    let out = child.stdout.take().ok_or("no output pipe")?;
    out.take(cap as u64 + 1).read_to_end(&mut buf)?;
    let truncated = buf.len() > cap;
    if truncated {
        buf.truncate(cap);
        // Drop the cut-off last line.
        if let Some(i) = buf.iter().rposition(|&b| b == b'\n') {
            buf.truncate(i + 1);
        }
        let _ = child.kill();
    }
    let status = child.wait()?;
    if !truncated && !status.success() && buf.is_empty() {
        return Err(format!("{program} failed").into());
    }
    Ok((String::from_utf8_lossy(&buf).into_owned(), truncated))
}

/// The last `cap` bytes of a log file, from the first whole line.
fn tail(path: &str, cap: u64) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(cap);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.take(cap).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    Some(if start > 0 {
        text.split_once('\n')
            .map(|x| x.1.to_string())
            .unwrap_or_default()
    } else {
        text
    })
}

/// Traces `address` (already checked to belong to the account) over the
/// last `hours`. Postfix and Dovecot log with the mail syslog facility.
pub fn trace(address: &str, peer: Option<&str>, hours: u32) -> Result<Value> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let since = format!("--since=@{}", now.saturating_sub(u64::from(hours) * 3600));
    let (raw, truncated) = bounded_output(
        "/usr/bin/journalctl",
        &[
            "--no-pager",
            "--quiet",
            "-o",
            "json",
            "--output-fields=SYSLOG_IDENTIFIER,MESSAGE",
            &since,
            "SYSLOG_FACILITY=2",
        ],
        JOURNAL_CAP,
        25,
    )?;
    let lines = parse_journal_json(&raw);
    let spam = tail(RSPAMD_LOG, RSPAMD_TAIL)
        .map(|t| parse_rspamd_log(&t))
        .unwrap_or_default();
    let mut report = build_report(&lines, &spam, address, peer, MAX_MESSAGES);
    report.truncated = truncated;
    Ok(serde_json::to_value(report)?)
}

/// Adds the mail handed to Postfix since the last run to the ledger; the
/// first run only starts the count. Accounts can write to the journal too,
/// under any name, so only entries that the kernel says are from Postfix's
/// own user are read.
pub fn count_sent(
    ledger: &mut MailLedger,
    postfix_uid: u32,
    snapshot: &StoreSnapshot,
) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if ledger.since == 0 {
        ledger.since = now;
    }
    let from = if ledger.cursor.is_empty() {
        format!("--since=@{}", ledger.since)
    } else {
        format!("--after-cursor={}", ledger.cursor)
    };
    let user = format!("_UID={postfix_uid}");
    let idents = MAIL_IDENTS.map(|i| format!("SYSLOG_IDENTIFIER={i}"));
    let mut args = vec![
        "--no-pager",
        "--quiet",
        "-o",
        "json",
        "--output-fields=MESSAGE",
        &from,
        &user,
    ];
    args.extend(idents.iter().map(String::as_str));
    match bounded_output("/usr/bin/journalctl", &args, COUNT_CAP, 10) {
        // What is over the cap is read next time.
        Ok((raw, _)) => {
            accumulate_mail(ledger, &raw, snapshot);
            Ok(())
        }
        Err(e) => {
            // A position the journal refuses would be refused every time.
            ledger.cursor.clear();
            ledger.since = now;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    /// Reads the real journal and Rspamd log of this machine, as root:
    /// COCO_LIVE_TRACE=<address> COCO_LIVE_TRACE_OUT=<file> cargo test -- --ignored live_trace
    #[test]
    #[ignore]
    fn live_trace() {
        let (Ok(addr), Ok(out)) = (
            std::env::var("COCO_LIVE_TRACE"),
            std::env::var("COCO_LIVE_TRACE_OUT"),
        ) else {
            return;
        };
        let report = super::trace(&addr, None, 1).unwrap();
        std::fs::write(out, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    }
}
