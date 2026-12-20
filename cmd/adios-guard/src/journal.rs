//! Parsing of `journalctl --output=json` lines.
//!
//! The daemon follows the whole journal and drops most lines with a fast
//! multi-pattern check before any JSON parsing.

use adios_guard_core::pattern::Matcher;
use serde::Deserialize;
use serde_json::Value;

/// Words that appear in every line the guard cares about.
const PREFILTER: [&str; 8] = [
    "sshd",
    "dovecot",
    "radicale",
    "postfix/",
    "pure-ftpd",
    "roundcube",
    "adios-panel",
    "[snuffleupagus]",
];

pub struct Prefilter(Matcher);

impl Prefilter {
    pub fn new() -> Self {
        Prefilter(Matcher::new(&PREFILTER, false, false).expect("static patterns"))
    }

    pub fn wants(&self, line: &[u8]) -> bool {
        let mut st = self.0.start();
        // Stop at the first hit.
        !self.0.scan(&mut st, line, 0, |_, _| false)
    }
}

#[derive(Deserialize)]
struct Raw {
    #[serde(rename = "MESSAGE")]
    message: Option<Value>,
    #[serde(rename = "SYSLOG_IDENTIFIER")]
    ident: Option<String>,
    #[serde(rename = "_SYSTEMD_UNIT")]
    unit: Option<String>,
    #[serde(rename = "_UID")]
    uid: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub ident: String,
    /// Set by journald from the sender's cgroup; missing when the sender
    /// exited before journald looked it up.
    pub unit: Option<String>,
    /// Set by the kernel (socket credentials); always present and unforgeable.
    pub uid: Option<u32>,
    pub message: String,
}

/// Longest message considered; longer ones are cut.
const MAX_MESSAGE: usize = 4096;

pub fn parse_line(line: &str) -> Option<Entry> {
    let raw: Raw = serde_json::from_str(line).ok()?;
    // journald stores non-UTF-8 messages as an array of bytes.
    let mut message = match raw.message? {
        Value::String(s) => s,
        Value::Array(bytes) => {
            let b: Vec<u8> = bytes
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            String::from_utf8_lossy(&b).into_owned()
        }
        _ => return None,
    };
    if message.len() > MAX_MESSAGE {
        let mut cut = MAX_MESSAGE;
        while !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
    }
    Some(Entry {
        ident: raw.ident.unwrap_or_default(),
        unit: raw.unit,
        uid: raw.uid.and_then(|u| u.parse().ok()),
        message,
    })
}

/// Arguments for following the journal from `since` (Unix seconds). Starting
/// at a time rather than at the current end means entries written while
/// journalctl starts up are not lost.
pub fn journalctl_args(since: u64) -> Vec<String> {
    vec![
        "--follow".into(),
        format!("--since=@{since}"),
        "--output=json".into(),
        "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_UID".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_filters() {
        let line = r#"{ "__CURSOR" : "s=1", "MESSAGE" : "Failed password for root from 203.0.113.5 port 1 ssh2", "SYSLOG_IDENTIFIER" : "sshd-session", "_SYSTEMD_UNIT" : "ssh.service", "_UID" : "0" }"#;
        let f = Prefilter::new();
        assert!(f.wants(line.as_bytes()));
        assert!(!f.wants(
            br#"{ "MESSAGE" : "Started Session 4 of User x.", "SYSLOG_IDENTIFIER" : "systemd" }"#
        ));
        let e = parse_line(line).unwrap();
        assert_eq!(e.ident, "sshd-session");
        assert_eq!(e.unit.as_deref(), Some("ssh.service"));
        assert_eq!(e.uid, Some(0));
        let dav = r#"{ "MESSAGE" : "Failed login attempt from 127.0.0.1 (forwarded for '203.0.113.5'): 'a@b.c' (imap)", "SYSLOG_IDENTIFIER" : "radicale", "_SYSTEMD_UNIT" : "radicale.service", "_UID" : "110" }"#;
        assert!(f.wants(dav.as_bytes()));
        assert_eq!(parse_line(dav).unwrap().ident, "radicale");
        let bytes =
            r#"{ "MESSAGE" : [91, 115, 110, 117, 255], "SYSLOG_IDENTIFIER" : "php-fpm8.4" }"#;
        assert_eq!(parse_line(bytes).unwrap().message, "[snu\u{fffd}");
        assert!(parse_line("{}").is_none());
        let long = format!(
            r#"{{ "MESSAGE" : "{}", "SYSLOG_IDENTIFIER" : "sshd" }}"#,
            "é".repeat(5000)
        );
        assert!(parse_line(&long).unwrap().message.len() <= MAX_MESSAGE);
        assert!(journalctl_args(1700000000).contains(&"--since=@1700000000".to_string()));
    }
}
