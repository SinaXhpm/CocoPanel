//! Mail Doctor: follows recent mail for one address through the mail logs
//! (Postfix and Dovecot in the journal, Rspamd's task log) and explains, in
//! plain words, what happened to each message and what to do about it.
//!
//! Everything here is pure parsing; the agent only collects the log text.

use crate::mail::explain_smtp_reply;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// One log message: when, which program, and the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub ts: i64,
    pub ident: String,
    pub msg: String,
}

/// Reads `journalctl -o json` output. Lines that are not valid entries, or
/// whose message is not text, are skipped.
pub fn parse_journal_json(raw: &str) -> Vec<LogLine> {
    raw.lines()
        .filter_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).ok()?;
            let ts = v
                .get("__REALTIME_TIMESTAMP")?
                .as_str()?
                .parse::<i64>()
                .ok()?
                / 1_000_000;
            let ident = v
                .get("SYSLOG_IDENTIFIER")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let msg = v.get("MESSAGE")?.as_str()?.to_string();
            Some(LogLine { ts, ident, msg })
        })
        .collect()
}

/// Rspamd's verdict for one message.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SpamVerdict {
    pub score: f32,
    pub action: String,
    pub symbols: Vec<String>,
    /// The sender list entry that blocked the message, if one did.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub block_key: String,
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let i = s.find(start)? + start.len();
    let j = s[i..].find(end)?;
    Some(&s[i..i + j])
}

/// Splits at commas that are not inside (), {} or [].
fn split_top(s: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0i32, 0usize, Vec::new());
    for (i, c) in s.char_indices() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

/// Reads Rspamd's task log lines, keyed by Postfix queue ID:
/// `rspamd_task_write_log: id: <..>, qid: <QID>, ... (default: F (add header): [8.20/15.00] [SYM(1.00){..},..]), ...`
pub fn parse_rspamd_log(text: &str) -> HashMap<String, SpamVerdict> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let Some(i) = line.find("rspamd_task_write_log") else {
            continue;
        };
        let rest = &line[i..];
        let Some(qid) = between(rest, "qid: <", ">").filter(|q| !q.is_empty()) else {
            continue;
        };
        let Some(d) = rest.find("(default: ") else {
            continue;
        };
        let after = &rest[d + "(default: ".len()..];
        let (Some(a0), Some(a1)) = (after.find(" ("), after.find("): [")) else {
            continue;
        };
        if a0 >= a1 {
            continue;
        }
        let action = after[a0 + 2..a1].to_string();
        let s = &after[a1 + 4..];
        let score = s
            .split('/')
            .next()
            .and_then(|x| x.parse::<f32>().ok())
            .unwrap_or(0.0);
        let mut symbols = Vec::new();
        let mut block_key = String::new();
        if let Some(k) = s.find("] [") {
            let syms = &s[k + 3..];
            let end = syms
                .find("]),")
                .or_else(|| syms.rfind(']'))
                .unwrap_or(syms.len());
            for part in split_top(&syms[..end]) {
                let name = part.split('(').next().unwrap_or("").trim();
                if name == "ADIOS_USER_BLOCK" || name == "ADIOS_GLOBAL_BLOCK" {
                    if let Some(opt) = between(part, "{", "}") {
                        block_key = opt.split(';').next().unwrap_or("").to_string();
                    }
                }
                if !name.is_empty() && symbols.len() < 40 {
                    symbols.push(name.to_string());
                }
            }
        }
        out.insert(
            qid.to_string(),
            SpamVerdict {
                score,
                action,
                symbols,
                block_key,
            },
        );
    }
    out
}

/// What happened for one recipient.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcptResult {
    pub to: String,
    pub status: String,
    pub dsn: String,
    pub relay: String,
    pub reply: String,
    pub folder: String,
    pub ts: i64,
}

/// Plain-words explanation with an optional one-click action for the panel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explanation {
    /// ok, wait, warn or fail
    pub level: String,
    pub headline: String,
    pub detail: String,
    pub fix: String,
    /// unblock-sender, allow-sender, fix-dns, mailbox-settings or empty
    pub action: String,
    pub action_value: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MailTrace {
    pub ts: i64,
    pub queue_id: String,
    /// in or out, seen from the traced address
    pub direction: String,
    pub from: String,
    pub to: Vec<String>,
    pub client: String,
    /// internet, mail-app or website
    pub via: String,
    /// delivered, junk, sent, deferred, bounced, rejected, held or queued
    pub status: String,
    pub reply: String,
    pub results: Vec<RcptResult>,
    pub spam: Option<SpamVerdict>,
    pub explanation: Explanation,
    #[serde(skip)]
    msgid: String,
    #[serde(skip)]
    sasl: String,
    #[serde(skip)]
    held: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginFailure {
    pub service: String,
    pub ip: String,
    pub count: u32,
    pub last: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TraceReport {
    pub address: String,
    pub messages: Vec<MailTrace>,
    pub logins: Vec<LoginFailure>,
    pub lines_read: usize,
    pub truncated: bool,
}

/// Postfix services that mail apps send through (587 and 465).
fn app_port(ident: &str) -> bool {
    ident.contains("/submission/") || ident.contains("/smtps/")
}

/// "ABC123DEF: rest" for a Postfix queue ID; not for "warning:" and friends.
fn split_qid(msg: &str) -> Option<(&str, &str)> {
    let (id, rest) = msg.split_once(": ")?;
    let ok_len = (6..=24).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric());
    let looks = id.bytes().any(|b| b.is_ascii_digit())
        || (id.len() >= 8
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()));
    (ok_len && looks && id != "NOQUEUE").then_some((id, rest))
}

fn addr(s: &str) -> String {
    s.trim()
        .trim_matches(|c| c == '<' || c == '>')
        .to_ascii_lowercase()
}

/// The reply text of a reject line: after "host[ip]: " up to "; from=".
fn reject_text(rest: &str) -> String {
    let start = rest.find("]: ").map(|i| i + 3).unwrap_or(0);
    let end = rest[start..]
        .find("; from=")
        .map(|j| start + j)
        .unwrap_or(rest.len());
    rest[start..end].trim().to_string()
}

fn status_rank(s: &str) -> u8 {
    match s {
        "bounced" | "expired" | "undeliverable" => 5,
        "deferred" => 4,
        "junk" => 3,
        "delivered" | "sent" => 1,
        _ => 0,
    }
}

fn matches_peer(a: &str, peer: &str) -> bool {
    if let Some(d) = peer.strip_prefix('@') {
        a.rsplit_once('@')
            .is_some_and(|(_, ad)| ad == d || ad.ends_with(&format!(".{d}")))
    } else {
        a == peer
    }
}

/// Plain reasons from Rspamd symbols (at most three).
pub fn spam_reasons(symbols: &[String]) -> Vec<&'static str> {
    let rules: [(&str, &str); 11] = [
        ("ADIOS_USER_BLOCK", "the recipient blocked this sender"),
        ("ADIOS_GLOBAL_BLOCK", "the server admin blocked this sender"),
        (
            "SPAMHAUS",
            "the sending server is on the Spamhaus blocklist",
        ),
        ("RBL_", "the sending server is on a public spam blocklist"),
        ("DBL_", "it links to a website on a spam blocklist"),
        ("URIBL", "it links to a website on a spam blocklist"),
        ("SURBL", "it links to a website on a spam blocklist"),
        (
            "DMARC_POLICY_REJECT",
            "it fails the sender domain's DMARC policy",
        ),
        (
            "R_SPF_FAIL",
            "the sender's server is not allowed to send for that domain (SPF)",
        ),
        ("BAYES_SPAM", "it looks like mail marked as spam before"),
        ("FORGED", "the sender address looks forged"),
    ];
    let mut out: Vec<&'static str> = Vec::new();
    for (pat, why) in rules {
        if out.len() < 3 && !out.contains(&why) && symbols.iter().any(|s| s.contains(pat)) {
            out.push(why);
        }
    }
    out
}

fn explain(t: &MailTrace) -> Explanation {
    let e =
        |level: &str, headline: String, detail: String, fix: &str, action: &str, value: &str| {
            Explanation {
                level: level.into(),
                headline,
                detail,
                fix: fix.into(),
                action: action.into(),
                action_value: value.into(),
            }
        };
    let reply_l = t.reply.to_ascii_lowercase();
    let other = if t.direction == "out" {
        t.to.join(", ")
    } else {
        t.from.clone()
    };
    let reasons = t
        .spam
        .as_ref()
        .map(|s| spam_reasons(&s.symbols).join("; "))
        .unwrap_or_default();
    match t.status.as_str() {
        "rejected" if reply_l.contains("blocked by the recipient") => {
            let key = t
                .spam
                .as_ref()
                .map(|s| s.block_key.clone())
                .filter(|k| !k.is_empty())
                .unwrap_or_else(|| t.from.clone());
            e(
                "fail",
                format!("Refused: {key} is on the account's block list"),
                format!("Mail from {} was refused; the sender got a bounce.", t.from),
                "Remove it from the block list if this mail is wanted.",
                "unblock-sender",
                &key,
            )
        }
        "rejected" if reply_l.contains("blocked by this server") => e(
            "fail",
            "Refused: the server admin blocked this sender or its network".into(),
            t.reply.clone(),
            "Ask the server admin to remove it from the server-wide block list.",
            "",
            "",
        ),
        "rejected" if reply_l.contains("user unknown") || reply_l.contains("recipient address rejected") => e(
            "fail",
            format!("Refused: there is no mailbox for {}", t.to.join(", ")),
            t.reply.clone(),
            "Check the spelling, or create the mailbox or a forwarder for that address.",
            "mailbox-settings",
            "",
        ),
        "rejected" if reply_l.contains("not owned by user") => {
            let login = t
                .reply
                .split("not owned by user ")
                .nth(1)
                .unwrap_or("")
                .trim()
                .to_string();
            e(
                "fail",
                format!("Refused: {login} may not send as {}", t.from),
                "A mailbox can send only as addresses of its own account.".into(),
                "Pick an address of this account as the sender, or log in with the mailbox of that address.",
                "",
                "",
            )
        }
        "rejected"
            if t.via == "mail-app"
                && (reply_l.contains("client host rejected")
                    || reply_l.contains("authentication required")
                    || reply_l.contains("starttls")) =>
        {
            e(
                "fail",
                "Refused: the mail app did not log in before sending".into(),
                t.reply.clone(),
                "In the mail app's outgoing (SMTP) settings, turn on \"requires authentication\" and use the mailbox address and password; port 587 or 465.",
                "",
                "",
            )
        }
        "rejected" if reply_l.contains("relay access denied") => {
            if t.direction == "out" {
                e(
                    "fail",
                    "Refused: your mail app did not log in before sending".into(),
                    t.reply.clone(),
                    "In the mail app's outgoing (SMTP) settings, turn on \"requires authentication\" and use the mailbox address and password; port 587 or 465.",
                    "",
                    "",
                )
            } else {
                e(
                    "fail",
                    "Refused: this server does not receive mail for that domain".into(),
                    t.reply.clone(),
                    "Make sure the domain is set up for mail on this server and its MX record points here.",
                    "fix-dns",
                    "",
                )
            }
        }
        "rejected" if reply_l.contains("greylist") || t.reply.starts_with('4') => e(
            "wait",
            format!("Delayed for a few minutes: mail from {other} was greylisted"),
            "Real mail servers retry within minutes; spam senders usually do not.".into(),
            "Nothing to do. If it never arrives, the sending server is not retrying.",
            "",
            "",
        ),
        "rejected"
            if !reply_l.contains("spam")
                && t.spam.as_ref().is_none_or(|s| s.action != "reject") =>
        {
            e(
                "fail",
                format!("Refused: mail from {}", t.from),
                t.reply.clone(),
                "The reply above says why. If it is unclear, ask the server admin.",
                "",
                "",
            )
        }
        "rejected" => {
            let detail = if reasons.is_empty() {
                t.reply.clone()
            } else {
                format!("Why: {reasons}.")
            };
            e(
                "fail",
                format!("Refused as spam: mail from {}", t.from),
                detail,
                "If the sender is trusted, add them to the allow list. Allowed senders still need to pass SPF or DKIM.",
                "allow-sender",
                &t.from,
            )
        }
        "held" => e(
            "warn",
            format!("Held: mail from {} is waiting for review", t.from),
            "The outgoing spam guard stopped it before it left the server.".into(),
            "An admin or reseller can release it in the mail log.",
            "",
            "",
        ),
        "junk" if t.direction == "out" => {
            let score = t.spam.as_ref().map(|s| s.score).unwrap_or(0.0);
            e(
                "warn",
                format!("Delivered to Junk at {} (spam score {score:.1})", t.to.join(", ")),
                if reasons.is_empty() {
                    "Their spam filter thought it looked like spam.".into()
                } else {
                    format!("Why: {reasons}.")
                },
                "They can allow you as a sender. Check that your domain's SPF, DKIM and DMARC records are right.",
                "fix-dns",
                "",
            )
        }
        "junk" => {
            let score = t.spam.as_ref().map(|s| s.score).unwrap_or(0.0);
            e(
                "warn",
                format!("Delivered to Junk: mail from {} (spam score {score:.1})", t.from),
                if reasons.is_empty() {
                    "The spam filter thought it looked like spam.".into()
                } else {
                    format!("Why: {reasons}.")
                },
                "Look in the Junk folder. If the sender is trusted, allow them.",
                "allow-sender",
                &t.from,
            )
        }
        "delivered" if t.direction == "out" => e(
            "ok",
            format!("Delivered to {}", t.to.join(", ")),
            String::new(),
            "",
            "",
            "",
        ),
        "delivered" => e(
            "ok",
            format!("Delivered to the inbox: mail from {}", t.from),
            String::new(),
            "",
            "",
            "",
        ),
        "sent" => e(
            "ok",
            format!("Delivered to {}'s mail server", t.to.join(", ")),
            "Their server accepted it. If they cannot find it, it is in their spam folder or held by their own filter.".into(),
            "Ask them to check their spam folder. Run the \"my mail goes to spam\" check to improve how your mail is trusted.",
            "fix-dns",
            "",
        ),
        "deferred" | "bounced" | "expired" | "undeliverable" => {
            let hint = explain_smtp_reply(&t.reply);
            let local = t.results.iter().any(|r| r.relay.contains("dovecot-lmtp") || r.relay.contains("private/"));
            let (action, fix) = if reply_l.contains("quota") || hint.category == "quota" {
                if local {
                    ("mailbox-settings", "The mailbox is full. Delete old mail or give it a larger quota.")
                } else {
                    ("", "The recipient's mailbox is full; they need to make room.")
                }
            } else if reply_l.contains("5.1.1") || reply_l.contains("does not exist") || reply_l.contains("user unknown") || reply_l.contains("no such user") {
                ("", "The address does not exist at the recipient. Check the spelling.")
            } else {
                match hint.category.as_str() {
                    "authentication" => ("fix-dns", "Fix the domain's SPF, DKIM and DMARC records (one click below)."),
                    "blocklist" => ("", "This server's address is on a spam blocklist. Check for a hacked mailbox or website sending spam, then ask the list for removal."),
                    "ptr" => ("", "Ask the hosting provider to set this server's reverse DNS (PTR) to its mail hostname."),
                    "rate-limit" => ("", "The recipient is slowing down mail from this server. Mail is retried automatically."),
                    _ => ("", "See the reply below; most temporary problems clear by themselves."),
                }
            };
            let (level, head) = if t.status == "deferred" {
                ("wait", format!("Not delivered yet, retrying: mail to {other}"))
            } else {
                ("fail", format!("Bounced: mail to {other} could not be delivered"))
            };
            let what = if t.direction == "out" || !local { hint.summary } else { String::new() };
            e(level, head, format!("{what} Reply: {}", t.reply).trim().to_string(), fix, action, "")
        }
        _ if other.is_empty() => e(
            "wait",
            format!(
                "Accepted, not sent yet: mail from {}",
                match t.via.as_str() {
                    "mail-app" => "a mail app",
                    "website" => "a website",
                    _ => "outside",
                }
            ),
            "It is waiting in the queue, or held for review by the outgoing spam guard.".into(),
            "If it stays like this, ask the server admin to look at the mail queue.",
            "",
            "",
        ),
        _ => e(
            "wait",
            format!("Still in the queue: mail {} {other}", if t.direction == "out" { "to" } else { "from" }),
            "It has been accepted and is waiting for delivery.".into(),
            "",
            "",
            "",
        ),
    }
}

/// Longest window the Mail Doctor looks back.
pub const MAX_TRACE_HOURS: u32 = 72;

/// Checks a trace request: the address must be in one of the account's mail
/// domains; the optional peer is an address or a domain. Returns them
/// normalized (peer domains as "@domain").
pub fn validate_trace(
    mail_domains: &[String],
    address: &str,
    peer: Option<&str>,
    hours: u32,
) -> crate::Result<(String, Option<String>)> {
    if !(1..=MAX_TRACE_HOURS).contains(&hours) {
        return Err("hours must be 1 to 72".into());
    }
    let (local, dom) = crate::mail::normalize_and_split_email(address, mail_domains)?;
    let peer = match peer.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => Some(crate::mail::validate_sender_filter_entry(p)?),
        None => None,
    };
    Ok((format!("{local}@{dom}"), peer))
}

/// Builds the report for `address` from log lines and Rspamd verdicts.
/// `peer` ("user@domain" or "@domain") narrows it to mail with one party.
pub fn build_report(
    lines: &[LogLine],
    spam: &HashMap<String, SpamVerdict>,
    address: &str,
    peer: Option<&str>,
    max_messages: usize,
) -> TraceReport {
    let address = address.to_ascii_lowercase();
    let mut traces: HashMap<String, MailTrace> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut noqueue: Vec<MailTrace> = Vec::new();
    let mut folders: HashMap<(String, String), String> = HashMap::new();
    // Per client IP: (login-source lines, "<service>-login: auth failed" lines,
    // the failure). One attempt usually logs one of each, so the larger
    // count is the number of attempts.
    let mut logins: HashMap<String, (u32, u32, LoginFailure)> = HashMap::new();

    for l in lines {
        if l.ident.starts_with("postfix") {
            if let Some(rest) = l.msg.strip_prefix("NOQUEUE: ") {
                if rest.starts_with("reject:") || rest.starts_with("milter-reject:") {
                    noqueue.push(MailTrace {
                        ts: l.ts,
                        from: between(rest, "from=<", ">").map(addr).unwrap_or_default(),
                        to: between(rest, "to=<", ">").map(addr).into_iter().collect(),
                        client: between(rest, " from ", "]: ")
                            .map(|c| format!("{c}]"))
                            .unwrap_or_default(),
                        status: "rejected".into(),
                        reply: reject_text(rest),
                        via: if app_port(&l.ident) {
                            "mail-app"
                        } else {
                            "internet"
                        }
                        .into(),
                        ..Default::default()
                    });
                }
                continue;
            }
            let Some((qid, rest)) = split_qid(&l.msg) else {
                continue;
            };
            if !traces.contains_key(qid) {
                order.push(qid.to_string());
            }
            let t = traces.entry(qid.to_string()).or_insert_with(|| MailTrace {
                ts: l.ts,
                queue_id: qid.to_string(),
                via: "internet".into(),
                ..Default::default()
            });
            if let Some(c) = rest.strip_prefix("client=") {
                t.client = c.split(", ").next().unwrap_or("").to_string();
                if let Some(u) = c.split("sasl_username=").nth(1) {
                    t.sasl = addr(u.split(',').next().unwrap_or(""));
                    t.via = "mail-app".into();
                }
            } else if rest.starts_with("uid=") {
                t.via = "website".into();
                if let Some(f) = between(rest, "from=<", ">") {
                    t.from = addr(f);
                }
            } else if let Some(m) = rest.strip_prefix("message-id=") {
                t.msgid = m.trim().to_string();
            } else if rest.starts_with("from=<") {
                if let Some(f) = between(rest, "from=<", ">") {
                    t.from = addr(f);
                }
            } else if rest.starts_with("to=<") {
                let to = between(rest, "to=<", ">").map(addr).unwrap_or_default();
                let status = between(rest, "status=", " ")
                    .or_else(|| rest.split("status=").nth(1))
                    .unwrap_or("")
                    .to_string();
                let reply = rest
                    .find(&format!("status={status} ("))
                    .map(|i| {
                        let r = &rest[i + status.len() + 9..];
                        r.strip_suffix(')').unwrap_or(r).to_string()
                    })
                    .unwrap_or_default();
                let res = RcptResult {
                    to: to.clone(),
                    status,
                    dsn: between(rest, "dsn=", ",").unwrap_or("").to_string(),
                    relay: between(rest, "relay=", ",").unwrap_or("").to_string(),
                    reply,
                    folder: String::new(),
                    ts: l.ts,
                };
                if let Some(old) = t.results.iter_mut().find(|r| r.to == to) {
                    *old = res;
                } else {
                    t.results.push(res);
                }
                if !t.to.contains(&to) {
                    t.to.push(to);
                }
            } else if rest.contains("milter-reject:") || rest.starts_with("reject:") {
                t.status = "rejected".into();
                t.reply = reject_text(rest);
                if t.from.is_empty() {
                    t.from = between(rest, "from=<", ">").map(addr).unwrap_or_default();
                }
                if let Some(to) = between(rest, "to=<", ">").map(addr) {
                    if !t.to.contains(&to) {
                        t.to.push(to);
                    }
                }
            } else if rest.contains("milter-hold:") || rest.starts_with("hold:") {
                t.held = true;
            }
        } else if l.ident.starts_with("dovecot")
            || l.msg.starts_with("lmtp(")
            || l.msg.contains("-login:")
            || l.msg.starts_with("auth")
        {
            let m = &l.msg;
            if let Some(user) = m.strip_prefix("lmtp(").and_then(|r| r.split(')').next()) {
                let folder = between(m, "stored mail into mailbox '", "'")
                    .or_else(|| m.split("saved mail to ").nth(1));
                if let (Some(f), Some(mid)) = (folder, between(m, "msgid=", ": ")) {
                    folders.insert(
                        (user.to_ascii_lowercase(), mid.to_string()),
                        f.trim().to_string(),
                    );
                }
                continue;
            }
            // Failed logins, from AdiosPanel's own login source only:
            // Dovecot 2.4 "auth(user,ip,sasl:plain)<id>: adios: Password mismatch",
            // 2.3 "auth: passwd-file(user,ip): Password mismatch", and
            // "imap-login: ... auth failed ...: user=<user>, ..., rip=ip".
            // Debian's "passwd: unknown user" userdb lookups are not failures.
            let lower = m.to_ascii_lowercase();
            let auth24 = (m.starts_with("auth(") || m.starts_with("auth-worker("))
                && m.contains(": adios: ");
            let (user, ip, service, reason) = if let Some(inner) = between(m, "passwd-file(", "):")
                .or_else(|| auth24.then(|| between(m, "(", ")")).flatten())
            {
                let mut parts = inner.split(',');
                let u = parts.next().unwrap_or("").to_ascii_lowercase();
                let ip = parts.next().unwrap_or("").to_string();
                let reason = if lower.contains("unknown user") {
                    "unknown user"
                } else if lower.contains("password mismatch") {
                    "wrong password"
                } else {
                    continue;
                };
                (u, ip, "login".to_string(), reason)
            } else if lower.contains("auth failed") {
                let svc = m
                    .split("-login:")
                    .next()
                    .unwrap_or("login")
                    .rsplit(' ')
                    .next()
                    .unwrap_or("login")
                    .to_string();
                (
                    between(m, "user=<", ">").unwrap_or("").to_ascii_lowercase(),
                    between(m, "rip=", ",").unwrap_or("").to_string(),
                    svc,
                    "login failed",
                )
            } else {
                continue;
            };
            if user != address || ip.is_empty() {
                continue;
            }
            let (auth, svc, f) = logins.entry(ip.clone()).or_insert((
                0,
                0,
                LoginFailure {
                    service: "mail".into(),
                    ip,
                    reason: reason.into(),
                    ..Default::default()
                },
            ));
            if service == "login" {
                *auth += 1;
                f.reason = reason.into();
            } else {
                *svc += 1;
                f.service = service;
            }
            f.count = (*auth).max(*svc);
            f.last = f.last.max(l.ts);
        }
    }

    let mut out: Vec<MailTrace> = Vec::new();
    for qid in order {
        let mut t = traces.remove(&qid).unwrap_or_default();
        for r in &mut t.results {
            if let Some(f) = folders.get(&(r.to.clone(), t.msgid.clone())) {
                r.folder = f.clone();
            }
        }
        t.spam = spam.get(&qid).cloned();
        out.push(t);
    }
    out.extend(noqueue);

    let mut messages: Vec<MailTrace> = out
        .into_iter()
        .filter(|t| t.from == address || t.to.contains(&address) || t.sasl == address)
        .filter(|t| {
            peer.is_none_or(|p| matches_peer(&t.from, p) || t.to.iter().any(|a| matches_peer(a, p)))
        })
        .map(|mut t| {
            // Sent by this address (or by a mail app logged in as it, for
            // example through an alias), unless it is also a recipient.
            let sent_by = t.from == address || t.sasl == address;
            let to_me = t.to.contains(&address) && t.from != address;
            t.direction = if (sent_by && !to_me) || (t.via == "mail-app" && t.queue_id.is_empty()) {
                "out".into()
            } else {
                "in".into()
            };
            if t.status != "rejected" {
                let mine: Vec<&RcptResult> = t
                    .results
                    .iter()
                    .filter(|r| t.direction == "out" || r.to == address)
                    .collect();
                let worst = mine
                    .iter()
                    .map(|r| {
                        let local = r.relay.contains("dovecot-lmtp")
                            || r.relay.contains("private/")
                            || r.relay == "virtual"
                            || r.relay == "local";
                        let s = match r.status.as_str() {
                            "sent" if local && r.folder.to_ascii_lowercase().ends_with("junk") => {
                                "junk"
                            }
                            "sent" if local => "delivered",
                            other => other,
                        };
                        (status_rank(s), s.to_string(), r.reply.clone())
                    })
                    .max_by_key(|x| x.0);
                match worst {
                    Some((_, s, reply)) => {
                        t.status = s;
                        if status_rank(&t.status) >= 4 {
                            t.reply = reply;
                        }
                    }
                    None if t.held => t.status = "held".into(),
                    None => t.status = "queued".into(),
                }
            }
            t.explanation = explain(&t);
            t
        })
        .collect();
    messages.sort_by_key(|m| std::cmp::Reverse(m.ts));
    messages.truncate(max_messages);

    let mut logins: Vec<LoginFailure> = logins.into_values().map(|x| x.2).collect();
    logins.sort_by(|a, b| b.count.cmp(&a.count).then(b.last.cmp(&a.last)));
    TraceReport {
        address,
        messages,
        logins,
        lines_read: lines.len(),
        truncated: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pf(ts: i64, prog: &str, msg: &str) -> LogLine {
        LogLine {
            ts,
            ident: format!("postfix/{prog}"),
            msg: msg.into(),
        }
    }
    fn dv(ts: i64, msg: &str) -> LogLine {
        LogLine {
            ts,
            ident: "dovecot".into(),
            msg: msg.into(),
        }
    }

    fn sample() -> (Vec<LogLine>, HashMap<String, SpamVerdict>) {
        let lines = vec![
            // 1. Incoming, delivered to the inbox.
            pf(100, "smtpd", "4A1B2C3D4E: client=mail-sor-f41.google.com[209.85.220.41]"),
            pf(100, "cleanup", "4A1B2C3D4E: message-id=<m1@gmail.com>"),
            pf(100, "qmgr", "4A1B2C3D4E: from=<friend@gmail.com>, size=1200, nrcpt=1 (queue active)"),
            pf(101, "lmtp", "4A1B2C3D4E: to=<info@example.com>, relay=mx.example.com[private/dovecot-lmtp], delay=0.1, delays=0/0/0/0.1, dsn=2.0.0, status=sent (250 2.0.0 <info@example.com> x Saved)"),
            dv(101, "lmtp(info@example.com)<1><s>: sieve: msgid=<m1@gmail.com>: stored mail into mailbox 'INBOX'"),
            // 2. Incoming spam filed into Junk.
            pf(200, "smtpd", "5B2C3D4E5F: client=unknown[203.0.113.9]"),
            pf(200, "cleanup", "5B2C3D4E5F: message-id=<m2@shop.example>"),
            pf(200, "qmgr", "5B2C3D4E5F: from=<deals@shop.example>, size=900, nrcpt=1 (queue active)"),
            pf(201, "lmtp", "5B2C3D4E5F: to=<info@example.com>, relay=mx.example.com[private/dovecot-lmtp], delay=0.1, delays=0/0/0/0.1, dsn=2.0.0, status=sent (250 2.0.0 <info@example.com> y Saved)"),
            dv(201, "lmtp(info@example.com)<1><s>: sieve: msgid=<m2@shop.example>: stored mail into mailbox 'INBOX.Junk'"),
            // 3. Refused: blocked by the owner.
            pf(300, "smtpd", "6C3D4E5F6A: client=unknown[198.51.100.5]"),
            pf(300, "cleanup", "6C3D4E5F6A: milter-reject: END-OF-MESSAGE from unknown[198.51.100.5]: 5.7.1 Sender blocked by the recipient; from=<spammer@bad.example> to=<info@example.com> proto=ESMTP helo=<x>"),
            // 4. Refused before queueing: no such mailbox.
            pf(400, "smtpd", "NOQUEUE: reject: RCPT from unknown[198.51.100.6]: 550 5.1.1 <sales@example.com>: Recipient address rejected: User unknown in virtual mailbox table; from=<a@x.example> to=<sales@example.com> proto=ESMTP helo=<x>"),
            // 5. Outgoing from a mail app, deferred by Gmail.
            pf(500, "smtpd", "7D4E5F6A7B: client=unknown[192.0.2.50], sasl_method=PLAIN, sasl_username=info@example.com"),
            pf(500, "qmgr", "7D4E5F6A7B: from=<info@example.com>, size=500, nrcpt=1 (queue active)"),
            pf(530, "smtp", "7D4E5F6A7B: to=<bob@gmail.com>, relay=gmail-smtp-in.l.google.com[142.250.1.26]:25, delay=30, delays=0/0/0.5/29, dsn=4.7.28, status=deferred (host gmail-smtp-in.l.google.com[142.250.1.26] said: 421-4.7.28 Our system has detected an unusual rate of unsolicited mail originating from your IP address. (in reply to end of DATA command))"),
            // 6. Outgoing from a website, bounced for DMARC.
            pf(600, "pickup", "8E5F6A7B8C: uid=40001 from=<info@example.com>"),
            pf(600, "qmgr", "8E5F6A7B8C: from=<info@example.com>, size=500, nrcpt=1 (queue active)"),
            pf(601, "smtp", "8E5F6A7B8C: to=<carol@outlook.com>, relay=outlook-com.olc.protection.outlook.com[52.101.1.1]:25, delay=1, delays=0/0/0.5/0.5, dsn=5.7.26, status=bounced (host outlook said: 550 5.7.26 Unauthenticated email from example.com is not accepted due to domain's DMARC policy (in reply to end of DATA command))"),
            // 7. Delivered fine to the outside.
            pf(700, "qmgr", "9F6A7B8C9D: from=<info@example.com>, size=500, nrcpt=1 (queue active)"),
            pf(701, "smtp", "9F6A7B8C9D: to=<dan@partner.example>, relay=mx.partner.example[192.0.2.9]:25, delay=1, delays=0/0/0.5/0.5, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as XYZ)"),
            // 8. Mailbox full on local delivery.
            pf(800, "qmgr", "AB7B8C9DAE: from=<x@y.example>, size=500, nrcpt=1 (queue active)"),
            pf(801, "lmtp", "AB7B8C9DAE: to=<info@example.com>, relay=mx.example.com[private/dovecot-lmtp], delay=1, delays=0/0/0/1, dsn=4.2.2, status=deferred (host mx.example.com[private/dovecot-lmtp] said: 452 4.2.2 <info@example.com> Quota exceeded (mailbox for user is full) (in reply to end of DATA command))"),
            // From the live run: a mail app without login, a spoofed sender,
            // mail sent through an alias, and held mail (only two lines).
            LogLine { ts: 860, ident: "postfix/submission/smtpd".into(), msg: "NOQUEUE: reject: RCPT from localhost[127.0.0.1]: 554 5.7.1 <localhost[127.0.0.1]>: Client host rejected: Access denied; from=<info@example.com> to=<x@elsewhere.example> proto=ESMTP helo=<h>".into() },
            LogLine { ts: 861, ident: "postfix/submission/smtpd".into(), msg: "NOQUEUE: reject: RCPT from localhost[127.0.0.1]: 553 5.7.1 <boss@other.example>: Sender address rejected: not owned by user info@example.com; from=<boss@other.example> to=<info@example.com> proto=ESMTP helo=<h>".into() },
            LogLine { ts: 862, ident: "postfix/submission/smtpd".into(), msg: "6536D58500: client=localhost[127.0.0.1], sasl_method=PLAIN, sasl_username=info@example.com".into() },
            pf(862, "qmgr", "6536D58500: from=<sales@example.com>, size=500, nrcpt=1 (queue active)"),
            pf(863, "lmtp", "6536D58500: to=<x@junky.example>, relay=mx[private/dovecot-lmtp], delay=1, delays=0/0/0/1, dsn=2.0.0, status=sent (250 2.0.0 <x@junky.example> Saved)"),
            LogLine { ts: 864, ident: "postfix/submission/smtpd".into(), msg: "CFB2258500: client=localhost[127.0.0.1], sasl_method=PLAIN, sasl_username=info@example.com".into() },
            pf(864, "cleanup", "CFB2258500: message-id=<s1@example.com>"),
            // Unrelated noise and other people's mail.
            pf(900, "smtpd", "warning: hostname x does not resolve to address 203.0.113.1"),
            pf(901, "qmgr", "BC8C9DAEBF: from=<other@example.org>, size=1, nrcpt=1 (queue active)"),
            pf(902, "smtp", "BC8C9DAEBF: to=<someone@else.example>, relay=x[192.0.2.1]:25, delay=1, delays=0/0/0/0, dsn=2.0.0, status=sent (250 ok)"),
            // Failed logins.
            dv(950, "auth: passwd-file(info@example.com,192.0.2.77,<abc>): Password mismatch"),
            dv(951, "auth: passwd-file(info@example.com,192.0.2.77,<abd>): Password mismatch"),
            dv(952, "imap-login: Login aborted: Logged out (auth failed, 1 attempts in 2 secs) (auth_failed): user=<info@example.com>, method=PLAIN, rip=192.0.2.88, lip=192.0.2.1, session=<x>"),
            dv(953, "auth: passwd-file(other@example.com,192.0.2.77): unknown user"),
            dv(954, "auth(info@example.com,192.0.2.99,sasl:plain)<7rwu>: adios: Password mismatch"),
            dv(955, "auth-worker(info@example.com,192.0.2.99)<730><s>: request [1]: passwd: unknown user"),
        ];
        let spam = parse_rspamd_log(
            "2026-12-14 10:00:00 #1(normal) <a1>; task; rspamd_task_write_log: id: <m2@shop.example>, qid: <5B2C3D4E5F>, ip: 203.0.113.9, from: <deals@shop.example>, (default: F (add header): [8.20/15.00] [RBL_SPAMHAUS_PBL(2.00){9.113.0.203.zen.spamhaus.org : 127.0.0.10;},DBL_SPAM(6.50){shop.example:url;},MIME_GOOD(-0.10){text/plain;}]), len: 900, time: 50.1ms, dns req: 20, digest: <d>, rcpts: <info@example.com>, mime_rcpts: <info@example.com>\n\
             2026-12-14 10:00:01 #1(normal) <a2>; task; rspamd_task_write_log: id: <m3@bad.example>, qid: <6C3D4E5F6A>, ip: 198.51.100.5, from: <spammer@bad.example>, (default: T (reject): [0.00/15.00] [ADIOS_USER_BLOCK(0.00){@bad.example;},LOCAL_OUTBOUND(0.00){}]), len: 184, time: 10.2ms\n\
             noise line\n",
        );
        (lines, spam)
    }

    #[test]
    fn traces_every_kind_of_message() {
        let (lines, spam) = sample();
        let r = build_report(&lines, &spam, "Info@Example.com", None, 50);
        let by: HashMap<&str, &MailTrace> = r
            .messages
            .iter()
            .map(|m| {
                (
                    if m.queue_id.is_empty() {
                        "NOQUEUE"
                    } else {
                        m.queue_id.as_str()
                    },
                    m,
                )
            })
            .collect();
        assert_eq!(r.messages.len(), 11, "{:#?}", r.messages);
        assert!(!r.messages.iter().any(|m| m.from == "other@example.org"));
        assert!(
            r.messages.windows(2).all(|w| w[0].ts >= w[1].ts),
            "newest first"
        );

        let m = by["4A1B2C3D4E"];
        assert_eq!(
            (
                m.direction.as_str(),
                m.status.as_str(),
                m.explanation.level.as_str()
            ),
            ("in", "delivered", "ok")
        );
        assert_eq!(m.results[0].folder, "INBOX");

        let m = by["5B2C3D4E5F"];
        assert_eq!(m.status, "junk");
        assert_eq!(m.spam.as_ref().unwrap().action, "add header");
        assert!((m.spam.as_ref().unwrap().score - 8.2).abs() < 0.01);
        assert_eq!(m.explanation.action, "allow-sender");
        assert!(
            m.explanation.detail.contains("public spam blocklist"),
            "{:?}",
            m.explanation
        );

        let m = by["6C3D4E5F6A"];
        assert_eq!(
            (m.status.as_str(), m.from.as_str()),
            ("rejected", "spammer@bad.example")
        );
        assert_eq!(
            (
                m.explanation.action.as_str(),
                m.explanation.action_value.as_str()
            ),
            ("unblock-sender", "@bad.example")
        );

        // Mail refused before it was queued shows up for the address it was for.
        let app = r
            .messages
            .iter()
            .find(|m| m.reply.contains("Client host rejected"))
            .unwrap();
        assert_eq!(
            (app.direction.as_str(), app.via.as_str()),
            ("out", "mail-app")
        );
        assert!(
            app.explanation.headline.contains("did not log in"),
            "{:?}",
            app.explanation
        );
        let spoof = r
            .messages
            .iter()
            .find(|m| m.reply.contains("not owned by user"))
            .unwrap();
        assert_eq!(spoof.direction, "out");
        assert_eq!(
            spoof.explanation.headline,
            "Refused: info@example.com may not send as boss@other.example"
        );
        let alias = by["6536D58500"];
        assert_eq!(
            (alias.direction.as_str(), alias.status.as_str()),
            ("out", "delivered")
        );
        assert_eq!(alias.explanation.headline, "Delivered to x@junky.example");
        let held = by["CFB2258500"];
        assert_eq!(
            (held.direction.as_str(), held.status.as_str()),
            ("out", "queued")
        );
        assert!(held
            .explanation
            .headline
            .starts_with("Accepted, not sent yet: mail from a mail app"));
        // sales@ sent mail through the alias and got refused mail before it
        // was queued; both show up for sales@.
        let sales = build_report(&lines, &spam, "sales@example.com", None, 50);
        assert_eq!(sales.messages.len(), 2);
        let refused = sales
            .messages
            .iter()
            .find(|m| m.status == "rejected")
            .unwrap();
        assert!(refused.explanation.headline.contains("no mailbox"));

        let m = by["7D4E5F6A7B"];
        assert_eq!(
            (m.direction.as_str(), m.status.as_str(), m.via.as_str()),
            ("out", "deferred", "mail-app")
        );
        assert_eq!(m.explanation.level, "wait");
        assert!(m.reply.contains("421-4.7.28"));

        let m = by["8E5F6A7B8C"];
        assert_eq!((m.status.as_str(), m.via.as_str()), ("bounced", "website"));
        assert_eq!(m.explanation.action, "fix-dns");

        assert_eq!(by["9F6A7B8C9D"].status, "sent");
        let m = by["AB7B8C9DAE"];
        assert_eq!(
            (m.status.as_str(), m.explanation.action.as_str()),
            ("deferred", "mailbox-settings")
        );
        assert!(m.explanation.fix.contains("mailbox is full"));

        assert_eq!(r.logins.len(), 3, "{:?}", r.logins);
        let ip = |a: &str| r.logins.iter().find(|l| l.ip == a).unwrap();
        assert_eq!(
            (ip("192.0.2.77").count, ip("192.0.2.77").reason.as_str()),
            (2, "wrong password")
        );
        assert_eq!(
            (ip("192.0.2.88").count, ip("192.0.2.88").service.as_str()),
            (1, "imap")
        );
        assert_eq!(
            (ip("192.0.2.99").count, ip("192.0.2.99").reason.as_str()),
            (1, "wrong password")
        );
        assert_eq!(r.logins[0].ip, "192.0.2.77", "most attempts first");
    }

    #[test]
    fn narrows_to_one_peer() {
        let (lines, spam) = sample();
        let r = build_report(&lines, &spam, "info@example.com", Some("@gmail.com"), 50);
        let ids: Vec<&str> = r.messages.iter().map(|m| m.queue_id.as_str()).collect();
        assert_eq!(ids, vec!["7D4E5F6A7B", "4A1B2C3D4E"]);
        let r = build_report(
            &lines,
            &spam,
            "info@example.com",
            Some("dan@partner.example"),
            50,
        );
        assert_eq!(r.messages.len(), 1);
        let r = build_report(&lines, &spam, "info@example.com", None, 2);
        assert_eq!(r.messages.len(), 2);
    }

    /// Real Postfix, Dovecot and Rspamd logs from lab/mail_spam_live.py,
    /// converted to journal JSON: ADIOS_TRACE_FIXTURE=<dir> cargo test -- --ignored
    #[test]
    #[ignore]
    fn real_mail_logs() {
        let Ok(dir) = std::env::var("ADIOS_TRACE_FIXTURE") else {
            return;
        };
        let journal = std::fs::read_to_string(format!("{dir}/journal.jsonl")).unwrap();
        let rspamd = std::fs::read_to_string(format!("{dir}/rspamd.log")).unwrap_or_default();
        let (lines, spam) = (parse_journal_json(&journal), parse_rspamd_log(&rspamd));
        let info = build_report(&lines, &spam, "info@example.com", None, 50);
        let junky = build_report(&lines, &spam, "info@junky.example", None, 50);
        for r in [&info, &junky] {
            for m in &r.messages {
                println!(
                    "{} {} {} -> {:?}: {} | {}",
                    m.queue_id, m.direction, m.from, m.to, m.status, m.explanation.headline
                );
            }
            println!("logins: {:?}", r.logins);
        }
        let blocked = info
            .messages
            .iter()
            .find(|m| m.from == "spammer@bad.example")
            .expect("blocked mail traced");
        assert_eq!(
            (blocked.status.as_str(), blocked.explanation.action.as_str()),
            ("rejected", "unblock-sender")
        );
        assert_eq!(blocked.explanation.action_value, "spammer@bad.example");
        let normal = info
            .messages
            .iter()
            .find(|m| m.from == "a@x.example" && m.status == "delivered")
            .expect("normal mail traced");
        assert_eq!(normal.results[0].folder, "INBOX");
        let spam_msg = junky
            .messages
            .iter()
            .find(|m| m.status == "junk")
            .expect("spam traced into Junk");
        assert_eq!(
            spam_msg.spam.as_ref().map(|s| s.action.as_str()),
            Some("add header")
        );
        // One wrong password logs an auth line and an IMAP line: one attempt.
        assert_eq!(info.logins.len(), 1, "{:?}", info.logins);
        let l = &info.logins[0];
        assert_eq!(
            (l.count, l.service.as_str(), l.reason.as_str()),
            (1, "imap", "wrong password")
        );
    }

    #[test]
    fn trace_requests_stay_in_the_account() {
        let doms = vec!["example.com".to_string()];
        assert_eq!(
            validate_trace(&doms, "Info@Example.com", Some("Gmail.com"), 24).unwrap(),
            (
                "info@example.com".to_string(),
                Some("@gmail.com".to_string())
            )
        );
        assert!(validate_trace(&doms, "info@other.example", None, 24).is_err());
        assert!(validate_trace(&doms, "info@example.com", None, 0).is_err());
        assert!(validate_trace(&doms, "info@example.com", None, 73).is_err());
        assert!(validate_trace(&doms, "info@example.com", Some("a b"), 1).is_err());
    }

    #[test]
    fn reads_journal_json_and_skips_noise() {
        let raw = concat!(
            r#"{"__REALTIME_TIMESTAMP":"1765700000123456","SYSLOG_IDENTIFIER":"postfix/qmgr","MESSAGE":"4A1B2C3D4E: removed"}"#,
            "\n",
            r#"{"__REALTIME_TIMESTAMP":"1765700001000000","SYSLOG_IDENTIFIER":"dovecot","MESSAGE":[1,2,3]}"#,
            "\nnot json\n"
        );
        let l = parse_journal_json(raw);
        assert_eq!(
            l,
            vec![LogLine {
                ts: 1765700000,
                ident: "postfix/qmgr".into(),
                msg: "4A1B2C3D4E: removed".into()
            }]
        );
        for (msg, want) in [
            ("4A1B2C3D4E: removed", Some("4A1B2C3D4E")),
            ("4dQx3x1Kc9zJr9X: to=<a@b>", Some("4dQx3x1Kc9zJr9X")),
            ("warning: something: else", None),
            ("NOQUEUE: reject: x", None),
            ("statistics: max connection", None),
        ] {
            assert_eq!(split_qid(msg).map(|x| x.0), want, "{msg}");
        }
    }
}
