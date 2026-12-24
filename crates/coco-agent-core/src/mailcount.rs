//! Counts the messages each account hands to Postfix, for the usage report.
//!
//! Postfix logs one line for every message it takes in: from a mail app or
//! webmail with the login (`client=..., sasl_username=info@example.com`),
//! from a website's `sendmail` with the user (`uid=40001 from=<...>`).
//! Mail that comes in from other servers has neither, so forwarded mail does
//! not count as sent.

use crate::mailtrace::split_qid;
use crate::state::{AccountStatus, StoreSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// The Postfix programs that write these lines: the two ports that need a
/// login, and the one that takes in what `sendmail` leaves.
pub const MAIL_IDENTS: [&str; 3] = [
    "postfix/submission/smtpd",
    "postfix/smtps/smtpd",
    "postfix/pickup",
];

/// Mail counters kept between usage runs.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MailLedger {
    /// The journal's position after the last entry read; empty before it.
    pub cursor: String,
    /// Unix time to read from while there is no position.
    pub since: u64,
    /// Messages per account so far. They only ever go up.
    pub accounts: BTreeMap<String, u64>,
}

/// The account that handed over the message a log line is about.
fn sender_of<'a>(
    msg: &str,
    by_uid: &HashMap<u32, &'a str>,
    domains: &'a HashMap<String, String>,
) -> Option<&'a str> {
    let (_, rest) = split_qid(msg)?;
    if let Some(uid) = rest.strip_prefix("uid=") {
        return by_uid.get(&uid.split(' ').next()?.parse().ok()?).copied();
    }
    let login = rest
        .strip_prefix("client=")?
        .split(", ")
        .find_map(|field| field.strip_prefix("sasl_username="))?;
    let (_, domain) = login.rsplit_once('@')?;
    domains
        .get(&domain.to_ascii_lowercase())
        .map(String::as_str)
}

/// Counts the entries of `journalctl -o json` output into the ledger and
/// moves its position on. A cut-off last line is left for the next read.
///
/// The caller asks the journal for entries of Postfix's own user only:
/// accounts can write lines that look like these.
pub fn accumulate_mail(ledger: &mut MailLedger, raw: &str, snapshot: &StoreSnapshot) {
    let by_uid: HashMap<u32, &str> = snapshot
        .accounts
        .values()
        .filter(|r| r.status != AccountStatus::Terminated)
        .map(|r| (r.uid, r.account.as_str()))
        .collect();
    for line in raw.lines() {
        let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(cursor) = entry["__CURSOR"].as_str() else {
            continue;
        };
        ledger.cursor = cursor.to_string();
        let account = entry["MESSAGE"]
            .as_str()
            .and_then(|msg| sender_of(msg, &by_uid, &snapshot.domains));
        if let Some(account) = account {
            *ledger.accounts.entry(account.to_string()).or_default() += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AccountRecord;
    use serde_json::json;

    fn snapshot() -> StoreSnapshot {
        let mut snap = StoreSnapshot::default();
        for (name, uid, status) in [
            ("alice", 40001, "active"),
            ("bob", 40002, "suspended"),
            ("gone", 40003, "terminated"),
        ] {
            let rec: AccountRecord = serde_json::from_value(json!({
                "account": name, "owner": "seller", "uid": uid, "project": uid + 60000,
                "domain": format!("{name}.test"), "docroot_rel": "public_html", "plan": "starter",
                "shell": "sftp", "status": status, "suspend_reason": "", "keep_dns": false,
                "generation": 1
            }))
            .unwrap();
            snap.accounts.insert(name.into(), rec);
        }
        for (domain, account) in [("example.com", "alice"), ("bob.example", "bob")] {
            snap.domains.insert(domain.into(), account.into());
        }
        snap
    }

    fn journal(messages: &[&str]) -> String {
        messages
            .iter()
            .enumerate()
            .map(|(i, m)| {
                format!(
                    "{}\n",
                    json!({"__CURSOR": format!("s=1;i={i}"), "MESSAGE": m})
                )
            })
            .collect()
    }

    #[test]
    fn counts_each_message_for_the_account_that_sent_it() {
        let snap = snapshot();
        let mut ledger = MailLedger::default();
        accumulate_mail(
            &mut ledger,
            &journal(&[
                // Mail apps and webmail, also with the case the login was typed in.
                "7D4E5F6A7B: client=unknown[192.0.2.50], sasl_method=PLAIN, sasl_username=info@example.com",
                "7D4E5F6A7C: client=localhost[127.0.0.1], sasl_method=LOGIN, sasl_username=Info@Example.COM, sasl_sender=x@bob.example",
                "4bXyZ12Qw3z9: client=x.bob.example[192.0.2.51], sasl_method=PLAIN, sasl_username=me@bob.example",
                // Websites. The sender's address says nothing about who sent it.
                "8E5F6A7B8C: uid=40001 from=<me@bob.example>",
                // Not a hosting account's: the server's own mail, a deleted account's.
                "8E5F6A7B8D: uid=0 from=<root@server.example>",
                "8E5F6A7B8E: uid=40003 from=<a@example.com>",
                // Incoming, refused, and other lines about the same messages.
                "4A1B2C3D4E: client=mail.example.com[209.85.220.41]",
                "NOQUEUE: reject: RCPT from unknown[192.0.2.1]: 554 5.7.1 x; from=<info@example.com> to=<a@b.example>",
                "warning: unknown[192.0.2.1]: SASL PLAIN authentication failed: x, sasl_username=info@example.com",
                "disconnect from unknown[192.0.2.50] ehlo=2 starttls=1 auth=1 mail=1 rcpt=1 data=1 quit=1 commands=8",
                "9E5F6A7B8C: uid=x40001 from=<info@example.com>",
                "9E5F6A7B8D: client=unknown[192.0.2.50], sasl_method=PLAIN, sasl_username=nobody",
                "9E5F6A7B8E: client=unknown[192.0.2.50], sasl_method=PLAIN, sasl_username=x@elsewhere.example",
            ]),
            &snap,
        );
        assert_eq!(
            ledger.accounts,
            BTreeMap::from([("alice".into(), 3), ("bob".into(), 1)])
        );
        assert_eq!(ledger.cursor, "s=1;i=12");
    }

    #[test]
    fn goes_on_where_the_last_read_ended() {
        let snap = snapshot();
        let mut ledger = MailLedger::default();
        let sent = "8E5F6A7B8C: uid=40001 from=<info@example.com>";
        let whole = journal(&[sent, sent]);
        // The second entry was cut off: it is read again from the first's end.
        accumulate_mail(&mut ledger, &whole[..whole.len() - 9], &snap);
        assert_eq!((ledger.accounts["alice"], &*ledger.cursor), (1, "s=1;i=0"));
        // Nothing new, or no text (journald sends bytes that are not UTF-8
        // as numbers): the counts stay, the position moves past the entry.
        accumulate_mail(&mut ledger, "", &snap);
        assert_eq!(ledger.cursor, "s=1;i=0");
        accumulate_mail(
            &mut ledger,
            "{\"__CURSOR\":\"s=1;i=7\",\"MESSAGE\":[56,69]}\nnot json\n",
            &snap,
        );
        assert_eq!((ledger.accounts["alice"], &*ledger.cursor), (1, "s=1;i=7"));
    }
}
