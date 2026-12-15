//! Mail filters and autoreplies for one mailbox, rendered as a Sieve script
//! that Dovecot (Pigeonhole) runs on delivery.
//!
//! The panel describes simple rules; this module turns them into Sieve with
//! strict validation and escaping, so no user text can change the script.

use crate::mail::validate_mail_local_part;
use crate::validate::normalize_domain;
use crate::Result;
use serde::{Deserialize, Serialize};

/// Most rules one mailbox may have.
pub const MAX_RULES: usize = 50;
const MAX_VALUE: usize = 200;
const MAX_MESSAGE: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FilterField {
    From,
    /// To or Cc.
    To,
    Subject,
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FilterOp {
    Contains,
    /// The whole address (From, To) or the whole subject.
    Is,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FilterAction {
    /// Move to a folder and stop.
    Move,
    /// Put a copy in a folder; the message also stays in the inbox.
    Copy,
    /// Send to another address instead and stop.
    Forward,
    /// Send a copy to another address; the message is also kept.
    ForwardCopy,
    /// Delete and stop.
    Discard,
    /// Mark as read.
    MarkRead,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct FilterRule {
    pub field: FilterField,
    pub op: FilterOp,
    pub value: String,
    pub action: FilterAction,
    /// Folder for move and copy, address for forward.
    #[serde(default)]
    pub target: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct Autoreply {
    pub enabled: bool,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub message: String,
    /// Reply to the same sender at most once in this many days.
    #[serde(default = "default_days")]
    pub days: u32,
    /// First and last day (YYYY-MM-DD, server time); empty means always.
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub end: String,
}

fn default_days() -> u32 {
    1
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct MailFilters {
    #[serde(default)]
    pub rules: Vec<FilterRule>,
    #[serde(default)]
    pub autoreply: Option<Autoreply>,
}

impl MailFilters {
    /// True when there is nothing to run, so no script is needed.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && !self.autoreply.as_ref().is_some_and(|a| a.enabled)
    }
}

/// A Sieve quoted string. Control characters are refused.
fn quoted(s: &str, what: &str) -> Result<String> {
    if s.chars().any(|c| c.is_control()) {
        return Err(format!("{what} may not contain line breaks or control characters").into());
    }
    Ok(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// A Sieve multi-line string (`text:` ... `.`), dot-stuffed.
fn multiline(s: &str) -> Result<String> {
    if s.chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err("the autoreply message may not contain control characters".into());
    }
    let mut out = String::from("text:\n");
    for line in s.replace("\r\n", "\n").replace('\r', "\n").lines() {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(".\n");
    Ok(out)
}

/// A Maildir++ folder below the inbox: "Work", "Clients.Acme".
fn folder(name: &str) -> Result<String> {
    let n = name.trim();
    let n = n.strip_prefix("INBOX.").unwrap_or(n);
    let ok = !n.is_empty()
        && n.len() <= 100
        && !n.starts_with('.')
        && !n.ends_with('.')
        && !n.contains("..")
        && !n.eq_ignore_ascii_case("inbox")
        && n.chars().all(|c| c.is_alphanumeric() || " -_.".contains(c));
    if !ok {
        return Err(format!(
            "{name:?} is not a folder name (letters, digits, spaces, - _ and . between levels)"
        )
        .into());
    }
    Ok(format!("INBOX.{n}"))
}

fn address(raw: &str) -> Result<String> {
    let a = raw.trim().to_ascii_lowercase();
    let (local, dom) = a
        .split_once('@')
        .ok_or("forwarding needs an email address")?;
    validate_mail_local_part(local)?;
    Ok(format!("{local}@{}", normalize_domain(dom)?))
}

fn date(s: &str) -> Result<Option<String>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let b = s.as_bytes();
    let ok = s.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && s.chars()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        && (1..=12).contains(&s[5..7].parse::<u32>().unwrap_or(0))
        && (1..=31).contains(&s[8..10].parse::<u32>().unwrap_or(0));
    if !ok {
        return Err(format!("{s:?} is not a date (YYYY-MM-DD)").into());
    }
    Ok(Some(s.to_string()))
}

fn test(rule: &FilterRule) -> Result<String> {
    let v = rule.value.trim();
    if v.is_empty() || v.chars().count() > MAX_VALUE {
        return Err("each rule needs a value of 1 to 200 characters".into());
    }
    let v = quoted(v, "a rule's value")?;
    Ok(match (rule.field, rule.op) {
        (FilterField::From, FilterOp::Contains) => format!("header :contains \"from\" {v}"),
        (FilterField::To, FilterOp::Contains) => format!("header :contains [\"to\", \"cc\"] {v}"),
        (FilterField::From, FilterOp::Is) => format!("address :all :is \"from\" {v}"),
        (FilterField::To, FilterOp::Is) => format!("address :all :is [\"to\", \"cc\"] {v}"),
        (FilterField::Subject, FilterOp::Contains) => format!("header :contains \"subject\" {v}"),
        (FilterField::Subject, FilterOp::Is) => format!("header :is \"subject\" {v}"),
        (FilterField::Body, FilterOp::Contains) => format!("body :text :contains {v}"),
        (FilterField::Body, FilterOp::Is) => {
            return Err("the body can only be searched with \"contains\"".into())
        }
    })
}

fn action(rule: &FilterRule) -> Result<String> {
    Ok(match rule.action {
        FilterAction::Move => format!(
            "fileinto :create {};\n    stop;",
            quoted(&folder(&rule.target)?, "folder")?
        ),
        FilterAction::Copy => format!(
            "fileinto :copy :create {};",
            quoted(&folder(&rule.target)?, "folder")?
        ),
        FilterAction::Forward => format!(
            "redirect {};\n    stop;",
            quoted(&address(&rule.target)?, "address")?
        ),
        FilterAction::ForwardCopy => format!(
            "redirect :copy {};",
            quoted(&address(&rule.target)?, "address")?
        ),
        FilterAction::Discard => "discard;\n    stop;".into(),
        FilterAction::MarkRead => "addflag \"\\\\Seen\";".into(),
    })
}

/// Renders the mailbox's Sieve script. `mailbox` is the full address; the
/// autoreply answers mail sent to it.
pub fn render_sieve(filters: &MailFilters, mailbox: &str) -> Result<String> {
    if filters.rules.len() > MAX_RULES {
        return Err("a mailbox can have at most 50 rules".into());
    }
    let mailbox = address(mailbox)?;
    let mut body = String::new();
    let mut needs = vec!["fileinto", "mailbox", "copy", "imap4flags"];

    // The autoreply comes first: rules below may stop processing.
    if let Some(a) = filters.autoreply.as_ref().filter(|a| a.enabled) {
        if !(1..=30).contains(&a.days) {
            return Err("the autoreply interval must be 1 to 30 days".into());
        }
        let subject = a.subject.trim();
        if subject.is_empty() || subject.chars().count() > MAX_VALUE {
            return Err("the autoreply needs a subject of 1 to 200 characters".into());
        }
        if a.message.trim().is_empty() || a.message.chars().count() > MAX_MESSAGE {
            return Err("the autoreply needs a message of 1 to 4000 characters".into());
        }
        needs.push("vacation");
        let reply = format!(
            "vacation :days {} :subject {} :addresses [{}]\n{};\n",
            a.days,
            quoted(subject, "the autoreply subject")?,
            quoted(&mailbox, "address")?,
            multiline(&a.message)?
        );
        let (start, end) = (date(&a.start)?, date(&a.end)?);
        if let (Some(s), Some(e)) = (&start, &end) {
            if s > e {
                return Err("the autoreply ends before it starts".into());
            }
        }
        let mut when = Vec::new();
        if let Some(s) = start {
            when.push(format!("currentdate :value \"ge\" \"date\" \"{s}\""));
        }
        if let Some(e) = end {
            when.push(format!("currentdate :value \"le\" \"date\" \"{e}\""));
        }
        body.push_str("# Autoreply\n");
        if when.is_empty() {
            body.push_str(&reply);
        } else {
            needs.extend(["date", "relational"]);
            body.push_str(&format!("if allof ({}) {{\n{reply}}}\n", when.join(", ")));
        }
    }

    for (i, rule) in filters.rules.iter().enumerate() {
        if rule.field == FilterField::Body && !needs.contains(&"body") {
            needs.push("body");
        }
        body.push_str(&format!(
            "# Rule {}\nif {} {{\n    {}\n}}\n",
            i + 1,
            test(rule).map_err(|e| format!("rule {}: {e}", i + 1))?,
            action(rule).map_err(|e| format!("rule {}: {e}", i + 1))?
        ));
    }
    let req: Vec<String> = needs.iter().map(|n| format!("\"{n}\"")).collect();
    Ok(format!(
        "# AdiosPanel: filters for {mailbox}. Managed by the panel; changes made here are replaced.\nrequire [{}];\n{body}",
        req.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        field: FilterField,
        op: FilterOp,
        value: &str,
        action: FilterAction,
        target: &str,
    ) -> FilterRule {
        FilterRule {
            field,
            op,
            value: value.into(),
            action,
            target: target.into(),
        }
    }

    pub fn sample() -> MailFilters {
        use FilterAction::*;
        use FilterField::*;
        use FilterOp::*;
        MailFilters {
            rules: vec![
                rule(From, Is, "boss@corp.example", Move, "Work"),
                rule(Subject, Contains, "invoice", Copy, "Finance.2026"),
                rule(From, Contains, "noise.example", Discard, ""),
                rule(To, Contains, "team@", ForwardCopy, "Partner@Other.Example"),
                rule(Body, Contains, "unsubscribe", MarkRead, ""),
            ],
            autoreply: Some(Autoreply {
                enabled: true,
                subject: "Away until Monday".into(),
                message: "Hello,\r\n.I am away.\n\"Thanks\" \\ team".into(),
                days: 2,
                start: "2026-12-20".into(),
                end: "2026-12-31".into(),
            }),
        }
    }

    #[test]
    fn renders_rules_and_autoreply() {
        let s = render_sieve(&sample(), "Info@Example.com").unwrap();
        assert!(s.starts_with("# AdiosPanel: filters for info@example.com."));
        assert!(s.contains("require [\"fileinto\", \"mailbox\", \"copy\", \"imap4flags\", \"vacation\", \"date\", \"relational\", \"body\"];"));
        assert!(s.contains("if address :all :is \"from\" \"boss@corp.example\" {\n    fileinto :create \"INBOX.Work\";\n    stop;\n}"));
        assert!(s.contains("fileinto :copy :create \"INBOX.Finance.2026\";"));
        assert!(s.contains("redirect :copy \"partner@other.example\";"));
        assert!(s.contains("addflag \"\\\\Seen\";"));
        assert!(s.contains("if allof (currentdate :value \"ge\" \"date\" \"2026-12-20\", currentdate :value \"le\" \"date\" \"2026-12-31\") {\nvacation :days 2 :subject \"Away until Monday\" :addresses [\"info@example.com\"]\ntext:\nHello,\n..I am away.\n\"Thanks\" \\ team\n.\n;\n}"));
        assert!(s.find("# Autoreply").unwrap() < s.find("# Rule 1").unwrap());
        let empty = MailFilters::default();
        assert!(empty.is_empty());
        assert_eq!(
            render_sieve(&empty, "a@b.example").unwrap(),
            "# AdiosPanel: filters for a@b.example. Managed by the panel; changes made here are replaced.\nrequire [\"fileinto\", \"mailbox\", \"copy\", \"imap4flags\"];\n"
        );
    }

    #[test]
    fn user_text_cannot_break_out() {
        let mut f = MailFilters {
            rules: vec![rule(
                FilterField::Subject,
                FilterOp::Contains,
                "x\" { discard; } if true { \"",
                FilterAction::MarkRead,
                "",
            )],
            autoreply: None,
        };
        let s = render_sieve(&f, "a@b.example").unwrap();
        assert!(s.contains("header :contains \"subject\" \"x\\\" { discard; } if true { \\\"\""));
        for bad in [
            rule(
                FilterField::Subject,
                FilterOp::Contains,
                "line\nbreak",
                FilterAction::MarkRead,
                "",
            ),
            rule(
                FilterField::Subject,
                FilterOp::Contains,
                "",
                FilterAction::MarkRead,
                "",
            ),
            rule(
                FilterField::From,
                FilterOp::Is,
                "a@b",
                FilterAction::Move,
                "../etc",
            ),
            rule(
                FilterField::From,
                FilterOp::Is,
                "a@b",
                FilterAction::Move,
                "INBOX",
            ),
            rule(
                FilterField::From,
                FilterOp::Is,
                "a@b",
                FilterAction::Move,
                "Work\"; discard",
            ),
            rule(
                FilterField::From,
                FilterOp::Is,
                "a@b",
                FilterAction::Forward,
                "not an address",
            ),
            rule(
                FilterField::Body,
                FilterOp::Is,
                "x",
                FilterAction::MarkRead,
                "",
            ),
        ] {
            f.rules = vec![bad.clone()];
            assert!(render_sieve(&f, "a@b.example").is_err(), "{bad:?}");
        }
        f.rules = (0..=MAX_RULES)
            .map(|_| {
                rule(
                    FilterField::Subject,
                    FilterOp::Contains,
                    "x",
                    FilterAction::MarkRead,
                    "",
                )
            })
            .collect();
        assert!(render_sieve(&f, "a@b.example").is_err());
        let mut a = sample();
        a.rules.clear();
        for (start, end) in [
            ("2026-13-01", ""),
            ("2026-12-31", "2026-12-01"),
            ("tomorrow", ""),
        ] {
            let ar = a.autoreply.as_mut().unwrap();
            ar.start = start.into();
            ar.end = end.into();
            assert!(render_sieve(&a, "a@b.example").is_err(), "{start} {end}");
        }
        a.autoreply.as_mut().unwrap().message = "bad \u{0}".into();
        a.autoreply.as_mut().unwrap().start.clear();
        a.autoreply.as_mut().unwrap().end.clear();
        assert!(render_sieve(&a, "a@b.example").is_err());
    }

    /// Writes rendered scripts for the live test (sievec checks them):
    /// ADIOS_SIEVE_OUT=<dir> cargo test -- --ignored write_sieve_samples
    #[test]
    #[ignore]
    fn write_sieve_samples() {
        let Ok(dir) = std::env::var("ADIOS_SIEVE_OUT") else {
            return;
        };
        std::fs::write(
            format!("{dir}/sample.sieve"),
            render_sieve(&sample(), "info@example.com").unwrap(),
        )
        .unwrap();
        let mut always = sample();
        always.autoreply.as_mut().unwrap().start.clear();
        always.autoreply.as_mut().unwrap().end.clear();
        std::fs::write(
            format!("{dir}/always.sieve"),
            render_sieve(&always, "info@example.com").unwrap(),
        )
        .unwrap();
    }
}
