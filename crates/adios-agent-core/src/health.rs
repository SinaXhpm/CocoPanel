//! Host health for the panel's alerts, and the alert mail the agent sends.
//!
//! The panel runs without privileges (no `/home`, no setgid `sendmail`), so
//! the agent reports disk use, failed services and the mail queue, and hands
//! alert mail to the local mail system. Everything here is pure.

use crate::Result;

/// Percent of `part` in `total`, rounded up so 79.1% reads as 80.
pub fn percent(part: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    (part.saturating_mul(100).div_ceil(total)).min(100) as u32
}

fn valid_unit(name: &str) -> bool {
    (1..=256).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-:\\".contains(&b))
        && name.contains('.')
}

/// Unit names from `systemctl list-units --state=failed --plain --no-legend`.
pub fn parse_failed_units(out: &str) -> Vec<String> {
    let mut units: Vec<String> = out
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|u| valid_unit(u))
        .map(String::from)
        .collect();
    units.sort();
    units.dedup();
    units.truncate(50);
    units
}

/// Messages in the mail queue from `postqueue -j` (one JSON object per
/// message): all of them, and those waiting to be retried.
pub fn count_queue(out: &str) -> (u64, u64) {
    let mut total = 0;
    let mut deferred = 0;
    for line in out.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        total += 1;
        if v["queue_name"] == "deferred" {
            deferred += 1;
        }
    }
    (total, deferred)
}

/// A plain mail address, as the panel's alert settings allow.
pub fn validate_address(a: &str) -> Result<()> {
    let ok = (3..=254).contains(&a.len())
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@.-_+".contains(&b))
        && a.matches('@').count() == 1
        && a.split_once('@').is_some_and(|(l, d)| {
            !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.')
        });
    if ok {
        Ok(())
    } else {
        Err(format!("{a:?} is not a mail address").into())
    }
}

/// Checks an alert mail: a few recipients, a one-line subject, a bounded body.
pub fn validate_alert_mail(to: &[String], subject: &str, body: &str) -> Result<()> {
    if to.is_empty() || to.len() > 10 {
        return Err("an alert goes to 1 to 10 addresses".into());
    }
    for a in to {
        validate_address(a)?;
    }
    if subject.is_empty()
        || subject.len() > 200
        || !subject.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err("the subject must be one line of plain text".into());
    }
    if body.len() > 64 << 10 {
        return Err("the message is too long".into());
    }
    Ok(())
}

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// An RFC 5322 date in UTC.
pub fn mail_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = crate::account_backup::civil_from_days(days);
    format!(
        "{}, {d} {} {y} {:02}:{:02}:{:02} +0000",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[(m - 1) as usize],
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// The whole message for `sendmail -i`. Headers come only from checked
/// values; the body is plain UTF-8 text with long lines wrapped.
pub fn render_alert_mail(
    from: &str,
    to: &[String],
    subject: &str,
    body: &str,
    unix: i64,
    message_id: &str,
) -> String {
    let mut out = format!(
        "From: AdiosPanel <{from}>\nTo: {}\nSubject: {subject}\nDate: {}\nMessage-ID: <{message_id}>\n\
MIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\
Auto-Submitted: auto-generated\nX-Auto-Response-Suppress: All\n\n",
        to.join(", "),
        mail_date(unix)
    );
    for line in body.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        let mut rest = line;
        // RFC 5322 caps lines at 998 bytes; wrap on a character boundary.
        while rest.len() > 900 {
            let mut cut = 900;
            while !rest.is_char_boundary(cut) {
                cut -= 1;
            }
            out.push_str(&rest[..cut]);
            out.push('\n');
            rest = &rest[cut..];
        }
        out.push_str(rest);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tool_output() {
        assert_eq!(percent(791, 1000), 80);
        assert_eq!(percent(0, 0), 0);
        let failed =
            "adios-offsite-backup.service loaded failed failed AdiosPanel nightly backup\n\
                      postfix@-.service           loaded failed failed Postfix\n\
                      bad name                    loaded failed failed x\n";
        assert_eq!(
            parse_failed_units(failed),
            vec!["adios-offsite-backup.service", "postfix@-.service"]
        );
        let queue = "{\"queue_name\":\"deferred\",\"queue_id\":\"A1\"}\n{\"queue_name\":\"active\",\"queue_id\":\"B2\"}\nnot json\n";
        assert_eq!(count_queue(queue), (2, 1));
    }

    #[test]
    fn alert_mail_is_safe() {
        let to = vec!["ops@example.com".to_string()];
        assert!(validate_alert_mail(&to, "Disk full", "x").is_ok());
        assert!(validate_alert_mail(&to, "Disk\nBcc: x@y.example", "x").is_err());
        assert!(validate_alert_mail(&["a@b\nBcc: c@d.example".to_string()], "s", "x").is_err());
        assert!(validate_alert_mail(&[], "s", "x").is_err());
        assert!(validate_alert_mail(&to, "s", &"x".repeat(70 << 10)).is_err());
        for bad in [
            "",
            "a",
            "@b.example",
            "a@b",
            "a@@b.example",
            "a b@c.example",
            "a@.example",
        ] {
            assert!(validate_address(bad).is_err(), "{bad}");
        }

        assert_eq!(mail_date(1_797_724_800), "Sun, 20 Dec 2026 00:00:00 +0000");
        let long = "é".repeat(600);
        let m = render_alert_mail(
            "adios-alerts@web1.example",
            &to,
            "Disk full",
            &format!("line one\r\n{long}"),
            1_797_724_800,
            "1.x@web1.example",
        );
        assert!(m.starts_with("From: AdiosPanel <adios-alerts@web1.example>\nTo: ops@example.com\nSubject: Disk full\n"));
        assert!(m.contains("\nAuto-Submitted: auto-generated\n"));
        let body = m.split_once("\n\n").unwrap().1;
        assert!(body.starts_with("line one\n"));
        assert!(body.lines().all(|l| l.len() <= 998));
        assert_eq!(
            body.replace('\n', "").chars().filter(|c| *c == 'é').count(),
            600
        );
    }
}
