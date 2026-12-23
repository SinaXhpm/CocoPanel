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

/// The server's load, CPU, memory and network, for its history. CPU time
/// is in clock ticks and the network in bytes since boot; the panel turns
/// them into rates between samples.
#[derive(Debug, Default, PartialEq, serde::Serialize)]
pub struct HostStats {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    /// Processes and threads.
    pub tasks: u64,
    pub cpus: u64,
    pub cpu_busy_ticks: u64,
    pub cpu_total_ticks: u64,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
}

impl HostStats {
    /// `/proc/loadavg`: `0.52 0.58 0.59 2/1203 12345`.
    pub fn read_loadavg(&mut self, text: &str) {
        let mut f = text.split_whitespace();
        let mut next = || f.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        (self.load1, self.load5, self.load15) = (next(), next(), next());
        self.tasks = text
            .split_whitespace()
            .nth(3)
            .and_then(|v| v.split_once('/'))
            .and_then(|(_, total)| total.parse().ok())
            .unwrap_or(0);
    }

    /// `/proc/stat`: the `cpu` line (user nice system idle iowait irq
    /// softirq steal ...) and one `cpuN` line per core.
    pub fn read_stat(&mut self, text: &str) {
        for line in text.lines() {
            let mut f = line.split_whitespace();
            match f.next() {
                Some("cpu") => {
                    let v: Vec<u64> = f.take(8).map(|x| x.parse().unwrap_or(0)).collect();
                    if v.len() == 8 {
                        let idle = v[3] + v[4];
                        let busy = v[0] + v[1] + v[2] + v[5] + v[6] + v[7];
                        (self.cpu_busy_ticks, self.cpu_total_ticks) = (busy, busy + idle);
                    }
                }
                Some(c) if c.len() > 3 && c.starts_with("cpu") => self.cpus += 1,
                _ => {}
            }
        }
    }

    /// `/proc/meminfo`: `MemTotal:  16314424 kB`.
    pub fn read_meminfo(&mut self, text: &str) {
        for line in text.lines() {
            let Some((key, rest)) = line.split_once(':') else {
                continue;
            };
            let kib: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let bytes = kib.saturating_mul(1024);
            match key {
                "MemTotal" => self.mem_total_bytes = bytes,
                "MemAvailable" => self.mem_available_bytes = bytes,
                "SwapTotal" => self.swap_total_bytes = bytes,
                "SwapFree" => self.swap_free_bytes = bytes,
                _ => {}
            }
        }
    }

    /// `/proc/net/dev`: bytes in and out of the real interfaces. Loopback,
    /// bridges and container links are left out, or traffic would count twice.
    pub fn read_net_dev(&mut self, text: &str) {
        for line in text.lines() {
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if name == "lo"
                || ["veth", "br-", "docker", "podman", "cni", "virbr", "vnet"]
                    .iter()
                    .any(|p| name.starts_with(p))
            {
                continue;
            }
            let v: Vec<u64> = rest
                .split_whitespace()
                .map(|x| x.parse().unwrap_or(0))
                .collect();
            if v.len() >= 9 {
                self.net_rx_bytes += v[0];
                self.net_tx_bytes += v[8];
            }
        }
    }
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

/// Checks an alert mail: a sender's name on one line, a few recipients, a
/// one-line subject, a bounded body.
pub fn validate_alert_mail(
    from_name: &str,
    to: &[String],
    subject: &str,
    body: &str,
) -> Result<()> {
    if from_name.chars().count() > 60 || from_name.chars().any(char::is_control) {
        return Err("the sender's name is one line of at most 60 characters".into());
    }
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

/// The sender for the `From` header: a name in quotes, or RFC 2047 encoded
/// words when it is not plain ASCII. Encoded lines stay within 76 characters.
pub fn from_header(name: &str, address: &str) -> String {
    if name.is_empty() {
        return format!("CocoPanel <{address}>");
    }
    if name.is_ascii() {
        let quoted = name.replace('\\', "\\\\").replace('"', "\\\"");
        return format!("\"{quoted}\" <{address}>");
    }
    let mut words = vec![String::new()];
    for c in name.chars() {
        if words[words.len() - 1].len() + c.len_utf8() > 39 {
            words.push(String::new());
        }
        let last = words.len() - 1;
        words[last].push(c);
    }
    let words: Vec<String> = words
        .iter()
        .map(|w| format!("=?UTF-8?B?{}?=", crate::containers::base64(w.as_bytes())))
        .collect();
    format!("{}\n <{address}>", words.join("\n "))
}

/// The whole message for `sendmail -i`; `from` is [`from_header`]'s. Headers
/// come only from checked values; the body is plain UTF-8 text with long lines
/// wrapped.
pub fn render_alert_mail(
    from: &str,
    to: &[String],
    subject: &str,
    body: &str,
    unix: i64,
    message_id: &str,
) -> String {
    let mut out = format!(
        "From: {from}\nTo: {}\nSubject: {subject}\nDate: {}\nMessage-ID: <{message_id}>\n\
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
    fn reads_host_stats() {
        let mut st = HostStats::default();
        st.read_loadavg("0.52 0.58 1.25 2/1203 12345\n");
        st.read_stat(
            "cpu  100 5 50 800 20 3 2 1 0 0\n\
             cpu0 50 2 25 400 10 1 1 0 0 0\n\
             cpu1 50 3 25 400 10 2 1 1 0 0\n\
             intr 12345\n",
        );
        st.read_meminfo(
            "MemTotal:       16000000 kB\nMemFree:  100 kB\n\
             MemAvailable:    4000000 kB\nSwapTotal: 2000 kB\nSwapFree: 1000 kB\n",
        );
        st.read_net_dev(
            "Inter-|   Receive |  Transmit\n \
             face |bytes    packets errs drop fifo frame compressed multicast|bytes\n    \
             lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  \
             eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n\
             vethab12: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n  \
             eth1: 1 1 0 0 0 0 0 0 2 1 0 0 0 0 0 0\n",
        );
        assert_eq!((st.load1, st.load15, st.tasks), (0.52, 1.25, 1203));
        assert_eq!(
            (st.cpus, st.cpu_busy_ticks, st.cpu_total_ticks),
            (2, 161, 981)
        );
        assert_eq!(st.mem_total_bytes, 16_000_000 * 1024);
        assert_eq!(st.mem_available_bytes, 4_000_000 * 1024);
        assert_eq!(
            (st.swap_total_bytes, st.swap_free_bytes),
            (2000 * 1024, 1000 * 1024)
        );
        assert_eq!((st.net_rx_bytes, st.net_tx_bytes), (1001, 2002));
    }

    #[test]
    fn parses_tool_output() {
        assert_eq!(percent(791, 1000), 80);
        assert_eq!(percent(0, 0), 0);
        let failed = "coco-offsite-backup.service loaded failed failed CocoPanel nightly backup\n\
                      postfix@-.service           loaded failed failed Postfix\n\
                      bad name                    loaded failed failed x\n";
        assert_eq!(
            parse_failed_units(failed),
            vec!["coco-offsite-backup.service", "postfix@-.service"]
        );
        let queue = "{\"queue_name\":\"deferred\",\"queue_id\":\"A1\"}\n{\"queue_name\":\"active\",\"queue_id\":\"B2\"}\nnot json\n";
        assert_eq!(count_queue(queue), (2, 1));
    }

    #[test]
    fn sender_names() {
        let at = "a@b.example";
        assert_eq!(from_header("", at), "CocoPanel <a@b.example>");
        assert_eq!(
            from_header("Seller, Inc. <x@y.example>", at),
            "\"Seller, Inc. <x@y.example>\" <a@b.example>"
        );
        assert_eq!(from_header(r#"a"b\"#, at), r#""a\"b\\" <a@b.example>"#);
        assert_eq!(
            from_header("Müller", at),
            "=?UTF-8?B?TcO8bGxlcg==?=\n <a@b.example>"
        );
        // Long names take several words, each of whole characters.
        let long = from_header(&"長".repeat(60), at);
        let lines: Vec<&str> = long.split('\n').collect();
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[5], " <a@b.example>");
        for (i, line) in lines[..5].iter().enumerate() {
            assert!("From: ".len() + line.len() <= 76, "{line}");
            assert_eq!(i > 0, line.starts_with(' '));
            assert_eq!(
                line.trim(),
                format!("=?UTF-8?B?{}?=", "6ZW3".repeat(if i < 4 { 13 } else { 8 }))
            );
        }
    }

    #[test]
    fn alert_mail_is_safe() {
        let to = vec!["ops@example.com".to_string()];
        assert!(validate_alert_mail("", &to, "Disk full", "x").is_ok());
        assert!(validate_alert_mail(&"ü".repeat(60), &to, "Disk full", "x").is_ok());
        for bad in ["Seller\nBcc: x@y.example", "a\rb", &"x".repeat(61)] {
            assert!(validate_alert_mail(bad, &to, "s", "x").is_err(), "{bad}");
        }
        assert!(validate_alert_mail("", &to, "Disk\nBcc: x@y.example", "x").is_err());
        assert!(validate_alert_mail("", &["a@b\nBcc: c@d.example".to_string()], "s", "x").is_err());
        assert!(validate_alert_mail("", &[], "s", "x").is_err());
        assert!(validate_alert_mail("", &to, "s", &"x".repeat(70 << 10)).is_err());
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
            &from_header("", "coco-alerts@web1.example"),
            &to,
            "Disk full",
            &format!("line one\r\n{long}"),
            1_797_724_800,
            "1.x@web1.example",
        );
        assert!(m.starts_with(
            "From: CocoPanel <coco-alerts@web1.example>\nTo: ops@example.com\nSubject: Disk full\n"
        ));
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
