//! Account web logs: which files a log viewer may show, daily rotation, and
//! visitor statistics from the access log (`adios_site` format: the domain
//! first, then nginx's combined format).

use crate::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The log files of an account's `logs` folder a viewer may show.
pub fn log_file(kind: &str, php_logs: &[String]) -> Result<String> {
    match kind {
        "access" => Ok("nginx-access.log".into()),
        "error" => Ok("nginx-error.log".into()),
        "php" => php_logs
            .iter()
            .filter(|n| n.starts_with("php") && n.ends_with("-fpm-error.log"))
            .max()
            .cloned()
            .ok_or_else(|| "no PHP error log yet".into()),
        _ => Err("log kind must be access, error or php".into()),
    }
}

/// logrotate settings for an account's logs, run as the account's own user:
/// daily, a week kept, compressed. copytruncate keeps the open files of the
/// web and PHP servers valid without signalling them.
pub fn logrotate_conf(logs_dir: &str) -> String {
    format!(
        "{logs_dir}/*.log {{\n    daily\n    rotate 7\n    maxsize 100M\n    missingok\n    notifempty\n    compress\n    delaycompress\n    copytruncate\n}}\n"
    )
}

/// One request in the access log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit<'a> {
    pub host: &'a str,
    pub ip: &'a str,
    /// YYYY-MM-DD
    pub day: String,
    pub path: &'a str,
    pub status: u16,
    pub bytes: u64,
    pub referer: &'a str,
}

fn month(m: &str) -> Option<u32> {
    let i = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|x| *x == m)?;
    Some(i as u32 + 1)
}

/// Parses `host ip - user [18/Dec/2026:12:44:50 +0330] "GET /p HTTP/1.1" 200 512 "ref" "agent"`.
pub fn parse_hit(line: &str) -> Option<Hit<'_>> {
    let mut it = line.splitn(3, ' ');
    let host = it.next()?;
    let ip = it.next()?;
    let rest = it.next()?;
    let t0 = rest.find('[')? + 1;
    let t1 = t0 + rest[t0..].find(']')?;
    let ts = &rest[t0..t1]; // 18/Dec/2026:12:44:50 +0330
    let (d, rest_ts) = ts.split_once('/')?;
    let (m, rest_ts) = rest_ts.split_once('/')?;
    let y = rest_ts.get(..4)?;
    let day = format!("{y}-{:02}-{:02}", month(m)?, d.parse::<u32>().ok()?);
    let after = &rest[t1 + 1..];
    let q0 = after.find('"')? + 1;
    let q1 = q0 + after[q0..].find('"')?;
    let request = &after[q0..q1];
    let path = request.split(' ').nth(1).unwrap_or("-");
    let mut nums = after[q1 + 1..].split_whitespace();
    let status = nums.next()?.parse().ok()?;
    let bytes = nums.next()?.parse().unwrap_or(0);
    let tail = &after[q1 + 1..];
    let referer = tail.split('"').nth(1).filter(|r| *r != "-").unwrap_or("");
    Some(Hit {
        host,
        ip,
        day,
        path,
        status,
        bytes,
        referer,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DayStats {
    pub day: String,
    pub hits: u64,
    pub visitors: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct SiteStats {
    pub days: Vec<DayStats>,
    pub top_pages: Vec<(String, u64)>,
    pub top_referrers: Vec<(String, u64)>,
    pub statuses: BTreeMap<u16, u64>,
}

fn top(counts: HashMap<String, u64>, n: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// Visitor statistics from access log lines: per day (requests, distinct
/// addresses, bytes), the top pages and referring sites, and status codes.
/// `domain` keeps one domain's requests (and its `www.` name).
pub fn site_stats<'a>(lines: impl Iterator<Item = &'a str>, domain: Option<&str>) -> SiteStats {
    let mut days: BTreeMap<String, (u64, HashSet<String>, u64)> = BTreeMap::new();
    let mut pages: HashMap<String, u64> = HashMap::new();
    let mut referrers: HashMap<String, u64> = HashMap::new();
    let mut statuses: BTreeMap<u16, u64> = BTreeMap::new();
    let www = domain.map(|d| format!("www.{d}"));
    for line in lines {
        let Some(h) = parse_hit(line) else {
            continue;
        };
        if let Some(d) = domain {
            if !h.host.eq_ignore_ascii_case(d) && Some(h.host) != www.as_deref() {
                continue;
            }
        }
        let e = days.entry(h.day.clone()).or_default();
        e.0 += 1;
        e.1.insert(h.ip.to_string());
        e.2 += h.bytes;
        *statuses.entry(h.status).or_default() += 1;
        if h.status < 400 {
            let page = h.path.split('?').next().unwrap_or(h.path);
            *pages.entry(page.chars().take(200).collect()).or_default() += 1;
        }
        if let Some(host) = h
            .referer
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
        {
            let own = domain.is_some_and(|d| host.eq_ignore_ascii_case(d))
                || www.as_deref().is_some_and(|w| host.eq_ignore_ascii_case(w));
            if !own && !host.is_empty() {
                *referrers.entry(host.to_ascii_lowercase()).or_default() += 1;
            }
        }
    }
    SiteStats {
        days: days
            .into_iter()
            .map(|(day, (hits, ips, bytes))| DayStats {
                day,
                hits,
                visitors: ips.len() as u64,
                bytes,
            })
            .collect(),
        top_pages: top(pages, 20),
        top_referrers: top(referrers, 20),
        statuses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = r#"alice.example 203.0.113.9 - - [17/Dec/2026:23:59:01 +0000] "GET /blog?p=1 HTTP/1.1" 200 1000 "https://search.example/q" "Mozilla/5.0"
alice.example 203.0.113.9 - - [18/Dec/2026:00:00:02 +0000] "GET / HTTP/1.1" 200 500 "-" "Mozilla/5.0"
www.alice.example 198.51.100.4 - - [18/Dec/2026:08:00:00 +0000] "GET /blog HTTP/2.0" 200 700 "https://alice.example/" "curl"
alice.example 198.51.100.4 - - [18/Dec/2026:08:00:01 +0000] "GET /missing HTTP/1.1" 404 10 "-" "curl"
shop.example 192.0.2.1 - - [18/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 99 "-" "x"
garbage line
"#;

    #[test]
    fn parses_hits() {
        let h = parse_hit(LOG.lines().next().unwrap()).unwrap();
        assert_eq!(
            (
                h.host,
                h.ip,
                h.day.as_str(),
                h.path,
                h.status,
                h.bytes,
                h.referer
            ),
            (
                "alice.example",
                "203.0.113.9",
                "2026-12-17",
                "/blog?p=1",
                200,
                1000,
                "https://search.example/q"
            )
        );
        assert!(parse_hit("garbage line").is_none());
    }

    #[test]
    fn counts_visitors_per_domain() {
        let s = site_stats(LOG.lines(), Some("alice.example"));
        assert_eq!(
            s.days,
            vec![
                DayStats {
                    day: "2026-12-17".into(),
                    hits: 1,
                    visitors: 1,
                    bytes: 1000
                },
                DayStats {
                    day: "2026-12-18".into(),
                    hits: 3,
                    visitors: 2,
                    bytes: 1210
                },
            ]
        );
        assert_eq!(s.top_pages[0], ("/blog".to_string(), 2));
        assert_eq!(s.top_referrers, vec![("search.example".to_string(), 1)]);
        assert_eq!(s.statuses[&404], 1);
        let all = site_stats(LOG.lines(), None);
        assert_eq!(all.days[1].hits, 4);
    }

    #[test]
    fn picks_log_files() {
        assert_eq!(log_file("access", &[]).unwrap(), "nginx-access.log");
        let php = vec![
            "php82-fpm-error.log".to_string(),
            "php84-fpm-error.log".to_string(),
            "other.log".to_string(),
        ];
        assert_eq!(log_file("php", &php).unwrap(), "php84-fpm-error.log");
        assert!(log_file("php", &[]).is_err());
        assert!(log_file("../../etc/shadow", &[]).is_err());
        assert!(logrotate_conf("/home/alice/logs").starts_with("/home/alice/logs/*.log {"));
    }
}
