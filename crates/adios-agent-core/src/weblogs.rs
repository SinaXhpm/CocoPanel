//! Account web logs: which files a log viewer may show, daily rotation, and
//! visitor statistics from the access log (`adios_site` format: the domain
//! first, then nginx's combined format).

use crate::Result;
use serde::{Deserialize, Serialize};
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

/// One domain's visits on one day, for the long-term history. Each day's
/// log is summed in once, when it is rotated.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaySummary {
    pub hits: u64,
    /// Distinct addresses in each summed log.
    pub visitors: u64,
    pub bytes: u64,
    #[serde(default)]
    pub pages: Vec<(String, u64)>,
    #[serde(default)]
    pub referrers: Vec<(String, u64)>,
    #[serde(default)]
    pub statuses: BTreeMap<u16, u64>,
}

/// Domain, then day (YYYY-MM-DD), then that day's summary.
pub type StatsHistory = BTreeMap<String, BTreeMap<String, DaySummary>>;

/// Days the history keeps.
pub const HISTORY_DAYS: i64 = 400;

/// The day (YYYY-MM-DD, UTC) `days_ago` days before `unix_secs`.
pub fn day_string(unix_secs: i64, days_ago: i64) -> String {
    let (y, m, d) = crate::account_backup::civil_from_days(unix_secs.div_euclid(86_400) - days_ago);
    format!("{y:04}-{m:02}-{d:02}")
}

const TOP: usize = 20;

/// The account domain a request's host belongs to (`www.` counts for its
/// domain), if any.
fn own_domain<'a>(host: &str, domains: &'a [String]) -> Option<&'a str> {
    let host = host.to_ascii_lowercase();
    let bare = host.strip_prefix("www.").unwrap_or(&host);
    domains
        .iter()
        .find(|d| d.as_str() == host || d.as_str() == bare)
        .map(String::as_str)
}

/// Summaries per domain and day of access log lines. Requests for names
/// that are not the account's domains are left out.
pub fn summarize<'a>(lines: impl Iterator<Item = &'a str>, domains: &[String]) -> StatsHistory {
    #[derive(Default)]
    struct Acc {
        hits: u64,
        ips: HashSet<String>,
        bytes: u64,
        pages: HashMap<String, u64>,
        referrers: HashMap<String, u64>,
        statuses: BTreeMap<u16, u64>,
    }
    let mut acc: BTreeMap<(String, String), Acc> = BTreeMap::new();
    for line in lines {
        let Some(h) = parse_hit(line) else {
            continue;
        };
        let Some(dom) = own_domain(h.host, domains) else {
            continue;
        };
        let a = acc.entry((dom.to_string(), h.day.clone())).or_default();
        a.hits += 1;
        a.ips.insert(h.ip.to_string());
        a.bytes += h.bytes;
        *a.statuses.entry(h.status).or_default() += 1;
        if h.status < 400 {
            let page = h.path.split('?').next().unwrap_or(h.path);
            *a.pages.entry(page.chars().take(200).collect()).or_default() += 1;
        }
        if let Some(rhost) = h
            .referer
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
        {
            if !rhost.is_empty() && own_domain(rhost, domains) != Some(dom) {
                *a.referrers.entry(rhost.to_ascii_lowercase()).or_default() += 1;
            }
        }
    }
    let mut out = StatsHistory::new();
    for ((dom, day), a) in acc {
        out.entry(dom).or_default().insert(
            day,
            DaySummary {
                hits: a.hits,
                visitors: a.ips.len() as u64,
                bytes: a.bytes,
                pages: top(a.pages, TOP),
                referrers: top(a.referrers, TOP),
                statuses: a.statuses,
            },
        );
    }
    out
}

fn add_tops(into: &mut Vec<(String, u64)>, more: &[(String, u64)], n: usize) {
    let mut m: HashMap<String, u64> = into.drain(..).collect();
    for (k, v) in more {
        *m.entry(k.clone()).or_default() += v;
    }
    *into = top(m, n);
}

fn add_day(into: &mut DaySummary, more: &DaySummary) {
    into.hits += more.hits;
    into.visitors += more.visitors;
    into.bytes += more.bytes;
    add_tops(&mut into.pages, &more.pages, TOP);
    add_tops(&mut into.referrers, &more.referrers, TOP);
    for (k, v) in &more.statuses {
        *into.statuses.entry(*k).or_default() += v;
    }
}

/// Adds new summaries into the history and forgets days before `keep_from`
/// (YYYY-MM-DD) and domains left without days.
pub fn merge_history(history: &mut StatsHistory, new: &StatsHistory, keep_from: &str) {
    for (dom, days) in new {
        let h = history.entry(dom.clone()).or_default();
        for (day, sum) in days {
            add_day(h.entry(day.clone()).or_default(), sum);
        }
    }
    for days in history.values_mut() {
        days.retain(|day, _| day.as_str() >= keep_from);
    }
    history.retain(|_, days| !days.is_empty());
}

/// Statistics from `from` (YYYY-MM-DD) on: the history plus what the live
/// log adds, for one domain or all of them.
pub fn history_stats(
    history: &StatsHistory,
    live: &StatsHistory,
    domain: Option<&str>,
    from: &str,
) -> SiteStats {
    let mut days: BTreeMap<String, DaySummary> = BTreeMap::new();
    for source in [history, live] {
        for (dom, ds) in source {
            if domain.is_some_and(|d| d != dom) {
                continue;
            }
            for (day, sum) in ds.range(from.to_string()..) {
                add_day(days.entry(day.clone()).or_default(), sum);
            }
        }
    }
    let mut total = DaySummary::default();
    for sum in days.values() {
        add_day(&mut total, sum);
    }
    SiteStats {
        days: days
            .into_iter()
            .map(|(day, s)| DayStats {
                day,
                hits: s.hits,
                visitors: s.visitors,
                bytes: s.bytes,
            })
            .collect(),
        top_pages: total.pages,
        top_referrers: total.referrers,
        statuses: total.statuses,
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
    fn keeps_a_history() {
        let domains = vec!["alice.example".to_string()];
        let first = summarize(LOG.lines(), &domains);
        // shop.example is not this account's; www. counts for its domain.
        assert_eq!(first.keys().collect::<Vec<_>>(), vec!["alice.example"]);
        let dec18 = &first["alice.example"]["2026-12-18"];
        assert_eq!((dec18.hits, dec18.visitors, dec18.bytes), (3, 2, 1210));
        assert!(
            dec18.referrers.is_empty(),
            "the site's own pages are no referrer"
        );

        // The next day's log adds to the 18th and brings the 19th.
        let next = "alice.example 192.0.2.7 - - [18/Dec/2026:23:00:00 +0000] \"GET /blog HTTP/1.1\" 200 100 \"https://news.example/a\" \"x\"\n\
                    alice.example 192.0.2.7 - - [19/Dec/2026:01:00:00 +0000] \"GET / HTTP/1.1\" 200 50 \"-\" \"x\"\n";
        let mut history = StatsHistory::new();
        merge_history(&mut history, &first, "2026-01-01");
        merge_history(
            &mut history,
            &summarize(next.lines(), &domains),
            "2026-01-01",
        );
        let days = &history["alice.example"];
        assert_eq!(
            (days["2026-12-18"].hits, days["2026-12-18"].bytes),
            (4, 1310)
        );
        assert_eq!(days["2026-12-18"].pages[0], ("/blog".to_string(), 2));
        assert_eq!(
            days["2026-12-18"].referrers,
            vec![("news.example".to_string(), 1)]
        );

        // Old days are forgotten.
        merge_history(&mut history, &StatsHistory::new(), "2026-12-18");
        assert!(!history["alice.example"].contains_key("2026-12-17"));
        merge_history(&mut history, &StatsHistory::new(), "2027-01-01");
        assert!(history.is_empty());

        // The view adds the live log to the history.
        let mut history = StatsHistory::new();
        merge_history(&mut history, &first, "2026-01-01");
        let live = summarize(next.lines(), &domains);
        let s = history_stats(&history, &live, Some("alice.example"), "2026-12-18");
        assert_eq!(
            s.days.iter().map(|d| d.hits).collect::<Vec<_>>(),
            vec![4, 1]
        );
        // A tie sorts by name.
        assert_eq!(
            s.top_pages,
            vec![("/".to_string(), 2), ("/blog".to_string(), 2)]
        );
        assert_eq!(s.statuses[&404], 1);
        assert!(
            history_stats(&history, &live, Some("other.example"), "2026-01-01")
                .days
                .is_empty()
        );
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
