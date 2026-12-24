use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProjectQuotaUsage {
    pub project: u32,
    pub block_used_bytes: u64,
    pub block_hard_bytes: u64,
    pub inodes_used: u64,
    pub inodes_hard: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CgroupSliceUsage {
    pub cpu_usage_usec: u64,
    pub cpu_nr_throttled: u64,
    pub memory_current_bytes: u64,
    pub memory_peak_bytes: u64,
    pub oom_kill_count: u64,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
    pub pids_current: u64,
    /// Time in which something in the account waited because its memory was
    /// used up. None where the kernel does not measure it (PSI is off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_stalled_usec: Option<u64>,
    /// New processes refused because the account, or one of its apps, had as
    /// many as it may have. None before Linux 6.11, which did not count them
    /// for a slice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountUsageReport {
    pub user: String,
    pub owner: String,
    pub domain: String,
    pub plan: String,
    pub project: u32,
    pub disk_used_bytes: u64,
    pub disk_limit_mib: u64,
    pub db_used_bytes: u64,
    pub db_limit_mib: u64,
    pub db_exceeded: bool,
    pub inodes_used: u64,
    pub inodes_limit: u64,
    pub quota_percent: u8,
    pub warning_80: bool,
    pub warning_95: bool,
    pub exceeded_100: bool,
    pub monthly_bandwidth_bytes: u64,
    /// The plan's monthly traffic in MiB (0: unlimited), how much of it is
    /// used, and whether it is all used.
    #[serde(default)]
    pub traffic_limit_mib: u64,
    #[serde(default)]
    pub traffic_percent: u8,
    #[serde(default)]
    pub traffic_exceeded: bool,
    /// Requests answered with the 508 page so far: the account had too many
    /// at once. It only ever goes up, whatever the month.
    #[serde(default)]
    pub limited_requests: u64,
    /// Messages handed to the mail server so far, by mail apps, webmail and
    /// websites. It only ever goes up. None on a server without Postfix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_sent: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<CgroupSliceUsage>,
    #[serde(default)]
    pub container_count: u32,
    #[serde(default)]
    pub container_storage_bytes: u64,
}

/// Parses Linux `repquota -P -O csv` output into a map keyed by numeric project ID.
/// `BlockUsed` and `BlockHardLimit` columns are in 1 KiB units.
pub fn parse_repquota_csv(csv_bytes: &[u8]) -> Result<HashMap<u32, ProjectQuotaUsage>> {
    let text = std::str::from_utf8(csv_bytes).map_err(|_| "repquota output is not valid UTF-8")?;
    let mut out = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("Project,") || line.starts_with("***") {
            continue;
        }
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 10 {
            continue;
        }
        let id_str = cols[0].strip_prefix('#').unwrap_or(cols[0]);
        let Ok(project) = id_str.parse::<u32>() else {
            continue;
        };
        if project == 0 {
            continue;
        }
        let block_used_kib: u64 = cols[3].parse().map_err(|_| "invalid repquota BlockUsed")?;
        let block_hard_kib: u64 = cols[5]
            .parse()
            .map_err(|_| "invalid repquota BlockHardLimit")?;
        let inodes_used: u64 = cols[7].parse().map_err(|_| "invalid repquota FileUsed")?;
        let inodes_hard: u64 = cols[9]
            .parse()
            .map_err(|_| "invalid repquota FileHardLimit")?;

        out.insert(
            project,
            ProjectQuotaUsage {
                project,
                block_used_bytes: block_used_kib.saturating_mul(1024),
                block_hard_bytes: block_hard_kib.saturating_mul(1024),
                inodes_used,
                inodes_hard,
            },
        );
    }
    Ok(out)
}

/// Path of a systemd slice's cgroup relative to `/sys/fs/cgroup`.
///
/// systemd nests a slice inside the slice named by each of its dash-separated
/// prefixes, so `coco-acct-alice.slice` lives at
/// `coco.slice/coco-acct.slice/coco-acct-alice.slice`.
pub fn slice_cgroup_relpath(slice: &str) -> Option<String> {
    let stem = slice.strip_suffix(".slice")?;
    if stem.is_empty()
        || stem.starts_with('-')
        || stem.ends_with('-')
        || stem.contains("--")
        || stem.contains('/')
        || stem.contains('\0')
    {
        return None;
    }
    let mut out = String::new();
    let mut prefix = String::new();
    for part in stem.split('-') {
        if !prefix.is_empty() {
            prefix.push('-');
            out.push('/');
        }
        prefix.push_str(part);
        out.push_str(&prefix);
        out.push_str(".slice");
    }
    Some(out)
}

/// UTC calendar month of a Unix timestamp as `yyyymm`.
pub fn utc_year_month(epoch_secs: u64) -> u32 {
    // Days-to-civil conversion (proleptic Gregorian calendar).
    let days = (epoch_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year as u32) * 100 + month as u32
}

/// Web traffic of one account in one UTC month.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MonthBytes {
    /// `yyyymm`; 0 before the first request.
    pub month: u32,
    /// Bytes received plus bytes sent in `month`.
    pub bytes: u64,
    /// Requests answered with status 508, in all months together.
    #[serde(default)]
    pub limited: u64,
}

impl MonthBytes {
    /// Traffic for the month `now_month` (`yyyymm`); 0 if nothing was logged in it yet.
    pub fn bytes_in_month(&self, now_month: u32) -> u64 {
        if self.month == now_month {
            self.bytes
        } else {
            0
        }
    }

    fn add(&mut self, month: u32, bytes: u64) {
        if month > self.month {
            self.month = month;
            self.bytes = 0;
        }
        // Lines from an earlier month (a rotated tail read late) are skipped.
        if month == self.month {
            self.bytes = self.bytes.saturating_add(bytes);
        }
    }
}

/// Traffic counters kept between usage runs.
///
/// The front web server, which accounts cannot touch, writes one line per
/// proxied request to a root-owned log (`deploy/nginx/coco-customer-routes.conf`):
/// `<unix time with ms> <upstream> <request bytes> <response bytes> <status>`
/// (no status in lines from before December 2026). The upstream is the
/// account's own socket, so a client cannot attribute traffic to another
/// account. Each run reads only what was appended since `offset`, so the size
/// of the log does not matter.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficLedger {
    /// Device and inode of the log file that `offset` belongs to.
    pub dev: u64,
    pub ino: u64,
    /// Bytes of that file already counted.
    pub offset: u64,
    pub accounts: BTreeMap<String, MonthBytes>,
}

/// Account whose socket `upstream` is: `unix:<run_base>/<account>/web.sock`.
fn account_of_upstream<'a>(upstream: &'a str, run_base: &str) -> Option<&'a str> {
    let account = upstream
        .strip_prefix("unix:")?
        .strip_prefix(run_base)?
        .strip_prefix('/')?
        .strip_suffix("/web.sock")?;
    crate::validate::validate_account_name(account)
        .ok()
        .map(|_| account)
}

/// Counts the complete lines at the start of `chunk` into `ledger` and returns
/// how many bytes they used. A partial last line is left for the next read.
/// Lines that are malformed or name no account socket are skipped.
pub fn accumulate_traffic(ledger: &mut TrafficLedger, chunk: &[u8], run_base: &str) -> usize {
    let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') else {
        return 0;
    };
    let complete = &chunk[..=last_nl];
    for line in complete.split(|&b| b == b'\n') {
        let Ok(text) = std::str::from_utf8(line) else {
            continue;
        };
        let mut fields = text.split_ascii_whitespace();
        let (Some(ts), Some(upstream), Some(req), Some(sent), status, None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let Some(account) = account_of_upstream(upstream, run_base) else {
            continue;
        };
        let secs = ts.split_once('.').map_or(ts, |(s, _)| s);
        let (Ok(secs), Ok(req), Ok(sent)) =
            (secs.parse::<u64>(), req.parse::<u64>(), sent.parse::<u64>())
        else {
            continue;
        };
        let counts = ledger.accounts.entry(account.to_string()).or_default();
        counts.add(utc_year_month(secs), req.saturating_add(sent));
        if status == Some("508") {
            counts.limited = counts.limited.saturating_add(1);
        }
    }
    complete.len()
}

/// Sums response byte counts from standard nginx combined access log lines without regex overhead.
pub fn sum_nginx_access_log_bytes(log_bytes: &[u8]) -> u64 {
    let Ok(text) = std::str::from_utf8(log_bytes) else {
        return 0;
    };
    let mut total: u64 = 0;
    for line in text.lines() {
        // Request string sits in the first quoted segment: `... "METHOD /path HTTP/1.1" STATUS BYTES ...`
        let Some((_, after_open)) = line.split_once('"') else {
            continue;
        };
        let Some((_, after_close)) = after_open.split_once('"') else {
            continue;
        };
        let mut fields = after_close.split_ascii_whitespace();
        let Some(_status) = fields.next() else {
            continue;
        };
        let Some(bytes_str) = fields.next() else {
            continue;
        };
        if let Ok(n) = bytes_str.parse::<u64>() {
            total = total.saturating_add(n);
        }
    }
    total
}

/// Parses single-integer cgroup v2 sysfs files (`memory.current`, `memory.peak`, `pids.current`).
pub fn parse_cgroup_u64(bytes: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "cgroup metric is not UTF-8")?
        .trim();
    if text == "max" || text.is_empty() {
        return Ok(0);
    }
    text.parse::<u64>()
        .map_err(|_| "invalid unsigned integer in cgroup metric".into())
}

/// Parses Linux cgroup v2 `cpu.stat` (`usage_usec` and `nr_throttled`).
pub fn parse_cgroup_cpu_stat(bytes: &[u8]) -> Result<(u64, u64)> {
    let text = std::str::from_utf8(bytes).map_err(|_| "cpu.stat is not UTF-8")?;
    let mut usage_usec = 0u64;
    let mut nr_throttled = 0u64;
    for line in text.lines() {
        let mut parts = line.split_ascii_whitespace();
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        if k == "usage_usec" {
            usage_usec = v.parse().unwrap_or(0);
        } else if k == "nr_throttled" {
            nr_throttled = v.parse().unwrap_or(0);
        }
    }
    Ok((usage_usec, nr_throttled))
}

/// One counter of a cgroup v2 `*.events` file: `oom_kill` of `memory.events`,
/// `max` of `pids.events`. 0 when the file does not have it.
pub fn parse_cgroup_events(bytes: &[u8], key: &str) -> Result<u64> {
    let text = std::str::from_utf8(bytes).map_err(|_| "cgroup events are not UTF-8")?;
    for line in text.lines() {
        let mut parts = line.split_ascii_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k == key {
                return Ok(v.parse().unwrap_or(0));
            }
        }
    }
    Ok(0)
}

/// Total microseconds in which at least one task waited, from a cgroup v2
/// pressure file (`some avg10=0.00 avg60=0.00 avg300=0.00 total=1234`).
pub fn parse_cgroup_pressure(bytes: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(bytes).map_err(|_| "cgroup pressure is not UTF-8")?;
    text.lines()
        .find_map(|line| line.strip_prefix("some "))
        .and_then(|fields| {
            fields
                .split_ascii_whitespace()
                .find_map(|f| f.strip_prefix("total="))
        })
        .and_then(|total| total.parse().ok())
        .ok_or_else(|| "cgroup pressure has no total".into())
}

/// Sums `rbytes=` and `wbytes=` across all block devices in cgroup v2 `io.stat`.
pub fn parse_cgroup_io_stat(bytes: &[u8]) -> Result<(u64, u64)> {
    let text = std::str::from_utf8(bytes).map_err(|_| "io.stat is not UTF-8")?;
    let mut rbytes = 0u64;
    let mut wbytes = 0u64;
    for line in text.lines() {
        for field in line.split_ascii_whitespace() {
            if let Some(v) = field.strip_prefix("rbytes=") {
                rbytes = rbytes.saturating_add(v.parse().unwrap_or(0));
            } else if let Some(v) = field.strip_prefix("wbytes=") {
                wbytes = wbytes.saturating_add(v.parse().unwrap_or(0));
            }
        }
    }
    Ok((rbytes, wbytes))
}

/// Input parameters for computing an [`AccountUsageReport`].
#[derive(Debug, Clone, Copy)]
pub struct AccountUsageInput<'a> {
    pub user: &'a str,
    pub owner: &'a str,
    pub domain: &'a str,
    pub plan: &'a str,
    pub project: u32,
    pub quota: ProjectQuotaUsage,
    pub disk_limit_mib: u32,
    pub inodes_limit: u32,
    pub db_used_bytes: u64,
    pub db_limit_mib: u32,
    pub monthly_bandwidth_bytes: u64,
    pub traffic_limit_mib: u32,
    pub limited_requests: u64,
    pub mail_sent: Option<u64>,
    pub cgroup: Option<CgroupSliceUsage>,
    pub container_count: u32,
    pub container_storage_bytes: u64,
}

/// Computes usage thresholds (80% warning, 95% warning, 100% exceeded) across files, DB storage, and inodes.
pub fn build_account_usage(input: AccountUsageInput<'_>) -> AccountUsageReport {
    let pct = |used: u64, limit: u64| -> u8 {
        if limit == 0 {
            return 0;
        }
        let val = used.saturating_mul(100) / limit;
        val.min(100) as u8
    };
    let block_limit_bytes = u64::from(input.disk_limit_mib).saturating_mul(1024 * 1024);
    let combined_used_bytes = input
        .quota
        .block_used_bytes
        .saturating_add(input.db_used_bytes);
    let block_pct = pct(combined_used_bytes, block_limit_bytes);
    let inode_pct = pct(input.quota.inodes_used, u64::from(input.inodes_limit));
    let db_limit_bytes = u64::from(input.db_limit_mib).saturating_mul(1024 * 1024);
    let db_pct = pct(input.db_used_bytes, db_limit_bytes);
    let db_exceeded = db_limit_bytes > 0 && input.db_used_bytes >= db_limit_bytes;
    let quota_percent = block_pct.max(inode_pct).max(db_pct);
    let exceeded_100 = (block_limit_bytes > 0 && combined_used_bytes >= block_limit_bytes)
        || (input.inodes_limit > 0 && input.quota.inodes_used >= u64::from(input.inodes_limit))
        || db_exceeded;

    AccountUsageReport {
        user: input.user.to_string(),
        owner: input.owner.to_string(),
        domain: input.domain.to_string(),
        plan: input.plan.to_string(),
        project: input.project,
        disk_used_bytes: input.quota.block_used_bytes,
        disk_limit_mib: u64::from(input.disk_limit_mib),
        db_used_bytes: input.db_used_bytes,
        db_limit_mib: u64::from(input.db_limit_mib),
        db_exceeded,
        inodes_used: input.quota.inodes_used,
        inodes_limit: u64::from(input.inodes_limit),
        quota_percent,
        warning_80: quota_percent >= 80,
        warning_95: quota_percent >= 95,
        exceeded_100,
        monthly_bandwidth_bytes: input.monthly_bandwidth_bytes,
        traffic_limit_mib: u64::from(input.traffic_limit_mib),
        traffic_percent: pct(
            input.monthly_bandwidth_bytes,
            u64::from(input.traffic_limit_mib).saturating_mul(1024 * 1024),
        ),
        traffic_exceeded: input.traffic_limit_mib > 0
            && input.monthly_bandwidth_bytes
                >= u64::from(input.traffic_limit_mib).saturating_mul(1024 * 1024),
        limited_requests: input.limited_requests,
        mail_sent: input.mail_sent,
        cgroup: input.cgroup,
        container_count: input.container_count,
        container_storage_bytes: input.container_storage_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_traffic_against_the_plan() {
        let input = AccountUsageInput {
            user: "alice",
            owner: "seller",
            domain: "alice.test",
            plan: "starter",
            project: 1,
            quota: ProjectQuotaUsage::default(),
            disk_limit_mib: 0,
            inodes_limit: 0,
            db_used_bytes: 0,
            db_limit_mib: 0,
            monthly_bandwidth_bytes: 900 << 20,
            traffic_limit_mib: 1000,
            limited_requests: 0,
            mail_sent: None,
            cgroup: None,
            container_count: 0,
            container_storage_bytes: 0,
        };
        let r = build_account_usage(input);
        assert_eq!(
            (r.traffic_limit_mib, r.traffic_percent, r.traffic_exceeded),
            (1000, 90, false)
        );
        let r = build_account_usage(AccountUsageInput {
            monthly_bandwidth_bytes: 1000 << 20,
            ..input
        });
        assert_eq!((r.traffic_percent, r.traffic_exceeded), (100, true));
        let r = build_account_usage(AccountUsageInput {
            traffic_limit_mib: 0,
            ..input
        });
        assert_eq!((r.traffic_percent, r.traffic_exceeded), (0, false));
    }

    #[test]
    fn parses_repquota_csv_and_computes_thresholds() {
        let csv = b"Project,BlockStatus,FileStatus,BlockUsed,BlockSoftLimit,BlockHardLimit,BlockGrace,FileUsed,FileSoftLimit,FileHardLimit,FileGrace\n\
#0,ok,ok,100,0,0,,2,0,0,\n\
#104000,ok,ok,3686,0,4096,,12,0,32,\n";
        let map = parse_repquota_csv(csv).unwrap();
        assert!(!map.contains_key(&0));
        let q = map[&104000];
        assert_eq!(q.block_used_bytes, 3686 * 1024);

        let report = build_account_usage(AccountUsageInput {
            user: "alice",
            owner: "seller",
            domain: "alice.example.test",
            plan: "starter",
            project: 104000,
            quota: q,
            disk_limit_mib: 4,
            inodes_limit: 32,
            db_used_bytes: 0,
            db_limit_mib: 0,
            monthly_bandwidth_bytes: 2048,
            traffic_limit_mib: 0,
            limited_requests: 0,
            mail_sent: None,
            cgroup: None,
            container_count: 0,
            container_storage_bytes: 0,
        });
        assert!(report.warning_80);
        assert!(!report.warning_95);
        assert!(!report.exceeded_100);
    }

    #[test]
    fn parses_cgroup_v2_cpu_ram_io_and_db_thresholds() {
        let (usec, throttled) = parse_cgroup_cpu_stat(
            b"usage_usec 1250000\nuser_usec 900000\nnr_throttled 3\nthrottled_usec 45000\n",
        )
        .unwrap();
        assert_eq!(usec, 1_250_000);
        assert_eq!(throttled, 3);
        assert_eq!(
            parse_cgroup_events(b"low 0\nhigh 4\nmax 1\noom 0\noom_kill 2\n", "oom_kill").unwrap(),
            2
        );
        assert_eq!(parse_cgroup_events(b"max 7\n", "max").unwrap(), 7);
        assert_eq!(parse_cgroup_events(b"", "max").unwrap(), 0);
        // "some", not "full", which comes second.
        assert_eq!(
            parse_cgroup_pressure(
                b"some avg10=0.12 avg60=0.03 avg300=0.00 total=45678\n\
full avg10=0.00 avg60=0.00 avg300=0.00 total=99\n"
            )
            .unwrap(),
            45_678
        );
        assert!(parse_cgroup_pressure(b"").is_err());
        assert_eq!(
            parse_cgroup_io_stat(b"8:0 rbytes=4096 wbytes=8192 rios=1 wios=2\n").unwrap(),
            (4096, 8192)
        );
        assert_eq!(parse_cgroup_u64(b"67108864\n").unwrap(), 67_108_864);

        let report = build_account_usage(AccountUsageInput {
            user: "alice",
            owner: "seller",
            domain: "alice.example.test",
            plan: "starter",
            project: 104000,
            quota: ProjectQuotaUsage {
                project: 104000,
                block_used_bytes: 512 * 1024,
                block_hard_bytes: 4 * 1024 * 1024,
                inodes_used: 5,
                inodes_hard: 100,
            },
            disk_limit_mib: 10,
            inodes_limit: 100,
            db_used_bytes: 2 * 1024 * 1024,
            db_limit_mib: 2,
            monthly_bandwidth_bytes: 0,
            traffic_limit_mib: 0,
            limited_requests: 12,
            mail_sent: Some(7),
            cgroup: Some(CgroupSliceUsage {
                cpu_usage_usec: usec,
                cpu_nr_throttled: throttled,
                memory_current_bytes: 67_108_864,
                memory_peak_bytes: 100_000_000,
                oom_kill_count: 2,
                io_read_bytes: 4096,
                io_write_bytes: 8192,
                pids_current: 4,
                memory_stalled_usec: Some(45_678),
                pids_max_count: None,
            }),
            container_count: 1,
            container_storage_bytes: 32 * 1024 * 1024,
        });
        assert!(report.db_exceeded);
        assert!(report.exceeded_100);
        assert_eq!(report.container_count, 1);
        // What the kernel does not count is left out, not 0.
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["cgroup"]["memory_stalled_usec"], 45_678);
        assert!(json["cgroup"].get("pids_max_count").is_none());
        assert_eq!(json["limited_requests"], 12);
        assert_eq!(json["mail_sent"], 7);
        let json = serde_json::to_value(AccountUsageReport {
            mail_sent: None,
            ..report
        })
        .unwrap();
        assert!(json.get("mail_sent").is_none());
    }

    #[test]
    fn sums_nginx_access_log_bytes_safely() {
        let log = b"192.0.2.1 - - [05/Dec/2026:12:00:00 +0000] \"GET / HTTP/1.1\" 200 1500 \"-\" \"curl\"\n\
192.0.2.1 - - [05/Dec/2026:12:00:01 +0000] \"GET /x HTTP/1.1\" 404 512 \"-\" \"curl\"\n\
malformed line ignored\n";
        assert_eq!(sum_nginx_access_log_bytes(log), 2012);
    }

    #[test]
    fn maps_systemd_slices_to_nested_cgroup_paths() {
        assert_eq!(
            slice_cgroup_relpath("coco-acct-alice.slice").unwrap(),
            "coco.slice/coco-acct.slice/coco-acct-alice.slice"
        );
        assert_eq!(
            slice_cgroup_relpath("user-1000.slice").unwrap(),
            "user.slice/user-1000.slice"
        );
        assert_eq!(slice_cgroup_relpath("coco.slice").unwrap(), "coco.slice");
        assert!(slice_cgroup_relpath("-.slice").is_none());
        assert!(slice_cgroup_relpath("a--b.slice").is_none());
        assert!(slice_cgroup_relpath("a/b.slice").is_none());
        assert!(slice_cgroup_relpath("a.service").is_none());
    }

    #[test]
    fn converts_unix_time_to_utc_month() {
        assert_eq!(utc_year_month(0), 197001);
        assert_eq!(utc_year_month(951_782_400), 200002); // 2000-02-29
        assert_eq!(utc_year_month(1_735_689_599), 202412); // 2024-12-31 23:59:59
        assert_eq!(utc_year_month(1_735_689_600), 202501);
    }

    #[test]
    fn counts_monthly_traffic_per_account_incrementally() {
        let run = "/run/coco-accounts";
        let mut led = TrafficLedger::default();
        // Two December lines for alice, one for bob, and a partial line.
        let log = b"1735600000.123 unix:/run/coco-accounts/alice/web.sock 300 1200\n\
1735600001.000 unix:/run/coco-accounts/alice/web.sock 100 400\n\
1735600002.000 unix:/run/coco-accounts/bob/web.sock 1 9\n\
17356";
        let used = accumulate_traffic(&mut led, log, run);
        assert_eq!(used, log.len() - 5);
        assert_eq!(
            led.accounts["alice"],
            MonthBytes {
                month: 202412,
                bytes: 2000,
                limited: 0
            }
        );
        assert_eq!(led.accounts["bob"].bytes, 10);

        // Malformed lines, non-account upstreams, unsafe names and other sockets are skipped.
        let chunk = b"garbage\n1735689600.000 - 5 5\n\
1735689600.000 unix:/run/coco-accounts/../etc/web.sock 5 5\n\
1735689600.000 unix:/run/coco-guard/gate.sock 5 5\n\
1735689600.000 127.0.0.1:8080 5 5\n\
1735689600.000 unix:/run/coco-accounts/alice/web.sock 10 90\n";
        assert_eq!(accumulate_traffic(&mut led, chunk, run), chunk.len());
        // A January line starts a new month for alice only.
        assert_eq!(
            led.accounts["alice"],
            MonthBytes {
                month: 202501,
                bytes: 100,
                limited: 0
            }
        );
        assert_eq!(led.accounts["bob"].month, 202412);
        assert_eq!(led.accounts.len(), 2);

        // A late December line (rotated tail) does not reopen December.
        accumulate_traffic(
            &mut led,
            b"1735600009.000 unix:/run/coco-accounts/alice/web.sock 5 5\n",
            run,
        );
        assert_eq!(led.accounts["alice"].bytes_in_month(202501), 100);
        assert_eq!(led.accounts["alice"].bytes_in_month(202502), 0);
        assert_eq!(accumulate_traffic(&mut led, b"no newline yet", run), 0);

        // With the status: traffic counts as before, and the 508 pages are
        // counted in every month. Another field too many is no line of ours.
        accumulate_traffic(
            &mut led,
            b"1735689700.000 unix:/run/coco-accounts/alice/web.sock 1 9 200\n\
1735689700.000 unix:/run/coco-accounts/alice/web.sock 1 9 508\n\
1735600009.000 unix:/run/coco-accounts/alice/web.sock 1 9 508\n\
1735689700.000 - 1 9 508\n\
1735689700.000 unix:/run/coco-accounts/alice/web.sock 1 508 200 508\n",
            run,
        );
        assert_eq!(
            led.accounts["alice"],
            MonthBytes {
                month: 202501,
                bytes: 120,
                limited: 2
            }
        );
        assert_eq!(led.accounts["bob"].limited, 0);
        // A ledger saved by an older agent has no such count.
        let old: MonthBytes = serde_json::from_str(r#"{"month":202501,"bytes":5}"#).unwrap();
        assert_eq!((old.bytes, old.limited), (5, 0));
    }
}
