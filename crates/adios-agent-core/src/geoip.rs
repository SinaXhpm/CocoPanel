//! Country data for the firewall's country blocks: DB-IP's "IP to Country
//! Lite" database, licensed under CC BY 4.0
//! (<https://db-ip.com/db/download/ip-to-country-lite>). The panel credits
//! DB-IP where it shows country blocks, as the license asks.
//!
//! The file is a CSV with one range per line, `first,last,country`: the
//! IPv4 ranges in address order, then the IPv6 ranges. Together they cover
//! every address once; `ZZ` marks addresses without a country. DB-IP
//! publishes no checksum or signature beside the file, so the parser checks
//! all of that, and a truncated, reordered or spliced file is refused whole.

use crate::account_backup::civil_from_days;
use crate::Result;
use adios_guard_core::net::IpSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const SOURCE: &str = "DB-IP IP to Country Lite";
pub const LICENSE: &str = "CC BY 4.0";
pub const ATTRIBUTION_URL: &str = "https://db-ip.com";

/// The compressed download may not be larger (4.5 MB in December 2026).
pub const MAX_GZ_BYTES: usize = 64 << 20;
/// Nor the CSV in it (31 MB in December 2026).
pub const MAX_CSV_BYTES: usize = 256 << 20;
const MAX_RECORDS: usize = 4_000_000;
const MAX_LINE: usize = 100;
/// A new release needs this many countries and ranges with a country...
pub const MIN_COUNTRIES: usize = 200;
pub const MIN_RANGES: usize = 100_000;
/// ...and at least this share of the last good release's ranges.
pub const MIN_SHARE_PERCENT: usize = 60;

pub fn download_url(release: &str) -> String {
    format!("https://download.db-ip.com/free/dbip-country-lite-{release}.csv.gz")
}

/// The releases to look for at `now`: this month's, then last month's, as a
/// month's file appears in its first days.
pub fn releases_at(now: u64) -> [String; 2] {
    let (y, m, _) = civil_from_days((now / 86_400) as i64);
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
}

/// `YYYY-MM`.
pub fn valid_release(r: &str) -> bool {
    let b = r.as_bytes();
    b.len() == 7
        && b[4] == b'-'
        && b[..4].iter().chain(&b[5..]).all(u8::is_ascii_digit)
        && matches!(r[5..].parse::<u8>(), Ok(1..=12))
}

/// The counts of a data file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Lines in the file.
    pub records: usize,
    /// Ranges with a country, per family.
    pub ranges_v4: usize,
    pub ranges_v6: usize,
    /// Per country: its IPv4 and IPv6 ranges.
    pub countries: BTreeMap<String, [usize; 2]>,
}

impl Summary {
    pub fn ranges(&self) -> usize {
        self.ranges_v4 + self.ranges_v6
    }
}

/// A parsed file: its counts, and the ranges of the countries asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub summary: Summary,
    pub ranges: IpSet,
}

fn code_index(cc: &[u8]) -> Option<usize> {
    match cc {
        [a @ b'A'..=b'Z', b @ b'A'..=b'Z'] => {
            Some(usize::from(a - b'A') * 26 + usize::from(b - b'A'))
        }
        _ => None,
    }
}

fn code_of(i: usize) -> String {
    String::from_utf8(vec![b'A' + (i / 26) as u8, b'A' + (i % 26) as u8]).unwrap_or_default()
}

/// Parses DB-IP's CSV and keeps the ranges of `wanted`.
pub fn parse(csv: &[u8], wanted: &[String]) -> Result<Parsed> {
    parse_limited(csv, wanted, MAX_CSV_BYTES, MAX_RECORDS)
}

fn parse_limited(
    csv: &[u8],
    wanted: &[String],
    max_bytes: usize,
    max_records: usize,
) -> Result<Parsed> {
    if csv.len() > max_bytes {
        return Err("the country data is too large".into());
    }
    let Some(body) = csv.strip_suffix(b"\n") else {
        return Err("the country data is empty or ends in the middle of a line".into());
    };
    let text = std::str::from_utf8(body).map_err(|_| "the country data is not plain text")?;
    let mut want = [false; 676];
    for c in wanted {
        want[code_index(c.as_bytes()).ok_or("invalid country code")?] = true;
    }
    let mut per = vec![[0usize; 2]; 676];
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    // The address the next range must start at; IPv4 first, then IPv6.
    let mut next4: u64 = 0;
    let mut next6: Option<u128> = Some(0);
    let mut records = 0usize;
    for (i, line) in text.split('\n').enumerate() {
        let bad = |what: &str| format!("country data line {}: {what}", i + 1);
        if line.len() > MAX_LINE {
            return Err(bad("too long").into());
        }
        let mut f = line.split(',');
        let (Some(a), Some(b), Some(cc), None) = (f.next(), f.next(), f.next(), f.next()) else {
            return Err(bad("expected first,last,country").into());
        };
        let ci = code_index(cc.as_bytes()).ok_or_else(|| bad("invalid country code"))?;
        let family = if a.contains(':') {
            if next4 != 1 << 32 {
                return Err(bad("IPv6 before the IPv4 ranges cover every address").into());
            }
            let (Ok(lo), Ok(hi)) = (a.parse::<Ipv6Addr>(), b.parse::<Ipv6Addr>()) else {
                return Err(bad("invalid IPv6 range").into());
            };
            let (lo, hi) = (u128::from(lo), u128::from(hi));
            if next6 != Some(lo) || hi < lo {
                return Err(bad("ranges must follow one another without gaps or overlaps").into());
            }
            next6 = hi.checked_add(1);
            if want[ci] && cc != "ZZ" {
                v6.push((lo, hi));
            }
            1
        } else {
            let (Ok(lo), Ok(hi)) = (a.parse::<Ipv4Addr>(), b.parse::<Ipv4Addr>()) else {
                return Err(bad("invalid IPv4 range").into());
            };
            let (lo, hi) = (u32::from(lo), u32::from(hi));
            if next4 != u64::from(lo) || hi < lo {
                return Err(bad("ranges must follow one another without gaps or overlaps").into());
            }
            next4 = u64::from(hi) + 1;
            if want[ci] && cc != "ZZ" {
                v4.push((lo, hi));
            }
            0
        };
        records += 1;
        if records > max_records {
            return Err("the country data has too many lines".into());
        }
        per[ci][family] += 1;
    }
    if next4 != 1 << 32 || next6.is_some() {
        return Err("the country data does not cover every address: it is incomplete".into());
    }
    let zz = code_index(b"ZZ").unwrap_or_default();
    let mut summary = Summary {
        records,
        ..Summary::default()
    };
    for (i, c) in per.iter().enumerate() {
        if i == zz || c[0] + c[1] == 0 {
            continue;
        }
        summary.ranges_v4 += c[0];
        summary.ranges_v6 += c[1];
        summary.countries.insert(code_of(i), *c);
    }
    Ok(Parsed {
        summary,
        ranges: IpSet::from_ranges(v4, v6),
    })
}

/// The first line of the file the agent keeps: which release, when it was
/// fetched, and its counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub release: String,
    pub fetched: u64,
    pub ranges_v4: usize,
    pub ranges_v6: usize,
    pub countries: usize,
}

const MAGIC: &str = "# adios-countries";

impl Header {
    pub fn of(release: &str, fetched: u64, s: &Summary) -> Header {
        Header {
            release: release.to_string(),
            fetched,
            ranges_v4: s.ranges_v4,
            ranges_v6: s.ranges_v6,
            countries: s.countries.len(),
        }
    }

    pub fn line(&self) -> String {
        format!(
            "{MAGIC} release={} fetched={} ranges4={} ranges6={} countries={}\n",
            self.release, self.fetched, self.ranges_v4, self.ranges_v6, self.countries
        )
    }

    pub fn parse(line: &str) -> Result<Header> {
        let rest = line
            .strip_prefix(MAGIC)
            .and_then(|r| r.strip_prefix(' '))
            .ok_or("not AdiosPanel country data")?;
        let mut fields = rest.split(' ');
        let mut next = |key: &str| -> Result<String> {
            fields
                .next()
                .and_then(|kv| kv.strip_prefix(key))
                .and_then(|v| v.strip_prefix('='))
                .filter(|v| !v.is_empty() && v.len() <= 20)
                .map(str::to_string)
                .ok_or_else(|| format!("country data header: no {key}").into())
        };
        let release = next("release")?;
        let num = |v: String| -> Result<u64> {
            if !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err("country data header: not a number".into());
            }
            Ok(v.parse()?)
        };
        let h = Header {
            fetched: num(next("fetched")?)?,
            ranges_v4: num(next("ranges4")?)? as usize,
            ranges_v6: num(next("ranges6")?)? as usize,
            countries: num(next("countries")?)? as usize,
            release,
        };
        if fields.next().is_some() || !valid_release(&h.release) {
            return Err("country data header: unexpected contents".into());
        }
        Ok(h)
    }
}

/// Splits a kept file into its header and the CSV.
pub fn split_stored(bytes: &[u8]) -> Result<(Header, &[u8])> {
    let nl = bytes
        .iter()
        .take(512)
        .position(|&b| b == b'\n')
        .ok_or("not AdiosPanel country data")?;
    let line = std::str::from_utf8(&bytes[..nl]).map_err(|_| "not AdiosPanel country data")?;
    Ok((Header::parse(line)?, &bytes[nl + 1..]))
}

/// Parses a kept file, and checks its header against what it holds.
pub fn parse_stored(bytes: &[u8], wanted: &[String]) -> Result<(Header, Parsed)> {
    let (h, csv) = split_stored(bytes)?;
    let p = parse(csv, wanted)?;
    if p.summary.ranges_v4 != h.ranges_v4
        || p.summary.ranges_v6 != h.ranges_v6
        || p.summary.countries.len() != h.countries
    {
        return Err("the kept country data does not match its header".into());
    }
    Ok((h, p))
}

/// Checks a downloaded release before it may replace the kept data: it
/// parses in full and looks complete, also next to the data in use
/// (`current`). Returns the header to keep it with.
pub fn vet(csv: &[u8], release: &str, fetched: u64, current: Option<&Header>) -> Result<Header> {
    if !valid_release(release) {
        return Err("invalid release name".into());
    }
    let parsed = parse(csv, &[])?;
    check_plausible(&parsed.summary, current)?;
    Ok(Header::of(release, fetched, &parsed.summary))
}

/// Whether a new release looks complete, also next to the last good one.
pub fn check_plausible(new: &Summary, last: Option<&Header>) -> Result<()> {
    if new.countries.len() < MIN_COUNTRIES || new.ranges() < MIN_RANGES {
        return Err(format!(
            "the new country data has only {} countries and {} ranges: it looks incomplete",
            new.countries.len(),
            new.ranges()
        )
        .into());
    }
    if let Some(h) = last {
        let before = h.ranges_v4 + h.ranges_v6;
        if new.ranges() * 100 < before * MIN_SHARE_PERCENT {
            return Err(format!(
                "the new country data has {} ranges, far fewer than the {before} of the data in use",
                new.ranges()
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    const SAMPLE: &str = "0.0.0.0,9.255.255.255,ZZ\n\
10.0.0.0,10.0.0.255,CN\n\
10.0.1.0,10.0.1.255,US\n\
10.0.2.0,10.0.3.255,CN\n\
10.0.4.0,255.255.255.255,ZZ\n\
::,2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n\
2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,CN\n\
2001:db9::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,US\n";

    fn cn() -> Vec<String> {
        vec!["CN".to_string()]
    }

    #[test]
    fn parses_the_documented_format() {
        let p = parse(SAMPLE.as_bytes(), &cn()).unwrap();
        assert_eq!(p.summary.records, 8);
        assert_eq!((p.summary.ranges_v4, p.summary.ranges_v6), (3, 2));
        assert_eq!(
            p.summary.countries,
            BTreeMap::from([("CN".to_string(), [2, 1]), ("US".to_string(), [1, 1])])
        );
        assert_eq!(p.ranges.range_counts(), (2, 1));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(p.ranges.contains(ip("10.0.0.7")) && p.ranges.contains(ip("10.0.3.255")));
        assert!(p.ranges.contains(ip("2001:db8:1::5")));
        assert!(!p.ranges.contains(ip("10.0.1.1")) && !p.ranges.contains(ip("8.8.8.8")));
        // Nothing asked for, nothing kept; the counts are the same.
        let none = parse(SAMPLE.as_bytes(), &[]).unwrap();
        assert!(none.ranges.is_empty() && none.summary == p.summary);
        // ZZ is never a country to block.
        assert!(parse(SAMPLE.as_bytes(), &["ZZ".to_string()])
            .unwrap()
            .ranges
            .is_empty());
        assert!(parse(SAMPLE.as_bytes(), &["cn".to_string()]).is_err());
    }

    #[test]
    fn refuses_hostile_and_truncated_files() {
        let cases: Vec<(&str, String)> = vec![
            ("empty", String::new()),
            ("cut in a line", SAMPLE[..SAMPLE.len() - 10].to_string()),
            (
                "last line missing",
                SAMPLE.lines().take(7).map(|l| format!("{l}\n")).collect(),
            ),
            (
                "IPv6 missing",
                SAMPLE.lines().take(5).map(|l| format!("{l}\n")).collect(),
            ),
            (
                "IPv4 cut short",
                SAMPLE
                    .lines()
                    .enumerate()
                    .filter(|(i, _)| *i != 4)
                    .map(|(_, l)| format!("{l}\n"))
                    .collect(),
            ),
            ("gap", SAMPLE.replace("10.0.1.0,", "10.0.1.1,")),
            ("overlap", SAMPLE.replace("10.0.1.0,", "10.0.0.255,")),
            ("IPv6 gap", SAMPLE.replace("2001:db8::,", "2001:db8::1,")),
            (
                "IPv6 overlap",
                SAMPLE.replace("2001:db8::,", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,"),
            ),
            (
                "reversed",
                SAMPLE.replace("10.0.1.0,10.0.1.255", "10.0.1.255,10.0.1.0"),
            ),
            (
                "mixed families",
                SAMPLE.replace("10.0.1.0,10.0.1.255", "10.0.1.0,::1"),
            ),
            ("IPv4 after IPv6", format!("{SAMPLE}10.0.0.0,10.0.0.1,CN\n")),
            ("after the end", format!("{SAMPLE}::,::,CN\n")),
            ("lower case", SAMPLE.replace(",US\n", ",us\n")),
            ("three letters", SAMPLE.replace(",US\n", ",USA\n")),
            ("digits", SAMPLE.replace(",US\n", ",U1\n")),
            ("extra field", SAMPLE.replace(",US\n", ",US,x\n")),
            (
                "missing field",
                SAMPLE.replace("10.0.1.0,10.0.1.255,US", "10.0.1.0,US"),
            ),
            ("blank line", SAMPLE.replace("ZZ\n::", "ZZ\n\n::")),
            ("CRLF", SAMPLE.replace('\n', "\r\n")),
            ("spaces", SAMPLE.replace("10.0.1.0,", "10.0.1.0, ")),
            ("quotes", SAMPLE.replace("10.0.1.0,", "\"10.0.1.0\",")),
            ("leading zeros", SAMPLE.replace("10.0.1.0,", "10.0.01.0,")),
            (
                "CIDR",
                SAMPLE.replace("10.0.1.0,10.0.1.255", "10.0.1.0/24,10.0.1.255"),
            ),
            (
                "long line",
                SAMPLE.replace(",US\n", &format!(",US{}\n", " ".repeat(120))),
            ),
        ];
        for (what, csv) in cases {
            assert!(parse(csv.as_bytes(), &cn()).is_err(), "{what} was accepted");
        }
        let mut bytes = SAMPLE.as_bytes().to_vec();
        bytes[3] = 0xff;
        assert!(parse(&bytes, &cn()).is_err(), "not UTF-8");
        assert!(parse_limited(SAMPLE.as_bytes(), &cn(), SAMPLE.len() - 1, 100).is_err());
        assert!(parse_limited(SAMPLE.as_bytes(), &cn(), SAMPLE.len(), 7).is_err());
        assert!(parse_limited(SAMPLE.as_bytes(), &cn(), SAMPLE.len(), 8).is_ok());
    }

    #[test]
    fn kept_files_carry_a_checked_header() {
        let p = parse(SAMPLE.as_bytes(), &[]).unwrap();
        let h = Header::of("2026-12", 1_797_000_000, &p.summary);
        let line = h.line();
        assert_eq!(
            line,
            "# adios-countries release=2026-12 fetched=1797000000 ranges4=3 ranges6=2 countries=2\n"
        );
        let kept = format!("{line}{SAMPLE}");
        let (back, parsed) = parse_stored(kept.as_bytes(), &cn()).unwrap();
        assert_eq!(back, h);
        assert_eq!(parsed.ranges.range_counts(), (2, 1));
        assert_eq!(split_stored(kept.as_bytes()).unwrap().1, SAMPLE.as_bytes());
        // A header that does not match the data.
        let wrong = format!("{}{SAMPLE}", line.replace("ranges4=3", "ranges4=4"));
        assert!(parse_stored(wrong.as_bytes(), &cn()).is_err());
        for bad in [
            "# adios-countries release=2026-13 fetched=1 ranges4=3 ranges6=2 countries=2",
            "# adios-countries release=2026-12 fetched=-1 ranges4=3 ranges6=2 countries=2",
            "# adios-countries release=2026-12 fetched=1 ranges4=3 ranges6=2",
            "# adios-countries release=2026-12 fetched=1 ranges4=3 ranges6=2 countries=2 x=1",
            "# adios-countries fetched=1 release=2026-12 ranges4=3 ranges6=2 countries=2",
            "# adios-countries release=2026-12 fetched=1 ranges4=3 ranges6=2 countries=+2",
            "# other release=2026-12 fetched=1 ranges4=3 ranges6=2 countries=2",
            "0.0.0.0,9.255.255.255,ZZ",
        ] {
            assert!(Header::parse(bad).is_err(), "{bad}");
        }
        // A raw CSV is not a kept file.
        assert!(split_stored(SAMPLE.as_bytes()).is_err());
        assert!(split_stored(&[b'#'; 600]).is_err());
    }

    fn summary(countries: usize, ranges: usize) -> Summary {
        Summary {
            records: ranges,
            ranges_v4: ranges / 2,
            ranges_v6: ranges - ranges / 2,
            countries: (0..countries).map(|i| (code_of(i), [1, 1])).collect(),
        }
    }

    #[test]
    fn suspicious_releases_are_refused() {
        assert!(check_plausible(&summary(250, 711_000), None).is_ok());
        assert!(check_plausible(&summary(150, 711_000), None).is_err());
        assert!(check_plausible(&summary(250, 50_000), None).is_err());
        let last = Header::of("2026-11", 1, &summary(250, 700_000));
        assert!(check_plausible(&summary(250, 420_000), Some(&last)).is_ok());
        assert!(check_plausible(&summary(250, 419_999), Some(&last)).is_err());
    }

    /// A complete file: `ranges` IPv4 /24 blocks from 1.0.0.0 shared out
    /// among `countries`, the rest unknown.
    fn synthetic(countries: usize, ranges: u32) -> String {
        let mut out = String::from("0.0.0.0,0.255.255.255,ZZ\n");
        for i in 0..ranges {
            let lo = Ipv4Addr::from(0x0100_0000 + (i << 8));
            let hi = Ipv4Addr::from(0x0100_0000 + (i << 8) + 255);
            out.push_str(&format!("{lo},{hi},{}\n", code_of(i as usize % countries)));
        }
        let next = Ipv4Addr::from(0x0100_0000 + (ranges << 8));
        out.push_str(&format!("{next},255.255.255.255,ZZ\n"));
        out.push_str("::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n");
        out
    }

    #[test]
    fn only_a_good_release_replaces_the_kept_data() {
        let good = synthetic(250, 120_000);
        let h = vet(good.as_bytes(), "2026-12", 1_797_000_000, None).unwrap();
        assert_eq!(
            (h.release.as_str(), h.ranges_v4, h.ranges_v6, h.countries),
            ("2026-12", 120_000, 0, 250)
        );
        // About as large as the data in use: fine.
        let in_use = Header::of("2026-11", 1, &summary(250, 150_000));
        assert!(vet(good.as_bytes(), "2026-12", 2, Some(&in_use)).is_ok());
        // Far smaller than the data in use: suspicious, the kept data stays.
        let larger = Header::of("2026-11", 1, &summary(250, 400_000));
        assert!(vet(good.as_bytes(), "2026-12", 2, Some(&larger)).is_err());
        // Too few countries or ranges, whatever was there before.
        assert!(vet(synthetic(150, 120_000).as_bytes(), "2026-12", 2, None).is_err());
        assert!(vet(synthetic(250, 90_000).as_bytes(), "2026-12", 2, None).is_err());
        // Cut short (the gzip check aside): refused.
        let cut = &good.as_bytes()[..good.len() / 2];
        assert!(vet(cut, "2026-12", 2, None).is_err());
        let cut_at_line = &good[..good.rfind("::,").unwrap()];
        assert!(vet(cut_at_line.as_bytes(), "2026-12", 2, None).is_err());
        // A release name that is not one.
        assert!(vet(good.as_bytes(), "2026-13", 2, None).is_err());
    }

    #[test]
    fn releases_follow_the_calendar() {
        // 2026-12-31 23:59:59 and 2027-01-01 00:00:00 UTC.
        assert_eq!(releases_at(1_798_761_599), ["2026-12", "2026-11"]);
        assert_eq!(releases_at(1_798_761_600), ["2027-01", "2026-12"]);
        assert_eq!(releases_at(0), ["1970-01", "1969-12"]);
        assert_eq!(
            download_url("2026-12"),
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz"
        );
        for ok in ["2026-12", "2027-01"] {
            assert!(valid_release(ok));
        }
        for bad in [
            "2026-00",
            "2026-13",
            "2026-1",
            "26-12",
            "2026/12",
            "2026-1x",
            "２０２6-12",
        ] {
            assert!(!valid_release(bad), "{bad}");
        }
    }
}
