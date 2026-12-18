//! Zone transfers to secondary name servers: PowerDNS as the primary tells
//! them of every change (NOTIFY) and lets them copy zones (AXFR), with an
//! optional catalog zone (RFC 9432) through which secondaries add and drop
//! zones by themselves, and an optional TSIG key so secondaries at other
//! addresses can transfer too. Also the SOA serial rules every zone change
//! follows, so secondaries never miss one.

use crate::validate::normalize_domain;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// The TSIG key's name in PowerDNS.
pub const TSIG_KEY: &str = "adios-transfer";
pub const TSIG_ALGORITHM: &str = "hmac-sha256";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct DnsTransfers {
    /// Secondary name servers' addresses: told of every change and allowed
    /// to transfer. None turns transfers off.
    #[serde(default)]
    pub secondaries: Vec<String>,
    /// The catalog zone's name, such as `catalog.invalid`; empty for none.
    #[serde(default)]
    pub catalog: String,
    /// Transfers signed with a TSIG key made on this server.
    #[serde(default)]
    pub tsig: bool,
}

impl DnsTransfers {
    pub fn enabled(&self) -> bool {
        !self.secondaries.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        if self.secondaries.len() > 10 {
            return Err("at most 10 secondary name servers".into());
        }
        for (i, s) in self.secondaries.iter().enumerate() {
            let ip: IpAddr = s
                .parse()
                .map_err(|_| format!("{s:?} is not an IP address"))?;
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return Err(format!("{s} cannot be a secondary name server").into());
            }
            if ip.to_string() != *s {
                return Err(format!("write {s} as {ip}").into());
            }
            if self.secondaries[..i].contains(s) {
                return Err(format!("{s} is listed twice").into());
            }
        }
        if !self.catalog.is_empty() && normalize_domain(&self.catalog)? != self.catalog {
            return Err("the catalog zone needs a lowercase name such as catalog.invalid".into());
        }
        if !self.enabled() && (self.tsig || !self.catalog.is_empty()) {
            return Err("add a secondary name server first".into());
        }
        Ok(())
    }

    /// PowerDNS settings (a pdns.d file): primary mode, who may transfer
    /// and whom to notify. Empty when transfers are off.
    pub fn render_pdns_conf(&self) -> String {
        if !self.enabled() {
            return String::new();
        }
        let list = self.secondaries.join(",");
        format!(
            "# Written by adios-agent: zone transfers to secondary name servers.\n\
             primary=yes\n\
             allow-axfr-ips=127.0.0.0/8,::1,{list}\n\
             also-notify={list}\n"
        )
    }
}

/// RFC 1982 serial order: whether `a` comes after `b`.
pub fn serial_newer(a: u32, b: u32) -> bool {
    a != b && (a.wrapping_sub(b) as i32) > 0
}

/// The serial a changed zone gets: the newest of its own, the one after
/// the serial in use, and today's `YYYYMMDD01`. Secondaries copy a zone
/// only when its serial grows, and date serials keep PowerDNS's
/// `INCEPTION-INCREMENT` (for signed zones) growing too.
pub fn next_serial(own: u32, in_use: Option<u32>, today: u32) -> u32 {
    let mut s = own;
    if let Some(cur) = in_use {
        if !serial_newer(s, cur) {
            s = cur.wrapping_add(1);
        }
    }
    if serial_newer(today, s) {
        s = today;
    }
    s
}

/// Where the serial is in a zone file's SOA line: the line, and the index
/// of the serial among its whitespace-separated fields.
fn soa_position(zone: &str) -> Option<(usize, usize)> {
    for (n, line) in zone.lines().enumerate() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = fields.iter().position(|f| f.eq_ignore_ascii_case("SOA")) else {
            continue;
        };
        // After SOA: name server, mailbox, serial ("(" may come first).
        let mut seen = 0;
        for (i, f) in fields.iter().enumerate().skip(at + 1) {
            if *f == "(" {
                continue;
            }
            seen += 1;
            if seen == 3 {
                return f.parse::<u32>().is_ok().then_some((n, i));
            }
        }
        return None;
    }
    None
}

/// The SOA serial of a zone file, when its SOA is on one line.
pub fn soa_serial(zone: &str) -> Option<u32> {
    let (n, i) = soa_position(zone)?;
    zone.lines().nth(n)?.split_whitespace().nth(i)?.parse().ok()
}

/// The zone file with another SOA serial.
pub fn with_soa_serial(zone: &str, serial: u32) -> Result<String> {
    let (n, i) = soa_position(zone).ok_or("the zone has no one-line SOA record")?;
    let mut out = String::with_capacity(zone.len() + 4);
    for (k, line) in zone.lines().enumerate() {
        if k == n {
            let mut fields: Vec<String> = line.split_whitespace().map(String::from).collect();
            fields[i] = serial.to_string();
            out.push_str(&fields.join(" "));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    Ok(out)
}

/// The SOA serial in `pdnsutil list-zone` output
/// (`name<TAB>ttl<TAB>IN<TAB>SOA<TAB>ns mbox serial ...`).
pub fn listed_serial(out: &str) -> Option<u32> {
    out.lines().find_map(|l| {
        let f: Vec<&str> = l.split('\t').collect();
        (f.len() >= 5 && f[3] == "SOA")
            .then(|| f[4].split_whitespace().nth(2)?.parse().ok())
            .flatten()
    })
}

/// The secret of a TSIG key in `pdnsutil list-tsig-keys` output
/// (`name. algorithm. secret`).
pub fn tsig_secret(out: &str, key: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() == 3 && f[0].trim_end_matches('.') == key).then(|| f[2].to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_settings_and_renders_pdns_conf() {
        let t = DnsTransfers {
            secondaries: vec!["192.0.2.53".into(), "2001:db8::53".into()],
            catalog: "catalog.invalid".into(),
            tsig: true,
        };
        assert!(t.validate().is_ok());
        assert_eq!(
            t.render_pdns_conf(),
            "# Written by adios-agent: zone transfers to secondary name servers.\n\
             primary=yes\n\
             allow-axfr-ips=127.0.0.0/8,::1,192.0.2.53,2001:db8::53\n\
             also-notify=192.0.2.53,2001:db8::53\n"
        );
        assert_eq!(DnsTransfers::default().render_pdns_conf(), "");
        for bad in [
            vec!["192.0.2.0/24"],
            vec!["127.0.0.1"],
            vec!["2001:DB8::53"],
            vec!["192.0.2.53", "192.0.2.53"],
            vec!["192.0.2.53\nprimary=no"],
        ] {
            let t = DnsTransfers {
                secondaries: bad.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            };
            assert!(t.validate().is_err(), "{bad:?}");
        }
        let no_secondary = DnsTransfers {
            tsig: true,
            ..Default::default()
        };
        assert!(no_secondary.validate().is_err());
        let bad_catalog = DnsTransfers {
            secondaries: vec!["192.0.2.53".into()],
            catalog: "Catalog.Invalid".into(),
            tsig: false,
        };
        assert!(bad_catalog.validate().is_err());
    }

    #[test]
    fn serials_only_grow() {
        let today = 2026121801;
        // A new zone keeps its own serial; an older one moves past today's.
        assert_eq!(next_serial(2026121801, None, today), 2026121801);
        assert_eq!(next_serial(2026010101, None, today), today);
        // A change that kept the serial in use gets the next one.
        assert_eq!(next_serial(2026121801, Some(2026121801), today), 2026121802);
        assert_eq!(next_serial(2026121801, Some(2026121805), today), 2026121806);
        // A serial that is already newer stays.
        assert_eq!(next_serial(2026121907, Some(2026121805), today), 2026121907);
        // A small old serial: today's date wins.
        assert_eq!(next_serial(1, Some(7), today), today);
        // Around the wrap (RFC 1982), 0 comes after u32::MAX.
        assert!(serial_newer(0, u32::MAX) && !serial_newer(u32::MAX, 0));
        assert_eq!(next_serial(5, Some(u32::MAX), 3), 5);
    }

    #[test]
    fn reads_and_sets_soa_serials() {
        let zone = "$ORIGIN a.test.\n$TTL 3600\n\
                    @ 3600 IN SOA ns1.a.test. hostmaster.a.test. 2026121801 3600 600 1209600 3600\n\
                    @ 3600 IN A 192.0.2.10\n";
        assert_eq!(soa_serial(zone), Some(2026121801));
        let out = with_soa_serial(zone, 2026121802).unwrap();
        assert_eq!(soa_serial(&out), Some(2026121802));
        assert!(out.contains("@ 3600 IN A 192.0.2.10\n"));
        assert_eq!(out.lines().count(), zone.lines().count());
        // The joined form of a multi-line SOA keeps its parentheses.
        let joined = "@ 86400 IN SOA ns1.a.test. hostmaster.a.test. ( 2026120101 3600 1800 1209600 86400 )\n";
        assert_eq!(soa_serial(joined), Some(2026120101));
        assert!(with_soa_serial(joined, 7).unwrap().contains("( 7 3600"));
        assert!(with_soa_serial("@ 3600 IN A 192.0.2.1\n", 1).is_err());

        let listed = "a.test\t3600\tIN\tA\t192.0.2.10\n\
                      a.test\t3600\tIN\tSOA\tns1.a.test hostmaster.a.test 2026121802 3600 600 1209600 3600\n";
        assert_eq!(listed_serial(listed), Some(2026121802));
        assert_eq!(listed_serial(""), None);
        let keys = "adios-transfer. hmac-sha256. c2VjcmV0\nother. hmac-md5. eA==\n";
        assert_eq!(tsig_secret(keys, TSIG_KEY).as_deref(), Some("c2VjcmV0"));
        assert_eq!(tsig_secret(keys, "missing"), None);
    }
}
