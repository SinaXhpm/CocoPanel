//! IP addresses, CIDR blocks and compact range sets.
//!
//! Sets are stored as sorted, merged inclusive ranges so lookups are a binary
//! search and memory stays proportional to the number of distinct ranges.

use crate::Result;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// IPv6 attackers usually control a whole /64, so bans and counters use that prefix.
pub const V6_BAN_PREFIX: u8 = 64;

/// Maps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) back to IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// The unit an attacker is tracked and banned by: one IPv4 address or one IPv6 /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpKey {
    V4(u32),
    V6Prefix(u64),
}

impl IpKey {
    /// The address, or the first one of the /64.
    pub fn addr(self) -> IpAddr {
        match self {
            IpKey::V4(a) => IpAddr::V4(a.into()),
            IpKey::V6Prefix(p) => IpAddr::V6((u128::from(p) << 64).into()),
        }
    }

    pub fn of(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => IpKey::V4(u32::from(v4)),
            IpAddr::V6(v6) => IpKey::V6Prefix((u128::from(v6) >> 64) as u64),
        }
    }

    pub fn net(self) -> IpNet {
        match self {
            IpKey::V4(a) => IpNet::V4 { addr: a, len: 32 },
            IpKey::V6Prefix(p) => IpNet::V6 {
                addr: u128::from(p) << 64,
                len: V6_BAN_PREFIX,
            },
        }
    }
}

impl fmt::Display for IpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpKey::V4(a) => write!(f, "{}", Ipv4Addr::from(*a)),
            IpKey::V6Prefix(_) => write!(f, "{}", self.net()),
        }
    }
}

impl FromStr for IpKey {
    type Err = String;

    /// Accepts an address or the key's own text form (`a.b.c.d` or `x::/64`).
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.parse::<IpNet>()? {
            IpNet::V4 { addr, len: 32 } => Ok(IpKey::V4(addr)),
            IpNet::V6 { addr, len } if len >= V6_BAN_PREFIX => {
                Ok(IpKey::V6Prefix((addr >> 64) as u64))
            }
            _ => Err("expected an address or an IPv6 /64".into()),
        }
    }
}

impl serde::Serialize for IpKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for IpKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A CIDR block with host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IpNet {
    V4 { addr: u32, len: u8 },
    V6 { addr: u128, len: u8 },
}

fn mask4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

fn mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    }
}

impl IpNet {
    pub fn host(ip: IpAddr) -> Self {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => IpNet::V4 {
                addr: u32::from(v4),
                len: 32,
            },
            IpAddr::V6(v6) => IpNet::V6 {
                addr: u128::from(v6),
                len: 128,
            },
        }
    }

    pub fn is_v4(&self) -> bool {
        matches!(self, IpNet::V4 { .. })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, canonical_ip(ip)) {
            (IpNet::V4 { addr, len }, IpAddr::V4(v4)) => u32::from(v4) & mask4(*len) == *addr,
            (IpNet::V6 { addr, len }, IpAddr::V6(v6)) => u128::from(v6) & mask6(*len) == *addr,
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = String;

    /// Accepts `a.b.c.d`, `a.b.c.d/n`, `x::y` and `x::y/n`. Host bits are cleared.
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() || s.len() > 64 {
            return Err("empty or oversized network".into());
        }
        let (addr_s, len_s) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let ip: IpAddr = addr_s
            .parse()
            .map_err(|_| format!("invalid IP address: {addr_s}"))?;
        let ip = canonical_ip(ip);
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let len: u8 = match len_s {
            Some(l) if !l.is_empty() && l.len() <= 3 && l.bytes().all(|b| b.is_ascii_digit()) => {
                l.parse().map_err(|_| "invalid prefix length")?
            }
            Some(_) => return Err("invalid prefix length".into()),
            None => max,
        };
        if len > max {
            return Err("prefix length out of range".into());
        }
        Ok(match ip {
            IpAddr::V4(v4) => IpNet::V4 {
                addr: u32::from(v4) & mask4(len),
                len,
            },
            IpAddr::V6(v6) => IpNet::V6 {
                addr: u128::from(v6) & mask6(len),
                len,
            },
        })
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpNet::V4 { addr, len: 32 } => write!(f, "{}", Ipv4Addr::from(*addr)),
            IpNet::V4 { addr, len } => write!(f, "{}/{len}", Ipv4Addr::from(*addr)),
            IpNet::V6 { addr, len: 128 } => write!(f, "{}", Ipv6Addr::from(*addr)),
            IpNet::V6 { addr, len } => write!(f, "{}/{len}", Ipv6Addr::from(*addr)),
        }
    }
}

/// A set of IPv4 and IPv6 addresses stored as sorted, non-overlapping inclusive ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Copy + Ord + MergeStep>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        if let Some(last) = out.last_mut() {
            // Merge overlapping or directly adjacent ranges.
            if lo <= last.1 || last.1.next() == Some(lo) {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
        }
        out.push((lo, hi));
    }
    out
}

trait MergeStep: Sized {
    fn next(self) -> Option<Self>;
}
impl MergeStep for u32 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}
impl MergeStep for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

fn find<T: Copy + Ord>(ranges: &[(T, T)], x: T) -> bool {
    // Index of the first range whose start is greater than x.
    let idx = ranges.partition_point(|&(lo, _)| lo <= x);
    idx > 0 && ranges[idx - 1].1 >= x
}

impl IpSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_nets<I: IntoIterator<Item = IpNet>>(nets: I) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for n in nets {
            match n {
                IpNet::V4 { addr, len } => v4.push((addr, addr | !mask4(len))),
                IpNet::V6 { addr, len } => v6.push((addr, addr | !mask6(len))),
            }
        }
        IpSet {
            v4: merge(v4),
            v6: merge(v6),
        }
    }

    /// A set of inclusive ranges (`lo <= hi`), merged.
    pub fn from_ranges(v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) -> Self {
        IpSet {
            v4: merge(v4),
            v6: merge(v6),
        }
    }

    /// Parses a blocklist or allow-list feed: one address or CIDR per line.
    /// Blank lines and text after `#` or `;` are ignored. Only the first
    /// whitespace-separated token of a line is used, which accepts common
    /// formats such as `192.0.2.0/24 ; SBL123`.
    pub fn parse_list(text: &str, max_entries: usize) -> Result<Self> {
        let mut nets = Vec::new();
        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.split(['#', ';']).next().unwrap_or("").trim();
            let Some(tok) = line.split_whitespace().next() else {
                continue;
            };
            if nets.len() >= max_entries {
                return Err(format!("list exceeds {max_entries} entries").into());
            }
            let net: IpNet = tok
                .parse()
                .map_err(|e| format!("line {}: {e}", lineno + 1))?;
            nets.push(net);
        }
        Ok(Self::from_nets(nets))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match canonical_ip(ip) {
            IpAddr::V4(v4) => find(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => find(&self.v6, u128::from(v6)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Number of stored ranges (not addresses).
    pub fn range_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Stored ranges per family: (IPv4, IPv6).
    pub fn range_counts(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }

    pub fn union(&self, other: &IpSet) -> IpSet {
        IpSet {
            v4: merge(self.v4.iter().chain(&other.v4).copied().collect()),
            v6: merge(self.v6.iter().chain(&other.v6).copied().collect()),
        }
    }

    /// nftables interval-set elements: a single address, a CIDR, or `lo-hi`.
    pub fn nft_elements_v4(&self) -> Vec<String> {
        self.v4
            .iter()
            .map(
                |&(lo, hi)| match range_prefix(u128::from(lo), u128::from(hi), 32) {
                    Some(32) => Ipv4Addr::from(lo).to_string(),
                    Some(len) => format!("{}/{len}", Ipv4Addr::from(lo)),
                    None => format!("{}-{}", Ipv4Addr::from(lo), Ipv4Addr::from(hi)),
                },
            )
            .collect()
    }

    pub fn nft_elements_v6(&self) -> Vec<String> {
        self.v6
            .iter()
            .map(|&(lo, hi)| match range_prefix(lo, hi, 128) {
                Some(128) => Ipv6Addr::from(lo).to_string(),
                Some(len) => format!("{}/{len}", Ipv6Addr::from(lo)),
                None => format!("{}-{}", Ipv6Addr::from(lo), Ipv6Addr::from(hi)),
            })
            .collect()
    }
}

/// Returns the prefix length when `lo..=hi` is exactly one CIDR block.
fn range_prefix(lo: u128, hi: u128, bits: u32) -> Option<u8> {
    let span = hi.wrapping_sub(lo);
    // The span must be 2^k - 1 and lo must be aligned to 2^k.
    if span.wrapping_add(1) & span != 0 && span != u128::MAX {
        return None;
    }
    let host_bits = 128 - span.leading_zeros();
    if host_bits > bits {
        return None;
    }
    if host_bits > 0 && host_bits < 128 && lo & ((1u128 << host_bits) - 1) != 0 {
        return None;
    }
    Some((bits - host_bits) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_masks_networks() {
        assert_eq!(
            "10.1.2.3/8".parse::<IpNet>().unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(
            "192.0.2.7".parse::<IpNet>().unwrap().to_string(),
            "192.0.2.7"
        );
        assert_eq!(
            "2001:db8::1/64".parse::<IpNet>().unwrap().to_string(),
            "2001:db8::/64"
        );
        assert_eq!(
            "::ffff:192.0.2.1".parse::<IpNet>().unwrap().to_string(),
            "192.0.2.1"
        );
        for bad in [
            "",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "x/8",
            "::/129",
        ] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
    }

    #[test]
    fn keys_group_ipv6_by_64() {
        let a = IpKey::of(ip("2001:db8:1:2::1"));
        let b = IpKey::of(ip("2001:db8:1:2:ffff::9"));
        let c = IpKey::of(ip("2001:db8:1:3::1"));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.to_string(), "2001:db8:1:2::/64");
        assert_eq!(
            IpKey::of(ip("::ffff:198.51.100.4")),
            IpKey::of(ip("198.51.100.4"))
        );
        for k in [a, IpKey::of(ip("198.51.100.4"))] {
            let json = serde_json::to_string(&k).unwrap();
            assert_eq!(serde_json::from_str::<IpKey>(&json).unwrap(), k);
        }
        assert_eq!("2001:db8:1:2::77".parse::<IpKey>().unwrap(), a);
        assert!("10.0.0.0/8".parse::<IpKey>().is_err());
    }

    #[test]
    fn set_merges_and_looks_up() {
        let set = IpSet::parse_list(
            "# feed\n10.0.0.0/24\n10.0.1.0/24 ; adjacent\n10.0.0.5\n\n2001:db8::/32 extra words\n192.0.2.1",
            100,
        )
        .unwrap();
        assert_eq!(set.range_count(), 3);
        assert!(set.contains(ip("10.0.1.255")));
        assert!(!set.contains(ip("10.0.2.0")));
        assert!(set.contains(ip("192.0.2.1")));
        assert!(!set.contains(ip("192.0.2.2")));
        assert!(set.contains(ip("2001:db8:ffff::1")));
        assert!(set.contains(ip("::ffff:10.0.0.9")));
        assert_eq!(set.nft_elements_v4(), vec!["10.0.0.0/23", "192.0.2.1"]);
        assert_eq!(set.nft_elements_v6(), vec!["2001:db8::/32"]);
    }

    #[test]
    fn set_renders_unaligned_ranges() {
        let set = IpSet::parse_list("10.0.0.1\n10.0.0.2\n0.0.0.0/0", 10).unwrap();
        assert_eq!(set.nft_elements_v4(), vec!["0.0.0.0/0"]);
        let set = IpSet::parse_list("10.0.0.1\n10.0.0.2", 10).unwrap();
        assert_eq!(set.nft_elements_v4(), vec!["10.0.0.1-10.0.0.2"]);
        let all6 = IpSet::parse_list("::/0", 10).unwrap();
        assert_eq!(all6.nft_elements_v6(), vec!["::/0"]);
    }

    #[test]
    fn list_limits_and_errors() {
        assert!(IpSet::parse_list("10.0.0.1\n10.0.0.2", 1).is_err());
        let err = IpSet::parse_list("10.0.0.1\nbogus", 10).unwrap_err();
        assert!(err.to_string().contains("line 2"));
    }
}
