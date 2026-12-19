//! DNSSEC keys: what `pdnsutil show-zone` says about a zone's keys, the
//! rules every key change follows, and the key files backups carry.
//!
//! The panel rolls keys over step by step (RFC 6781 section 4.1, with the
//! timings of RFC 7583): a new key is published before it signs, and an old
//! one leaves only after what it signed has expired from caches. The rules
//! here keep each single step safe whatever the panel asks: the zone always
//! keeps an active key with the SEP flag (257), only published keys start
//! signing, and active keys are never unpublished or removed.
//!
//! The pdnsutil output and commands used here are the same in PowerDNS 4.5
//! to 5.0 (pdnsutil.cc: `showZone`, `add-zone-key`, `import-zone-key`).

use crate::Result;
use serde::{Deserialize, Serialize};

/// Key algorithms used here: RSASHA256 (8), RSASHA512 (10),
/// ECDSAP256SHA256 (13), ECDSAP384SHA384 (14), ED25519 (15) and ED448 (16).
pub const ALGORITHMS: [u8; 6] = [8, 10, 13, 14, 15, 16];

/// A zone holds at most this many keys.
pub const MAX_KEYS: usize = 6;

/// The flags of a key with the SEP bit (a KSK or CSK), and of a ZSK.
pub const SEP: u16 = 257;
pub const ZONE: u16 = 256;

/// One key of a signed zone, as PowerDNS has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneKey {
    pub id: u32,
    /// How PowerDNS uses the key now: "KSK", "ZSK" or "CSK".
    #[serde(rename = "type")]
    pub kind: String,
    pub flags: u16,
    pub tag: u16,
    pub algorithm: u8,
    pub bits: u32,
    pub active: bool,
    pub published: bool,
    /// The DS records of a key PowerDNS uses as KSK or CSK
    /// ("zone. IN DS tag algorithm digest-type digest").
    #[serde(default)]
    pub ds: Vec<String>,
}

fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// The keys in `pdnsutil show-zone` output; none when the zone is not
/// signed. A key PowerDNS cannot use (a missing HSM key) or a line that
/// cannot be read is an error, so nothing acts on a zone it misreads.
pub fn parse_show_zone(out: &str) -> Result<Vec<ZoneKey>> {
    let mut keys: Vec<ZoneKey> = Vec::new();
    let mut listing = false;
    for line in out.lines() {
        if line.trim() == "keys:" {
            listing = true;
            continue;
        }
        if !listing {
            continue;
        }
        if let Some(rest) = line.strip_prefix("ID = ") {
            if keys.len() == 64 {
                return Err("the zone has too many DNSSEC keys".into());
            }
            keys.push(parse_key_line(rest)?);
        } else if let Some(ds) = line.strip_prefix("DS = ") {
            let key = keys.last_mut().ok_or("a DS record before any key")?;
            let ds = ds.split(';').next().unwrap_or_default().trim();
            let f: Vec<&str> = ds.split_whitespace().collect();
            if f.len() < 7 || f[1] != "IN" || f[2] != "DS" {
                return Err(format!("unexpected DS line: {}", clip(ds)).into());
            }
            key.ds.push(f.join(" "));
        }
    }
    Ok(keys)
}

// "1 (CSK), flags = 257, tag = 12345, algo = 13, bits = 256\t  Active\t Published  ( ECDSAP256SHA256 ) "
fn parse_key_line(rest: &str) -> Result<ZoneKey> {
    let bad = || -> crate::Result<ZoneKey> {
        Err(format!("unexpected key line: ID = {}", clip(rest)).into())
    };
    let mut cols = rest.split('\t');
    let head = cols.next().unwrap_or_default();
    let Some((id, after)) = head.split_once(" (") else {
        return bad();
    };
    let Ok(id) = id.trim().parse::<u32>() else {
        return bad();
    };
    if head.contains("<key missing") {
        return Err(format!("DNSSEC key {id} is missing or defunct").into());
    }
    let Some((kind, after)) = after.split_once(')') else {
        return bad();
    };
    if !matches!(kind, "CSK" | "KSK" | "ZSK") {
        return bad();
    }
    let (mut flags, mut tag, mut algo, mut bits) = (None, None, None, None);
    for part in after.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((name, value)) = part.split_once(" = ") else {
            return bad();
        };
        match name {
            "flags" => flags = value.parse::<u16>().ok(),
            "tag" => tag = value.parse::<u16>().ok(),
            "algo" => algo = value.parse::<u8>().ok(),
            "bits" => bits = value.parse::<u32>().ok(),
            _ => {}
        }
    }
    let active = match cols.next().map(str::trim) {
        Some("Active") => true,
        Some("Inactive") => false,
        _ => return bad(),
    };
    let published = match cols.next().map(str::trim_start) {
        Some(p) if p.starts_with("Published") => true,
        Some(p) if p.starts_with("Unpublished") => false,
        _ => return bad(),
    };
    let (Some(flags), Some(tag), Some(algorithm), Some(bits)) = (flags, tag, algo, bits) else {
        return bad();
    };
    if flags != SEP && flags != ZONE {
        return Err(format!("DNSSEC key {id} has flags {flags}, which are not used here").into());
    }
    Ok(ZoneKey {
        id,
        kind: kind.to_string(),
        flags,
        tag,
        algorithm,
        bits,
        active,
        published,
        ds: Vec::new(),
    })
}

/// The TTLs a rollover waits for, from `pdnsutil list-zone` output: the
/// SOA minimum, which PowerDNS gives the DNSKEY records (or less), the SOA
/// refresh, after which secondaries look for changes NOTIFY missed, and
/// the longest TTL of any record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneTiming {
    pub soa_minimum: u32,
    pub soa_refresh: u32,
    pub max_ttl: u32,
}

pub fn zone_timing(listed: &str) -> Option<ZoneTiming> {
    let mut t = ZoneTiming::default();
    let mut soa = false;
    for line in listed.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 5 {
            continue;
        }
        let Ok(ttl) = f[1].parse::<u32>() else {
            continue;
        };
        t.max_ttl = t.max_ttl.max(ttl);
        if f[3] == "SOA" {
            // mname rname serial refresh retry expire minimum
            let s: Vec<&str> = f[4].split_whitespace().collect();
            if s.len() != 7 {
                return None;
            }
            t.soa_refresh = s[3].parse().ok()?;
            t.soa_minimum = s[6].parse().ok()?;
            soa = true;
        }
    }
    soa.then_some(t)
}

/// One change to a signed zone's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyOp {
    /// A new ZSK (or KSK), published but not signing yet.
    AddZsk,
    AddKsk,
    /// Starts signing with a published key; `retire` stops another.
    Activate,
    Deactivate,
    /// Takes an inactive key out of the DNSKEY and CDS records.
    Unpublish,
    /// Deletes an inactive key.
    Remove,
}

/// What one key change does in PowerDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStep {
    Add {
        sep: bool,
        algorithm: u8,
        bits: Option<u32>,
    },
    /// activate-zone-key, then deactivate-zone-key for `retire`.
    Activate {
        id: u32,
        retire: Option<u32>,
    },
    Deactivate {
        id: u32,
    },
    Unpublish {
        id: u32,
    },
    Remove {
        id: u32,
    },
    /// The zone is already as asked.
    Nothing,
}

/// The algorithm every active key uses.
fn active_algorithm(keys: &[ZoneKey]) -> Result<u8> {
    let mut active = keys.iter().filter(|k| k.active);
    let first = active.next().ok_or("the zone has no active key")?;
    if active.any(|k| k.algorithm != first.algorithm) {
        return Err("the zone's active keys use more than one algorithm".into());
    }
    Ok(first.algorithm)
}

/// Checks one key change against the zone's keys and says what it does.
/// Every key id must be one of the zone's.
pub fn plan_key_op(
    keys: &[ZoneKey],
    op: KeyOp,
    id: Option<u32>,
    retire: Option<u32>,
) -> Result<KeyStep> {
    let find = |id: Option<u32>| -> Result<&ZoneKey> {
        let id = id.ok_or("the key id is missing")?;
        keys.iter()
            .find(|k| k.id == id)
            .ok_or_else(|| format!("the zone has no DNSSEC key {id}").into())
    };
    if retire.is_some() && op != KeyOp::Activate {
        return Err("only activating a key retires another".into());
    }
    match op {
        KeyOp::AddZsk | KeyOp::AddKsk => {
            if id.is_some() {
                return Err("a new key has no id yet".into());
            }
            let algorithm = active_algorithm(keys)?;
            if !ALGORITHMS.contains(&algorithm) {
                return Err(format!("keys of algorithm {algorithm} are not made here").into());
            }
            if keys.len() >= MAX_KEYS {
                return Err(format!("the zone already has {MAX_KEYS} keys").into());
            }
            let sep = op == KeyOp::AddKsk;
            let flags = if sep { SEP } else { ZONE };
            // RSA keys need a size: the size the zone's keys already have.
            let bits = (algorithm <= 10).then(|| {
                keys.iter()
                    .filter(|k| k.active)
                    .max_by_key(|k| (k.flags == flags, k.bits))
                    .map_or(2048, |k| k.bits)
            });
            Ok(KeyStep::Add {
                sep,
                algorithm,
                bits,
            })
        }
        KeyOp::Activate => {
            let key = find(id)?;
            if !key.published {
                return Err("an unpublished key cannot sign: resolvers would not find it".into());
            }
            if keys.iter().any(|k| k.active) && active_algorithm(keys)? != key.algorithm {
                return Err("the key's algorithm differs from the active keys'".into());
            }
            let old = match retire {
                Some(r) => {
                    let old = find(Some(r))?;
                    if old.id == key.id {
                        return Err("a key cannot replace itself".into());
                    }
                    Some(old)
                }
                None => None,
            };
            let sep_left = keys.iter().any(|k| {
                k.flags == SEP && (k.id == key.id || (k.active && Some(k.id) != old.map(|o| o.id)))
            });
            if !sep_left {
                return Err("no active key with the SEP flag would be left".into());
            }
            let retire = old.filter(|o| o.active).map(|o| o.id);
            if key.active && retire.is_none() {
                return Ok(KeyStep::Nothing);
            }
            Ok(KeyStep::Activate { id: key.id, retire })
        }
        KeyOp::Deactivate => {
            let key = find(id)?;
            if !key.active {
                return Ok(KeyStep::Nothing);
            }
            if !keys
                .iter()
                .any(|k| k.active && k.id != key.id && k.flags == SEP)
            {
                return Err(
                    "the zone's last active key with the SEP flag cannot stop signing".into(),
                );
            }
            Ok(KeyStep::Deactivate { id: key.id })
        }
        KeyOp::Unpublish => {
            let key = find(id)?;
            if key.active {
                return Err("an active key cannot be unpublished".into());
            }
            if !key.published {
                return Ok(KeyStep::Nothing);
            }
            Ok(KeyStep::Unpublish { id: key.id })
        }
        KeyOp::Remove => {
            let key = find(id)?;
            if key.active {
                return Err("an active key cannot be removed".into());
            }
            Ok(KeyStep::Remove { id: key.id })
        }
    }
}

/// pdnsutil's name of an algorithm (DNSSECKeeper::shorthand2algorithm).
pub fn algorithm_name(algorithm: u8) -> Option<&'static str> {
    Some(match algorithm {
        8 => "rsasha256",
        10 => "rsasha512",
        13 => "ecdsa256",
        14 => "ecdsa384",
        15 => "ed25519",
        16 => "ed448",
        _ => return None,
    })
}

/// `pdnsutil add-zone-key` arguments for a new published key, inactive
/// unless the zone has no DS anywhere yet. Every choice is spelled out:
/// the defaults differ between versions (4.5 makes an inactive ZSK of
/// ECDSA P-256, 5.0 a KSK of the configured algorithm).
pub fn add_key_args(
    zone: &str,
    sep: bool,
    active: bool,
    algorithm: u8,
    bits: Option<u32>,
) -> Result<Vec<String>> {
    let name = algorithm_name(algorithm).ok_or("unsupported key algorithm")?;
    let mut args = vec![
        "add-zone-key".to_string(),
        zone.to_string(),
        if sep { "ksk" } else { "zsk" }.to_string(),
        if active { "active" } else { "inactive" }.to_string(),
        "published".to_string(),
    ];
    if let Some(b) = bits {
        args.push(b.to_string());
    }
    args.push(name.to_string());
    Ok(args)
}

/// One key a backup carries, as the agent takes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct KeyMaterial {
    pub flags: u16,
    pub algorithm: u8,
    pub active: bool,
    pub published: bool,
    /// The private key in BIND's format, as `pdnsutil export-zone-key`
    /// writes it.
    pub private: String,
}

/// `pdnsutil import-zone-key` arguments for a key in `file`.
pub fn import_key_args(zone: &str, file: &str, key: &KeyMaterial) -> Vec<String> {
    vec![
        "import-zone-key".to_string(),
        zone.to_string(),
        file.to_string(),
        if key.flags == SEP { "ksk" } else { "zsk" }.to_string(),
        if key.active { "active" } else { "inactive" }.to_string(),
        if key.published {
            "published"
        } else {
            "unpublished"
        }
        .to_string(),
    ]
}

const RSA_FIELDS: [&str; 8] = [
    "Modulus",
    "PublicExponent",
    "PrivateExponent",
    "Prime1",
    "Prime2",
    "Exponent1",
    "Exponent2",
    "Coefficient",
];

/// The length of standard, padded base64 once decoded; None when it is
/// not that.
fn base64_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() % 4 != 0 {
        return None;
    }
    let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &b[..b.len() - pad];
    if !body
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
    {
        return None;
    }
    Some(b.len() / 4 * 3 - pad)
}

/// Checks a private key file in BIND's format (v1.2 or v1.3) as pdnsutil
/// exports it: only the fields of its algorithm, each once, in base64 of
/// the right size. Fields that make PowerDNS use an HSM (Engine, Slot,
/// PIN, Label) are refused, as is anything else.
pub fn validate_private_key(text: &str, algorithm: u8) -> Result<()> {
    if text.len() > 8192 {
        return Err("the key file is too large".into());
    }
    if !text
        .bytes()
        .all(|b| b == b'\n' || (0x20..0x7f).contains(&b))
    {
        return Err("the key file holds characters key files do not".into());
    }
    if !ALGORITHMS.contains(&algorithm) {
        return Err(format!("keys of algorithm {algorithm} are not used here").into());
    }
    let mut lines = text.lines().filter(|l| !l.is_empty());
    match lines.next() {
        Some("Private-key-format: v1.2" | "Private-key-format: v1.3") => {}
        _ => {
            return Err("the key file does not start with Private-key-format: v1.2 or v1.3".into())
        }
    }
    let wanted: &[&str] = if algorithm <= 10 {
        &RSA_FIELDS
    } else {
        &["PrivateKey"]
    };
    let mut seen: Vec<&str> = Vec::new();
    let mut algorithm_seen = false;
    for line in lines {
        let (name, value) = line
            .split_once(": ")
            .ok_or("the key file has a line without a field name")?;
        if name == "Algorithm" {
            let (num, label) = value.split_once(' ').unwrap_or((value, ""));
            let label_ok = label.is_empty()
                || label
                    .strip_prefix('(')
                    .and_then(|l| l.strip_suffix(')'))
                    .is_some_and(|l| {
                        !l.is_empty()
                            && l.bytes()
                                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'?')
                    });
            if algorithm_seen || num.parse::<u8>().ok() != Some(algorithm) || !label_ok {
                return Err("the key file's algorithm is not the key's".into());
            }
            algorithm_seen = true;
            continue;
        }
        if !wanted.contains(&name) {
            return Err(format!(
                "the key file has a field keys of algorithm {algorithm} do not: {}",
                clip(name)
            )
            .into());
        }
        if seen.contains(&name) {
            return Err(format!("the key file has {name} twice").into());
        }
        let len = base64_len(value).ok_or_else(|| format!("{name} is not base64"))?;
        let size_ok = match (algorithm, name) {
            (13 | 15, _) => len == 32,
            (14, _) => len == 48,
            (16, _) => len == 57,
            (_, "Modulus") => (128..=512).contains(&len),
            (_, "PublicExponent") => (1..=8).contains(&len),
            _ => len <= 512,
        };
        if !size_ok {
            return Err(format!("{name} has the wrong size for algorithm {algorithm}").into());
        }
        seen.push(name);
    }
    if !algorithm_seen || seen.len() != wanted.len() {
        return Err("the key file is incomplete".into());
    }
    Ok(())
}

/// The field that tells one key from another: an RSA key's modulus, or
/// the private key of the others.
pub fn key_identity(text: &str) -> Option<&str> {
    text.lines().find_map(|l| {
        l.strip_prefix("Modulus: ")
            .or_else(|| l.strip_prefix("PrivateKey: "))
    })
}

/// Checks the keys a backup brings for one zone: 1 to 6 keys of the
/// algorithms used here, valid key files, at least one active key with the
/// SEP flag, one algorithm among the active keys, no active key left out
/// of the DNSKEY records, and no key twice.
pub fn validate_import(keys: &[KeyMaterial]) -> Result<()> {
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(format!("a zone brings 1 to {MAX_KEYS} DNSSEC keys").into());
    }
    let mut seen = Vec::new();
    for k in keys {
        if k.flags != SEP && k.flags != ZONE {
            return Err(format!("DNSSEC key flags {} are not used here", k.flags).into());
        }
        validate_private_key(&k.private, k.algorithm)?;
        if k.active && !k.published {
            return Err("an active DNSSEC key must be published".into());
        }
        let id = key_identity(&k.private).unwrap_or_default();
        if seen.contains(&id) {
            return Err("the same DNSSEC key is there twice".into());
        }
        seen.push(id);
    }
    if !keys.iter().any(|k| k.active && k.flags == SEP) {
        return Err("no DNSSEC key with the SEP flag is active".into());
    }
    let mut active = keys.iter().filter(|k| k.active);
    let first = active.next().map(|k| k.algorithm);
    if active.any(|k| Some(k.algorithm) != first) {
        return Err("the active DNSSEC keys use more than one algorithm".into());
    }
    Ok(())
}

/// A digest of keys for the agent's journal, which must not hold the keys
/// themselves. FNV-1a: it only tells one request from another.
pub fn keys_digest(keys: &[KeyMaterial]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for k in keys {
        let text = format!(
            "{} {} {} {}\n{}\0",
            k.flags, k.algorithm, k.active, k.published, k.private
        );
        for b in text.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    // pdnsutil 4.9 show-zone of a zone with a KSK, a ZSK and a new ZSK
    // published ahead of its use.
    pub const SHOW_ZONE: &str = "This is a Native zone\n\
Metadata items: \n\
\tPUBLISH-CDNSKEY\t1\n\
\tPUBLISH-CDS\t2,4\n\
\tSOA-EDIT\tINCEPTION-INCREMENT\n\
Zone has NSEC semantics\n\
keys: \n\
ID = 1 (KSK), flags = 257, tag = 31406, algo = 13, bits = 256\t  Active\t Published  ( ECDSAP256SHA256 ) \n\
KSK DNSKEY = example.com. IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ== ; ( ECDSAP256SHA256 )\n\
DS = example.com. IN DS 31406 13 2 3e4c4bfe7ea1b2d1c0d1c2b30e9f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b ; ( SHA256 digest )\n\
DS = example.com. IN DS 31406 13 4 a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90 ; ( SHA-384 digest )\n\
ID = 2 (ZSK), flags = 256, tag = 2371, algo = 13, bits = 256\t  Active\t Published  ( ECDSAP256SHA256 ) \n\
ID = 3 (ZSK), flags = 256, tag = 51000, algo = 13, bits = 256\tInactive\t Published  ( ECDSAP256SHA256 ) \n";

    fn key(id: u32, flags: u16, active: bool, published: bool) -> ZoneKey {
        ZoneKey {
            id,
            kind: if flags == SEP { "KSK" } else { "ZSK" }.into(),
            flags,
            tag: id as u16,
            algorithm: 13,
            bits: 256,
            active,
            published,
            ds: Vec::new(),
        }
    }

    #[test]
    fn reads_show_zone() {
        let keys = parse_show_zone(SHOW_ZONE).unwrap();
        assert_eq!(keys.len(), 3);
        assert_eq!(
            (
                keys[0].id,
                keys[0].kind.as_str(),
                keys[0].flags,
                keys[0].tag
            ),
            (1, "KSK", 257, 31406)
        );
        assert!(keys[0].active && keys[0].published);
        assert_eq!(keys[0].ds.len(), 2);
        assert!(keys[0].ds[0].starts_with("example.com. IN DS 31406 13 2 3e4c"));
        assert!(!keys[0].ds[0].contains(';'));
        assert!(keys[1].active && keys[1].ds.is_empty());
        assert!(!keys[2].active && keys[2].published);

        // Unsigned, and 5.0's trailers.
        assert!(
            parse_show_zone("This is a Native zone\nZone is not actively secured\n")
                .unwrap()
                .is_empty()
        );
        let with_options = format!("{SHOW_ZONE}Options:\n{{\"producer\":\"c.invalid\"}}\n");
        assert_eq!(parse_show_zone(&with_options).unwrap().len(), 3);

        // Metadata that looks like a key is not one.
        let tricky = "Metadata items: \n\tX\tID = 9 (CSK), flags = 257, tag = 1, algo = 13, bits = 256\t  Active\t Published\nkeys: \n";
        assert!(parse_show_zone(tricky).unwrap().is_empty());

        // An unusable key or an unreadable line stops everything.
        let defunct = "keys: \nID = 4 (CSK) <key missing or defunct, perhaps you should run pdnsutil hsm create-key>\n";
        assert!(parse_show_zone(defunct)
            .unwrap_err()
            .to_string()
            .contains("defunct"));
        for bad in [
            "keys: \nID = x (CSK), flags = 257, tag = 1, algo = 13, bits = 256\t  Active\t Published\n",
            "keys: \nID = 5 (CSK), flags = 257, tag = 1, algo = 13, bits = 256\t  Maybe\t Published\n",
            "keys: \nID = 5 (CSK), flags = 385, tag = 1, algo = 13, bits = 256\t  Active\t Published\n",
            "keys: \nID = 5 (CSK), flags = 257, algo = 13, bits = 256\t  Active\t Published\n",
            "keys: \nDS = example.com. IN DS 1 13 2 ab\n",
        ] {
            assert!(parse_show_zone(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_zone_timing() {
        let listed = "$ORIGIN .\n\
example.com\t3600\tIN\tSOA\tns1.example.com hostmaster.example.com 2026121801 10800 3600 1209600 3600\n\
example.com\t86400\tIN\tNS\tns1.example.com.\n\
www.example.com\t300\tIN\tA\t192.0.2.1\n";
        assert_eq!(
            zone_timing(listed),
            Some(ZoneTiming {
                soa_minimum: 3600,
                soa_refresh: 10800,
                max_ttl: 86400
            })
        );
        assert_eq!(
            zone_timing("www.example.com\t300\tIN\tA\t192.0.2.1\n"),
            None
        );
        assert_eq!(
            zone_timing("example.com\t3600\tIN\tSOA\tns1 host 1 2 3\n"),
            None
        );
    }

    #[test]
    fn key_steps_keep_the_zone_signed() {
        // KSK 1 and ZSK 2 sign; ZSK 3 is published, waiting.
        let keys = vec![
            key(1, SEP, true, true),
            key(2, ZONE, true, true),
            key(3, ZONE, false, true),
        ];

        assert_eq!(
            plan_key_op(&keys, KeyOp::AddZsk, None, None).unwrap(),
            KeyStep::Add {
                sep: false,
                algorithm: 13,
                bits: None
            }
        );
        assert_eq!(
            plan_key_op(&keys, KeyOp::Activate, Some(3), Some(2)).unwrap(),
            KeyStep::Activate {
                id: 3,
                retire: Some(2)
            }
        );
        assert_eq!(
            plan_key_op(&keys, KeyOp::Activate, Some(2), None).unwrap(),
            KeyStep::Nothing
        );
        assert_eq!(
            plan_key_op(&keys, KeyOp::Deactivate, Some(2), None).unwrap(),
            KeyStep::Deactivate { id: 2 }
        );
        assert_eq!(
            plan_key_op(&keys, KeyOp::Deactivate, Some(3), None).unwrap(),
            KeyStep::Nothing
        );
        assert_eq!(
            plan_key_op(&keys, KeyOp::Unpublish, Some(3), None).unwrap(),
            KeyStep::Unpublish { id: 3 }
        );
        assert_eq!(
            plan_key_op(&keys, KeyOp::Remove, Some(3), None).unwrap(),
            KeyStep::Remove { id: 3 }
        );

        let refused = |op, id, retire| plan_key_op(&keys, op, id, retire).unwrap_err().to_string();
        assert!(
            refused(KeyOp::Deactivate, Some(1), None).contains("last active key with the SEP flag")
        );
        assert!(refused(KeyOp::Activate, Some(3), Some(1)).contains("SEP flag"));
        assert!(refused(KeyOp::Remove, Some(2), None).contains("active key cannot be removed"));
        assert!(
            refused(KeyOp::Unpublish, Some(1), None).contains("active key cannot be unpublished")
        );
        assert!(refused(KeyOp::Remove, Some(9), None).contains("no DNSSEC key 9"));
        assert!(refused(KeyOp::Activate, Some(3), Some(3)).contains("itself"));
        assert!(refused(KeyOp::Activate, None, None).contains("missing"));
        assert!(refused(KeyOp::Deactivate, Some(2), Some(3)).contains("only activating"));
        assert!(refused(KeyOp::AddKsk, Some(1), None).contains("no id yet"));

        // Never sign with a key resolvers cannot see.
        let hidden = vec![key(1, SEP, true, true), key(4, ZONE, false, false)];
        assert!(plan_key_op(&hidden, KeyOp::Activate, Some(4), None)
            .unwrap_err()
            .to_string()
            .contains("unpublished"));

        // A new KSK signs beside the old one; the old one may then stop.
        let ksk = vec![key(1, SEP, true, true), key(5, SEP, false, true)];
        assert_eq!(
            plan_key_op(&ksk, KeyOp::Activate, Some(5), None).unwrap(),
            KeyStep::Activate {
                id: 5,
                retire: None
            }
        );
        let both = vec![key(1, SEP, true, true), key(5, SEP, true, true)];
        assert_eq!(
            plan_key_op(&both, KeyOp::Deactivate, Some(1), None).unwrap(),
            KeyStep::Deactivate { id: 1 }
        );

        // Room, one algorithm, and a known one.
        let full: Vec<ZoneKey> = (1..=6)
            .map(|i| key(i, if i == 1 { SEP } else { ZONE }, i == 1, true))
            .collect();
        assert!(plan_key_op(&full, KeyOp::AddZsk, None, None).is_err());
        let mut mixed = keys.clone();
        mixed[1].algorithm = 8;
        assert!(plan_key_op(&mixed, KeyOp::AddZsk, None, None)
            .unwrap_err()
            .to_string()
            .contains("more than one algorithm"));
        let mut other = keys.clone();
        other[2].algorithm = 8;
        assert!(plan_key_op(&other, KeyOp::Activate, Some(3), None).is_err());
        let mut old = keys.clone();
        for k in &mut old {
            k.algorithm = 5;
        }
        assert!(plan_key_op(&old, KeyOp::AddZsk, None, None).is_err());
        assert!(plan_key_op(&[], KeyOp::AddZsk, None, None).is_err());

        // RSA keys get the size of the zone's own.
        let mut rsa = keys.clone();
        for k in &mut rsa {
            k.algorithm = 8;
            k.bits = if k.flags == SEP { 2048 } else { 1024 };
        }
        assert_eq!(
            plan_key_op(&rsa, KeyOp::AddZsk, None, None).unwrap(),
            KeyStep::Add {
                sep: false,
                algorithm: 8,
                bits: Some(1024)
            }
        );
        assert_eq!(
            add_key_args("example.com", false, false, 8, Some(1024)).unwrap(),
            [
                "add-zone-key",
                "example.com",
                "zsk",
                "inactive",
                "published",
                "1024",
                "rsasha256"
            ]
        );
        assert_eq!(
            add_key_args("example.com", true, false, 13, None).unwrap(),
            [
                "add-zone-key",
                "example.com",
                "ksk",
                "inactive",
                "published",
                "ecdsa256"
            ]
        );
        assert_eq!(
            add_key_args("example.com", false, true, 15, None).unwrap(),
            [
                "add-zone-key",
                "example.com",
                "zsk",
                "active",
                "published",
                "ed25519"
            ]
        );
        assert!(add_key_args("example.com", true, false, 5, None).is_err());
    }

    pub fn ec_key(fill: char) -> String {
        format!(
            "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}=\n",
            std::iter::repeat_n(fill, 43).collect::<String>()
        )
    }

    fn rsa_key() -> String {
        let b = |n: usize| std::iter::repeat_n('A', n / 3 * 4).collect::<String>();
        format!(
            "Private-key-format: v1.2\nAlgorithm: 8 (RSASHA256)\nModulus: {}\nPublicExponent: AQAB\nPrivateExponent: {}\nPrime1: {}\nPrime2: {}\nExponent1: {}\nExponent2: {}\nCoefficient: {}\n",
            b(255),
            b(255),
            b(126),
            b(126),
            b(126),
            b(126),
            b(126)
        )
    }

    #[test]
    fn checks_key_files() {
        validate_private_key(&ec_key('A'), 13).unwrap();
        validate_private_key(&ec_key('A').replace("v1.2", "v1.3"), 13).unwrap();
        validate_private_key(&rsa_key(), 8).unwrap();
        validate_private_key(
            &ec_key('A').replace("Algorithm: 13 (ECDSAP256SHA256)", "Algorithm: 13"),
            13,
        )
        .unwrap();

        let refused =
            |text: &str, alg: u8| validate_private_key(text, alg).unwrap_err().to_string();
        assert!(refused(&ec_key('A'), 14).contains("algorithm"));
        assert!(refused(&ec_key('A').replace("13 (", "13 (x"), 13).contains("algorithm"));
        assert!(refused(&format!("{}Engine: /tmp/evil.so\n", ec_key('A')), 13).contains("Engine"));
        assert!(refused(&format!("{}PrivateKey: AAAA\n", ec_key('A')), 13).contains("twice"));
        assert!(
            refused(&ec_key('A').replace("PrivateKey: ", "PrivateKey: !"), 13).contains("base64")
        );
        assert!(refused(&ec_key('A').replace("=\n", "A=\n"), 13).contains("base64"));
        assert!(refused(&ec_key('A').replace("\n", "\r\n"), 13).contains("characters"));
        assert!(refused(&ec_key('A').replace("v1.2", "v1.1"), 13).contains("Private-key-format"));
        assert!(refused(
            "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\n",
            13
        )
        .contains("incomplete"));
        assert!(refused(&rsa_key().replace("PublicExponent: AQAB\n", ""), 8).contains("incomplete"));
        assert!(refused(&rsa_key(), 13).contains("algorithm"));
        assert!(
            refused(&ec_key('A').replace("Algorithm: 13", "Algorithm: 5"), 5).contains("not used")
        );
        assert!(refused(&"A".repeat(9000), 13).contains("too large"));
        // An Ed25519 key is the size of an ECDSA P-256 one; Ed448's is not.
        validate_private_key(
            &ec_key('B').replace("13 (ECDSAP256SHA256)", "15 (ED25519)"),
            15,
        )
        .unwrap();
        assert!(refused(
            &ec_key('B').replace("13 (ECDSAP256SHA256)", "16 (ED448)"),
            16
        )
        .contains("size"));
        assert_eq!(
            key_identity(&ec_key('C')),
            Some(&*format!("{}=", "C".repeat(43)))
        );
    }

    #[test]
    fn checks_imports() {
        let k = |flags, active, published, fill| KeyMaterial {
            flags,
            algorithm: 13,
            active,
            published,
            private: ec_key(fill),
        };
        validate_import(&[k(SEP, true, true, 'A'), k(ZONE, true, true, 'B')]).unwrap();
        // A KSK left unpublished after a rollover comes along too.
        validate_import(&[k(SEP, true, true, 'A'), k(SEP, false, false, 'B')]).unwrap();

        let refused = |keys: &[KeyMaterial]| validate_import(keys).unwrap_err().to_string();
        assert!(refused(&[]).contains("1 to 6"));
        assert!(refused(&[k(ZONE, true, true, 'A')]).contains("SEP"));
        assert!(refused(&[k(SEP, false, true, 'A')]).contains("SEP"));
        assert!(refused(&[k(SEP, true, false, 'A')]).contains("published"));
        assert!(refused(&[k(SEP, true, true, 'A'), k(ZONE, true, true, 'A')]).contains("twice"));
        assert!(refused(&[k(385, true, true, 'A')]).contains("flags"));
        let mut rsa = k(ZONE, true, true, 'B');
        rsa.algorithm = 8;
        rsa.private = rsa_key();
        assert!(refused(&[k(SEP, true, true, 'A'), rsa]).contains("more than one algorithm"));
        let seven: Vec<KeyMaterial> = "ABCDEFG".chars().map(|c| k(SEP, true, true, c)).collect();
        assert!(refused(&seven).contains("1 to 6"));

        let a = keys_digest(&[k(SEP, true, true, 'A')]);
        assert_eq!(a.len(), 16);
        assert_ne!(a, keys_digest(&[k(SEP, true, true, 'B')]));
        assert_ne!(a, keys_digest(&[k(SEP, false, true, 'A')]));
        assert!(!a.contains("AAAA"));

        assert_eq!(
            import_key_args(
                "example.com",
                "/run/k/0.private",
                &k(SEP, false, false, 'A')
            ),
            [
                "import-zone-key",
                "example.com",
                "/run/k/0.private",
                "ksk",
                "inactive",
                "unpublished"
            ]
        );
    }
}
