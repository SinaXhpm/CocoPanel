//! Server-wide spam filter settings: which public blocklists Rspamd asks
//! (DNSBLs such as Spamhaus) and the admin's allow and block lists.
//!
//! Rspamd's stock configuration already asks Spamhaus ZEN and DBL, Mailspike,
//! SURBL, URIBL and others. These settings add a Spamhaus Data Query Service
//! key (needed for commercial use and on busy servers), optional extra lists
//! and the admin's own lists, which the AdiosPanel Rspamd rule reads.

use crate::mail::validate_sender_filter_entry;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Optional public blocklists: (name, zone, symbol, score, note).
pub const EXTRA_BLOCKLISTS: [(&str, &str, &str, f32, &str); 3] = [
    (
        "spamcop",
        "bl.spamcop.net",
        "RBL_SPAMCOP",
        2.0,
        "SpamCop: free, listings expire after 24 hours",
    ),
    (
        "psbl",
        "psbl.surriel.com",
        "RBL_PSBL",
        2.0,
        "Passive Spam Block List: free, from spam traps",
    ),
    (
        "barracuda",
        "b.barracudacentral.org",
        "RBL_BARRACUDA",
        2.5,
        "Barracuda: free after registering the server's DNS resolver IP",
    ),
];

/// Most entries the admin's lists may hold, each.
pub const MAX_GLOBAL_LIST: usize = 5000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct SpamFilterSpec {
    /// Spamhaus Data Query Service key. Without it Rspamd uses Spamhaus's
    /// public mirrors, which are free only for low-volume, non-commercial use.
    #[serde(default, rename = "SpamhausDqsKey")]
    pub spamhaus_dqs_key: Option<String>,
    /// Names from [`EXTRA_BLOCKLISTS`].
    #[serde(default)]
    pub extra_blocklists: Vec<String>,
    /// Senders never treated as spam when they pass SPF or DKIM:
    /// `user@domain` or `@domain`.
    #[serde(default)]
    pub global_allow: Vec<String>,
    /// Senders (`user@domain`, `@domain`) or client IPs and networks
    /// (`192.0.2.7`, `198.51.100.0/24`) whose mail is refused.
    #[serde(default)]
    pub global_block: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedSpamFilter {
    /// `local.d/rbl.conf`, merged into Rspamd's stock blocklist rules.
    pub rbl_conf: String,
    /// `local.d/rbl_group.conf`: scores of the extra lists.
    pub rbl_group_conf: String,
    pub allow_map: String,
    pub block_map: String,
    pub block_ip_map: String,
}

/// The key is one DNS label in every query name, so at most 63 characters.
fn valid_dqs_key(k: &str) -> bool {
    (16..=63).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Parses `192.0.2.7` or `198.51.100.0/24` into a canonical network.
fn parse_net(s: &str) -> Option<String> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        Some(p) if p > max || p < if ip.is_ipv4() { 8 } else { 16 } => None,
        Some(p) => Some(format!("{ip}/{p}")),
        None => Some(ip.to_string()),
    }
}

fn map_text(lines: BTreeSet<String>) -> String {
    let mut out = String::from("# AdiosPanel: managed by adios-agent\n");
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    out
}

pub fn render_spam_filter(spec: &SpamFilterSpec) -> Result<RenderedSpamFilter> {
    if spec.global_allow.len() > MAX_GLOBAL_LIST || spec.global_block.len() > MAX_GLOBAL_LIST {
        return Err("global allow/block list exceeds 5000 entries".into());
    }
    let mut block_senders = BTreeSet::new();
    let mut block_ips = BTreeSet::new();
    for e in &spec.global_block {
        let t = e.trim();
        if let Some(net) = parse_net(t) {
            block_ips.insert(net);
        } else {
            block_senders.insert(validate_sender_filter_entry(t)?);
        }
    }
    let mut allow = BTreeSet::new();
    for e in &spec.global_allow {
        let s = validate_sender_filter_entry(e)?;
        if !block_senders.contains(&s) {
            allow.insert(s);
        }
    }

    let mut rbl = String::from("# AdiosPanel: managed by adios-agent\nrbls {\n");
    if let Some(key) = spec.spamhaus_dqs_key.as_deref().filter(|k| !k.is_empty()) {
        if !valid_dqs_key(key) {
            return Err("invalid Spamhaus DQS key".into());
        }
        // Same rules as Rspamd's stock ones, asked through the DQS zones.
        rbl.push_str(&format!(
            "  spamhaus {{\n    rbl = \"{key}.zen.dq.spamhaus.net\";\n  }}\n\
             \x20 spamhaus_dbl {{\n    rbl = \"{key}.dbl.dq.spamhaus.net\";\n  }}\n"
        ));
    }
    let mut group = String::from("# AdiosPanel: managed by adios-agent\nsymbols {\n");
    let mut seen = BTreeSet::new();
    for name in &spec.extra_blocklists {
        let (n, zone, sym, score, note) = EXTRA_BLOCKLISTS
            .iter()
            .find(|(n, ..)| n == name)
            .ok_or("unknown extra blocklist")?;
        if !seen.insert(*n) {
            continue;
        }
        rbl.push_str(&format!(
            "  adios_{n} {{\n    symbol = \"{sym}\";\n    rbl = \"{zone}\";\n    checks = [\"from\"];\n    ipv6 = false;\n  }}\n"
        ));
        group.push_str(&format!(
            "  \"{sym}\" {{\n    weight = {score:.1};\n    description = \"{note}\";\n  }}\n"
        ));
    }
    rbl.push_str("}\n");
    group.push_str("}\n");
    Ok(RenderedSpamFilter {
        rbl_conf: rbl,
        rbl_group_conf: group,
        allow_map: map_text(allow),
        block_map: map_text(block_senders),
        block_ip_map: map_text(block_ips),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_lists_and_blocklists() {
        let spec = SpamFilterSpec {
            spamhaus_dqs_key: Some("abcdefghijklmnop1234567890".into()),
            extra_blocklists: vec!["spamcop".into(), "psbl".into(), "spamcop".into()],
            global_allow: vec!["Boss@Partner.test".into(), "@spam.test".into()],
            global_block: vec![
                "@spam.test".into(),
                "spam.test".into(),
                "192.0.2.7".into(),
                "198.51.100.0/24".into(),
                "2001:db8::/32".into(),
            ],
        };
        let r = render_spam_filter(&spec).unwrap();
        assert!(r
            .rbl_conf
            .contains("rbl = \"abcdefghijklmnop1234567890.zen.dq.spamhaus.net\";"));
        assert!(r.rbl_conf.contains("rbl = \"bl.spamcop.net\";"));
        assert_eq!(r.rbl_conf.matches("adios_spamcop").count(), 1);
        assert!(r.rbl_group_conf.contains("\"RBL_PSBL\""));
        assert_eq!(
            r.allow_map,
            "# AdiosPanel: managed by adios-agent\nboss@partner.test\n"
        );
        assert_eq!(
            r.block_map,
            "# AdiosPanel: managed by adios-agent\n@spam.test\n"
        );
        assert!(r.block_ip_map.contains("\n192.0.2.7\n"));
        assert!(r.block_ip_map.contains("\n198.51.100.0/24\n"));
        assert!(r.block_ip_map.contains("\n2001:db8::/32\n"));

        let empty = render_spam_filter(&SpamFilterSpec::default()).unwrap();
        assert!(!empty.rbl_conf.contains("spamhaus"));
        for bad in [
            SpamFilterSpec {
                spamhaus_dqs_key: Some("Bad Key".into()),
                ..Default::default()
            },
            SpamFilterSpec {
                extra_blocklists: vec!["unknown".into()],
                ..Default::default()
            },
            SpamFilterSpec {
                global_block: vec!["10.0.0.0/4".into()],
                ..Default::default()
            },
            SpamFilterSpec {
                global_allow: vec!["\"; drop".into()],
                ..Default::default()
            },
        ] {
            assert!(render_spam_filter(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn dqs_key_fits_in_one_dns_label() {
        let with_key = |n: usize| SpamFilterSpec {
            spamhaus_dqs_key: Some("a".repeat(n)),
            ..Default::default()
        };
        assert!(render_spam_filter(&with_key(63)).is_ok());
        assert!(render_spam_filter(&with_key(16)).is_ok());
        assert!(render_spam_filter(&with_key(64)).is_err());
        assert!(render_spam_filter(&with_key(15)).is_err());
    }
}
