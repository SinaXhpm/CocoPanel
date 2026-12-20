//! The DNS zone a domain gets when it is added (cPanel's zone template):
//! SOA and NS for this server's name servers and CAA for the certificate
//! authorities the panel uses, then everything mail needs (A/AAAA, MX,
//! SPF, DKIM, DMARC, MTA-STS, TLS-RPT, `www` and the service names), from the
//! same code as the Mail Doctor's automatic fix.

use crate::dns::{render_bind_zone, DnsRecord, DnsRecordKind, DnsZone};
use crate::mail::{build_deliverability_autofix_zone, DeliverabilityInput};
use crate::validate::normalize_domain;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// What a new zone is made from.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct ZoneTemplate {
    /// The zone's name servers, the first one in the SOA record.
    pub nameservers: Vec<String>,
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub ipv6: Option<String>,
    /// CAA `issue` values: the only authorities that may certify the domain.
    #[serde(default)]
    pub caa_issuers: Vec<String>,
}

/// A new zone's SOA serial for a moment: YYYYMMDD01.
pub fn zone_serial(unix_secs: i64) -> u32 {
    let (y, m, d) = crate::account_backup::civil_from_days(unix_secs.div_euclid(86_400));
    (y as u32) * 1_000_000 + m * 10_000 + d * 100 + 1
}

/// TTL of the records a template makes.
const TTL: u32 = 3600;

/// Renders a new zone for `domain`. `serial` is the SOA serial
/// (YYYYMMDDnn); `dkim` is the selector and public TXT value when the
/// domain already has a key.
pub fn render_default_zone(
    domain: &str,
    t: &ZoneTemplate,
    serial: u32,
    dkim: Option<(&str, &str)>,
) -> Result<String> {
    let dom = normalize_domain(domain)?;
    if t.nameservers.is_empty() || t.nameservers.len() > 6 {
        return Err("a zone needs 1 to 6 name servers".into());
    }
    let mut ns = Vec::new();
    for n in &t.nameservers {
        ns.push(format!("{}.", normalize_domain(n.trim_end_matches('.'))?));
    }
    if let Some(ip) = t.ipv4.as_deref() {
        ip.parse::<Ipv4Addr>()
            .map_err(|_| "invalid IPv4 address for the zone")?;
    }
    if let Some(ip) = t.ipv6.as_deref() {
        ip.parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 address for the zone")?;
    }
    if t.caa_issuers.len() > 8 {
        return Err("too many CAA issuers".into());
    }
    let apex = format!("{dom}.");
    let rec = |kind, value: String| DnsRecord {
        name: apex.clone(),
        ttl: TTL,
        kind,
        value,
        priority: None,
    };
    let mut records = vec![rec(
        DnsRecordKind::Soa,
        format!("{} hostmaster.{dom}. {serial} 3600 600 1209600 3600", ns[0]),
    )];
    records.extend(ns.iter().map(|n| rec(DnsRecordKind::Ns, n.clone())));
    for issuer in &t.caa_issuers {
        let issuer = normalize_domain(issuer)?;
        records.push(rec(DnsRecordKind::Caa, format!("0 issue \"{issuer}\"")));
    }
    // Names people type from habit: `ftp.` in an FTP program and `cpanel.`
    // in a browser. The mail names come with the mail records below.
    for sub in ["ftp", "cpanel"] {
        for (kind, ip) in [
            (DnsRecordKind::A, t.ipv4.as_deref()),
            (DnsRecordKind::Aaaa, t.ipv6.as_deref()),
        ] {
            if let Some(ip) = ip {
                records.push(DnsRecord {
                    name: format!("{sub}.{apex}"),
                    ..rec(kind, ip.to_string())
                });
            }
        }
    }
    let base = DnsZone {
        origin: dom.clone(),
        default_ttl: TTL,
        records,
    };
    let (selector, dkim_txt) = match dkim {
        Some((sel, txt)) => (Some(sel.to_string()), Some(txt.to_string())),
        None => (None, None),
    };
    let input = DeliverabilityInput {
        domain: dom,
        server_ipv4: t.ipv4.clone(),
        server_ipv6: t.ipv6.clone(),
        zone_text: Some(render_bind_zone(&base)),
        dkim_selector: selector,
        dkim_public_txt: dkim_txt,
        ..Default::default()
    };
    let (_, rendered, _) = build_deliverability_autofix_zone(&input)?;
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::parse_bind_zone;

    fn template() -> ZoneTemplate {
        ZoneTemplate {
            nameservers: vec!["ns1.host.example".into(), "NS2.host.example.".into()],
            ipv4: Some("203.0.113.10".into()),
            ipv6: Some("2001:db8::10".into()),
            caa_issuers: vec!["letsencrypt.org".into(), "pki.goog".into()],
        }
    }

    #[test]
    fn renders_a_complete_zone() {
        let z = render_default_zone("Shop.Example", &template(), 2026121801, None).unwrap();
        let zone = parse_bind_zone("shop.example", &z).unwrap();
        let has = |name: &str, kind: DnsRecordKind, value: &str| {
            zone.records
                .iter()
                .any(|r| r.name == name && r.kind == kind && r.value.contains(value))
        };
        assert!(has(
            "shop.example.",
            DnsRecordKind::Soa,
            "ns1.host.example. hostmaster.shop.example. 2026121801"
        ));
        assert!(has("shop.example.", DnsRecordKind::Ns, "ns2.host.example."));
        assert!(has("shop.example.", DnsRecordKind::A, "203.0.113.10"));
        assert!(has("shop.example.", DnsRecordKind::Aaaa, "2001:db8::10"));
        assert!(has(
            "shop.example.",
            DnsRecordKind::Mx,
            "mail.shop.example."
        ));
        assert!(has("shop.example.", DnsRecordKind::Txt, "v=spf1"));
        assert!(has(
            "shop.example.",
            DnsRecordKind::Caa,
            "0 issue \"pki.goog\""
        ));
        assert!(has("_dmarc.shop.example.", DnsRecordKind::Txt, "v=DMARC1"));
        for sub in [
            "www",
            "mail",
            "webmail",
            "autodiscover",
            "autoconfig",
            "ftp",
            "cpanel",
        ] {
            assert!(
                zone.records
                    .iter()
                    .any(|r| r.name.starts_with(&format!("{sub}.shop.example"))),
                "{sub}\n{z}"
            );
        }
        // Exactly one SPF record.
        assert_eq!(z.matches("v=spf1").count(), 1);
        // A DKIM key is published when there is one.
        let with_key = render_default_zone(
            "shop.example",
            &template(),
            1,
            Some(("s2026", "v=DKIM1; k=rsa; p=MIIBIjAN")),
        )
        .unwrap();
        assert!(with_key.contains("s2026._domainkey.shop.example."));
    }

    #[test]
    fn serials_follow_the_date() {
        assert_eq!(zone_serial(1_797_552_000), 2026121801); // 2026-12-18
        assert_eq!(zone_serial(0), 1970010101);
    }

    /// Prints a template zone, for live checks with PowerDNS:
    /// cargo test -p adios-agent-core -- --ignored print_default_zone --nocapture
    #[test]
    #[ignore = "prints a zone for live checks"]
    fn print_default_zone() {
        let z = render_default_zone(
            "example.test",
            &template(),
            2026121801,
            Some((
                "s2026",
                &format!(
                    "v=DKIM1; k=rsa; p={}",
                    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA".repeat(9)
                ),
            )),
        )
        .unwrap();
        println!("BEGIN-ZONE\n{z}END-ZONE");
    }

    #[test]
    fn refuses_bad_templates() {
        let mut t = template();
        t.nameservers.clear();
        assert!(render_default_zone("shop.example", &t, 1, None).is_err());
        let mut t = template();
        t.ipv4 = Some("999.1.1.1".into());
        assert!(render_default_zone("shop.example", &t, 1, None).is_err());
        let mut t = template();
        t.caa_issuers = vec!["bad issuer\"; x".into()];
        assert!(render_default_zone("shop.example", &t, 1, None).is_err());
        let mut t = template();
        t.nameservers = vec!["ns1 .host".into()];
        assert!(render_default_zone("shop.example", &t, 1, None).is_err());
    }
}
