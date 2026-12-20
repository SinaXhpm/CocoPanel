use crate::validate::{normalize_domain, normalize_rr_owner};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRecordKind {
    Soa,
    Ns,
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Srv,
    Caa,
    Tlsa,
}

impl DnsRecordKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DnsRecordKind::Soa => "SOA",
            DnsRecordKind::Ns => "NS",
            DnsRecordKind::A => "A",
            DnsRecordKind::Aaaa => "AAAA",
            DnsRecordKind::Cname => "CNAME",
            DnsRecordKind::Mx => "MX",
            DnsRecordKind::Txt => "TXT",
            DnsRecordKind::Srv => "SRV",
            DnsRecordKind::Caa => "CAA",
            DnsRecordKind::Tlsa => "TLSA",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "SOA" => Ok(DnsRecordKind::Soa),
            "NS" => Ok(DnsRecordKind::Ns),
            "A" => Ok(DnsRecordKind::A),
            "AAAA" => Ok(DnsRecordKind::Aaaa),
            "CNAME" => Ok(DnsRecordKind::Cname),
            "MX" => Ok(DnsRecordKind::Mx),
            "TXT" => Ok(DnsRecordKind::Txt),
            "SRV" => Ok(DnsRecordKind::Srv),
            "CAA" => Ok(DnsRecordKind::Caa),
            "TLSA" => Ok(DnsRecordKind::Tlsa),
            other => Err(format!("unsupported DNS record type `{other}`").into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DnsRecord {
    pub name: String,
    pub ttl: u32,
    pub kind: DnsRecordKind,
    pub value: String,
    #[serde(default)]
    pub priority: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DnsZone {
    pub origin: String,
    pub default_ttl: u32,
    pub records: Vec<DnsRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct IpRewritePlan {
    pub old_ipv4: Vec<String>,
    pub new_ipv4: Option<String>,
    pub old_ipv6: Vec<String>,
    pub new_ipv6: Option<String>,
    pub cutover_ttl: Option<u32>,
    pub ensure_service_subdomains: bool,
    pub include_legacy_panel_subdomains: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DnsMigrationReport {
    pub zone: DnsZone,
    pub rewritten_ips: usize,
    pub added_service_records: usize,
    pub merged_spf: bool,
    pub original_min_ttl: u32,
    pub warnings: Vec<String>,
}

fn strip_zone_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            out.push(ch);
            continue;
        }
        if ch == ';' && !in_quotes {
            break;
        }
        out.push(ch);
    }
    out
}

fn join_logical_zone_lines(text: &str) -> Result<Vec<(bool, String)>> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut paren_depth: usize = 0;
    let mut indented = false;

    for raw in text.lines() {
        let cleaned = strip_zone_comments(raw);
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        if current.is_empty() {
            indented = raw.starts_with(char::is_whitespace);
        }
        let mut in_quotes = false;
        let mut escaped = false;
        for ch in trimmed.chars() {
            if escaped {
                current.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' && in_quotes {
                current.push(ch);
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                current.push(ch);
                continue;
            }
            if !in_quotes && ch == '(' {
                paren_depth += 1;
                current.push(' ');
                continue;
            }
            if !in_quotes && ch == ')' {
                paren_depth = paren_depth
                    .checked_sub(1)
                    .ok_or("unmatched ')' in BIND zone file")?;
                current.push(' ');
                continue;
            }
            current.push(ch);
        }
        if paren_depth == 0 {
            let normalized = current.split_whitespace().collect::<Vec<_>>().join(" ");
            if !normalized.is_empty() {
                out.push((indented, normalized));
            }
            current.clear();
        } else {
            current.push(' ');
        }
    }
    if paren_depth != 0 {
        return Err("unclosed '(' in BIND zone file".into());
    }
    Ok(out)
}

fn normalize_rr_name_mode(
    raw: &str,
    current_origin: &str,
    allow_underscore: bool,
) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed == "@" {
        return Ok(format!("{current_origin}."));
    }
    let clean = trimmed.trim_end_matches('.');
    if clean.is_empty() {
        return Err("empty DNS owner name".into());
    }
    let check = |name: &str| {
        if allow_underscore {
            normalize_rr_owner(name)
        } else {
            normalize_domain(name)
        }
    };
    // Validate wildcard only in leftmost label.
    if let Some(rest) = clean.strip_prefix("*.") {
        let base = if trimmed.ends_with('.') {
            check(rest)?
        } else if rest == current_origin {
            rest.to_string()
        } else {
            check(&format!("{rest}.{current_origin}"))?
        };
        return Ok(format!("*.{base}."));
    }
    let fqdn = if trimmed.ends_with('.') {
        check(clean)?
    } else if clean.eq_ignore_ascii_case(current_origin) {
        current_origin.to_string()
    } else {
        check(&format!("{clean}.{current_origin}"))?
    };
    Ok(format!("{fqdn}."))
}

fn normalize_rr_name(raw: &str, current_origin: &str) -> Result<String> {
    normalize_rr_name_mode(raw, current_origin, true)
}

fn normalize_rr_target(raw: &str, current_origin: &str) -> Result<String> {
    normalize_rr_name_mode(raw, current_origin, false)
}

/// Parses a cPanel or DirectAdmin BIND-format zone file (`dnszones/<domain>.db` or `domain.db`)
/// cleanly without shell invocation, preserving TTLs and records.
pub fn parse_bind_zone(zone_domain: &str, zone_text: &str) -> Result<DnsZone> {
    if zone_text.len() > 4 * 1024 * 1024 {
        return Err("zone file exceeds 4 MiB limit".into());
    }
    let origin = normalize_domain(zone_domain.trim_end_matches('.'))?;
    let mut current_origin = origin.clone();
    let mut default_ttl: u32 = 3600;
    let mut last_owner = format!("{origin}.");
    let mut records = Vec::new();

    for (indented, line) in join_logical_zone_lines(zone_text)? {
        if line.starts_with("$TTL") {
            let val = line.split_whitespace().nth(1).ok_or("$TTL missing value")?;
            default_ttl = parse_ttl_secs(val)?;
            continue;
        }
        if line.starts_with("$ORIGIN") {
            let val = line
                .split_whitespace()
                .nth(1)
                .ok_or("$ORIGIN missing value")?;
            current_origin = normalize_domain(val.trim_end_matches('.'))?;
            last_owner = format!("{current_origin}.");
            continue;
        }

        let tokens = tokenize_zone_line(&line);
        if tokens.is_empty() {
            continue;
        }
        let mut idx = 0;
        let owner = if indented
            && (DnsRecordKind::parse(&tokens[0]).is_ok()
                || tokens[0].eq_ignore_ascii_case("IN")
                || (tokens[0].starts_with(|c: char| c.is_ascii_digit())
                    && parse_ttl_secs(&tokens[0]).is_ok()))
        {
            last_owner.clone()
        } else {
            idx += 1;
            let resolved = normalize_rr_name(&tokens[0], &current_origin)?;
            last_owner = resolved.clone();
            resolved
        };

        let mut ttl = default_ttl;
        while idx < tokens.len() {
            if let Ok(parsed_ttl) = parse_ttl_secs(&tokens[idx]) {
                ttl = parsed_ttl;
                idx += 1;
            } else if tokens[idx].eq_ignore_ascii_case("IN") {
                idx += 1;
            } else {
                break;
            }
        }
        let kind_tok = tokens.get(idx).ok_or("missing DNS record type")?;
        let kind = DnsRecordKind::parse(kind_tok)?;
        idx += 1;
        let rest = &tokens[idx..];
        if rest.is_empty() {
            return Err("missing DNS rdata".into());
        }

        let (priority, value) = match kind {
            DnsRecordKind::A => {
                let ip: Ipv4Addr = rest[0]
                    .parse()
                    .map_err(|_| "invalid IPv4 address in A record")?;
                (None, ip.to_string())
            }
            DnsRecordKind::Aaaa => {
                let ip: Ipv6Addr = rest[0]
                    .parse()
                    .map_err(|_| "invalid IPv6 address in AAAA record")?;
                (None, ip.to_string())
            }
            DnsRecordKind::Mx => {
                if rest.len() < 2 {
                    return Err("MX record requires preference and exchange".into());
                }
                let prio: u16 = rest[0].parse().map_err(|_| "invalid MX preference")?;
                let target = normalize_rr_target(&rest[1], &current_origin)?;
                (Some(prio), target)
            }
            DnsRecordKind::Cname | DnsRecordKind::Ns => {
                let target = normalize_rr_target(&rest[0], &current_origin)?;
                (None, target)
            }
            DnsRecordKind::Txt => (None, rest.join(" ")),
            DnsRecordKind::Soa | DnsRecordKind::Srv | DnsRecordKind::Caa | DnsRecordKind::Tlsa => {
                (None, rest.join(" "))
            }
        };

        records.push(DnsRecord {
            name: owner,
            ttl,
            kind,
            value,
            priority,
        });
    }

    Ok(DnsZone {
        origin,
        default_ttl,
        records,
    })
}

/// Reads what `pdnsutil list-zone` prints: tab-separated records with whole
/// names that lack their last dot. Types the panel does not handle, such as
/// the ones of DNSSEC, are left out; PowerDNS keeps those itself.
pub fn parse_listed_zone(zone_domain: &str, text: &str) -> Result<DnsZone> {
    let origin = normalize_domain(zone_domain.trim_end_matches('.'))?;
    let mut records = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.trim_end().splitn(5, '\t').collect();
        let [name, ttl, "IN", kind, value] = f[..] else {
            continue;
        };
        let (Ok(ttl), Ok(kind)) = (ttl.parse::<u32>(), DnsRecordKind::parse(kind)) else {
            continue;
        };
        let (priority, value) = match (kind, value.split_once(' ')) {
            (DnsRecordKind::Mx, Some((prio, host))) => (
                Some(prio.parse().map_err(|_| "invalid MX preference")?),
                host,
            ),
            _ => (None, value),
        };
        records.push(DnsRecord {
            name: format!("{}.", name.trim_end_matches('.')),
            ttl,
            kind,
            value: value.to_string(),
            priority,
        });
    }
    if !records.iter().any(|r| r.kind == DnsRecordKind::Soa) {
        return Err("the zone could not be read".into());
    }
    Ok(DnsZone {
        origin,
        default_ttl: 3600,
        records,
    })
}

fn tokenize_zone_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            continue;
        }
        if ch.is_ascii_whitespace() && !in_quotes {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn parse_ttl_secs(tok: &str) -> Result<u32> {
    let s = tok.trim();
    if let Ok(v) = s.parse::<u32>() {
        return Ok(v);
    }
    if s.len() >= 2 {
        let (num, unit) = s.split_at(s.len() - 1);
        if let Ok(base) = num.parse::<u32>() {
            let mult = match unit.to_ascii_lowercase().as_str() {
                "s" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86_400,
                "w" => 604_800,
                _ => return Err("unknown TTL suffix".into()),
            };
            return base
                .checked_mul(mult)
                .ok_or("TTL overflow")
                .map_err(Into::into);
        }
    }
    Err("not a valid TTL integer".into())
}

/// Applies IP rewriting, cutover TTL preparation, SPF merging, and compatibility service subdomains.
pub fn rewrite_zone_for_migration(
    zone: &DnsZone,
    plan: &IpRewritePlan,
) -> Result<DnsMigrationReport> {
    apply_zone_plan(zone, plan, true)
}

pub(crate) fn apply_zone_plan(
    zone: &DnsZone,
    plan: &IpRewritePlan,
    rewrite_existing_addresses: bool,
) -> Result<DnsMigrationReport> {
    let mut next = zone.clone();
    let mut rewritten_ips = 0usize;
    let mut added_service_records = 0usize;
    let mut merged_spf = false;
    let mut warnings = Vec::new();
    let original_min_ttl = zone
        .records
        .iter()
        .map(|r| r.ttl)
        .min()
        .unwrap_or(zone.default_ttl);

    if let Some(new_v4) = plan.new_ipv4.as_deref() {
        let _: Ipv4Addr = new_v4
            .parse()
            .map_err(|_| "new IPv4 address in migration map is invalid")?;
    }
    if let Some(new_v6) = plan.new_ipv6.as_deref() {
        let _: Ipv6Addr = new_v6
            .parse()
            .map_err(|_| "new IPv6 address in migration map is invalid")?;
    }

    for rec in &mut next.records {
        if let Some(cut_ttl) = plan.cutover_ttl {
            if rec.kind != DnsRecordKind::Soa {
                rec.ttl = cut_ttl;
            }
        }
        if !rewrite_existing_addresses {
            continue;
        }
        if rec.kind == DnsRecordKind::A {
            if let Some(new_v4) = plan.new_ipv4.as_deref() {
                if (plan.old_ipv4.is_empty() || plan.old_ipv4.iter().any(|o| o == &rec.value))
                    && rec.value != new_v4
                {
                    rec.value = new_v4.to_string();
                    rewritten_ips += 1;
                }
            }
        } else if rec.kind == DnsRecordKind::Aaaa {
            if let Some(new_v6) = plan.new_ipv6.as_deref() {
                if (plan.old_ipv6.is_empty() || plan.old_ipv6.iter().any(|o| o == &rec.value))
                    && rec.value != new_v6
                {
                    rec.value = new_v6.to_string();
                    rewritten_ips += 1;
                }
            }
        }
    }

    let apex = format!("{}.", next.origin);
    if plan.new_ipv4.is_some() || plan.new_ipv6.is_some() {
        let mut spf_indices = Vec::new();
        for (i, rec) in next.records.iter().enumerate() {
            if rec.name == apex && rec.kind == DnsRecordKind::Txt && rec.value.contains("v=spf1") {
                spf_indices.push(i);
            }
        }
        let spf_ttl = plan.cutover_ttl.unwrap_or(next.default_ttl);
        if spf_indices.len() > 1 {
            warnings.push("zone had multiple SPF TXT records; consolidated to one".to_string());
        }
        let mut terms: Vec<String> = Vec::new();
        if let Some(&first_idx) = spf_indices.first() {
            let unquoted = next.records[first_idx].value.trim_matches('"');
            for tok in unquoted.split_whitespace() {
                if tok == "v=spf1"
                    || tok == "~all"
                    || tok == "-all"
                    || tok == "?all"
                    || tok == "+all"
                {
                    continue;
                }
                if let Some(old_v4) = tok.strip_prefix("ip4:") {
                    if plan.old_ipv4.iter().any(|o| o == old_v4) {
                        continue;
                    }
                }
                if let Some(old_v6) = tok.strip_prefix("ip6:") {
                    if plan.old_ipv6.iter().any(|o| o == old_v6) {
                        continue;
                    }
                }
                if !terms.iter().any(|t| t == tok) {
                    terms.push(tok.to_string());
                }
            }
        }
        if let Some(new_v4) = plan.new_ipv4.as_deref() {
            let ip4_tok = format!("ip4:{new_v4}");
            if !terms.contains(&ip4_tok) {
                terms.push(ip4_tok);
            }
        }
        if let Some(new_v6) = plan.new_ipv6.as_deref() {
            let ip6_tok = format!("ip6:{new_v6}");
            if !terms.contains(&ip6_tok) {
                terms.push(ip6_tok);
            }
        }
        let qualifier = if spf_indices
            .first()
            .is_some_and(|&i| next.records[i].value.contains("-all"))
        {
            "-all"
        } else {
            "~all"
        };
        let lookup_count = terms
            .iter()
            .filter(|t| {
                t.starts_with("include:")
                    || t.starts_with("a:")
                    || *t == "a"
                    || t.starts_with("mx:")
                    || *t == "mx"
                    || t.starts_with("ptr")
                    || t.starts_with("redirect=")
            })
            .count();
        if lookup_count > 10 {
            warnings.push("merged SPF record exceeds 10 DNS lookups".to_string());
        }
        let merged_val = format!("\"v=spf1 {} {qualifier}\"", terms.join(" ")).replace("  ", " ");
        // Remove extra duplicate SPF records safely.
        for &idx in spf_indices.iter().skip(1).rev() {
            next.records.remove(idx);
        }
        if let Some(&first_idx) = spf_indices.first() {
            next.records[first_idx].value = merged_val;
            next.records[first_idx].ttl = spf_ttl;
        } else {
            next.records.push(DnsRecord {
                name: apex.clone(),
                ttl: spf_ttl,
                kind: DnsRecordKind::Txt,
                value: merged_val,
                priority: None,
            });
        }
        merged_spf = true;
    }

    if plan.ensure_service_subdomains {
        let mut needed = vec!["www", "mail", "webmail", "autodiscover", "autoconfig"];
        if plan.include_legacy_panel_subdomains {
            needed.extend(["cpanel", "whm", "webdisk"]);
        }
        let ttl = plan.cutover_ttl.unwrap_or(next.default_ttl);
        for sub in needed {
            let fqdn = format!("{sub}.{}.", next.origin);
            let exists = next.records.iter().any(|r| {
                r.name == fqdn
                    && matches!(
                        r.kind,
                        DnsRecordKind::A | DnsRecordKind::Aaaa | DnsRecordKind::Cname
                    )
            });
            if !exists {
                if let Some(new_v4) = plan.new_ipv4.as_deref() {
                    next.records.push(DnsRecord {
                        name: fqdn.clone(),
                        ttl,
                        kind: DnsRecordKind::A,
                        value: new_v4.to_string(),
                        priority: None,
                    });
                    added_service_records += 1;
                }
                if let Some(new_v6) = plan.new_ipv6.as_deref() {
                    next.records.push(DnsRecord {
                        name: fqdn,
                        ttl,
                        kind: DnsRecordKind::Aaaa,
                        value: new_v6.to_string(),
                        priority: None,
                    });
                    added_service_records += 1;
                }
            }
        }
    }

    Ok(DnsMigrationReport {
        zone: next,
        rewritten_ips,
        added_service_records,
        merged_spf,
        original_min_ttl,
        warnings,
    })
}

/// Renders a canonical BIND zone file suitable for `pdnsutil check-zone` and atomic publication.
pub fn render_bind_zone(zone: &DnsZone) -> String {
    let mut out = format!("$ORIGIN {}.\n$TTL {}\n", zone.origin, zone.default_ttl);
    for rec in &zone.records {
        if let Some(prio) = rec.priority {
            out.push_str(&format!(
                "{} {} IN {} {} {}\n",
                rec.name,
                rec.ttl,
                rec.kind.as_str(),
                prio,
                rec.value
            ));
        } else {
            out.push_str(&format!(
                "{} {} IN {} {}\n",
                rec.name,
                rec.ttl,
                rec.kind.as_str(),
                rec.value
            ));
        }
    }
    out
}

/// The value of a TXT record given as a bare value, one quoted string, or
/// `rspamadm dkim_keygen`'s BIND line (`sel._domainkey IN TXT ( "v=DKIM1;
/// k=rsa; " "p=..." ) ;`): every quoted piece joined.
pub fn txt_content(raw: &str) -> String {
    let raw = raw.trim();
    if !raw.contains('"') {
        return raw.to_string();
    }
    raw.split('"').skip(1).step_by(2).collect()
}

/// A TXT value as quoted strings of at most 255 bytes each (RFC 1035
/// character-strings), as a 2048-bit DKIM key needs. The value must be
/// printable ASCII without quotes or backslashes.
pub fn quote_txt(value: &str) -> Result<String> {
    if value.is_empty()
        || value.len() > 4096
        || value
            .bytes()
            .any(|b| !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\')
    {
        return Err("TXT value must be printable ASCII without quotes".into());
    }
    let chunks: Vec<String> = value
        .as_bytes()
        .chunks(255)
        .map(|c| format!("\"{}\"", String::from_utf8_lossy(c)))
        .collect();
    Ok(chunks.join(" "))
}

/// TTL of DNS-01 answers: short, so a retry is seen quickly.
pub const ACME_CHALLENGE_TTL: u32 = 60;

/// Finds the zone among `zones` that holds `domain`: the zone itself or the
/// closest parent. `domain` and `zones` must already be normalized.
pub fn zone_for<'a>(domain: &str, zones: &'a [String]) -> Option<&'a str> {
    zones
        .iter()
        .filter(|z| domain == z.as_str() || domain.ends_with(&format!(".{z}")))
        .max_by_key(|z| z.len())
        .map(String::as_str)
}

/// `pdnsutil` arguments that publish the DNS-01 answers of `domain` in
/// `zone` as `_acme-challenge.<domain>` TXT, or remove them when `values` is
/// empty. Each value is the base64url SHA-256 digest of RFC 8555 section
/// 8.4. The record goes straight into PowerDNS and never into the zone file,
/// so the next zone load drops it.
pub fn acme_challenge_args(zone: &str, domain: &str, values: &[String]) -> Result<Vec<String>> {
    let zone = normalize_domain(zone)?;
    let domain = normalize_domain(domain)?;
    // pdnsutil takes the record name relative to the zone.
    let rel = if domain == zone {
        "_acme-challenge".to_string()
    } else {
        let sub = domain
            .strip_suffix(&format!(".{zone}"))
            .ok_or("the domain is not inside this DNS zone")?;
        format!("_acme-challenge.{sub}")
    };
    if values.len() > 8 {
        return Err("too many DNS-01 answers".into());
    }
    let mut uniq: Vec<&str> = Vec::new();
    for v in values {
        let ok = v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return Err("a DNS-01 answer must be a 43-character base64url digest".into());
        }
        if !uniq.contains(&v.as_str()) {
            uniq.push(v);
        }
    }
    let mut args = vec![String::new(), zone, rel, "TXT".to_string()];
    if uniq.is_empty() {
        args[0] = "delete-rrset".into();
    } else {
        args[0] = "replace-rrset".into();
        args.push(ACME_CHALLENGE_TTL.to_string());
        args.extend(uniq.iter().map(|v| format!("\"{v}\"")));
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_dkim_keys_become_valid_txt() {
        let key = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA".repeat(9);
        let rspamadm = format!(
            "s2026._domainkey IN TXT ( \"v=DKIM1; k=rsa; \"\n\t\"p={}\"\n\t\"{}\" ) ;",
            &key[..200],
            &key[200..]
        );
        let value = txt_content(&rspamadm);
        assert_eq!(value, format!("v=DKIM1; k=rsa; p={key}"));
        assert_eq!(txt_content("v=DKIM1; p=abc"), "v=DKIM1; p=abc");
        assert_eq!(txt_content("\"v=DKIM1; p=abc\""), "v=DKIM1; p=abc");
        let quoted = quote_txt(&value).unwrap();
        let pieces: Vec<&str> = quoted.split("\" \"").collect();
        assert_eq!(pieces.len(), value.len().div_ceil(255));
        assert!(quoted.starts_with("\"v=DKIM1;") && quoted.ends_with('"'));
        assert!(pieces.iter().all(|p| p.trim_matches('"').len() <= 255));
        assert_eq!(txt_content(&quoted), value);
        // It survives a zone file round trip.
        let zone = DnsZone {
            origin: "shop.example".into(),
            default_ttl: 3600,
            records: vec![DnsRecord {
                name: "s2026._domainkey.shop.example.".into(),
                ttl: 3600,
                kind: DnsRecordKind::Txt,
                value: quoted.clone(),
                priority: None,
            }],
        };
        let back = parse_bind_zone("shop.example", &render_bind_zone(&zone)).unwrap();
        assert_eq!(txt_content(&back.records[0].value), value);
        for bad in ["", "a\"b", "a\\b", "caf\u{e9}"] {
            assert!(quote_txt(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn acme_challenge_records() {
        let zones = vec!["example.test".to_string(), "shop.example.test".to_string()];
        assert_eq!(zone_for("example.test", &zones), Some("example.test"));
        assert_eq!(zone_for("blog.example.test", &zones), Some("example.test"));
        assert_eq!(
            zone_for("a.shop.example.test", &zones),
            Some("shop.example.test")
        );
        assert_eq!(zone_for("badexample.test", &zones), None);
        assert_eq!(zone_for("other.test", &zones), None);

        let v1 = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0".to_string();
        let v2 = "x9bF_-0123456789abcdefghijABCDEFGHIJ_-0123a".to_string();
        assert_eq!(
            acme_challenge_args(
                "Example.test",
                "example.test",
                &[v1.clone(), v2.clone(), v1.clone()]
            )
            .unwrap(),
            vec![
                "replace-rrset",
                "example.test",
                "_acme-challenge",
                "TXT",
                "60",
                &format!("\"{v1}\""),
                &format!("\"{v2}\"")
            ]
        );
        assert_eq!(
            acme_challenge_args("example.test", "blog.example.test", &[]).unwrap(),
            vec![
                "delete-rrset",
                "example.test",
                "_acme-challenge.blog",
                "TXT"
            ]
        );
        for (zone, domain, vals) in [
            ("example.test", "other.test", vec![v1.clone()]),
            ("example.test", "badexample.test", vec![v1.clone()]),
            ("example.test", "example.test", vec!["short".to_string()]),
            (
                "example.test",
                "example.test",
                vec![format!("{}\"", &v1[..42])],
            ),
            (
                "example.test",
                "example.test",
                vec![format!("{} ", &v1[..42])],
            ),
            ("example.test", "example.test", vec![v1.clone(); 9]),
            ("example.test", "*.example.test", vec![v1.clone()]),
        ] {
            assert!(
                acme_challenge_args(zone, domain, &vals).is_err(),
                "{domain} {vals:?}"
            );
        }
    }

    #[test]
    fn distinguishes_ns_owner_from_inherited_record_type() {
        let zone = parse_bind_zone(
            "example.test",
            "ns IN A 192.0.2.53\n  1h IN AAAA 2001:db8::53\n  NS ns\n",
        )
        .unwrap();
        assert!(zone
            .records
            .iter()
            .all(|record| record.name == "ns.example.test."));
        assert_eq!(zone.records[0].kind, DnsRecordKind::A);
        assert_eq!(zone.records[1].ttl, 3600);
        assert_eq!(zone.records[2].value, "ns.example.test.");
    }

    #[test]
    fn reads_what_the_name_server_has() {
        // From `pdnsutil list-zone` 4.9 of a zone the agent made.
        let listed = "$ORIGIN .\n\
_dmarc.alice.example\t3600\tIN\tTXT\t\"v=DMARC1; p=none\"\n\
alice.example\t3600\tIN\tCAA\t0 issue \"letsencrypt.org\"\n\
alice.example\t3600\tIN\tMX\t0 mail.alice.example.\n\
alice.example\t3600\tIN\tNS\tns1.lab.example.\n\
alice.example\t3600\tIN\tCDS\t12345 13 2 ABCD\n\
alice.example\t3600\tIN\tSOA\tns1.lab.example hostmaster.alice.example 2026121901 3600 600 1209600 3600\n";
        let z = parse_listed_zone("alice.example", listed).unwrap();
        assert_eq!(z.records.len(), 5, "CDS is the name server's own");
        let mx = z
            .records
            .iter()
            .find(|r| r.kind == DnsRecordKind::Mx)
            .unwrap();
        assert_eq!(
            (mx.name.as_str(), mx.priority, mx.value.as_str()),
            ("alice.example.", Some(0), "mail.alice.example.")
        );
        // And it goes back the same way.
        let again = parse_bind_zone("alice.example", &render_bind_zone(&z)).unwrap();
        assert_eq!(again.records, z.records);
        assert!(parse_listed_zone("alice.example", "Zone 'alice.example' doesn't exist").is_err());
    }

    #[test]
    fn parses_cpanel_zone_rewrites_ips_merges_spf_and_adds_subdomains() {
        let raw = r#"; cPanel first line comment
$TTL 14400
@ 86400 IN SOA ns1.example.test. hostmaster.example.test. (
    2026120101 ; Serial
    3600 ; Refresh
    1800 ; Retry
    1209600 ; Expire
    86400 ) ; Minimum
example.test. 86400 IN NS ns1.example.test.
example.test. 14400 IN A 198.51.100.10
blog 14400 IN A 198.51.100.10
www 14400 IN CNAME example.test.
example.test. 14400 IN MX 0 mail.example.test.
example.test. 14400 IN TXT "v=spf1 ip4:198.51.100.10 include:relay.example.test ~all"
"#;
        let zone = parse_bind_zone("example.test", raw).unwrap();
        let report = rewrite_zone_for_migration(
            &zone,
            &IpRewritePlan {
                old_ipv4: vec!["198.51.100.10".to_string()],
                new_ipv4: Some("203.0.113.20".to_string()),
                cutover_ttl: Some(300),
                ensure_service_subdomains: true,
                include_legacy_panel_subdomains: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(report.rewritten_ips, 2);
        assert!(report.merged_spf);
        assert_eq!(report.original_min_ttl, 14400);
        assert!(report.added_service_records >= 6);
        let rendered = render_bind_zone(&report.zone);
        assert!(rendered.contains("blog.example.test. 300 IN A 203.0.113.20"));
        assert!(rendered.contains("cpanel.example.test. 300 IN A 203.0.113.20"));
        assert!(rendered.contains("ip4:203.0.113.20"));
        assert!(!rendered.contains("ip4:198.51.100.10"));
    }
}
