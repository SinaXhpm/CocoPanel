//! ModSecurity v3 with the OWASP Core Rule Set v4, run in the front nginx.
//!
//! One rule set serves every site, so CRS is held in memory once. Per-site
//! settings are rules keyed on the `Host` header in the local-use ID range:
//! * the site's mode (on, detect-only, off) via `ctl:ruleEngine`,
//! * CMS exclusion plugins, enabled only for sites that run that CMS,
//! * false-positive exclusions, optionally limited to a path and one field.
//!
//! Hosts that match no rule get the default mode, so a mismatch fails toward
//! more protection, never less (except when the default itself is weaker).
//!
//! The audit log uses parts A, H and Z only: request bodies and headers,
//! which hold passwords and cookies, are never written. nginx puts the site
//! name in the transaction ID (`$request_id@$host`) so events can be
//! attributed without logging headers.

use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Local-use ModSecurity rule IDs are 1 to 99,999. AdiosPanel uses this block.
pub const RULE_ID_BASE: u32 = 10_000;
pub const RULE_ID_MAX: u32 = 99_999;
pub const MAX_DOMAINS: usize = 20_000;
pub const MAX_EXCLUSIONS_PER_DOMAIN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WafMode {
    Off,
    DetectOnly,
    On,
}

impl WafMode {
    fn engine(self) -> &'static str {
        match self {
            WafMode::Off => "Off",
            WafMode::DetectOnly => "DetectionOnly",
            WafMode::On => "On",
        }
    }
}

/// CMS exclusion plugins published by the CRS project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Cms {
    Wordpress,
    Drupal,
    Nextcloud,
    Phpbb,
    Phpmyadmin,
    Xenforo,
    Dokuwiki,
}

impl Cms {
    /// The plugin's enable variable (`tx.<plugin>_enabled`).
    pub fn plugin(self) -> &'static str {
        match self {
            Cms::Wordpress => "wordpress-rule-exclusions-plugin",
            Cms::Drupal => "drupal-rule-exclusions-plugin",
            Cms::Nextcloud => "nextcloud-rule-exclusions-plugin",
            Cms::Phpbb => "phpbb-rule-exclusions-plugin",
            Cms::Phpmyadmin => "phpmyadmin-rule-exclusions-plugin",
            Cms::Xenforo => "xenforo-rule-exclusions-plugin",
            Cms::Dokuwiki => "dokuwiki-rule-exclusions-plugin",
        }
    }

    const ALL: [Cms; 7] = [
        Cms::Wordpress,
        Cms::Drupal,
        Cms::Nextcloud,
        Cms::Phpbb,
        Cms::Phpmyadmin,
        Cms::Xenforo,
        Cms::Dokuwiki,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct WafExclusion {
    pub rule_id: u32,
    /// Limit the exclusion to request paths starting with this prefix.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Limit the exclusion to one field, e.g. `ARGS:content`.
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct DomainWaf {
    pub domain: String,
    pub mode: WafMode,
    #[serde(default)]
    pub cms: Vec<Cms>,
    #[serde(default)]
    pub exclusions: Vec<WafExclusion>,
}

const fn default_paranoia() -> u8 {
    1
}
const fn default_inbound() -> u16 {
    5
}
const fn default_outbound() -> u16 {
    4
}
const fn default_body_limit() -> u32 {
    13_107_200
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct WafSpec {
    pub default_mode: WafMode,
    #[serde(default = "default_paranoia")]
    pub paranoia_level: u8,
    #[serde(default = "default_inbound")]
    pub inbound_threshold: u16,
    #[serde(default = "default_outbound")]
    pub outbound_threshold: u16,
    /// Bytes of request body inspected; larger bodies are inspected partially.
    #[serde(default = "default_body_limit")]
    pub request_body_limit: u32,
    /// CRS release directory, e.g. `/usr/share/adios/crs/4.10.0`.
    pub crs_dir: String,
    /// CRS release version, e.g. `4.10.0`.
    pub crs_version: String,
    #[serde(default)]
    pub domains: Vec<DomainWaf>,
}

/// Paths the renderer writes into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafPaths {
    pub rules_file: String,
    pub audit_log: String,
}

/// Validates a hostname: lowercase letters, digits and hyphens, at least two labels.
pub fn validate_host(raw: &str) -> Result<String> {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return Err(format!("invalid host name: {raw}").into());
    }
    for label in h.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !ok {
            return Err(format!("invalid host name: {raw}").into());
        }
    }
    Ok(h)
}

fn validate_abs_path(p: &str, what: &str) -> Result<()> {
    let ok = p.starts_with('/')
        && p.len() <= 256
        && !p.contains("..")
        && !p.contains("//")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(format!("invalid {what}").into())
    }
}

fn validate_path_prefix(p: &str) -> Result<()> {
    let ok = p.starts_with('/')
        && p.len() <= 256
        && p.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.' | b'~' | b'%' | b'+')
        });
    if ok {
        Ok(())
    } else {
        Err("exclusion path must start with / and use URL path characters only".into())
    }
}

/// Collections an exclusion may name, optionally with `:field`.
const TARGET_COLLECTIONS: [&str; 6] = [
    "ARGS",
    "ARGS_NAMES",
    "ARGS_GET",
    "ARGS_POST",
    "REQUEST_COOKIES",
    "REQUEST_HEADERS",
];

fn validate_target(t: &str) -> Result<()> {
    let (coll, field) = t.split_once(':').unwrap_or((t, ""));
    let field_ok = field.len() <= 128
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']'));
    if TARGET_COLLECTIONS.contains(&coll) && field_ok && !(t.contains(':') && field.is_empty()) {
        Ok(())
    } else {
        Err(format!("invalid exclusion target: {t}").into())
    }
}

fn crs_setup_version(v: &str) -> Result<String> {
    let parts: Vec<&str> = v.split('.').collect();
    let valid = parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()));
    if !valid || parts[0] != "4" {
        return Err("CRS version must be 4.x.y".into());
    }
    // CRS encodes 4.10.0 as 4100 and 4.0.0 as 400.
    Ok(parts.concat())
}

impl WafSpec {
    pub fn validate(&self) -> Result<()> {
        if !(1..=4).contains(&self.paranoia_level) {
            return Err("paranoia level must be 1 to 4".into());
        }
        if !(1..=1000).contains(&self.inbound_threshold)
            || !(1..=1000).contains(&self.outbound_threshold)
        {
            return Err("anomaly thresholds must be 1 to 1000".into());
        }
        if !(131_072..=1_073_741_824).contains(&self.request_body_limit) {
            return Err("request body limit must be 128 KiB to 1 GiB".into());
        }
        validate_abs_path(&self.crs_dir, "CRS directory")?;
        crs_setup_version(&self.crs_version)?;
        if self.domains.len() > MAX_DOMAINS {
            return Err("too many WAF domains".into());
        }
        let mut seen = BTreeSet::new();
        for d in &self.domains {
            let host = validate_host(&d.domain)?;
            if !seen.insert(host) {
                return Err(format!("duplicate WAF domain: {}", d.domain).into());
            }
            if d.exclusions.len() > MAX_EXCLUSIONS_PER_DOMAIN || d.cms.len() > Cms::ALL.len() {
                return Err(format!("too many WAF settings for {}", d.domain).into());
            }
            for x in &d.exclusions {
                if x.rule_id == 0
                    || x.rule_id > 9_999_999
                    || (RULE_ID_BASE..=RULE_ID_MAX).contains(&x.rule_id)
                {
                    return Err(format!("invalid rule ID to exclude: {}", x.rule_id).into());
                }
                if let Some(p) = &x.path_prefix {
                    validate_path_prefix(p)?;
                }
                if let Some(t) = &x.target {
                    validate_target(t)?;
                }
            }
        }
        Ok(())
    }
}

fn host_regex<'a, I: IntoIterator<Item = &'a str>>(hosts: I) -> String {
    let alts: Vec<String> = hosts.into_iter().map(|h| h.replace('.', "\\.")).collect();
    let body = if alts.len() == 1 {
        alts[0].clone()
    } else {
        format!("(?:{})", alts.join("|"))
    };
    format!("^{body}\\.?(?::[0-9]{{1,5}})?$")
}

struct Ids(u32);
impl Ids {
    fn next(&mut self) -> Result<u32> {
        let id = self.0;
        if id > RULE_ID_MAX {
            return Err("WAF configuration needs more rule IDs than the local range has".into());
        }
        self.0 += 1;
        Ok(id)
    }
}

/// Renders the ModSecurity rules file loaded by `modsecurity_rules_file`.
pub fn render_rules(spec: &WafSpec, paths: &WafPaths) -> Result<String> {
    spec.validate()?;
    validate_abs_path(&paths.audit_log, "audit log path")?;
    let ver = &spec.crs_version;
    let setup_ver = crs_setup_version(ver)?;
    let crs = spec.crs_dir.trim_end_matches('/');
    let mut ids = Ids(RULE_ID_BASE);

    let domains: Vec<(String, &DomainWaf)> = spec
        .domains
        .iter()
        .map(|d| validate_host(&d.domain).map(|h| (h, d)))
        .collect::<Result<_>>()?;
    let global = domains
        .iter()
        .map(|(_, d)| d.mode)
        .chain([spec.default_mode])
        .max()
        .unwrap_or(spec.default_mode);

    let mut o = String::new();
    let _ = write!(
        o,
        "# Managed by AdiosPanel. Local changes are overwritten.\n\
SecRuleEngine {engine}\n\
SecRequestBodyAccess On\n\
SecRequestBodyLimit {limit}\n\
SecRequestBodyNoFilesLimit 131072\n\
SecRequestBodyLimitAction ProcessPartial\n\
SecResponseBodyAccess Off\n\
SecArgumentSeparator &\n\
SecCookieFormat 0\n\
SecAuditEngine RelevantOnly\n\
SecAuditLogRelevantStatus \"^(?:5|4(?!04))\"\n\
SecAuditLogParts AHZ\n\
SecAuditLogType Serial\n\
SecAuditLogFormat JSON\n\
SecAuditLog {audit}\n\
\n\
SecDefaultAction \"phase:1,log,auditlog,pass\"\n\
SecDefaultAction \"phase:2,log,auditlog,pass\"\n\
SecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/{ver}',setvar:tx.blocking_paranoia_level={pl}\"\n\
SecAction \"id:900110,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/{ver}',setvar:tx.inbound_anomaly_score_threshold={inb},setvar:tx.outbound_anomaly_score_threshold={outb}\"\n\
SecAction \"id:900990,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',ver:'OWASP_CRS/{ver}',setvar:tx.crs_setup_version={setup_ver}\"\n\
\n",
        engine = global.engine(),
        limit = spec.request_body_limit,
        audit = paths.audit_log,
        pl = spec.paranoia_level,
        inb = spec.inbound_threshold,
        outb = spec.outbound_threshold,
    );

    // Per-site modes.
    let mut by_mode: BTreeMap<WafMode, Vec<&str>> = BTreeMap::new();
    for (h, d) in &domains {
        if d.mode != global {
            by_mode.entry(d.mode).or_default().push(h);
        }
    }
    if spec.default_mode != global {
        // Hosts not listed at all get the default mode.
        let listed: Vec<&str> = domains.iter().map(|(h, _)| h.as_str()).collect();
        let id = ids.next()?;
        if listed.is_empty() {
            let _ = writeln!(
                o,
                "SecAction \"id:{id},phase:1,pass,nolog,t:none,ctl:ruleEngine={}\"",
                spec.default_mode.engine()
            );
        } else {
            let _ = writeln!(
                o,
                "SecRule REQUEST_HEADERS:Host \"!@rx {}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase,ctl:ruleEngine={}\"",
                host_regex(listed),
                spec.default_mode.engine()
            );
        }
    }
    for (mode, hosts) in &by_mode {
        let id = ids.next()?;
        let _ = writeln!(
            o,
            "SecRule REQUEST_HEADERS:Host \"@rx {}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase,ctl:ruleEngine={}\"",
            host_regex(hosts.iter().copied()),
            mode.engine()
        );
    }

    // CMS exclusion plugins: off everywhere, on for sites running the CMS.
    let mut by_cms: BTreeMap<Cms, Vec<&str>> = BTreeMap::new();
    for (h, d) in &domains {
        for c in &d.cms {
            by_cms.entry(*c).or_default().push(h);
        }
    }
    for cms in Cms::ALL {
        let id = ids.next()?;
        let var = format!("tx.{}_enabled", cms.plugin());
        let _ = writeln!(
            o,
            "SecAction \"id:{id},phase:1,pass,nolog,t:none,setvar:'{var}=0'\""
        );
        if let Some(hosts) = by_cms.get(&cms) {
            let id = ids.next()?;
            let _ = writeln!(
                o,
                "SecRule REQUEST_HEADERS:Host \"@rx {}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase,setvar:'{var}=1'\"",
                host_regex(hosts.iter().copied())
            );
        }
    }

    // False-positive exclusions.
    for (h, d) in &domains {
        for x in &d.exclusions {
            let id = ids.next()?;
            let ctl = match &x.target {
                Some(t) => format!("ctl:ruleRemoveTargetById={};{t}", x.rule_id),
                None => format!("ctl:ruleRemoveById={}", x.rule_id),
            };
            let host_rx = host_regex([h.as_str()]);
            match &x.path_prefix {
                Some(p) => {
                    let _ = writeln!(
                        o,
                        "SecRule REQUEST_HEADERS:Host \"@rx {host_rx}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase,chain\"\n    SecRule REQUEST_FILENAME \"@beginsWith {p}\" \"t:none,{ctl}\""
                    );
                }
                None => {
                    let _ = writeln!(
                        o,
                        "SecRule REQUEST_HEADERS:Host \"@rx {host_rx}\" \"id:{id},phase:1,pass,nolog,t:none,t:lowercase,{ctl}\""
                    );
                }
            }
        }
    }

    let _ = write!(
        o,
        "\nInclude {crs}/plugins/*-config.conf\n\
Include {crs}/plugins/*-before.conf\n\
Include {crs}/rules/*.conf\n\
Include {crs}/plugins/*-after.conf\n"
    );
    Ok(o)
}

/// nginx directives for the front server's `http` block.
pub fn render_nginx_snippet(paths: &WafPaths) -> Result<String> {
    validate_abs_path(&paths.rules_file, "rules file path")?;
    Ok(format!(
        "# Managed by AdiosPanel.\n\
modsecurity on;\n\
modsecurity_rules_file {};\n\
modsecurity_transaction_id \"$request_id@$host\";\n",
        paths.rules_file
    ))
}

/// One rule match from the audit log. Matched values are never kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WafHit {
    pub rule_id: u32,
    pub message: String,
    pub severity: Option<u8>,
    /// Where the match happened, e.g. `ARGS:content`.
    pub target: Option<String>,
}

/// One audited request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WafEvent {
    pub client_ip: String,
    pub host: String,
    pub method: String,
    /// Request path without the query string.
    pub path: String,
    pub status: u16,
    pub blocked: bool,
    pub hits: Vec<WafHit>,
}

impl WafEvent {
    /// Exclusions that would stop these hits on this path. Anomaly-scoring
    /// rules (949xxx, 959xxx, 980xxx) are not suggested; excluding them would
    /// disable blocking entirely.
    pub fn suggested_exclusions(&self) -> Vec<WafExclusion> {
        let mut v: Vec<WafExclusion> = Vec::new();
        for h in &self.hits {
            if matches!(h.rule_id / 1000, 949 | 959 | 980) || h.rule_id < 900_000 {
                continue;
            }
            let target = h.target.clone().filter(|t| validate_target(t).is_ok());
            let path = Some(self.path.clone()).filter(|p| validate_path_prefix(p).is_ok());
            let x = WafExclusion {
                rule_id: h.rule_id,
                path_prefix: path,
                target,
            };
            if !v.contains(&x) {
                v.push(x);
            }
        }
        v
    }
}

#[derive(Deserialize)]
struct AuditLine {
    transaction: AuditTx,
}

#[derive(Deserialize)]
struct AuditTx {
    client_ip: Option<String>,
    unique_id: Option<String>,
    request: Option<AuditReq>,
    response: Option<AuditResp>,
    #[serde(default)]
    messages: Vec<AuditMsg>,
}

#[derive(Deserialize)]
struct AuditReq {
    method: Option<String>,
    uri: Option<String>,
}

#[derive(Deserialize)]
struct AuditResp {
    http_code: Option<u16>,
}

#[derive(Deserialize)]
struct AuditMsg {
    message: Option<String>,
    details: Option<AuditDetails>,
}

#[derive(Deserialize)]
struct AuditDetails {
    #[serde(rename = "ruleId")]
    rule_id: Option<String>,
    data: Option<String>,
    severity: Option<String>,
}

fn clip(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

/// Extracts `ARGS:name` from `Matched Data: ... found within ARGS:name: ...`.
fn matched_target(data: &str) -> Option<String> {
    let rest = data.split(" found within ").nth(1)?;
    let mut it = rest.splitn(3, ':');
    let coll = it.next()?.trim();
    let field = it.next().map(str::trim).unwrap_or("");
    let t = if field.is_empty() {
        coll.to_string()
    } else {
        format!("{coll}:{field}")
    };
    validate_target(&t).ok().map(|_| t)
}

/// Parses one line of the JSON audit log.
pub fn parse_audit_line(line: &str) -> Option<WafEvent> {
    if line.len() > 1 << 20 {
        return None;
    }
    let a: AuditLine = serde_json::from_str(line).ok()?;
    let tx = a.transaction;
    let host = tx
        .unique_id
        .as_deref()
        .and_then(|u| u.split_once('@'))
        .map(|(_, h)| clip(h, 253).to_ascii_lowercase())
        .unwrap_or_default();
    let (method, uri) = tx
        .request
        .map(|r| (r.method.unwrap_or_default(), r.uri.unwrap_or_default()))
        .unwrap_or_default();
    let path = uri.split(['?', '#']).next().unwrap_or("");
    let status = tx.response.and_then(|r| r.http_code).unwrap_or(0);
    let hits = tx
        .messages
        .into_iter()
        .filter_map(|m| {
            let d = m.details?;
            let rule_id: u32 = d.rule_id?.parse().ok()?;
            Some(WafHit {
                rule_id,
                message: clip(m.message.as_deref().unwrap_or(""), 200),
                severity: d.severity.and_then(|s| s.parse().ok()),
                target: d.data.as_deref().and_then(matched_target),
            })
        })
        .collect();
    Some(WafEvent {
        client_ip: clip(tx.client_ip.as_deref().unwrap_or(""), 45),
        host,
        method: clip(&method, 16),
        path: clip(path, 512),
        status,
        blocked: status == 403,
        hits,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths() -> WafPaths {
        WafPaths {
            rules_file: "/etc/adios/waf/main.conf".into(),
            audit_log: "/var/log/adios/waf/audit.log".into(),
        }
    }

    fn spec() -> WafSpec {
        WafSpec {
            default_mode: WafMode::On,
            paranoia_level: 1,
            inbound_threshold: 5,
            outbound_threshold: 4,
            request_body_limit: default_body_limit(),
            crs_dir: "/usr/share/adios/crs/4.10.0".into(),
            crs_version: "4.10.0".into(),
            domains: vec![
                DomainWaf {
                    domain: "Blog.Example.com".into(),
                    mode: WafMode::On,
                    cms: vec![Cms::Wordpress],
                    exclusions: vec![WafExclusion {
                        rule_id: 942100,
                        path_prefix: Some("/wp-admin/post.php".into()),
                        target: Some("ARGS:content".into()),
                    }],
                },
                DomainWaf {
                    domain: "shop.example.net".into(),
                    mode: WafMode::DetectOnly,
                    cms: vec![],
                    exclusions: vec![WafExclusion {
                        rule_id: 920350,
                        path_prefix: None,
                        target: None,
                    }],
                },
                DomainWaf {
                    domain: "legacy.example.org".into(),
                    mode: WafMode::Off,
                    cms: vec![],
                    exclusions: vec![],
                },
            ],
        }
    }

    #[test]
    fn renders_modes_plugins_and_exclusions() {
        let r = render_rules(&spec(), &paths()).unwrap();
        assert!(r.contains("SecRuleEngine On\n"));
        assert!(r.contains("SecAuditLogParts AHZ\n"));
        assert!(r.contains("setvar:tx.crs_setup_version=4100"));
        assert!(r.contains(
            "SecRule REQUEST_HEADERS:Host \"@rx ^shop\\.example\\.net\\.?(?::[0-9]{1,5})?$\" \"id:10001,phase:1,pass,nolog,t:none,t:lowercase,ctl:ruleEngine=DetectionOnly\""
        ));
        assert!(r.contains("ctl:ruleEngine=Off"));
        assert!(r.contains("setvar:'tx.wordpress-rule-exclusions-plugin_enabled=0'"));
        assert!(r.contains("@rx ^blog\\.example\\.com\\.?(?::[0-9]{1,5})?$\" \"id:10003,phase:1,pass,nolog,t:none,t:lowercase,setvar:'tx.wordpress-rule-exclusions-plugin_enabled=1'"));
        assert!(r.contains("chain\"\n    SecRule REQUEST_FILENAME \"@beginsWith /wp-admin/post.php\" \"t:none,ctl:ruleRemoveTargetById=942100;ARGS:content\""));
        assert!(r.contains("t:lowercase,ctl:ruleRemoveById=920350\""));
        assert!(r.ends_with("Include /usr/share/adios/crs/4.10.0/plugins/*-after.conf\n"));
        // Each generated rule ID is unique.
        let ids: Vec<u32> = r
            .match_indices("\"id:")
            .map(|(i, _)| {
                r[i + 4..]
                    .chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse()
                    .unwrap()
            })
            .collect();
        let unique: BTreeSet<u32> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len());
        assert!(ids.len() > 10);
    }

    #[test]
    fn weaker_default_gets_a_catch_all_rule() {
        let mut s = spec();
        s.default_mode = WafMode::DetectOnly;
        let r = render_rules(&s, &paths()).unwrap();
        assert!(r.contains("SecRuleEngine On\n"));
        assert!(r.contains("SecRule REQUEST_HEADERS:Host \"!@rx ^(?:blog\\.example\\.com|shop\\.example\\.net|legacy\\.example\\.org)\\.?(?::[0-9]{1,5})?$\" \"id:10000,phase:1,pass,nolog,t:none,t:lowercase,ctl:ruleEngine=DetectionOnly\""));
        s.domains.clear();
        s.default_mode = WafMode::Off;
        let r = render_rules(&s, &paths()).unwrap();
        assert!(r.contains("SecRuleEngine Off\n"));
    }

    type Mutation = Box<dyn Fn(&mut WafSpec)>;

    #[test]
    fn rejects_unsafe_values() {
        let cases: Vec<Mutation> = vec![
            Box::new(|s| s.paranoia_level = 5),
            Box::new(|s| s.crs_version = "3.3.7".into()),
            Box::new(|s| s.crs_dir = "/usr/share/crs\"; Include /etc/x".into()),
            Box::new(|s| s.domains[0].domain = "bad host.com".into()),
            Box::new(|s| s.domains[0].exclusions[0].path_prefix = Some("/x\" \"id:1".into())),
            Box::new(|s| {
                s.domains[0].exclusions[0].target = Some("ARGS:a;ctl:ruleEngine=Off".into())
            }),
            Box::new(|s| s.domains[0].exclusions[0].target = Some("TX:x".into())),
            Box::new(|s| s.domains[0].exclusions[0].rule_id = 10_005),
            Box::new(|s| s.domains[1].domain = "BLOG.example.com.".into()),
        ];
        for (i, f) in cases.iter().enumerate() {
            let mut s = spec();
            f(&mut s);
            assert!(render_rules(&s, &paths()).is_err(), "case {i}");
        }
    }

    #[test]
    fn nginx_snippet() {
        let n = render_nginx_snippet(&paths()).unwrap();
        assert!(n.contains("modsecurity_rules_file /etc/adios/waf/main.conf;"));
        assert!(n.contains("modsecurity_transaction_id \"$request_id@$host\";"));
    }

    #[test]
    fn parses_audit_log_without_values() {
        let line = r#"{"transaction":{"client_ip":"203.0.113.5","time_stamp":"x","unique_id":"9f86d081884c7d65@Shop.Example.net","request":{"method":"POST","http_version":1.1,"uri":"/checkout?token=secret"},"response":{"http_code":403},"messages":[{"message":"SQL Injection Attack Detected via libinjection","details":{"match":"detected SQLi","ruleId":"942100","data":"Matched Data: s&1c found within ARGS:email: x' or 1=1--","severity":"2"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 5)","details":{"ruleId":"949110","data":"","severity":"0"}}]}}"#;
        let e = parse_audit_line(line).unwrap();
        assert_eq!(e.host, "shop.example.net");
        assert_eq!(e.path, "/checkout");
        assert!(e.blocked);
        assert_eq!(e.hits[0].target.as_deref(), Some("ARGS:email"));
        assert!(!format!("{e:?}").contains("1=1"));
        assert!(!format!("{e:?}").contains("secret"));
        let s = e.suggested_exclusions();
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].rule_id, 942100);
        assert_eq!(s[0].target.as_deref(), Some("ARGS:email"));
        assert!(parse_audit_line("not json").is_none());
    }
}
