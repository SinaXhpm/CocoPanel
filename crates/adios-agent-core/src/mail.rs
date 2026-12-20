use crate::dns::{
    apply_zone_plan, parse_bind_zone, render_bind_zone, DnsRecord, DnsRecordKind, DnsZone,
    IpRewritePlan,
};
use crate::policy::PlanPolicy;
use crate::validate::{normalize_domain, validate_account_name, validate_password_hash};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MailboxSpec {
    pub email: String,
    pub password_hash: String,
    #[serde(default, rename = "QuotaMiB")]
    pub quota_mib: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct MailForwarderSpec {
    pub source: String,
    pub destinations: Vec<String>,
}

pub fn validate_mail_local_part(local: &str) -> Result<()> {
    if !(1..=64).contains(&local.len())
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return Err("invalid email local part".into());
    }
    if !local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+/=?^_`{|}~-.".contains(&b))
    {
        return Err("email local part contains unsafe characters".into());
    }
    Ok(())
}

pub fn normalize_and_split_email(raw: &str, owned_domains: &[String]) -> Result<(String, String)> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let (local, dom) = trimmed
        .split_once('@')
        .ok_or("email address must contain '@'")?;
    validate_mail_local_part(local)?;
    let norm_dom = normalize_domain(dom)?;
    if !owned_domains.iter().any(|d| d == &norm_dom) {
        return Err("mailbox domain does not belong to account".into());
    }
    Ok((local.to_string(), norm_dom))
}

/// Normalizes cPanel / DirectAdmin mailbox crypt hashes into Dovecot `passwd-file` schemes
/// (`{CRYPT}$...`, `{SHA512-CRYPT}...`, `{BLF-CRYPT}...`, `{MD5-CRYPT}...`, `{ARGON2ID}...`).
pub fn normalize_dovecot_hash(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed
            .bytes()
            .any(|b| b == b':' || !(0x21..0x7f).contains(&b))
    {
        return Err("mail password hash contains invalid characters".into());
    }
    for prefix in [
        "{CRYPT}",
        "{SHA512-CRYPT}",
        "{SHA256-CRYPT}",
        "{BLF-CRYPT}",
        "{MD5-CRYPT}",
        "{ARGON2ID}",
    ] {
        if let Some(inner) = trimmed.strip_prefix(prefix) {
            validate_password_hash(inner)?;
            return Ok(trimmed.to_string());
        }
    }
    validate_password_hash(trimmed)?;
    Ok(format!("{{CRYPT}}{trimmed}"))
}

/// Renders one Dovecot `passwd-file` line for a validated mailbox using Maildir++ layout inside `/home/<account>/mail/<domain>/<local>`.
pub fn render_dovecot_passwd_line(
    account: &str,
    uid: u32,
    home_base: &str,
    owned_domains: &[String],
    mb: &MailboxSpec,
) -> Result<(String, String)> {
    validate_account_name(account)?;
    let (local, dom) = normalize_and_split_email(&mb.email, owned_domains)?;
    let addr = format!("{local}@{dom}");
    let scheme_hash = normalize_dovecot_hash(&mb.password_hash)?;
    let mail_path = format!("{home_base}/{account}/mail/{dom}/{local}");
    let extra_quota = if mb.quota_mib > 0 {
        format!(" userdb_quota_storage_size={}M", mb.quota_mib)
    } else {
        String::new()
    };
    // Dovecot 2.4 keeps INBOX in a ".INBOX" subfolder unless told otherwise;
    // Maildir++ (and every migrated mailbox) has it in the mailbox root.
    let line = format!(
        "{addr}:{scheme_hash}:{uid}:{uid}::{home_base}/{account}::userdb_mail_driver=maildir userdb_mail_path={mail_path} userdb_mail_inbox_path={mail_path}{extra_quota}\n"
    );
    Ok((addr, line))
}

/// Renders Dovecot `passwd-file` lines for migrated mailboxes using Maildir++ layout inside `/home/<account>/mail/<domain>/<local>`.
pub fn render_dovecot_passwd(
    account: &str,
    uid: u32,
    home_base: &str,
    owned_domains: &[String],
    mailboxes: &[MailboxSpec],
) -> Result<String> {
    validate_account_name(account)?;
    if mailboxes.len() > 512 {
        return Err("mailbox count exceeds per-account bound".into());
    }
    let mut seen = HashSet::new();
    let mut out = String::new();
    for mb in mailboxes {
        let (addr, line) = render_dovecot_passwd_line(account, uid, home_base, owned_domains, mb)?;
        if !seen.insert(addr) {
            return Err("duplicate mailbox address".into());
        }
        out.push_str(&line);
    }
    Ok(out)
}

/// Renders Postfix virtual domain and mailbox maps from owned domains and known mailbox addresses.
pub fn render_postfix_domains_and_vmailbox(
    owned_domains: &[String],
    mailbox_addresses: &[String],
) -> Result<(String, String)> {
    let mut domains_txt = String::new();
    for d in owned_domains {
        domains_txt.push_str(&format!("{d} OK\n"));
    }
    let mut vmailbox_txt = String::new();
    for addr in mailbox_addresses {
        let (local, dom) = normalize_and_split_email(addr, owned_domains)?;
        vmailbox_txt.push_str(&format!("{local}@{dom} {dom}/{local}/\n"));
    }
    Ok((domains_txt, vmailbox_txt))
}

/// Renders Postfix virtual alias map lines strictly scoped to owned domains.
pub fn render_postfix_valias_map(
    owned_domains: &[String],
    forwarders: &[MailForwarderSpec],
) -> Result<String> {
    let mut valias_txt = String::new();
    for fwd in forwarders {
        let src_trim = fwd.source.trim().to_ascii_lowercase();
        let src_key = if let Some(dom_part) = src_trim.strip_prefix('@') {
            let norm = normalize_domain(dom_part)?;
            if !owned_domains.iter().any(|d| d == &norm) {
                return Err("catch-all domain does not belong to account".into());
            }
            format!("@{norm}")
        } else {
            let (l, d) = normalize_and_split_email(&src_trim, owned_domains)?;
            format!("{l}@{d}")
        };
        if fwd.destinations.is_empty() || fwd.destinations.len() > 32 {
            return Err("invalid forwarder destination list".into());
        }
        let mut clean_dests = Vec::with_capacity(fwd.destinations.len());
        for dest in &fwd.destinations {
            let d = dest.trim().to_ascii_lowercase();
            if d == ":blackhole:" || d == "discard" {
                clean_dests.push("discard:".to_string());
                continue;
            }
            let (dl, dd) = d
                .split_once('@')
                .ok_or("forwarder target must be valid email")?;
            validate_mail_local_part(dl)?;
            let nd = normalize_domain(dd)?;
            clean_dests.push(format!("{dl}@{nd}"));
        }
        valias_txt.push_str(&format!("{src_key} {}\n", clean_dests.join(", ")));
    }
    Ok(valias_txt)
}

/// One account's Postfix map files as the agent writes them
/// (`<account>.domains`, `.vmailbox`, `.valias`).
#[derive(Debug, Clone, Default)]
pub struct AccountMailMaps {
    pub account: String,
    pub domains: String,
    pub vmailbox: String,
    pub valias: String,
}

/// The server-wide maps Postfix reads (`_all.domains`, `_all.vmailbox`,
/// `_all.valias`, `_all.senders`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CombinedPostfixMaps {
    pub domains: String,
    pub vmailbox: String,
    pub valias: String,
    /// `smtpd_sender_login_maps`: which logins may send as an address. A
    /// mailbox may send as any address of its own account, never as another
    /// account's.
    pub senders: String,
}

fn map_keys(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|l| {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            return None;
        }
        let (k, v) = l.split_once(char::is_whitespace)?;
        Some((k, v.trim()))
    })
}

/// Joins every account's maps into the server-wide ones. A key claimed by
/// two accounts (which the agent never writes) keeps the first account's
/// value, in account name order.
/// The domain of a map key: `user@domain`, `@domain` or the domain itself.
fn key_domain(k: &str) -> &str {
    k.rsplit_once('@').map_or(k, |(_, d)| d)
}

/// Domains in `remote` (mail handled by another server) are left out of the
/// local domains, mailboxes and aliases, so mail sent from this server
/// follows their MX; their senders keep their rights.
pub fn render_combined_postfix_maps(
    accounts: &[AccountMailMaps],
    remote: &BTreeSet<String>,
) -> CombinedPostfixMaps {
    let mut sorted: Vec<&AccountMailMaps> = accounts.iter().collect();
    sorted.sort_by(|a, b| a.account.cmp(&b.account));
    let mut seen = [
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
        HashSet::new(),
    ];
    let mut out = [String::new(), String::new(), String::new(), String::new()];
    for o in out.iter_mut() {
        o.push_str("# AdiosPanel: managed by adios-agent\n");
    }
    for a in sorted {
        let logins: Vec<&str> = map_keys(&a.vmailbox).map(|(k, _)| k).collect();
        for (i, text) in [&a.domains, &a.vmailbox, &a.valias].into_iter().enumerate() {
            for (k, v) in map_keys(text) {
                if remote.contains(&key_domain(k).to_ascii_lowercase()) {
                    continue;
                }
                if seen[i].insert(k.to_string()) {
                    out[i].push_str(&format!("{k} {v}\n"));
                }
            }
        }
        if logins.is_empty() {
            continue;
        }
        let owners = logins.join(",");
        let addrs = map_keys(&a.vmailbox)
            .chain(map_keys(&a.valias))
            .map(|(k, _)| k.to_string())
            .chain(map_keys(&a.domains).map(|(k, _)| format!("@{k}")));
        for k in addrs {
            if seen[3].insert(k.clone()) {
                out[3].push_str(&format!("{k} {owners}\n"));
            }
        }
    }
    let [domains, vmailbox, valias, senders] = out;
    CombinedPostfixMaps {
        domains,
        vmailbox,
        valias,
        senders,
    }
}

/// Renders Postfix virtual domain/mailbox/alias map files scoped strictly to owned domains.
pub fn render_postfix_virtual_maps(
    owned_domains: &[String],
    mailboxes: &[MailboxSpec],
    forwarders: &[MailForwarderSpec],
) -> Result<(String, String, String)> {
    let addrs: Vec<String> = mailboxes.iter().map(|m| m.email.clone()).collect();
    let (domains_txt, vmailbox_txt) = render_postfix_domains_and_vmailbox(owned_domains, &addrs)?;
    let valias_txt = render_postfix_valias_map(owned_domains, forwarders)?;
    Ok((domains_txt, vmailbox_txt, valias_txt))
}

const fn default_true() -> bool {
    true
}
const fn default_quarantine_tenths() -> u16 {
    75
}
const fn default_reject_tenths() -> u16 {
    120
}
const fn default_outbound_hourly() -> u32 {
    200
}
fn default_dkim_selector() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SpamPreset {
    Relaxed,
    #[default]
    Balanced,
    Strict,
}

impl SpamPreset {
    /// Returns `(greylist_tenths, quarantine_tenths, reject_tenths)` Rspamd thresholds.
    pub fn thresholds_tenths(self) -> (u16, u16, u16) {
        match self {
            SpamPreset::Relaxed => (60, 120, 150),
            SpamPreset::Balanced => (40, 75, 120),
            SpamPreset::Strict => (25, 55, 90),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct MailSecurityPolicy {
    #[serde(default)]
    pub preset: SpamPreset,
    #[serde(default = "default_true")]
    pub greylist_enabled: bool,
    #[serde(default = "default_quarantine_tenths")]
    pub quarantine_tenths: u16,
    #[serde(default = "default_reject_tenths")]
    pub reject_tenths: u16,
    #[serde(default = "default_outbound_hourly")]
    pub outbound_hourly_limit: u32,
    #[serde(default)]
    pub outbound_spam_hold: bool,
    #[serde(default = "default_dkim_selector")]
    pub dkim_selector: String,
    #[serde(default)]
    pub allowlist_senders: Vec<String>,
    #[serde(default)]
    pub blocklist_senders: Vec<String>,
}

impl Default for MailSecurityPolicy {
    fn default() -> Self {
        Self {
            preset: SpamPreset::Balanced,
            greylist_enabled: true,
            quarantine_tenths: default_quarantine_tenths(),
            reject_tenths: default_reject_tenths(),
            outbound_hourly_limit: default_outbound_hourly(),
            outbound_spam_hold: false,
            dkim_selector: default_dkim_selector(),
            allowlist_senders: Vec::new(),
            blocklist_senders: Vec::new(),
        }
    }
}

pub fn validate_dkim_selector(sel: &str) -> Result<String> {
    let trimmed = sel.trim().to_ascii_lowercase();
    if !(1..=32).contains(&trimmed.len())
        || !trimmed.as_bytes()[0].is_ascii_alphanumeric()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err("DKIM selector must match [a-z0-9][a-z0-9_-]{0,31}".into());
    }
    Ok(trimmed)
}

pub(crate) fn validate_sender_filter_entry(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("mail filter entry length out of bounds".into());
    }
    if let Some(dom) = trimmed.strip_prefix('@') {
        let nd = normalize_domain(dom)?;
        return Ok(format!("@{nd}"));
    }
    if let Some((local, dom)) = trimmed.split_once('@') {
        validate_mail_local_part(local)?;
        let nd = normalize_domain(dom)?;
        return Ok(format!("{local}@{nd}"));
    }
    let nd = normalize_domain(&trimmed)?;
    Ok(format!("@{nd}"))
}

impl MailSecurityPolicy {
    pub fn validate(&self, plan: &PlanPolicy) -> Result<Self> {
        if self.quarantine_tenths < 10
            || self.quarantine_tenths >= self.reject_tenths
            || self.reject_tenths > 500
        {
            return Err("invalid spam threshold scores".into());
        }
        if self.outbound_hourly_limit > plan.max_outbound_mail_per_hour {
            return Err("outbound hourly limit exceeds plan policy ceiling".into());
        }
        if self.allowlist_senders.len() > MAX_SENDER_LIST
            || self.blocklist_senders.len() > MAX_SENDER_LIST
        {
            return Err("allowlist/blocklist exceeds 500 entries per account".into());
        }
        let dkim_selector = validate_dkim_selector(&self.dkim_selector)?;
        let clean = |list: &[String]| -> Result<Vec<String>> {
            let mut out = Vec::with_capacity(list.len());
            for s in list {
                out.push(validate_sender_filter_entry(s)?);
            }
            out.sort();
            out.dedup();
            Ok(out)
        };
        let blocklist_senders = clean(&self.blocklist_senders)?;
        // Blocking wins when an entry is on both lists.
        let allowlist_senders: Vec<String> = clean(&self.allowlist_senders)?
            .into_iter()
            .filter(|s| blocklist_senders.binary_search(s).is_err())
            .collect();
        Ok(Self {
            preset: self.preset,
            greylist_enabled: self.greylist_enabled,
            quarantine_tenths: self.quarantine_tenths,
            reject_tenths: self.reject_tenths,
            outbound_hourly_limit: self.outbound_hourly_limit,
            outbound_spam_hold: self.outbound_spam_hold,
            dkim_selector,
            allowlist_senders,
            blocklist_senders,
        })
    }

    pub fn effective_greylist_tenths(&self) -> u16 {
        let (preset_grey, _, _) = self.preset.thresholds_tenths();
        preset_grey.min(self.quarantine_tenths.saturating_sub(5).max(10))
    }
}

fn fmt_tenths(tenths: u16) -> String {
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Most entries an account's allow or block list may hold.
pub const MAX_SENDER_LIST: usize = 500;

/// Renders one account's Rspamd settings entry
/// (`/etc/rspamd/local.d/adios_acct_<acct>.conf`, included from
/// `local.d/settings.conf`): the spam slider's thresholds for mail to the
/// account's domains. Allow and block lists live in the sender maps instead.
pub fn render_rspamd_account_conf(
    account: &str,
    owned_domains: &[String],
    policy: &MailSecurityPolicy,
) -> Result<String> {
    validate_account_name(account)?;
    let mut rcpts = Vec::with_capacity(owned_domains.len());
    for dom in owned_domains {
        rcpts.push(format!("\"@{}\"", normalize_domain(dom)?));
    }
    let grey = if policy.greylist_enabled {
        fmt_tenths(policy.effective_greylist_tenths())
    } else {
        "999.0".to_string()
    };
    let add_hdr = fmt_tenths(policy.quarantine_tenths);
    let reject = fmt_tenths(policy.reject_tenths);
    if rcpts.is_empty() {
        return Ok(format!(
            "# AdiosPanel spam settings for account {account}: no mail domains\n"
        ));
    }
    Ok(format!(
        "# AdiosPanel spam settings for account {account}\n\
         adios_acct_{account} {{\n\
         \tpriority = medium;\n\
         \trcpt = [{}];\n\
         \tapply {{\n\
         \t\tactions {{\n\
         \t\t\treject = {reject};\n\
         \t\t\t\"add header\" = {add_hdr};\n\
         \t\t\tgreylist = {grey};\n\
         \t\t}}\n\
         \t}}\n\
         }}\n",
        rcpts.join(", ")
    ))
}

/// Renders the sender maps the AdiosPanel Rspamd rule reads
/// (`user-allow.map`, `user-block.map`): one `<recipient domain>|<sender>`
/// line per mail domain and list entry, where the sender is `user@domain`
/// or `@domain`. Lines are sorted so unchanged lists give identical files.
pub fn render_sender_maps<'a, I>(accounts: I) -> (String, String)
where
    I: IntoIterator<Item = (&'a [String], &'a MailSecurityPolicy)>,
{
    let mut allow = std::collections::BTreeSet::new();
    let mut block = std::collections::BTreeSet::new();
    for (domains, pol) in accounts {
        for d in domains {
            let Ok(d) = normalize_domain(d) else { continue };
            for s in &pol.allowlist_senders {
                allow.insert(format!("{d}|{s}"));
            }
            for s in &pol.blocklist_senders {
                block.insert(format!("{d}|{s}"));
            }
        }
    }
    let join = |set: std::collections::BTreeSet<String>| {
        let mut out = String::from("# AdiosPanel: managed by adios-agent\n");
        for line in set {
            out.push_str(&line);
            out.push('\n');
        }
        out
    };
    (join(allow), join(block))
}

/// Renders Postfix `check_sender_access` hold lines when an account's outbound mail is held.
pub fn render_postfix_sender_policy(
    account: &str,
    owned_domains: &[String],
    hold_outbound: bool,
    mailboxes: &[String],
) -> Result<String> {
    validate_account_name(account)?;
    if !hold_outbound {
        return Ok(String::new());
    }
    let mut lines = String::new();
    let mut seen = HashSet::new();
    for mb in mailboxes {
        let (local, dom) = normalize_and_split_email(mb, owned_domains)?;
        let addr = format!("{local}@{dom}");
        if seen.insert(addr.clone()) {
            lines.push_str(&format!(
                "{addr} HOLD Outbound mail held by AdiosPanel spam check for {account}\n"
            ));
        }
    }
    for dom in owned_domains {
        let nd = normalize_domain(dom)?;
        lines.push_str(&format!(
            "@{nd} HOLD Outbound mail held by AdiosPanel spam check for {account}\n"
        ));
    }
    Ok(lines)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DeliverabilityCheck {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub explanation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_record: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct DeliverabilityInput {
    pub domain: String,
    pub server_hostname: String,
    #[serde(default)]
    pub server_ipv4: Option<String>,
    #[serde(default)]
    pub server_ipv6: Option<String>,
    #[serde(default)]
    pub zone_text: Option<String>,
    #[serde(default)]
    pub dkim_selector: Option<String>,
    #[serde(default)]
    pub dkim_public_txt: Option<String>,
    #[serde(default)]
    pub ptr_hostname: Option<String>,
    #[serde(default)]
    pub tls_valid: Option<bool>,
    #[serde(default)]
    pub ports_open: Vec<u16>,
    #[serde(default)]
    pub rbl_hits: Vec<String>,
    #[serde(default)]
    pub queue_count: u32,
    #[serde(default)]
    pub mailbox_quota_used_pct: u8,
    #[serde(default)]
    pub outbound_held: bool,
    #[serde(default)]
    pub scenario: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DeliverabilityReport {
    pub domain: String,
    pub score: u8,
    pub grade: String,
    pub summary: String,
    pub spf_lookups: usize,
    pub can_auto_fix_dns: bool,
    pub applied_fixes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_zone_text: Option<String>,
    pub checks: Vec<DeliverabilityCheck>,
}

fn count_spf_lookups(spf_value: &str) -> usize {
    spf_value
        .trim_matches('"')
        .split_whitespace()
        .filter(|t| {
            let l = t.to_ascii_lowercase();
            let bare = l
                .strip_prefix('+')
                .or_else(|| l.strip_prefix('-'))
                .or_else(|| l.strip_prefix('~'))
                .or_else(|| l.strip_prefix('?'))
                .unwrap_or(&l);
            bare.starts_with("include:")
                || bare.starts_with("a:")
                || bare == "a"
                || bare.starts_with("mx:")
                || bare == "mx"
                || bare.starts_with("ptr")
                || bare.starts_with("exists:")
                || bare.starts_with("redirect=")
        })
        .count()
}

/// Synthesizes a remediated DNS zone for a domain without duplicating SPF records or breaking custom entries.
pub fn build_deliverability_autofix_zone(
    input: &DeliverabilityInput,
) -> Result<(DnsZone, String, Vec<String>)> {
    let dom = normalize_domain(&input.domain)?;
    let selector = match input.dkim_selector.as_deref() {
        Some(s) if !s.trim().is_empty() => validate_dkim_selector(s)?,
        _ => "default".to_string(),
    };
    if let Some(ip4) = input.server_ipv4.as_deref() {
        ip4.parse::<Ipv4Addr>()
            .map_err(|_| "invalid server_ipv4 address")?;
    }
    if let Some(ip6) = input.server_ipv6.as_deref() {
        ip6.parse::<Ipv6Addr>()
            .map_err(|_| "invalid server_ipv6 address")?;
    }

    let base_zone = if let Some(txt) = input.zone_text.as_deref() {
        if txt.trim().is_empty() {
            DnsZone {
                origin: dom.clone(),
                default_ttl: 3600,
                records: Vec::new(),
            }
        } else {
            parse_bind_zone(&dom, txt)?
        }
    } else {
        DnsZone {
            origin: dom.clone(),
            default_ttl: 3600,
            records: Vec::new(),
        }
    };

    let plan = IpRewritePlan {
        old_ipv4: Vec::new(),
        new_ipv4: input.server_ipv4.clone(),
        old_ipv6: Vec::new(),
        new_ipv6: input.server_ipv6.clone(),
        cutover_ttl: None,
        ensure_service_subdomains: input.server_ipv4.is_some() || input.server_ipv6.is_some(),
        include_legacy_panel_subdomains: false,
    };
    let mut migrated = apply_zone_plan(&base_zone, &plan, false)?;
    let mut fixes = Vec::new();
    if migrated.merged_spf {
        fixes.push("Updated/merged single SPF record with server IP".to_string());
    }
    if migrated.added_service_records > 0 {
        fixes.push(format!(
            "Added {} missing webmail/mail/autodiscover/autoconfig records",
            migrated.added_service_records
        ));
    }

    let apex = format!("{dom}.");
    let mail_fqdn = format!("mail.{dom}.");
    let ttl = migrated.zone.default_ttl;

    if !migrated
        .zone
        .records
        .iter()
        .any(|r| r.name == apex && r.kind == DnsRecordKind::Mx)
    {
        migrated.zone.records.push(DnsRecord {
            name: apex.clone(),
            ttl,
            kind: DnsRecordKind::Mx,
            value: mail_fqdn.clone(),
            priority: Some(0),
        });
        fixes.push(format!("Added MX 0 {mail_fqdn}"));
    }

    if (input.server_ipv4.is_some() || input.server_ipv6.is_some())
        && !migrated
            .zone
            .records
            .iter()
            .any(|r| r.name == apex && matches!(r.kind, DnsRecordKind::A | DnsRecordKind::Aaaa))
    {
        if let Some(ip4) = input.server_ipv4.as_deref() {
            migrated.zone.records.push(DnsRecord {
                name: apex.clone(),
                ttl,
                kind: DnsRecordKind::A,
                value: ip4.to_string(),
                priority: None,
            });
        }
        if let Some(ip6) = input.server_ipv6.as_deref() {
            migrated.zone.records.push(DnsRecord {
                name: apex.clone(),
                ttl,
                kind: DnsRecordKind::Aaaa,
                value: ip6.to_string(),
                priority: None,
            });
        }
        fixes.push("Added missing apex A/AAAA record".to_string());
    }

    let dmarc_name = format!("_dmarc.{dom}.");
    if !migrated.zone.records.iter().any(|r| {
        r.name == dmarc_name && r.kind == DnsRecordKind::Txt && r.value.contains("v=DMARC1")
    }) {
        migrated.zone.records.push(DnsRecord {
            name: dmarc_name,
            ttl,
            kind: DnsRecordKind::Txt,
            value: format!("\"v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc@{dom}\""),
            priority: None,
        });
        fixes.push("Added starter DMARC collector policy (_dmarc)".to_string());
    }

    let mta_sts_name = format!("_mta-sts.{dom}.");
    if !migrated
        .zone
        .records
        .iter()
        .any(|r| r.name == mta_sts_name && r.kind == DnsRecordKind::Txt)
    {
        migrated.zone.records.push(DnsRecord {
            name: mta_sts_name,
            ttl,
            kind: DnsRecordKind::Txt,
            value: "\"v=STSv1; id=20261207\"".to_string(),
            priority: None,
        });
        fixes.push("Added MTA-STS discovery record (_mta-sts)".to_string());
    }

    let tls_rpt_name = format!("_smtp._tls.{dom}.");
    if !migrated
        .zone
        .records
        .iter()
        .any(|r| r.name == tls_rpt_name && r.kind == DnsRecordKind::Txt)
    {
        migrated.zone.records.push(DnsRecord {
            name: tls_rpt_name,
            ttl,
            kind: DnsRecordKind::Txt,
            value: format!("\"v=TLSRPTv1; rua=mailto:tlsrpt@{dom}\""),
            priority: None,
        });
        fixes.push("Added TLS-RPT reporting record (_smtp._tls)".to_string());
    }

    if let Some(dkim_txt) = input.dkim_public_txt.as_deref() {
        // Newer versions of rspamadm print the record over several lines.
        let dkim_trim = &dkim_txt.split_whitespace().collect::<Vec<_>>().join(" ");
        if !dkim_trim.is_empty() {
            if dkim_trim.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("DKIM TXT contains control characters".into());
            }
            let dkim_name = format!("{selector}._domainkey.{dom}.");
            // rspamadm prints a whole BIND line; a 2048-bit key is longer
            // than one 255-byte TXT string.
            let quoted = crate::dns::quote_txt(&crate::dns::txt_content(dkim_trim))?;
            if let Some(existing) = migrated
                .zone
                .records
                .iter_mut()
                .find(|r| r.name == dkim_name && r.kind == DnsRecordKind::Txt)
            {
                if existing.value != quoted {
                    existing.value = quoted;
                    fixes.push(format!("Updated DKIM TXT record ({selector}._domainkey)"));
                }
            } else {
                migrated.zone.records.push(DnsRecord {
                    name: dkim_name,
                    ttl,
                    kind: DnsRecordKind::Txt,
                    value: quoted,
                    priority: None,
                });
                fixes.push(format!("Published DKIM TXT record ({selector}._domainkey)"));
            }
        }
    }

    let rendered = render_bind_zone(&migrated.zone);
    Ok((migrated.zone, rendered, fixes))
}

/// Runs the §11.4 simple/auto email deliverability diagnostic & troubleshooter against a domain zone and host health telemetry.
pub fn diagnose_mail_deliverability(input: &DeliverabilityInput) -> Result<DeliverabilityReport> {
    let dom = normalize_domain(&input.domain)?;
    let selector = match input.dkim_selector.as_deref() {
        Some(s) if !s.trim().is_empty() => validate_dkim_selector(s)?,
        _ => "default".to_string(),
    };
    let server_host = normalize_domain(&input.server_hostname)?;
    let zone = if let Some(txt) = input.zone_text.as_deref() {
        if txt.trim().is_empty() {
            DnsZone {
                origin: dom.clone(),
                default_ttl: 3600,
                records: Vec::new(),
            }
        } else {
            parse_bind_zone(&dom, txt)?
        }
    } else {
        DnsZone {
            origin: dom.clone(),
            default_ttl: 3600,
            records: Vec::new(),
        }
    };

    let apex = format!("{dom}.");
    let mail_fqdn = format!("mail.{dom}.");
    let mut checks = Vec::new();
    let mut score: i32 = 100;

    // 1. MX record
    let mx_records: Vec<&DnsRecord> = zone
        .records
        .iter()
        .filter(|r| r.name == apex && r.kind == DnsRecordKind::Mx)
        .collect();
    let has_mail_host_ip = zone.records.iter().any(|r| {
        r.name == mail_fqdn
            && matches!(
                r.kind,
                DnsRecordKind::A | DnsRecordKind::Aaaa | DnsRecordKind::Cname
            )
    });
    if mx_records.is_empty() {
        score -= 20;
        checks.push(DeliverabilityCheck {
            id: "mx".to_string(),
            title: "MX Mail Routing Record".to_string(),
            status: CheckStatus::Fail,
            explanation: format!(
                "No MX record exists for {dom}. Other mail servers do not know where to deliver incoming email."
            ),
            fix_summary: Some("Add an MX record pointing to your mail subdomain.".to_string()),
            recommended_record: Some(format!("{apex} 3600 IN MX 0 {mail_fqdn}")),
        });
    } else if !has_mail_host_ip {
        score -= 10;
        checks.push(DeliverabilityCheck {
            id: "mx".to_string(),
            title: "MX Mail Routing Record".to_string(),
            status: CheckStatus::Warn,
            explanation: format!(
                "MX record exists, but `mail.{dom}` has no A/AAAA record yet in this zone."
            ),
            fix_summary: Some("Ensure `mail` A/AAAA points to this server's IP.".to_string()),
            recommended_record: input
                .server_ipv4
                .as_ref()
                .map(|ip| format!("{mail_fqdn} 3600 IN A {ip}")),
        });
    } else {
        checks.push(DeliverabilityCheck {
            id: "mx".to_string(),
            title: "MX Mail Routing Record".to_string(),
            status: CheckStatus::Pass,
            explanation: format!("MX points to active mail host ({}).", mx_records[0].value),
            fix_summary: None,
            recommended_record: None,
        });
    }

    // 2. SPF
    let spf_recs: Vec<&DnsRecord> = zone
        .records
        .iter()
        .filter(|r| r.name == apex && r.kind == DnsRecordKind::Txt && r.value.contains("v=spf1"))
        .collect();
    let mut spf_lookups = 0usize;
    if spf_recs.is_empty() {
        score -= 20;
        let v4_part = input
            .server_ipv4
            .as_deref()
            .map(|ip| format!(" ip4:{ip}"))
            .unwrap_or_default();
        checks.push(DeliverabilityCheck {
            id: "spf".to_string(),
            title: "SPF Sender Authorization".to_string(),
            status: CheckStatus::Fail,
            explanation: "Missing SPF record. Major providers (Gmail, Outlook) treat unauthenticated senders as high spam risk.".to_string(),
            fix_summary: Some("Publish one clean SPF TXT record authorizing this server's IP.".to_string()),
            recommended_record: Some(format!("{apex} 3600 IN TXT \"v=spf1{v4_part} ~all\"")),
        });
    } else {
        spf_lookups = count_spf_lookups(&spf_recs[0].value);
        let has_server_ip = input
            .server_ipv4
            .as_deref()
            .is_none_or(|ip| spf_recs[0].value.contains(&format!("ip4:{ip}")));
        let permissive_all = spf_recs[0].value.contains("+all");
        if spf_recs.len() > 1 || spf_lookups > 10 || permissive_all {
            score -= 15;
            checks.push(DeliverabilityCheck {
                id: "spf".to_string(),
                title: "SPF Sender Authorization".to_string(),
                status: CheckStatus::Fail,
                explanation: format!(
                    "SPF configuration error (count={}, DNS lookups={spf_lookups}/10, +all={permissive_all}). RFC 7208 fails SPF when multiple records exist or >10 DNS lookups are required.",
                    spf_recs.len()
                ),
                fix_summary: Some("Use Auto-Fix DNS to merge SPF into a single record under 10 DNS lookups.".to_string()),
                recommended_record: Some(spf_recs[0].value.clone()),
            });
        } else if !has_server_ip {
            score -= 12;
            checks.push(DeliverabilityCheck {
                id: "spf".to_string(),
                title: "SPF Sender Authorization".to_string(),
                status: CheckStatus::Warn,
                explanation: "An SPF record exists, but it does not explicitly list this server's IPv4 address.".to_string(),
                fix_summary: Some("Use Auto-Fix DNS to include this server IP without duplicating `v=spf1`.".to_string()),
                recommended_record: None,
            });
        } else {
            checks.push(DeliverabilityCheck {
                id: "spf".to_string(),
                title: "SPF Sender Authorization".to_string(),
                status: CheckStatus::Pass,
                explanation: format!("Valid single SPF record using {spf_lookups}/10 DNS lookups."),
                fix_summary: None,
                recommended_record: None,
            });
        }
    }

    // 3. DKIM
    let dkim_name = format!("{selector}._domainkey.{dom}.");
    let dkim_rec = zone
        .records
        .iter()
        .find(|r| r.name == dkim_name && r.kind == DnsRecordKind::Txt);
    match dkim_rec {
        Some(rec) if rec.value.contains("v=DKIM1") && rec.value.contains("p=") => {
            checks.push(DeliverabilityCheck {
                id: "dkim".to_string(),
                title: "DKIM Cryptographic Signature".to_string(),
                status: CheckStatus::Pass,
                explanation: format!(
                    "DKIM selector `{selector}._domainkey` is published with a valid public key."
                ),
                fix_summary: None,
                recommended_record: None,
            });
        }
        _ => {
            score -= 20;
            checks.push(DeliverabilityCheck {
                id: "dkim".to_string(),
                title: "DKIM Cryptographic Signature".to_string(),
                status: CheckStatus::Fail,
                explanation: format!(
                    "No valid DKIM TXT record found for `{selector}._domainkey.{dom}`. Outbound messages lack cryptographic sender integrity."
                ),
                fix_summary: Some(
                    "Publish your 2048-bit RSA DKIM TXT record via One-Click Auto-Fix DNS.".to_string(),
                ),
                recommended_record: input
                    .dkim_public_txt
                    .as_deref()
                    .and_then(|k| crate::dns::quote_txt(&crate::dns::txt_content(k)).ok())
                    .map(|k| format!("{dkim_name} 3600 IN TXT {k}")),
            });
        }
    }

    // 4. DMARC
    let dmarc_name = format!("_dmarc.{dom}.");
    let dmarc_rec = zone.records.iter().find(|r| {
        r.name == dmarc_name && r.kind == DnsRecordKind::Txt && r.value.contains("v=DMARC1")
    });
    match dmarc_rec {
        Some(rec) if rec.value.contains("p=none") => {
            score -= 5;
            checks.push(DeliverabilityCheck {
                id: "dmarc".to_string(),
                title: "DMARC Alignment Policy".to_string(),
                status: CheckStatus::Warn,
                explanation: "DMARC monitoring policy (`p=none`) is active. Once DMARC reports confirm 100% pass rate, upgrade to `p=quarantine` or `p=reject`.".to_string(),
                fix_summary: Some("Promote to `p=quarantine` after monitoring reports.".to_string()),
                recommended_record: Some(rec.value.clone()),
            });
        }
        Some(_) => {
            checks.push(DeliverabilityCheck {
                id: "dmarc".to_string(),
                title: "DMARC Alignment Policy".to_string(),
                status: CheckStatus::Pass,
                explanation: "Enforcing DMARC policy (`quarantine`/`reject`) protects domain reputation against spoofing.".to_string(),
                fix_summary: None,
                recommended_record: None,
            });
        }
        None => {
            score -= 15;
            checks.push(DeliverabilityCheck {
                id: "dmarc".to_string(),
                title: "DMARC Alignment Policy".to_string(),
                status: CheckStatus::Fail,
                explanation: "Missing `_dmarc` TXT record. Bulk sender policies from Gmail & Yahoo require DMARC.".to_string(),
                fix_summary: Some("Apply One-Click Auto-Fix DNS to publish a safe starter DMARC policy (`p=none`) routed to your built-in report collector.".to_string()),
                recommended_record: Some(format!(
                    "{dmarc_name} 3600 IN TXT \"v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc@{dom}\""
                )),
            });
        }
    }

    // 5. MTA-STS & TLS-RPT
    let has_sts = zone
        .records
        .iter()
        .any(|r| r.name == format!("_mta-sts.{dom}.") && r.kind == DnsRecordKind::Txt);
    let has_tls_rpt = zone
        .records
        .iter()
        .any(|r| r.name == format!("_smtp._tls.{dom}.") && r.kind == DnsRecordKind::Txt);
    if has_sts && has_tls_rpt {
        checks.push(DeliverabilityCheck {
            id: "mta_sts".to_string(),
            title: "MTA-STS & TLS-RPT Transport Security".to_string(),
            status: CheckStatus::Pass,
            explanation: "Both `_mta-sts` and `_smtp._tls` records are published to enforce encrypted SMTP delivery.".to_string(),
            fix_summary: None,
            recommended_record: None,
        });
    } else {
        score -= 5;
        checks.push(DeliverabilityCheck {
            id: "mta_sts".to_string(),
            title: "MTA-STS & TLS-RPT Transport Security".to_string(),
            status: CheckStatus::Warn,
            explanation: "MTA-STS and/or TLS-RPT TXT records are missing. Publishing them improves TLS security and delivery visibility.".to_string(),
            fix_summary: Some("Apply One-Click Auto-Fix DNS to add `_mta-sts` and `_smtp._tls`.".to_string()),
            recommended_record: None,
        });
    }

    // 6. Reverse DNS (PTR)
    match input.ptr_hostname.as_deref().map(str::trim) {
        Some(ptr) if !ptr.is_empty() => {
            if let Ok(norm_ptr) = normalize_domain(ptr) {
                if norm_ptr == server_host {
                    checks.push(DeliverabilityCheck {
                        id: "ptr".to_string(),
                        title: "Reverse DNS (PTR)".to_string(),
                        status: CheckStatus::Pass,
                        explanation: format!(
                            "Server IP PTR (`{norm_ptr}`) matches the mail server hostname."
                        ),
                        fix_summary: None,
                        recommended_record: None,
                    });
                } else {
                    score -= 10;
                    checks.push(DeliverabilityCheck {
                        id: "ptr".to_string(),
                        title: "Reverse DNS (PTR)".to_string(),
                        status: CheckStatus::Fail,
                        explanation: format!(
                            "PTR (`{norm_ptr}`) does not match server hostname (`{server_host}`). Remote mail servers often reject mismatched FCrDNS."
                        ),
                        fix_summary: Some(format!(
                            "Ask your hosting provider/VPS control panel to set the IP PTR record to `{server_host}`."
                        )),
                        recommended_record: Some(server_host.clone()),
                    });
                }
            }
        }
        _ => {
            score -= 5;
            checks.push(DeliverabilityCheck {
                id: "ptr".to_string(),
                title: "Reverse DNS (PTR)".to_string(),
                status: CheckStatus::Warn,
                explanation: format!(
                    "PTR record not yet verified. Ensure your server IP's Reverse DNS at your VPS provider resolves to `{server_host}`."
                ),
                fix_summary: Some(format!("Request PTR `{server_host}` at your infrastructure provider.")),
                recommended_record: Some(server_host.clone()),
            });
        }
    }

    // 7. Mail Ports & TLS Certificate
    if input.tls_valid == Some(false) {
        score -= 10;
        checks.push(DeliverabilityCheck {
            id: "tls_ports".to_string(),
            title: "Mail Ports & TLS Certificate".to_string(),
            status: CheckStatus::Fail,
            explanation: "TLS certificate for mail listener (`mail.<domain>`) failed validation. Mail apps and STARTTLS peers may warn or reject.".to_string(),
            fix_summary: Some("Install/renew the domain SSL certificate in Domains & SSL.".to_string()),
            recommended_record: None,
        });
    } else if !input.ports_open.is_empty() && !input.ports_open.contains(&25) {
        score -= 15;
        checks.push(DeliverabilityCheck {
            id: "tls_ports".to_string(),
            title: "Mail Ports & TLS Certificate".to_string(),
            status: CheckStatus::Fail,
            explanation: "Outbound/inbound SMTP port 25 is not reachable. Check hosting firewall / provider port-25 blocks.".to_string(),
            fix_summary: Some("Verify cloud provider port 25 unblock and apply nftables firewall policy.".to_string()),
            recommended_record: None,
        });
    } else {
        checks.push(DeliverabilityCheck {
            id: "tls_ports".to_string(),
            title: "Mail Ports & TLS Certificate".to_string(),
            status: CheckStatus::Pass,
            explanation:
                "Encrypted submission/IMAP ports (465, 587, 993) and TLS configuration are healthy."
                    .to_string(),
            fix_summary: None,
            recommended_record: None,
        });
    }

    // 8. Reputation, Queue, Hold, Quota
    if !input.rbl_hits.is_empty() || input.outbound_held || input.mailbox_quota_used_pct >= 95 {
        score -= 15;
        let mut issues = Vec::new();
        if !input.rbl_hits.is_empty() {
            issues.push(format!(
                "IP listed on RBL(s): {}",
                input.rbl_hits.join(", ")
            ));
        }
        if input.outbound_held {
            issues.push("Account outbound mail is currently HELD by spam guard".to_string());
        }
        if input.mailbox_quota_used_pct >= 95 {
            issues.push(format!(
                "Mailbox/account storage at {}% (risk of 552/deferrals)",
                input.mailbox_quota_used_pct
            ));
        }
        checks.push(DeliverabilityCheck {
            id: "reputation".to_string(),
            title: "Reputation, Outgoing Queue & Storage".to_string(),
            status: CheckStatus::Fail,
            explanation: issues.join("; "),
            fix_summary: Some("Inspect Outgoing Spam Check for compromised scripts/mailboxes, clear queue holds, or raise quota.".to_string()),
            recommended_record: None,
        });
    } else {
        checks.push(DeliverabilityCheck {
            id: "reputation".to_string(),
            title: "Reputation, Outgoing Queue & Storage".to_string(),
            status: CheckStatus::Pass,
            explanation: format!(
                "No active outbound hold or blocklists; {} queued messages and {}% storage used.",
                input.queue_count, input.mailbox_quota_used_pct
            ),
            fix_summary: None,
            recommended_record: None,
        });
    }

    if let Some(scen) = input.scenario.as_deref() {
        let priority_ids: &[&str] = match scen {
            "cant-send" => &["reputation", "tls_ports", "ptr", "spf"],
            "spam" => &["spf", "dkim", "dmarc", "ptr", "reputation"],
            "cant-receive" => &["mx", "tls_ports", "reputation"],
            "login" => &["tls_ports", "mx"],
            "quota" => &["reputation"],
            "outgoing-spam" => &["reputation", "spf", "dkim", "dmarc"],
            _ => &[],
        };
        if !priority_ids.is_empty() {
            checks.sort_by_key(|c| {
                priority_ids
                    .iter()
                    .position(|id| *id == c.id)
                    .unwrap_or(priority_ids.len())
            });
        }
    }

    let clamped = score.clamp(0, 100) as u8;
    let grade = match clamped {
        90..=100 => "A",
        75..=89 => "B",
        55..=74 => "C",
        _ => "D",
    }
    .to_string();

    let (_fixed_zone, fixed_zone_text, applied_fixes) = build_deliverability_autofix_zone(input)?;
    let can_auto_fix_dns = !applied_fixes.is_empty();
    let fail_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let summary = if fail_count == 0 {
        format!("{dom} scored {clamped}/100 ({grade}). Core mail authentication and routing look healthy.")
    } else {
        format!(
            "{dom} scored {clamped}/100 ({grade}) with {fail_count} issue(s) to fix before reliable inbox placement."
        )
    };

    Ok(DeliverabilityReport {
        domain: dom,
        score: clamped,
        grade,
        summary,
        spf_lookups,
        can_auto_fix_dns,
        applied_fixes,
        fixed_zone_text: if can_auto_fix_dns {
            Some(fixed_zone_text)
        } else {
            None
        },
        checks,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct OutgoingSpamCheckRequest {
    pub sender: String,
    pub recipient: String,
    pub subject: String,
    pub body: String,
    #[serde(default)]
    pub auth_mode: String,
    #[serde(default)]
    pub source_script: Option<String>,
    #[serde(default)]
    pub recent_sent_hour: u32,
    #[serde(default)]
    pub hourly_limit: u32,
    #[serde(default)]
    pub outbound_held: bool,
    #[serde(default)]
    pub has_spf: bool,
    #[serde(default)]
    pub has_dkim: bool,
    #[serde(default)]
    pub has_dmarc: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SpamRuleHit {
    pub rule: String,
    pub score_tenths: i16,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct OutgoingSpamReport {
    pub score_tenths: i32,
    pub verdict: String,
    pub alignment_ok: bool,
    pub hold_recommended: bool,
    pub rules_fired: Vec<SpamRuleHit>,
    pub fixes: Vec<String>,
}

/// Evaluates an outbound message before send for authentication alignment, rate abuse, PHP script risk, and spam triggers.
pub fn analyze_outgoing_message(req: &OutgoingSpamCheckRequest) -> Result<OutgoingSpamReport> {
    if !req.sender.contains('@') || !req.recipient.contains('@') {
        return Err("sender and recipient must be valid email addresses".into());
    }
    let mut rules = Vec::new();
    let mut fixes = Vec::new();
    let mut total: i32 = 0;

    if req.outbound_held {
        total += 60;
        rules.push(SpamRuleHit {
            rule: "ACCOUNT_OUTBOUND_HELD".to_string(),
            score_tenths: 60,
            reason: "Account is currently under an automatic outgoing spam hold".to_string(),
        });
        fixes.push("Audit compromised mailboxes or PHP scripts before releasing hold.".to_string());
    }
    if req.hourly_limit > 0 && req.recent_sent_hour >= req.hourly_limit {
        total += 45;
        rules.push(SpamRuleHit {
            rule: "HOURLY_RATE_EXCEEDED".to_string(),
            score_tenths: 45,
            reason: format!(
                "Account sent {}/{} messages this hour",
                req.recent_sent_hour, req.hourly_limit
            ),
        });
        fixes.push("Throttle bulk sends or check for runaway mailer scripts.".to_string());
    }

    if !req.has_spf {
        total += 15;
        rules.push(SpamRuleHit {
            rule: "MISSING_SPF".to_string(),
            score_tenths: 15,
            reason: "Sender domain lacks valid SPF record".to_string(),
        });
        fixes.push("Run Auto-Diagnose & Auto-Fix DNS to publish SPF.".to_string());
    }
    if !req.has_dkim {
        total += 15;
        rules.push(SpamRuleHit {
            rule: "MISSING_DKIM".to_string(),
            score_tenths: 15,
            reason: "DKIM key is missing for sender domain".to_string(),
        });
        fixes.push("Publish domain DKIM record in Email Hub.".to_string());
    }
    if !req.has_dmarc {
        total += 5;
        rules.push(SpamRuleHit {
            rule: "MISSING_DMARC".to_string(),
            score_tenths: 5,
            reason: "DMARC TXT record not published".to_string(),
        });
        fixes.push("Publish `_dmarc` TXT policy (`p=none`).".to_string());
    }
    if req.has_spf && req.has_dkim {
        total -= 10;
        rules.push(SpamRuleHit {
            rule: "AUTH_ALIGNED".to_string(),
            score_tenths: -10,
            reason: "SPF and DKIM alignment bonus applied".to_string(),
        });
    }

    if req.auth_mode.eq_ignore_ascii_case("php-mail") {
        if let Some(script) = req.source_script.as_deref() {
            let lower = script.to_ascii_lowercase();
            if lower.contains("/tmp/")
                || lower.contains("eval")
                || lower.contains("wp-content/uploads")
            {
                total += 40;
                rules.push(SpamRuleHit {
                    rule: "SUSPICIOUS_PHP_MAILER_PATH".to_string(),
                    score_tenths: 40,
                    reason: format!("Outbound PHP mail originated from suspicious path: {script}"),
                });
                fixes.push(format!(
                    "Inspect and quarantine malicious PHP file `{script}`."
                ));
            }
        }
    }

    let subj_trimmed = req.subject.trim();
    if subj_trimmed.is_empty() {
        total += 10;
        rules.push(SpamRuleHit {
            rule: "EMPTY_SUBJECT".to_string(),
            score_tenths: 10,
            reason: "Subject header is empty".to_string(),
        });
        fixes.push("Add a clear, descriptive subject line.".to_string());
    } else {
        let letters: Vec<char> = subj_trimmed.chars().filter(|c| c.is_alphabetic()).collect();
        if letters.len() >= 6 && letters.iter().all(|c| c.is_uppercase()) {
            total += 15;
            rules.push(SpamRuleHit {
                rule: "SUBJ_ALL_CAPS".to_string(),
                score_tenths: 15,
                reason: "Subject is entirely uppercase".to_string(),
            });
            fixes.push("Use normal sentence casing in Subject.".to_string());
        }
    }

    let body_lower = req.body.to_ascii_lowercase();
    let link_count = body_lower.matches("http://").count() + body_lower.matches("https://").count();
    if link_count > 5 {
        total += 20;
        rules.push(SpamRuleHit {
            rule: "MANY_EXTERNAL_LINKS".to_string(),
            score_tenths: 20,
            reason: format!("Body contains {link_count} HTTP/HTTPS links"),
        });
        fixes.push("Reduce excessive URL links in outgoing email.".to_string());
    }
    for shortener in ["bit.ly/", "tinyurl.com/", "t.co/", "is.gd/"] {
        if body_lower.contains(shortener) {
            total += 25;
            rules.push(SpamRuleHit {
                rule: "URI_URL_SHORTENER".to_string(),
                score_tenths: 25,
                reason: format!("URL shortener `{shortener}` triggers spam filters"),
            });
            fixes.push("Replace shortened links with direct domain links.".to_string());
            break;
        }
    }
    for lure in [
        "verify your account immediately",
        "urgent wire transfer",
        "100% free",
        "act now",
        "click here to reset password",
    ] {
        if body_lower.contains(lure) {
            total += 25;
            rules.push(SpamRuleHit {
                rule: "PHISHING_OR_SPAM_PHRASE".to_string(),
                score_tenths: 25,
                reason: format!("Message contains high-risk phrase `{lure}`"),
            });
            fixes.push("Rewrite urgent/credential/promotional phrasing cleanly.".to_string());
            break;
        }
    }

    let verdict = if total >= 75 || req.outbound_held {
        "spam-risk"
    } else if total >= 35 {
        "caution"
    } else {
        "clean"
    }
    .to_string();
    let hold_recommended = total >= 75 || req.outbound_held;

    Ok(OutgoingSpamReport {
        score_tenths: total,
        verdict,
        alignment_ok: req.has_spf && req.has_dkim,
        hold_recommended,
        rules_fired: rules,
        fixes,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SmtpDiagnosticHint {
    pub category: String,
    pub summary: String,
    pub recommended_fix: String,
}

/// Translates cryptic SMTP/bounce server responses into §11.4 plain-English diagnostics and fixes.
pub fn explain_smtp_reply(raw_reply: &str) -> SmtpDiagnosticHint {
    let lower = raw_reply.to_ascii_lowercase();
    if lower.contains("spf")
        || lower.contains("dkim")
        || lower.contains("dmarc")
        || lower.contains("5.7.26")
    {
        return SmtpDiagnosticHint {
            category: "authentication".to_string(),
            summary:
                "Recipient rejected/flagged message authentication (SPF, DKIM, or DMARC failed)."
                    .to_string(),
            recommended_fix: "Open Email Hub -> Auto-Diagnose -> click One-Click Auto-Fix DNS."
                .to_string(),
        };
    }
    if lower.contains("421")
        || lower.contains("rate limit")
        || lower.contains("too many")
        || lower.contains("throttl")
    {
        return SmtpDiagnosticHint {
            category: "rate-limit".to_string(),
            summary: "Recipient is temporarily throttling sending speed (421 deferral)."
                .to_string(),
            recommended_fix:
                "Mail stays queued for retry; verify outbound volume in Outgoing Spam Check."
                    .to_string(),
        };
    }
    if lower.contains("spamhaus")
        || lower.contains("barracuda")
        || lower.contains("blocklist")
        || lower.contains("rbl")
    {
        return SmtpDiagnosticHint {
            category: "blocklist".to_string(),
            summary: "Remote server rejected sending IP due to a blocklist/RBL hit.".to_string(),
            recommended_fix: "Check Outgoing Spam Check for compromised scripts/mailboxes, clean queue, and request delisting.".to_string(),
        };
    }
    if lower.contains("reverse dns") || lower.contains("ptr") || lower.contains("helo") {
        return SmtpDiagnosticHint {
            category: "ptr".to_string(),
            summary: "Remote host requires valid Reverse DNS (PTR) matching server hostname."
                .to_string(),
            recommended_fix:
                "Set IP PTR record at your VPS/cloud provider to match the server hostname."
                    .to_string(),
        };
    }
    if lower.contains("552")
        || lower.contains("over quota")
        || lower.contains("quota exceeded")
        || lower.contains("mailbox full")
    {
        return SmtpDiagnosticHint {
            category: "quota".to_string(),
            summary: "Delivery failed because recipient or local mailbox quota is full."
                .to_string(),
            recommended_fix: "Increase mailbox quota in Mailboxes & Policy or delete old messages."
                .to_string(),
        };
    }
    SmtpDiagnosticHint {
        category: "general".to_string(),
        summary: "Remote SMTP server returned a delivery notice; inspect raw SMTP line and Auto-Diagnose.".to_string(),
        recommended_fix: "Run Email Hub Auto-Diagnose on the sending domain to verify DNS, ports, and TLS.".to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DmarcSenderRecord {
    pub source_ip: String,
    pub count: u32,
    pub disposition: String,
    pub dkim: String,
    pub spf: String,
    pub header_from: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DmarcAggregateSummary {
    pub org_name: String,
    pub report_id: String,
    pub domain: String,
    pub begin_ts: u64,
    pub end_ts: u64,
    pub total_count: u64,
    pub pass_count: u64,
    pub fail_count: u64,
    pub records: Vec<DmarcSenderRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TlsRptPolicySummary {
    pub org_name: String,
    pub report_id: String,
    pub domain: String,
    pub policy_type: String,
    pub successful_sessions: u64,
    pub failed_sessions: u64,
    pub failure_reasons: Vec<String>,
}

fn extract_xml_tag<'a>(haystack: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = haystack.find(&open)? + open.len();
    let end = haystack[start..].find(&close)? + start;
    Some(haystack[start..end].trim())
}

/// Parses a DMARC aggregate XML feedback report bounded to 256 KiB and 500 records without external XML dependencies.
pub fn parse_dmarc_aggregate_xml(xml: &str) -> Result<DmarcAggregateSummary> {
    if xml.is_empty() || xml.len() > 256 * 1024 {
        return Err("DMARC XML report size out of bounds".into());
    }
    let meta = extract_xml_tag(xml, "report_metadata").ok_or("missing report_metadata")?;
    let org_name = extract_xml_tag(meta, "org_name").unwrap_or("").to_string();
    let report_id = extract_xml_tag(meta, "report_id").unwrap_or("").to_string();
    if org_name.is_empty() || report_id.is_empty() {
        return Err("DMARC report metadata missing org_name or report_id".into());
    }
    let range = extract_xml_tag(meta, "date_range");
    let begin_ts = range
        .and_then(|r| extract_xml_tag(r, "begin"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let end_ts = range
        .and_then(|r| extract_xml_tag(r, "end"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let pol_pub = extract_xml_tag(xml, "policy_published").ok_or("missing policy_published")?;
    let domain =
        normalize_domain(extract_xml_tag(pol_pub, "domain").ok_or("missing DMARC domain")?)?;

    let mut records = Vec::new();
    let mut total_count = 0u64;
    let mut pass_count = 0u64;
    let mut fail_count = 0u64;
    let mut cursor = xml;
    while let Some(start_idx) = cursor.find("<record>") {
        if records.len() >= 500 {
            return Err("DMARC report exceeds 500 record limit".into());
        }
        let after_open = &cursor[start_idx + "<record>".len()..];
        let end_idx = after_open
            .find("</record>")
            .ok_or("unclosed <record> in DMARC report")?;
        let block = &after_open[..end_idx];
        cursor = &after_open[end_idx + "</record>".len()..];

        let row = extract_xml_tag(block, "row").ok_or("DMARC record missing <row>")?;
        let ip_raw = extract_xml_tag(row, "source_ip").ok_or("DMARC row missing source_ip")?;
        let ip: std::net::IpAddr = ip_raw
            .parse()
            .map_err(|_| "DMARC row has invalid source_ip")?;
        let count: u32 = extract_xml_tag(row, "count")
            .unwrap_or("1")
            .parse()
            .map_err(|_| "DMARC row has invalid count")?;
        let eval = extract_xml_tag(row, "policy_evaluated");
        let disposition = eval
            .and_then(|e| extract_xml_tag(e, "disposition"))
            .unwrap_or("none")
            .to_ascii_lowercase();
        let dkim = eval
            .and_then(|e| extract_xml_tag(e, "dkim"))
            .unwrap_or("fail")
            .to_ascii_lowercase();
        let spf = eval
            .and_then(|e| extract_xml_tag(e, "spf"))
            .unwrap_or("fail")
            .to_ascii_lowercase();
        let header_from = extract_xml_tag(block, "identifiers")
            .and_then(|i| extract_xml_tag(i, "header_from"))
            .unwrap_or(&domain)
            .to_ascii_lowercase();

        total_count = total_count.saturating_add(u64::from(count));
        if dkim == "pass" || spf == "pass" {
            pass_count = pass_count.saturating_add(u64::from(count));
        } else {
            fail_count = fail_count.saturating_add(u64::from(count));
        }
        records.push(DmarcSenderRecord {
            source_ip: ip.to_string(),
            count,
            disposition,
            dkim,
            spf,
            header_from,
        });
    }

    Ok(DmarcAggregateSummary {
        org_name,
        report_id,
        domain,
        begin_ts,
        end_ts,
        total_count,
        pass_count,
        fail_count,
        records,
    })
}

/// Parses an RFC 8460 SMTP TLS-RPT JSON report cleanly without unbounded memory expansion.
pub fn parse_tls_rpt_json(data: &[u8]) -> Result<TlsRptPolicySummary> {
    if data.is_empty() || data.len() > 256 * 1024 {
        return Err("TLS-RPT JSON size out of bounds".into());
    }
    let val: serde_json::Value = serde_json::from_slice(data)?;
    let org_name = val["organization-name"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    let report_id = val["report-id"].as_str().unwrap_or("").trim().to_string();
    if org_name.is_empty() || report_id.is_empty() {
        return Err("TLS-RPT missing organization-name or report-id".into());
    }
    let policies = val["policies"]
        .as_array()
        .ok_or("TLS-RPT missing policies array")?;
    let first = policies.first().ok_or("TLS-RPT policies array empty")?;
    let policy_type = first["policy"]["policy-type"]
        .as_str()
        .unwrap_or("no-policy-found")
        .to_string();
    let raw_dom = first["policy"]["policy-domain"]
        .as_str()
        .ok_or("TLS-RPT policy missing policy-domain")?;
    let domain = normalize_domain(raw_dom)?;
    let mut successful_sessions = 0u64;
    let mut failed_sessions = 0u64;
    let mut failure_reasons = Vec::new();
    for pol in policies.iter().take(64) {
        let sum = &pol["summary"];
        successful_sessions = successful_sessions
            .saturating_add(sum["total-successful-session-count"].as_u64().unwrap_or(0));
        failed_sessions = failed_sessions
            .saturating_add(sum["total-failure-session-count"].as_u64().unwrap_or(0));
        if let Some(details) = pol["failure-details"].as_array() {
            for det in details.iter().take(32) {
                if let Some(rt) = det["result-type"].as_str() {
                    failure_reasons.push(rt.to_string());
                }
            }
        }
    }
    Ok(TlsRptPolicySummary {
        org_name,
        report_id,
        domain,
        policy_type,
        successful_sessions,
        failed_sessions,
        failure_reasons,
    })
}

/// Counts queued and held messages cleanly from Postfix `postqueue -j` JSON-lines output.
pub fn parse_postqueue_json_lines(jsonl: &[u8]) -> (u32, u32) {
    let Ok(text) = std::str::from_utf8(jsonl) else {
        return (0, 0);
    };
    let mut total = 0u32;
    let mut held = 0u32;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed) {
            total = total.saturating_add(1);
            if obj["queue_name"].as_str() == Some("hold") {
                held = held.saturating_add(1);
            }
        }
    }
    (total, held)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combines_account_maps_for_postfix() {
        let accts = vec![
            AccountMailMaps {
                account: "bob".into(),
                domains: "bob.test OK\n".into(),
                vmailbox: "me@bob.test bob.test/me/\n".into(),
                valias: "".into(),
            },
            AccountMailMaps {
                account: "alice".into(),
                domains: "alice.test OK\nshop.test OK\n".into(),
                vmailbox: "info@alice.test alice.test/info/\nsales@shop.test shop.test/sales/\n"
                    .into(),
                valias: "hello@alice.test info@alice.test\n@shop.test sales@shop.test\n".into(),
            },
            AccountMailMaps {
                account: "carol".into(),
                domains: "carol.test OK\n".into(),
                vmailbox: "".into(),
                valias: "x@carol.test someone@else.test\n".into(),
            },
        ];
        let m = render_combined_postfix_maps(&accts, &BTreeSet::new());
        assert_eq!(
            m.domains,
            "# AdiosPanel: managed by adios-agent\nalice.test OK\nshop.test OK\nbob.test OK\ncarol.test OK\n"
        );
        assert!(m.vmailbox.contains("\ninfo@alice.test alice.test/info/\n"));
        assert!(m.valias.contains("\n@shop.test sales@shop.test\n"));
        // Alice's mailboxes may send as any of Alice's addresses and domains.
        for line in [
            "info@alice.test info@alice.test,sales@shop.test",
            "hello@alice.test info@alice.test,sales@shop.test",
            "@shop.test info@alice.test,sales@shop.test",
            "@bob.test me@bob.test",
        ] {
            assert!(
                m.senders.contains(&format!("\n{line}\n")),
                "{line}\n{}",
                m.senders
            );
        }
        // An account without mailboxes gives nobody the right to send as it.
        assert!(!m.senders.contains("carol.test"));

        // A domain whose mail is handled elsewhere is not local any more:
        // its mailboxes and aliases go, but its senders keep their rights.
        let remote = BTreeSet::from(["shop.test".to_string()]);
        let r = render_combined_postfix_maps(&accts, &remote);
        assert!(!r.domains.contains("shop.test") && r.domains.contains("alice.test OK"));
        assert!(!r.vmailbox.contains("sales@shop.test"));
        assert!(!r.valias.contains("@shop.test") && r.valias.contains("hello@alice.test"));
        assert_eq!(r.senders, m.senders);
    }

    #[test]
    fn preserves_mailbox_hashes_and_prevents_cross_tenant_mail_hijack() {
        let domains = vec!["alice.example.test".to_string()];
        let mailboxes = vec![MailboxSpec {
            email: "info@alice.example.test".to_string(),
            password_hash: "$6$rounds=5000$saltsalt$1234567890abcdef1234567890abcdef".to_string(),
            quota_mib: 2048,
        }];
        let dovecot = render_dovecot_passwd("alice", 40000, "/home", &domains, &mailboxes).unwrap();
        assert!(dovecot.contains("info@alice.example.test:{CRYPT}$6$"));
        assert!(dovecot.contains(
            "userdb_mail_driver=maildir userdb_mail_path=/home/alice/mail/alice.example.test/info \
             userdb_mail_inbox_path=/home/alice/mail/alice.example.test/info "
        ));
        assert!(dovecot.contains("userdb_quota_storage_size=2048M"));

        let (_doms, _vmb, valias) = render_postfix_virtual_maps(
            &domains,
            &mailboxes,
            &[MailForwarderSpec {
                source: "sales@alice.example.test".to_string(),
                destinations: vec!["info@alice.example.test".to_string()],
            }],
        )
        .unwrap();
        assert!(valias.contains("sales@alice.example.test info@alice.example.test"));

        assert!(render_dovecot_passwd(
            "alice",
            40000,
            "/home",
            &domains,
            &[MailboxSpec {
                email: "admin@other.example.test".to_string(),
                password_hash: "$6$rounds=5000$saltsalt$1234567890abcdef1234567890abcdef"
                    .to_string(),
                quota_mib: 0,
            }],
        )
        .is_err());
    }

    #[test]
    fn diagnoses_deliverability_autofixes_dns_and_checks_outgoing_spam() {
        let diag = diagnose_mail_deliverability(&DeliverabilityInput {
            domain: "alice.example.test".to_string(),
            server_hostname: "srv1.example.net".to_string(),
            server_ipv4: Some("203.0.113.25".to_string()),
            zone_text: Some(
                "alice.example.test. 3600 IN TXT \"v=spf1 include:_spf.oldhost.test ~all\"\n"
                    .to_string(),
            ),
            dkim_selector: Some("default".to_string()),
            // As rspamadm 4.3 prints it.
            dkim_public_txt: Some(
                "default._domainkey IN TXT ( \"v=DKIM1; k=rsa; \"\n\t\"p=MIIBIjANBgkqhkiG9w0B\"\n\t\"AQEFAAOCAQ8A\"\n) ;"
                    .to_string(),
            ),
            ptr_hostname: Some("wrong.example.org".to_string()),
            ..DeliverabilityInput::default()
        })
        .unwrap();

        assert!(diag.score < 70);
        assert!(diag.can_auto_fix_dns);
        let fixed = diag.fixed_zone_text.as_deref().unwrap();
        assert_eq!(fixed.matches("v=spf1").count(), 1);
        assert!(fixed.contains("ip4:203.0.113.25"));
        assert!(fixed.contains("_dmarc.alice.example.test."));
        assert!(fixed.contains("default._domainkey.alice.example.test."));
        assert!(
            fixed.contains("\"v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\""),
            "{fixed}"
        );
        assert!(fixed.contains("_mta-sts.alice.example.test."));

        let diag_after = diagnose_mail_deliverability(&DeliverabilityInput {
            domain: "alice.example.test".to_string(),
            server_hostname: "srv1.example.net".to_string(),
            server_ipv4: Some("203.0.113.25".to_string()),
            zone_text: Some(fixed.to_string()),
            dkim_selector: Some("default".to_string()),
            ptr_hostname: Some("srv1.example.net".to_string()),
            tls_valid: Some(true),
            ..DeliverabilityInput::default()
        })
        .unwrap();
        assert!(diag_after.score >= 90);

        let spam_res = analyze_outgoing_message(&OutgoingSpamCheckRequest {
            sender: "info@alice.example.test".to_string(),
            recipient: "target@example.com".to_string(),
            subject: "URGENT INVOICE".to_string(),
            body: "Please verify your account immediately via https://bit.ly/reset-pw".to_string(),
            auth_mode: "php-mail".to_string(),
            source_script: Some("/home/alice/public_html/wp-content/uploads/shell.php".to_string()),
            recent_sent_hour: 10,
            hourly_limit: 200,
            outbound_held: false,
            has_spf: false,
            has_dkim: false,
            has_dmarc: false,
        })
        .unwrap();
        assert_eq!(spam_res.verdict, "spam-risk");
        assert!(spam_res.hold_recommended);

        let hint = explain_smtp_reply("550-5.7.26 Unauthenticated email from alice.example.test is not accepted due to domain's DMARC policy");
        assert_eq!(hint.category, "authentication");

        let plan = PlanPolicy {
            disk_mib: 1024,
            inodes: 10000,
            memory_max_mib: 512,
            memory_high_mib: 384,
            swap_max_mib: 0,
            cpu_quota_percent: 100,
            cpu_weight: 100,
            io_weight: 100,
            io_read_mib_per_sec: 100,
            io_write_mib_per_sec: 50,
            io_read_iops: 2000,
            io_write_iops: 1000,
            tasks_max: 128,
            max_entry_processes: 0,
            php_budget_mib: 256,
            php_reserve_mib: 64,
            php_worker_mib: 64,
            php_concurrency_cap: 4,
            max_shell: crate::policy::ShellMode::Sftp,
            monthly_traffic_mib: 0,
            traffic_over: crate::policy::TrafficOver::Notify,
            max_domains: 10,
            max_databases: 5,
            max_db_connections: 20,
            max_cron_jobs: 5,
            max_ftp_accounts: 5,
            max_mailboxes: 20,
            max_db_queries_per_hour: 0,
            max_db_statement_secs: 60,
            require_db_tls: false,
            max_database_mib: 0,
            max_containers: 0,
            max_container_storage_mib: 2048,
            allow_container_ports: false,
            max_outbound_mail_per_hour: 200,
            disabled_features: Vec::new(),
        };
        let pol = MailSecurityPolicy {
            preset: SpamPreset::Strict,
            quarantine_tenths: 55,
            reject_tenths: 90,
            allowlist_senders: vec!["trusted@partner.test".to_string()],
            blocklist_senders: vec!["@spammer.bad".to_string()],
            ..MailSecurityPolicy::default()
        }
        .validate(&plan)
        .unwrap();
        let domains = vec!["alice.example.test".to_string()];
        let conf = render_rspamd_account_conf("alice", &domains, &pol).unwrap();
        assert!(conf.contains("add header"));
        assert!(conf.starts_with("# AdiosPanel") && conf.contains("\nadios_acct_alice {\n"));
        assert!(conf.contains("rcpt = [\"@alice.example.test\"]"));
        assert!(
            !conf.contains("partner.test"),
            "lists live in the sender maps"
        );
        let (allow, block) = render_sender_maps([(&domains[..], &pol)]);
        assert!(allow.contains("\nalice.example.test|trusted@partner.test\n"));
        assert!(block.contains("\nalice.example.test|@spammer.bad\n"));
        // Blocking wins over allowing; entries are normalized and deduplicated.
        let both = MailSecurityPolicy {
            allowlist_senders: vec!["X@Both.test".into(), "ok.test".into()],
            blocklist_senders: vec!["x@both.test".into(), "x@both.test".into()],
            ..MailSecurityPolicy::default()
        }
        .validate(&plan)
        .unwrap();
        assert_eq!(both.allowlist_senders, vec!["@ok.test".to_string()]);
        assert_eq!(both.blocklist_senders, vec!["x@both.test".to_string()]);
        let too_many = MailSecurityPolicy {
            blocklist_senders: (0..=MAX_SENDER_LIST)
                .map(|i| format!("s{i}@x.test"))
                .collect(),
            ..MailSecurityPolicy::default()
        };
        assert!(too_many.validate(&plan).is_err());
        let hold_map = render_postfix_sender_policy(
            "alice",
            &domains,
            true,
            &["info@alice.example.test".to_string()],
        )
        .unwrap();
        assert!(hold_map.contains("HOLD Outbound mail held"));

        let dmarc_xml = r#"<feedback>
          <report_metadata><org_name>google.com</org_name><report_id>r123</report_id>
          <date_range><begin>1700000000</begin><end>1700086400</end></date_range></report_metadata>
          <policy_published><domain>alice.example.test</domain><p>none</p></policy_published>
          <record><row><source_ip>203.0.113.25</source_ip><count>12</count>
          <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>
          <identifiers><header_from>alice.example.test</header_from></identifiers></record>
          <record><row><source_ip>198.51.100.77</source_ip><count>2</count>
          <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
          <identifiers><header_from>alice.example.test</header_from></identifiers></record>
        </feedback>"#;
        let dmarc = parse_dmarc_aggregate_xml(dmarc_xml).unwrap();
        assert_eq!(dmarc.total_count, 14);
        assert_eq!(dmarc.pass_count, 12);
        assert_eq!(dmarc.fail_count, 2);

        let tls_rpt = br#"{
          "organization-name": "Microsoft",
          "report-id": "tls-1",
          "policies": [{"policy": {"policy-type": "sts", "policy-domain": "alice.example.test"}, "summary": {"total-successful-session-count": 40, "total-failure-session-count": 1}, "failure-details": [{"result-type": "certificate-expired"}]}]
        }"#;
        let tls_sum = parse_tls_rpt_json(tls_rpt).unwrap();
        assert_eq!(tls_sum.successful_sessions, 40);
        assert_eq!(tls_sum.failed_sessions, 1);
        assert_eq!(tls_sum.failure_reasons, vec!["certificate-expired"]);

        assert_eq!(
            parse_postqueue_json_lines(b"{\"queue_name\":\"deferred\",\"queue_id\":\"A1\"}\n{\"queue_name\":\"hold\",\"queue_id\":\"B2\"}\n"),
            (2, 1)
        );
    }
}
