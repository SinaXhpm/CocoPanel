use crate::backup::SourceProduct;
use crate::cron::CronJobSpec;
use crate::db::{validate_db_password_hash, DbEngine, DbResourceLimits};
use crate::dns::{parse_bind_zone, rewrite_zone_for_migration, DnsMigrationReport, IpRewritePlan};
use crate::ftp::{validate_ftp_login, FtpAccountSpec};
use crate::mail::{normalize_dovecot_hash, MailForwarderSpec, MailboxSpec};
use crate::policy::ShellMode;
use crate::protocol::{AgentRequest, DomainKind};
use crate::validate::{
    classify_password_hash, normalize_domain, validate_account_name, validate_pem_cert_chain,
    validate_pem_private_key, validate_php_version, validate_rel_clean_path, validate_ssh_key,
    PasswordHashStrength,
};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// File contents already safely extracted (bounded in memory by caller) from an untrusted backup archive.
#[derive(Debug, Clone, Default)]
pub struct ArchiveSourceInputs {
    pub product: Option<SourceProduct>,
    pub version_hint: Option<String>,
    pub files: BTreeMap<String, String>,
    pub tree_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MigratedDomainSpec {
    pub domain: String,
    pub kind: DomainKind,
    pub docroot_rel: String,
    pub php_version: Option<String>,
    pub force_https: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MigratedDatabaseSpec {
    pub engine: DbEngine,
    pub db_name: String,
    pub db_user: String,
    pub host: String,
    pub password_hash: Option<String>,
    pub compatible_with_target: bool,
    pub compatibility_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MigratedTlsCertSpec {
    pub domain: String,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct WhmcsInstallCandidate {
    pub domain: String,
    pub rel_path: String,
    pub suggested_panel_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PreservedSettingsSummary {
    pub source_product: SourceProduct,
    pub source_version: Option<String>,
    pub source_plan: Option<String>,
    pub suspended: bool,
    pub disk_quota_mib: Option<u64>,
    pub bandwidth_limit_mib: Option<u64>,
    pub shell: ShellMode,
    pub default_php: Option<String>,
    pub contact_email: Option<String>,
    pub db_limits: DbResourceLimits,
    pub account_hash_strength: Option<PasswordHashStrength>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct MigratedAccountPlan {
    pub account: String,
    pub owner: String,
    pub primary_domain: String,
    pub pre_migration_snapshot_id: String,
    pub account_password_hash: Option<String>,
    pub settings: PreservedSettingsSummary,
    pub domains: Vec<MigratedDomainSpec>,
    pub dns_zones: Vec<DnsMigrationReport>,
    pub ftp_accounts: Vec<FtpAccountSpec>,
    pub mailboxes: Vec<MailboxSpec>,
    pub forwarders: Vec<MailForwarderSpec>,
    pub databases: Vec<MigratedDatabaseSpec>,
    pub tls_certs: Vec<MigratedTlsCertSpec>,
    pub cron_jobs: Vec<CronJobSpec>,
    pub ssh_keys: Vec<String>,
    pub whmcs_candidates: Vec<WhmcsInstallCandidate>,
    pub warnings: Vec<String>,
    pub holds: Vec<String>,
}

impl MigratedAccountPlan {
    /// Compiles a validated migration plan into an ordered, generation-monotonic sequence
    /// of `AgentRequest` operations ready for transactional replay into `adios-agent`.
    pub fn to_agent_requests(
        &self,
        uid: u32,
        project: u32,
        target_plan: &str,
        snapshot_generation: i64,
        start_generation: i64,
        ignore_holds: bool,
    ) -> Result<Vec<AgentRequest>> {
        if !self.holds.is_empty() && !ignore_holds {
            return Err(format!(
                "migration plan has {} unresolved hold(s): {}",
                self.holds.len(),
                self.holds.join("; ")
            )
            .into());
        }
        if snapshot_generation < 1 || start_generation < 1 {
            return Err("generations must be positive".into());
        }

        let main_docroot = self
            .domains
            .first()
            .map(|d| d.docroot_rel.clone())
            .unwrap_or_else(|| "public_html".to_string());

        let mut reqs = vec![
            AgentRequest::CreateSnapshot {
                account: None,
                owner: self.owner.clone(),
                snapshot_id: self.pre_migration_snapshot_id.clone(),
                reason: format!("pre-migration backup ({:?})", self.settings.source_product),
                include_databases: true,
                include_dns: true,
                generation: snapshot_generation,
            },
            AgentRequest::CreateAccount {
                account: self.account.clone(),
                owner: self.owner.clone(),
                uid,
                project,
                domain: self.primary_domain.clone(),
                plan: target_plan.to_string(),
                shell: self.settings.shell,
                php_version: self.settings.default_php.clone(),
                docroot_rel: main_docroot,
                ssh_keys: self.ssh_keys.clone(),
                password_hash: self.account_password_hash.clone(),
                htaccess: None,
                generation: start_generation,
                billing: None,
            },
        ];

        let mut gen = start_generation + 1;
        for dom in self.domains.iter().skip(1) {
            reqs.push(AgentRequest::AddDomain {
                account: self.account.clone(),
                owner: self.owner.clone(),
                domain: dom.domain.clone(),
                kind: dom.kind,
                docroot_rel: dom.docroot_rel.clone(),
                php_version: dom.php_version.clone(),
                htaccess: None,
                force_https: dom.force_https,
                redirect_target: None,
                redirect_status: 301,
                generation: gen,
            });
            gen += 1;
        }

        for cert in &self.tls_certs {
            let force_https = self
                .domains
                .iter()
                .find(|d| d.domain == cert.domain)
                .is_some_and(|d| d.force_https);
            reqs.push(AgentRequest::InstallTlsCertificate {
                account: self.account.clone(),
                owner: self.owner.clone(),
                domain: cert.domain.clone(),
                cert_pem: cert.cert_pem.clone(),
                key_pem: cert.key_pem.clone(),
                force_https: Some(force_https),
                generation: gen,
            });
            gen += 1;
        }

        for db in &self.databases {
            if !db.compatible_with_target || db.password_hash.is_none() {
                continue;
            }
            reqs.push(AgentRequest::ProvisionDatabase {
                account: self.account.clone(),
                owner: self.owner.clone(),
                engine: db.engine,
                db_name: db.db_name.clone(),
                db_user: db.db_user.clone(),
                host: db.host.clone(),
                secret: None,
                password_hash: db.password_hash.clone(),
                generation: gen,
            });
            gen += 1;
        }

        if !self.ftp_accounts.is_empty() {
            reqs.push(AgentRequest::ConfigureFtp {
                account: self.account.clone(),
                owner: self.owner.clone(),
                accounts: self.ftp_accounts.clone(),
                generation: gen,
            });
            gen += 1;
        }

        if !self.mailboxes.is_empty() || !self.forwarders.is_empty() {
            reqs.push(AgentRequest::ConfigureMail {
                account: self.account.clone(),
                owner: self.owner.clone(),
                mailboxes: self.mailboxes.clone(),
                forwarders: self.forwarders.clone(),
                generation: gen,
            });
            gen += 1;
        }

        for report in &self.dns_zones {
            reqs.push(AgentRequest::ConfigureDnsZone {
                account: self.account.clone(),
                owner: self.owner.clone(),
                domain: report.zone.origin.clone(),
                zone_text: None,
                zone: Some(report.zone.clone()),
                ip_rewrite: None,
                generation: gen,
            });
            gen += 1;
        }

        if !self.cron_jobs.is_empty() {
            reqs.push(AgentRequest::ConfigureCron {
                account: self.account.clone(),
                owner: self.owner.clone(),
                jobs: self.cron_jobs.clone(),
                generation: gen,
            });
            gen += 1;
        }

        if self.settings.suspended {
            reqs.push(AgentRequest::SuspendAccount {
                account: self.account.clone(),
                owner: self.owner.clone(),
                reason: "preserved suspended status from source panel".to_string(),
                generation: gen,
            });
        }

        Ok(reqs)
    }
}

/// Normalizes cPanel/DirectAdmin PHP tags (`ea-php83`, `alt-php82`, `php84`, `8.1`) into `major.minor`.
pub fn normalize_panel_php_version(
    raw: &str,
    supported_php: &[String],
) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "inherit" || trimmed == "system" || trimmed == "default" {
        return (supported_php.first().cloned(), None);
    }
    let digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    let candidate = if validate_php_version(&trimmed).is_ok() {
        trimmed
    } else if digits.len() >= 2 {
        format!("{}.{}", &digits[..1], &digits[1..2])
    } else {
        return (
            supported_php.first().cloned(),
            Some(format!(
                "unrecognized source PHP version `{raw}`; fell back to panel default"
            )),
        );
    };

    if supported_php.is_empty() || supported_php.iter().any(|v| v == &candidate) {
        (Some(candidate), None)
    } else {
        let fallback = supported_php.last().cloned();
        (
            fallback.clone(),
            Some(format!(
                "source PHP {candidate} is unavailable on host; mapped to {}",
                fallback.as_deref().unwrap_or("panel default")
            )),
        )
    }
}

fn parse_kv_file(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        } else if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}

fn strip_account_home_prefix(raw_path: &str, account: &str) -> String {
    let norm = raw_path.trim().replace('\\', "/");
    let stripped = norm.trim_end_matches("/./").trim_end_matches('/');
    for prefix in [
        format!("/home/{account}/"),
        format!("/home2/{account}/"),
        format!("/var/www/vhosts/{account}/"),
        format!("/home/{account}"),
        format!("/home2/{account}"),
    ] {
        if let Some(rest) = stripped.strip_prefix(&prefix) {
            let clean = rest.trim_start_matches('/');
            return if clean.is_empty() {
                ".".to_string()
            } else {
                clean.to_string()
            };
        }
    }
    let rel = stripped.trim_start_matches('/');
    if rel.is_empty() {
        "public_html".to_string()
    } else {
        rel.to_string()
    }
}

fn normalize_migrated_docroot(raw_path: &str, account: &str, default_docroot: &str) -> String {
    let rel = strip_account_home_prefix(raw_path, account);
    if rel == "." || validate_rel_clean_path(&rel).is_err() {
        default_docroot.to_string()
    } else {
        rel
    }
}

fn map_cpanel_shell(shell_raw: Option<&str>, cp_shell: Option<&str>) -> ShellMode {
    let s = shell_raw
        .or(cp_shell)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if s.contains("jailshell") || s == "/bin/bash" || s == "/bin/sh" || s == "1" {
        ShellMode::Jailed
    } else if s.contains("sftp") {
        ShellMode::Sftp
    } else {
        ShellMode::None
    }
}

/// Converts standard 5-field cron schedule (`min hr dom mon dow`) or systemd OnCalendar into systemd OnCalendar.
fn convert_cron_schedule(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    match trimmed {
        "@hourly" => return Some("hourly".to_string()),
        "@daily" | "@midnight" => return Some("daily".to_string()),
        "@weekly" => return Some("weekly".to_string()),
        "@monthly" => return Some("monthly".to_string()),
        _ => {}
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return None;
    }
    let (min, hr, dom, mon, dow) = (fields[0], fields[1], fields[2], fields[3], fields[4]);
    let valid_part = |p: &str| {
        p.bytes()
            .all(|b| b.is_ascii_digit() || b"*,-/".contains(&b))
    };
    if ![min, hr, dom, mon, dow].into_iter().all(valid_part) {
        return None;
    }
    let mon_part = if let Some(step) = mon.strip_prefix("*/") {
        format!("*/{step}")
    } else {
        mon.to_string()
    };
    let dom_part = dom.to_string();
    let hr_part = if hr == "*" {
        "*".to_string()
    } else {
        hr.to_string()
    };
    let min_part = if let Some(step) = min.strip_prefix("*/") {
        format!("0/{step}")
    } else {
        min.to_string()
    };
    let prefix = if dow == "*" {
        String::new()
    } else {
        let day_names: Vec<&str> = dow
            .split(',')
            .filter_map(|d| match d {
                "0" | "7" => Some("Sun"),
                "1" => Some("Mon"),
                "2" => Some("Tue"),
                "3" => Some("Wed"),
                "4" => Some("Thu"),
                "5" => Some("Fri"),
                "6" => Some("Sat"),
                _ => None,
            })
            .collect();
        if day_names.is_empty() {
            return None;
        }
        format!("{} ", day_names.join(","))
    };
    Some(format!(
        "{prefix}*-{mon_part}-{dom_part} {hr_part}:{min_part}:00"
    ))
}

fn rewrite_cron_command(
    raw_cmd: &str,
    default_php: Option<&str>,
) -> std::result::Result<(String, Vec<String>), String> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty()
        || trimmed.contains('|')
        || trimmed.contains("&&")
        || trimmed.contains("||")
        || trimmed.contains(';')
        || trimmed.contains('>')
        || trimmed.contains('<')
        || trimmed.contains('`')
        || trimmed.contains("$(")
    {
        return Err(format!(
            "cron command `{trimmed}` uses shell redirection/chaining and requires manual conversion"
        ));
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return Err("empty cron command".to_string());
    }
    let bin = tokens[0];
    let mapped_bin = if bin.contains("ea-php")
        || bin.contains("alt-php")
        || bin == "php"
        || bin == "/usr/bin/php"
        || bin == "/usr/local/bin/php"
    {
        if let Some(php_ver) = default_php {
            format!("/usr/bin/php{php_ver}")
        } else {
            "/usr/bin/php".to_string()
        }
    } else if bin.starts_with('/') {
        bin.to_string()
    } else {
        return Err(format!(
            "cron binary `{bin}` must be an absolute path after migration"
        ));
    };
    let args = tokens[1..].iter().map(|s| (*s).to_string()).collect();
    Ok((mapped_bin, args))
}

/// Detects WHMCS installations safely by archive directory paths ONLY (never reads `configuration.php` secrets).
pub fn detect_whmcs_installs(
    tree_paths: &[String],
    primary_domain: &str,
) -> Vec<WhmcsInstallCandidate> {
    let mut roots: BTreeSet<String> = BTreeSet::new();
    let has_config: BTreeSet<String> = tree_paths
        .iter()
        .filter_map(|p| {
            let norm = p.trim_start_matches("./");
            norm.strip_suffix("/configuration.php")
                .or_else(|| norm.strip_suffix("/crons/cron.php"))
                .map(|dir| dir.trim_end_matches('/').to_string())
        })
        .collect();

    for p in tree_paths {
        let norm = p.trim_start_matches("./");
        if let Some(prefix) = norm.strip_suffix("/includes/whmcsfunctions.php") {
            roots.insert(prefix.to_string());
        } else if let Some(prefix) = norm.strip_suffix("/modules/servers/cpanel/cpanel.php") {
            roots.insert(prefix.to_string());
        } else if let Some(prefix) =
            norm.strip_suffix("/modules/servers/directadmin/directadmin.php")
        {
            roots.insert(prefix.to_string());
        }
    }

    let mut out = Vec::new();
    for r in roots {
        if has_config.iter().any(|c| c == &r) {
            let domain = if let Some(after_dom) = r.strip_prefix("domains/") {
                after_dom
                    .split('/')
                    .next()
                    .unwrap_or(primary_domain)
                    .to_string()
            } else {
                primary_domain.to_string()
            };
            let mode = if tree_paths
                .iter()
                .any(|p| p.contains("modules/servers/directadmin/"))
            {
                "directadmin-2222".to_string()
            } else {
                "whm-2087".to_string()
            };
            out.push(WhmcsInstallCandidate {
                domain,
                rel_path: r,
                suggested_panel_mode: mode,
            });
        }
    }
    out
}

/// Detects source panel format automatically when omitted by inspecting standard cPanel / DirectAdmin marker files.
pub fn detect_source_product(inputs: &ArchiveSourceInputs) -> Result<SourceProduct> {
    if let Some(p) = inputs.product {
        return Ok(p);
    }
    let has_da = inputs.files.contains_key("backup/user.conf")
        || inputs
            .tree_paths
            .iter()
            .any(|p| p == "backup/user.conf" || p.ends_with("/backup/user.conf"));
    let has_cpanel = inputs
        .files
        .keys()
        .any(|k| k.starts_with("cp/") || k == "version" || k.starts_with("cpmove-"))
        || inputs
            .tree_paths
            .iter()
            .any(|p| p.contains("/cp/") || p.starts_with("cp/"));
    match (has_cpanel, has_da) {
        (true, false) => Ok(SourceProduct::Cpanel),
        (false, true) => Ok(SourceProduct::DirectAdmin),
        (true, true) => Err("ambiguous archive matches both cPanel and DirectAdmin markers".into()),
        (false, false) => Err("could not detect cPanel or DirectAdmin archive layout".into()),
    }
}

fn find_file<'a>(files: &'a BTreeMap<String, String>, exact_or_suffix: &str) -> Option<&'a str> {
    if let Some(v) = files.get(exact_or_suffix) {
        return Some(v.as_str());
    }
    files
        .iter()
        .find(|(k, _)| strip_wrapper(k) == exact_or_suffix)
        .map(|(_, v)| v.as_str())
}

fn strip_wrapper(path: &str) -> &str {
    let clean = path.trim_start_matches("./");
    if clean.starts_with("cpmove-") || clean.starts_with("backup-") {
        if let Some((_, rest)) = clean.split_once('/') {
            return rest;
        }
    }
    clean
}

/// Parses and builds a complete, security-validated migration plan from an extracted cPanel or
/// DirectAdmin backup (any historical/modern version), preserving compatible settings, credentials,
/// subdomains/addons/aliases, DNS zones, FTP/mailboxes, and pre-migration snapshot coordinates.
pub fn build_migration_plan(
    account: &str,
    owner: &str,
    snapshot_id: &str,
    supported_php: &[String],
    ip_rewrite: &IpRewritePlan,
    inputs: &ArchiveSourceInputs,
) -> Result<MigratedAccountPlan> {
    validate_account_name(account)?;
    let prefix = format!("{account}/");
    let mut unwrapped;
    let inputs = if inputs.files.contains_key(&format!("{prefix}cp/{account}")) {
        unwrapped = ArchiveSourceInputs {
            product: inputs.product,
            version_hint: inputs.version_hint.clone(),
            ..Default::default()
        };
        for (path, content) in &inputs.files {
            let member = path
                .strip_prefix(&prefix)
                .ok_or("mixed cPanel archive roots")?;
            unwrapped.files.insert(member.to_string(), content.clone());
        }
        for path in &inputs.tree_paths {
            if path != account {
                let member = path
                    .strip_prefix(&prefix)
                    .ok_or("mixed cPanel archive roots")?;
                unwrapped.tree_paths.push(member.to_string());
            }
        }
        &unwrapped
    } else {
        inputs
    };
    let mut markers = inputs.files.keys().filter(|path| {
        let rel = strip_wrapper(path);
        rel == "backup/user.conf"
            || rel
                .strip_prefix("cp/")
                .is_some_and(|user| validate_account_name(user).is_ok())
    });
    let marker = markers.next().ok_or("missing source account marker")?;
    if markers.next().is_some() {
        return Err("multiple source account markers in migration input".into());
    }
    let prefix = marker.strip_suffix(strip_wrapper(marker)).unwrap_or("");
    for path in inputs.files.keys() {
        let rel = path
            .strip_prefix(prefix)
            .ok_or("mixed account roots in migration input")?;
        if strip_wrapper(rel) != rel {
            return Err("mixed account roots in migration input".into());
        }
    }
    let product = detect_source_product(inputs)?;

    let mut plan = match product {
        SourceProduct::Cpanel => build_cpanel_plan(
            account,
            owner,
            snapshot_id,
            supported_php,
            ip_rewrite,
            inputs,
        ),
        SourceProduct::DirectAdmin => build_directadmin_plan(
            account,
            owner,
            snapshot_id,
            supported_php,
            ip_rewrite,
            inputs,
        ),
    }?;
    let account_prefix = format!("{account}_");
    let native_database = inputs
        .tree_paths
        .iter()
        .chain(inputs.files.keys())
        .any(|member| {
            let rel = strip_wrapper(member);
            if product == SourceProduct::Cpanel && rel == "mysql.sql" {
                return true;
            }
            let Some((dir, name)) = rel.split_once('/') else {
                return false;
            };
            if name.contains('/') {
                return false;
            }
            match product {
                SourceProduct::Cpanel => {
                    (dir == "mysql" && name.ends_with(".sql"))
                        || (dir == "psql" && (name.ends_with(".sql") || name.ends_with(".tar")))
                }
                SourceProduct::DirectAdmin => {
                    dir == "backup"
                        && (name.ends_with(".sql")
                            || (name.starts_with(&account_prefix)
                                && (name.ends_with(".conf") || name.ends_with(".dump.log"))))
                }
            }
        });
    if native_database {
        plan.holds.push(
            "Native database backup members require a separate restore and verification".into(),
        );
    }
    Ok(plan)
}

fn parse_hash_strength_into_warnings(
    label: &str,
    hash: &str,
    warnings: &mut Vec<String>,
) -> Option<PasswordHashStrength> {
    match classify_password_hash(hash) {
        Ok(strength) => {
            if strength == PasswordHashStrength::LegacyUpgradeRecommended {
                warnings.push(format!(
                    "{label} uses legacy crypt scheme ($1$/$5$); preserved for zero-downtime migration, recommend password reset"
                ));
            }
            Some(strength)
        }
        Err(e) => {
            warnings.push(format!(
                "{label} hash rejected ({e}); operator reset needed"
            ));
            None
        }
    }
}

fn migration_account_credential(
    account: &str,
    files: &BTreeMap<String, String>,
    paths: &[&str],
    holds: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> (Option<String>, Option<PasswordHashStrength>) {
    let result = read_account_credential(account, files, paths);
    match result {
        Err(reason) => {
            holds.push(reason.into());
            (None, None)
        }
        Ok(Some((hash, strength))) => {
            if strength == PasswordHashStrength::LegacyUpgradeRecommended {
                warnings.push("Source account uses a legacy password hash".into());
            }
            (Some(hash.into()), Some(strength))
        }
        Ok(None) => (None, None),
    }
}

fn read_account_credential<'a>(
    account: &str,
    files: &'a BTreeMap<String, String>,
    paths: &[&str],
) -> std::result::Result<Option<(&'a str, PasswordHashStrength)>, &'static str> {
    let mut credential = None;
    let mut present = false;
    for path in paths {
        let Some(content) = find_file(files, path) else {
            continue;
        };
        present = true;
        let content = content.trim();
        let mut matched = false;
        for line in content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let candidate = if let Some((user, rest)) = line.split_once(':') {
                if user != account {
                    continue;
                }
                rest.split(':').next().unwrap_or("")
            } else {
                if content.contains('\n') {
                    return Err("Ambiguous account credential records");
                }
                line
            };
            matched = true;
            if *path == "backup/user.passwd" && candidate == "x" {
                continue;
            }
            let strength = classify_password_hash(candidate)
                .map_err(|_| "Source account credential is disabled or unsupported")?;
            if credential.is_some_and(|(prev, _)| prev != candidate) {
                return Err("Conflicting source account credentials");
            }
            credential = Some((candidate, strength));
        }
        if !matched {
            return Err("Account credential file lacks a record for the source account");
        }
    }
    if present && credential.is_none() {
        return Err("Account credential requires a matching shadow record");
    }
    Ok(credential)
}

fn migration_mailbox(
    domain: &str,
    record: &str,
    holds: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Option<MailboxSpec> {
    let record = record.trim();
    if record.is_empty() {
        return None;
    }
    let mut fields = record.split(':');
    let local = fields
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let hash = fields.next().map(str::trim);
    if hash.is_none() || crate::mail::validate_mail_local_part(&local).is_err() {
        holds.push(format!(
            "Malformed mailbox entry for domain {domain} requires review"
        ));
        return None;
    }
    let email = format!("{local}@{domain}");
    let hash = hash.unwrap_or_default();
    let Ok(normalized) = normalize_dovecot_hash(hash) else {
        holds.push(format!("Mailbox {email} has an unsupported or disabled credential. Review its login state before migration."));
        return None;
    };
    if let Some((_, inner)) = normalized.split_once('}') {
        let _ = parse_hash_strength_into_warnings(&format!("Mailbox {email}"), inner, warnings);
    }
    Some(MailboxSpec {
        email,
        password_hash: hash.to_string(),
        quota_mib: 0,
    })
}

fn build_cpanel_plan(
    account: &str,
    owner: &str,
    snapshot_id: &str,
    supported_php: &[String],
    ip_rewrite: &IpRewritePlan,
    inputs: &ArchiveSourceInputs,
) -> Result<MigratedAccountPlan> {
    let mut warnings = Vec::new();
    let mut holds = Vec::new();

    let source_version = find_file(&inputs.files, "version")
        .map(|s| s.trim().to_string())
        .or_else(|| inputs.version_hint.clone());

    let cp_raw = find_file(&inputs.files, &format!("cp/{account}"))
        .ok_or("cPanel backup missing cp/<account> metadata")?;
    let cp_map = parse_kv_file(cp_raw);
    let primary_domain = normalize_domain(
        cp_map
            .get("DNS")
            .filter(|value| !value.is_empty())
            .or_else(|| cp_map.get("DOMAIN"))
            .ok_or("cPanel cp/<account> missing DOMAIN")?,
    )?;

    let (default_php, php_warn) = cp_map
        .get("PHP_VERSION")
        .map(|v| normalize_panel_php_version(v, supported_php))
        .unwrap_or_else(|| (supported_php.first().cloned(), None));
    if let Some(w) = php_warn {
        warnings.push(w);
    }

    let shell = map_cpanel_shell(
        find_file(&inputs.files, "shell"),
        cp_map.get("SHELL").map(String::as_str),
    );

    let (account_password_hash, account_hash_strength) = migration_account_credential(
        account,
        &inputs.files,
        &["shadow"],
        &mut holds,
        &mut warnings,
    );

    let mut domains = vec![MigratedDomainSpec {
        domain: primary_domain.clone(),
        kind: DomainKind::Main,
        docroot_rel: "public_html".to_string(),
        php_version: default_php.clone(),
        force_https: false,
    }];
    let mut seen_domains: BTreeSet<String> = BTreeSet::from([primary_domain.clone()]);

    if let Some(addons) = find_file(&inputs.files, "addons") {
        for line in addons.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((dom_raw, doc_or_sub)) = trimmed.split_once('=') {
                if let Ok(dom) = normalize_domain(dom_raw) {
                    if seen_domains.insert(dom.clone()) {
                        let docroot = if doc_or_sub.contains('/') {
                            normalize_migrated_docroot(doc_or_sub, account, "public_html")
                        } else {
                            format!("public_html/{dom}")
                        };
                        domains.push(MigratedDomainSpec {
                            domain: dom,
                            kind: DomainKind::Addon,
                            docroot_rel: docroot,
                            php_version: default_php.clone(),
                            force_https: false,
                        });
                    }
                }
            }
        }
    }

    for sds_name in ["sds", "sds2"] {
        if let Some(sds) = find_file(&inputs.files, sds_name) {
            for line in sds.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let (left, right) = trimmed.split_once('=').unwrap_or((trimmed, ""));
                let fqdn_candidate = if left.contains('.') {
                    left.to_string()
                } else {
                    format!("{left}.{primary_domain}")
                };
                if let Ok(sub_dom) = normalize_domain(&fqdn_candidate) {
                    if seen_domains.insert(sub_dom.clone()) {
                        let docroot = if right.starts_with('/') {
                            normalize_migrated_docroot(
                                right,
                                account,
                                &format!("public_html/{left}"),
                            )
                        } else {
                            format!("public_html/{sub_dom}")
                        };
                        domains.push(MigratedDomainSpec {
                            domain: sub_dom,
                            kind: DomainKind::Subdomain,
                            docroot_rel: docroot,
                            php_version: default_php.clone(),
                            force_https: false,
                        });
                    }
                }
            }
        }
    }

    if let Some(pds) = find_file(&inputs.files, "pds") {
        for line in pds.lines() {
            let dom_raw = line.split(['=', ':']).next().unwrap_or("").trim();
            if let Ok(alias_dom) = normalize_domain(dom_raw) {
                if seen_domains.insert(alias_dom.clone()) {
                    domains.push(MigratedDomainSpec {
                        domain: alias_dom,
                        kind: DomainKind::Alias,
                        docroot_rel: "public_html".to_string(),
                        php_version: default_php.clone(),
                        force_https: false,
                    });
                }
            }
        }
    }

    // Apply per-domain `userdata/<domain>` PHP version & documentroot overrides.
    for (raw_path, content) in &inputs.files {
        let rel = strip_wrapper(raw_path);
        if let Some(dom_name) = rel.strip_prefix("userdata/") {
            if let Ok(dom) = normalize_domain(dom_name) {
                let kv = parse_kv_file(content);
                if let Some(entry) = domains.iter_mut().find(|d| d.domain == dom) {
                    if let Some(doc) = kv.get("documentroot") {
                        entry.docroot_rel =
                            normalize_migrated_docroot(doc, account, &entry.docroot_rel);
                    }
                    if let Some(php_raw) = kv.get("phpversion") {
                        let (mapped, warn) = normalize_panel_php_version(php_raw, supported_php);
                        if let Some(w) = warn {
                            warnings.push(format!("{dom}: {w}"));
                        }
                        if mapped.is_some() {
                            entry.php_version = mapped;
                        }
                    }
                }
            }
        }
    }

    // DNS zones (`dnszones/<domain>.db`).
    let mut dns_zones = Vec::new();
    for (raw_path, content) in &inputs.files {
        let rel = strip_wrapper(raw_path);
        if let Some(rest) = rel.strip_prefix("dnszones/") {
            if let Some(dom_raw) = rest.strip_suffix(".db") {
                if let Ok(dom) = normalize_domain(dom_raw) {
                    match parse_bind_zone(&dom, content)
                        .and_then(|z| rewrite_zone_for_migration(&z, ip_rewrite))
                    {
                        Ok(report) => dns_zones.push(report),
                        Err(e) => holds.push(format!("DNS zone {dom} failed validation: {e}")),
                    }
                }
            }
        }
    }

    // FTP accounts (`proftpdpasswd`).
    let mut ftp_accounts = Vec::new();
    if let Some(ftp_txt) = find_file(&inputs.files, "proftpdpasswd") {
        parse_ftp_lines(
            account,
            None,
            ftp_txt,
            &mut ftp_accounts,
            &mut warnings,
            &mut holds,
        );
    }

    // Mailboxes (`etc/<domain>/shadow` or `passwd` + `quota`).
    let mut quota_map: BTreeMap<String, u32> = BTreeMap::new();
    let mut mail_files = BTreeMap::new();
    for (raw_path, content) in &inputs.files {
        let rel = strip_wrapper(raw_path);
        if let Some(rest) = rel
            .strip_prefix("homedir/")
            .unwrap_or(rel)
            .strip_prefix("etc/")
        {
            if let Some(previous) = mail_files.insert(rest, content) {
                if previous != content {
                    return Err(format!("conflicting cPanel mailbox metadata for {rest}").into());
                }
            }
        }
    }
    for (rest, content) in &mail_files {
        if let Some((dom_raw, file_name)) = rest.split_once('/') {
            if file_name == "quota" {
                if let Ok(dom) = normalize_domain(dom_raw) {
                    for line in content.lines() {
                        let cols: Vec<&str> = line.split(':').collect();
                        if cols.len() >= 2 {
                            if let Ok(bytes) = cols[1].trim().parse::<u64>() {
                                let mib = (bytes / (1024 * 1024)).min(u64::from(u32::MAX)) as u32;
                                quota_map.insert(
                                    format!("{}@{}", cols[0].trim().to_ascii_lowercase(), dom),
                                    mib,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let mut mailboxes = Vec::new();
    for (rest, content) in &mail_files {
        if let Some((dom_raw, file_name)) = rest.split_once('/') {
            if file_name == "shadow" {
                if let Ok(dom) = normalize_domain(dom_raw) {
                    for line in content.lines() {
                        if let Some(mut mailbox) =
                            migration_mailbox(&dom, line, &mut holds, &mut warnings)
                        {
                            mailbox.quota_mib = *quota_map.get(&mailbox.email).unwrap_or(&0);
                            mailboxes.push(mailbox);
                        }
                    }
                }
            }
        }
    }

    // Mail forwarders (`va/<domain>`).
    let mut forwarders = Vec::new();
    for (raw_path, content) in &inputs.files {
        let rel = strip_wrapper(raw_path);
        if let Some(dom_raw) = rel.strip_prefix("va/") {
            if let Ok(dom) = normalize_domain(dom_raw) {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some((src, dests_raw)) = trimmed.split_once(':') {
                        let s = src.trim().to_ascii_lowercase();
                        let source = if s == "*" {
                            format!("@{dom}")
                        } else if s.contains('@') {
                            s
                        } else {
                            format!("{s}@{dom}")
                        };
                        let destinations: Vec<String> = dests_raw
                            .split(',')
                            .map(|d| d.trim().to_string())
                            .filter(|d| !d.is_empty())
                            .collect();
                        if !destinations.is_empty() {
                            forwarders.push(MailForwarderSpec {
                                source,
                                destinations,
                            });
                        }
                    }
                }
            }
        }
    }

    // Normalized grant records use database|user|hash with an optional client host.
    let mut databases = Vec::new();
    if let Some(grants) = find_file(&inputs.files, "mysql_grants.txt") {
        for line in grants.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.splitn(4, '|').collect();
            if cols.len() >= 3 {
                let db_name = cols[0].trim().to_string();
                let db_user = cols[1].trim().to_string();
                let hash = cols[2].trim();
                let host = cols
                    .get(3)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("localhost")
                    .to_string();
                if crate::db::validate_db_identifier(account, &db_name).is_err()
                    || crate::db::validate_db_identifier(account, &db_user).is_err()
                    || crate::db::validate_db_host(DbEngine::MariaDb, &host).is_err()
                {
                    holds
                        .push("Database grant has an unsupported identifier or client host".into());
                    continue;
                }
                match validate_db_password_hash(DbEngine::MariaDb, hash) {
                    Ok(_) => databases.push(MigratedDatabaseSpec {
                        engine: DbEngine::MariaDb,
                        db_name,
                        db_user,
                        host,
                        password_hash: Some(hash.to_string()),
                        compatible_with_target: true,
                        compatibility_note: None,
                    }),
                    Err(e) => {
                        holds.push(format!("MariaDB user `{db_user}` hash incompatible: {e}"));
                        databases.push(MigratedDatabaseSpec {
                            engine: DbEngine::MariaDb,
                            db_name,
                            db_user,
                            host,
                            password_hash: None,
                            compatible_with_target: false,
                            compatibility_note: Some(e.to_string()),
                        });
                    }
                }
            } else {
                holds.push("Malformed database grant record requires review".into());
            }
        }
    }

    // TLS pairs (`sslcerts/<domain>.crt` + `sslkeys/<domain>.key`).
    let mut tls_certs = Vec::new();
    for (raw_path, cert_pem) in &inputs.files {
        let rel = strip_wrapper(raw_path);
        if let Some(rest) = rel.strip_prefix("sslcerts/") {
            if let Some(dom_raw) = rest.strip_suffix(".crt") {
                if let Ok(dom) = normalize_domain(dom_raw) {
                    if let Some(key_pem) = find_file(&inputs.files, &format!("sslkeys/{dom}.key")) {
                        if validate_pem_cert_chain(cert_pem).is_ok()
                            && validate_pem_private_key(key_pem).is_ok()
                        {
                            tls_certs.push(MigratedTlsCertSpec {
                                domain: dom,
                                cert_pem: cert_pem.clone(),
                                key_pem: key_pem.to_string(),
                            });
                        } else {
                            warnings.push(format!(
                                "TLS PEM for {dom} failed strict validation; skipped"
                            ));
                        }
                    }
                }
            }
        }
    }

    // Cron jobs (`cron/<account>`).
    let mut cron_jobs = Vec::new();
    if let Some(cron_txt) = find_file(&inputs.files, &format!("cron/{account}")) {
        parse_crontab_lines(
            cron_txt,
            default_php.as_deref(),
            &mut cron_jobs,
            &mut warnings,
        );
    }

    // SSH keys (`.ssh/authorized_keys` or `ssh_keys`).
    let mut ssh_keys = Vec::new();
    if let Some(keys_txt) = find_file(&inputs.files, ".ssh/authorized_keys")
        .or_else(|| find_file(&inputs.files, "ssh_keys"))
    {
        for line in keys_txt.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && validate_ssh_key(trimmed).is_ok()
            {
                ssh_keys.push(trimmed.to_string());
            }
        }
    }

    let whmcs_candidates = detect_whmcs_installs(&inputs.tree_paths, &primary_domain);
    let settings = PreservedSettingsSummary {
        source_product: SourceProduct::Cpanel,
        source_version,
        source_plan: cp_map.get("PLAN").cloned(),
        suspended: cp_map
            .get("SUSPENDED")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("yes")),
        disk_quota_mib: cp_map
            .get("DISK_LIMIT")
            .or_else(|| cp_map.get("QUOTA"))
            .and_then(|v| v.parse().ok()),
        bandwidth_limit_mib: cp_map
            .get("BWLIMIT")
            .and_then(|v| v.parse::<u64>().ok())
            .map(|bytes| bytes / (1024 * 1024)),
        shell,
        default_php,
        contact_email: cp_map.get("CONTACTEMAIL").cloned(),
        db_limits: DbResourceLimits {
            max_connections: 64,
            max_queries_per_hour: 0,
            max_updates_per_hour: 0,
            max_statement_secs: 60,
            require_tls: false,
        },
        account_hash_strength,
    };

    Ok(MigratedAccountPlan {
        account: account.to_string(),
        owner: cp_map
            .get("OWNER")
            .cloned()
            .unwrap_or_else(|| owner.to_string()),
        primary_domain,
        pre_migration_snapshot_id: snapshot_id.to_string(),
        account_password_hash,
        settings,
        domains,
        dns_zones,
        ftp_accounts,
        mailboxes,
        forwarders,
        databases,
        tls_certs,
        cron_jobs,
        ssh_keys,
        whmcs_candidates,
        warnings,
        holds,
    })
}

fn build_directadmin_plan(
    account: &str,
    owner: &str,
    snapshot_id: &str,
    supported_php: &[String],
    ip_rewrite: &IpRewritePlan,
    inputs: &ArchiveSourceInputs,
) -> Result<MigratedAccountPlan> {
    let mut warnings = Vec::new();
    let mut holds = Vec::new();

    let user_conf = find_file(&inputs.files, "backup/user.conf")
        .ok_or("DirectAdmin backup missing backup/user.conf")?;
    let user_map = parse_kv_file(user_conf);

    let primary_domain = normalize_domain(
        user_map
            .get("domain")
            .ok_or("DirectAdmin user.conf missing domain")?,
    )?;

    let (default_php, php_warn) = user_map
        .get("php1_release")
        .or_else(|| user_map.get("php1_select"))
        .map(|v| normalize_panel_php_version(v, supported_php))
        .unwrap_or_else(|| (supported_php.first().cloned(), None));
    if let Some(w) = php_warn {
        warnings.push(w);
    }

    let shell = if user_map
        .get("ssh")
        .is_some_and(|v| v.eq_ignore_ascii_case("ON"))
    {
        ShellMode::Jailed
    } else {
        ShellMode::None
    };

    let source_user = user_map
        .get("username")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or(account);
    let (account_password_hash, account_hash_strength) = migration_account_credential(
        source_user,
        &inputs.files,
        &["backup/user.passwd", "backup/shadow"],
        &mut holds,
        &mut warnings,
    );

    // Collect domain list from `backup/domains.list` plus primary_domain.
    let mut da_domains = vec![primary_domain.clone()];
    if let Some(list_txt) = find_file(&inputs.files, "backup/domains.list") {
        for line in list_txt.lines() {
            if let Ok(dom) = normalize_domain(line.trim()) {
                if !da_domains.contains(&dom) {
                    da_domains.push(dom);
                }
            }
        }
    }

    let mut domains = Vec::new();
    let mut seen_domains = BTreeSet::new();
    let mut dns_zones = Vec::new();
    let mut ftp_accounts = Vec::new();
    let mut mailboxes = Vec::new();
    let mut forwarders = Vec::new();
    let mut tls_certs = Vec::new();

    for dom in &da_domains {
        let kind = if dom == &primary_domain {
            DomainKind::Main
        } else {
            DomainKind::Addon
        };
        let conf_map = find_file(&inputs.files, &format!("backup/{dom}/domain.conf"))
            .map(parse_kv_file)
            .unwrap_or_default();
        let (dom_php, w) = conf_map
            .get("php1_release")
            .or_else(|| conf_map.get("php1_select"))
            .map(|v| normalize_panel_php_version(v, supported_php))
            .unwrap_or_else(|| (default_php.clone(), None));
        if let Some(warn) = w {
            warnings.push(format!("{dom}: {warn}"));
        }
        let docroot_rel = conf_map
            .get("docroot")
            .map(|raw| {
                normalize_migrated_docroot(raw, account, &format!("domains/{dom}/public_html"))
            })
            .unwrap_or_else(|| format!("domains/{dom}/public_html"));
        let force_https = conf_map
            .get("force_ssl")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("on"));

        if seen_domains.insert(dom.clone()) {
            domains.push(MigratedDomainSpec {
                domain: dom.clone(),
                kind,
                docroot_rel,
                php_version: dom_php.clone(),
                force_https,
            });
        }

        // Subdomains (`backup/<dom>/subdomains.list`).
        if let Some(subs_txt) = find_file(&inputs.files, &format!("backup/{dom}/subdomains.list")) {
            for line in subs_txt.lines() {
                let sub = line.split(['=', ':']).next().unwrap_or("").trim();
                if sub.is_empty() {
                    continue;
                }
                if let Ok(sub_fqdn) = normalize_domain(&format!("{sub}.{dom}")) {
                    if seen_domains.insert(sub_fqdn.clone()) {
                        domains.push(MigratedDomainSpec {
                            domain: sub_fqdn,
                            kind: DomainKind::Subdomain,
                            docroot_rel: format!("domains/{dom}/public_html/{sub}"),
                            php_version: dom_php.clone(),
                            force_https,
                        });
                    }
                }
            }
        }

        // Domain pointers / aliases (`backup/<dom>/pointers.list`).
        if let Some(ptrs_txt) = find_file(&inputs.files, &format!("backup/{dom}/pointers.list")) {
            for line in ptrs_txt.lines() {
                let (ptr_raw, ptr_type) = line.split_once('=').unwrap_or((line, "alias"));
                if let Ok(ptr_dom) = normalize_domain(ptr_raw.trim()) {
                    if seen_domains.insert(ptr_dom.clone()) {
                        let ptr_kind = if ptr_type.trim().eq_ignore_ascii_case("alias") {
                            DomainKind::Alias
                        } else {
                            DomainKind::Redirect
                        };
                        domains.push(MigratedDomainSpec {
                            domain: ptr_dom,
                            kind: ptr_kind,
                            docroot_rel: format!("domains/{dom}/public_html"),
                            php_version: dom_php.clone(),
                            force_https,
                        });
                    }
                }
            }
        }

        // DNS zone (`backup/<dom>/domain.db`).
        if let Some(zone_txt) = find_file(&inputs.files, &format!("backup/{dom}/domain.db")) {
            match parse_bind_zone(dom, zone_txt)
                .and_then(|z| rewrite_zone_for_migration(&z, ip_rewrite))
            {
                Ok(report) => dns_zones.push(report),
                Err(e) => holds.push(format!("DirectAdmin DNS zone {dom} failed: {e}")),
            }
        }

        // Mailboxes (`backup/<dom>/email.passwd` + `email.quota`).
        let mut dom_quotas: BTreeMap<String, u32> = BTreeMap::new();
        if let Some(q_txt) = find_file(&inputs.files, &format!("backup/{dom}/email.quota")) {
            for line in q_txt.lines() {
                if let Some((local, mib_raw)) = line.split_once('=') {
                    if let Ok(mib) = mib_raw.trim().parse::<u32>() {
                        dom_quotas
                            .insert(format!("{}@{dom}", local.trim().to_ascii_lowercase()), mib);
                    }
                }
            }
        }
        if let Some(em_txt) = find_file(&inputs.files, &format!("backup/{dom}/email.passwd")) {
            for line in em_txt.lines() {
                if let Some(mut mailbox) = migration_mailbox(dom, line, &mut holds, &mut warnings) {
                    mailbox.quota_mib = *dom_quotas.get(&mailbox.email).unwrap_or(&0);
                    mailboxes.push(mailbox);
                }
            }
        }

        // Mail forwarders (`backup/<dom>/aliases`).
        if let Some(alias_txt) = find_file(&inputs.files, &format!("backup/{dom}/aliases")) {
            for line in alias_txt.lines() {
                if let Some((src, dests)) = line.split_once(':') {
                    let s = src.trim().to_ascii_lowercase();
                    let source = if s == "*" {
                        format!("@{dom}")
                    } else if s.contains('@') {
                        s
                    } else {
                        format!("{s}@{dom}")
                    };
                    let list: Vec<String> = dests
                        .split(',')
                        .map(|d| d.trim().to_string())
                        .filter(|d| !d.is_empty())
                        .collect();
                    if !list.is_empty() {
                        forwarders.push(MailForwarderSpec {
                            source,
                            destinations: list,
                        });
                    }
                }
            }
        }

        // Per-domain FTP (`backup/<dom>/ftp.passwd`).
        if let Some(ftp_txt) = find_file(&inputs.files, &format!("backup/{dom}/ftp.passwd")) {
            parse_ftp_lines(
                account,
                Some(dom),
                ftp_txt,
                &mut ftp_accounts,
                &mut warnings,
                &mut holds,
            );
        }

        // TLS certs (`domain.cert` + `domain.key`).
        if let (Some(cert), Some(key)) = (
            find_file(&inputs.files, &format!("backup/{dom}/domain.cert")),
            find_file(&inputs.files, &format!("backup/{dom}/domain.key")),
        ) {
            if validate_pem_cert_chain(cert).is_ok() && validate_pem_private_key(key).is_ok() {
                tls_certs.push(MigratedTlsCertSpec {
                    domain: dom.clone(),
                    cert_pem: cert.to_string(),
                    key_pem: key.to_string(),
                });
            }
        }
    }

    if let Some(top_ftp) = find_file(&inputs.files, "backup/ftp.passwd") {
        parse_ftp_lines(
            account,
            None,
            top_ftp,
            &mut ftp_accounts,
            &mut warnings,
            &mut holds,
        );
    }

    let mut cron_jobs = Vec::new();
    if let Some(cron_txt) = find_file(&inputs.files, "backup/crontab.conf") {
        parse_crontab_lines(
            cron_txt,
            default_php.as_deref(),
            &mut cron_jobs,
            &mut warnings,
        );
    }

    let mut ssh_keys = Vec::new();
    if let Some(keys_txt) = find_file(&inputs.files, "backup/ssh_keys") {
        for line in keys_txt.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && validate_ssh_key(trimmed).is_ok() {
                ssh_keys.push(trimmed.to_string());
            }
        }
    }

    let whmcs_candidates = detect_whmcs_installs(&inputs.tree_paths, &primary_domain);
    let settings = PreservedSettingsSummary {
        source_product: SourceProduct::DirectAdmin,
        source_version: inputs.version_hint.clone(),
        source_plan: user_map.get("package").cloned(),
        suspended: user_map
            .get("suspended")
            .is_some_and(|v| v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("on")),
        disk_quota_mib: user_map.get("quota").and_then(|v| v.parse().ok()),
        bandwidth_limit_mib: user_map.get("bandwidth").and_then(|v| v.parse().ok()),
        shell,
        default_php,
        contact_email: user_map.get("email").cloned(),
        db_limits: DbResourceLimits {
            max_connections: 64,
            max_queries_per_hour: 0,
            max_updates_per_hour: 0,
            max_statement_secs: 60,
            require_tls: false,
        },
        account_hash_strength,
    };

    Ok(MigratedAccountPlan {
        account: account.to_string(),
        owner: user_map
            .get("creator")
            .cloned()
            .unwrap_or_else(|| owner.to_string()),
        primary_domain,
        pre_migration_snapshot_id: snapshot_id.to_string(),
        account_password_hash,
        settings,
        domains,
        dns_zones,
        ftp_accounts,
        mailboxes,
        forwarders,
        databases: Vec::new(),
        tls_certs,
        cron_jobs,
        ssh_keys,
        whmcs_candidates,
        warnings,
        holds,
    })
}

fn migration_ftp_home(home: &str, account: &str) -> Option<String> {
    let mut home = home.trim_end_matches('/');
    home = home.strip_suffix("/.").unwrap_or(home);
    for base in ["/home/", "/home2/", "/var/www/vhosts/"] {
        let root = format!("{base}{account}");
        if home == root {
            return Some(".".into());
        }
        if let Some(rel) = home.strip_prefix(&format!("{root}/")) {
            home = rel;
            break;
        }
    }
    (home == "." || validate_rel_clean_path(home).is_ok()).then(|| home.to_owned())
}

fn migration_ftp_fields(line: &str) -> Option<(&str, &str, &str)> {
    if let Some((user, fields)) = line.split_once("=passwd=") {
        let mut options = fields.split('&');
        let hash = options.next()?;
        let mut paths = options.filter_map(|opt| opt.strip_prefix("path="));
        let home = paths.next().unwrap_or("");
        return Some((user, hash, if paths.next().is_some() { "" } else { home }));
    }
    let cols: Vec<_> = line.split(':').collect();
    let hash = cols.get(1)?;
    let home = match cols.as_slice() {
        [_, _, path] => path.strip_prefix("path=").unwrap_or(""),
        _ => cols.get(5).copied().unwrap_or(""),
    };
    Some((cols[0], hash, home))
}

fn parse_ftp_lines(
    account: &str,
    domain: Option<&str>,
    text: &str,
    out: &mut Vec<FtpAccountSpec>,
    warnings: &mut Vec<String>,
    holds: &mut Vec<String>,
) {
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let (user, hash, home) = migration_ftp_fields(line).unwrap_or(("", "", ""));
        let user = user.trim();
        let login = match domain {
            Some(d) if !user.is_empty() && !user.contains('@') => format!("{user}@{d}"),
            _ => user.to_owned(),
        };
        if validate_ftp_login(&login).is_err() {
            holds.push("Invalid FTP login in source metadata".into());
            continue;
        }
        let hash = hash.trim();
        let Ok(strength) = classify_password_hash(hash) else {
            holds.push(format!(
                "FTP login {login} has an unsupported or disabled credential"
            ));
            continue;
        };
        let Some(rel_home) = migration_ftp_home(home, account) else {
            holds.push(format!(
                "FTP login {login} requires review of its home directory"
            ));
            continue;
        };
        let spec = FtpAccountSpec {
            username: login.clone(),
            password_hash: hash.into(),
            rel_home,
            quota_mib: 0,
        };
        if let Some(previous) = out.iter().find(|f| f.username == login) {
            if previous != &spec {
                holds.push(format!("Conflicting FTP records for {login}"));
            }
            continue;
        }
        if out.len() >= 256 {
            holds.push("FTP login count exceeds the destination limit".into());
            return;
        }
        if strength == PasswordHashStrength::LegacyUpgradeRecommended {
            warnings.push(format!(
                "FTP login {login} uses a legacy password hash ($1$/$5$)"
            ));
        }
        out.push(spec);
    }
}

fn parse_crontab_lines(
    cron_txt: &str,
    default_php: Option<&str>,
    jobs: &mut Vec<CronJobSpec>,
    warnings: &mut Vec<String>,
) {
    let mut idx = 1usize;
    for raw in cron_txt.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("MAILTO=")
            || line.starts_with("SHELL=")
            || line.starts_with("PATH=")
        {
            continue;
        }
        // DirectAdmin format `1=*/5 * * * * cmd...`
        let clean = if let Some((left, right)) = line.split_once('=') {
            if left.chars().all(|c| c.is_ascii_digit()) {
                right.trim()
            } else {
                line
            }
        } else {
            line
        };
        let parts: Vec<&str> = clean.split_whitespace().collect();
        let (sched_raw, cmd_raw) = if clean.starts_with('@') && parts.len() >= 2 {
            (parts[0].to_string(), parts[1..].join(" "))
        } else if parts.len() >= 6 {
            (parts[..5].join(" "), parts[5..].join(" "))
        } else {
            warnings.push(format!("unparsed crontab line `{clean}` skipped"));
            continue;
        };
        let Some(on_cal) = convert_cron_schedule(&sched_raw) else {
            warnings.push(format!("unsupported cron schedule `{sched_raw}` skipped"));
            continue;
        };
        match rewrite_cron_command(&cmd_raw, default_php) {
            Ok((command, args)) => {
                jobs.push(CronJobSpec {
                    name: format!("migrated-{idx}"),
                    schedule: on_cal,
                    command,
                    args,
                });
                idx += 1;
            }
            Err(w) => warnings.push(w),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_import_holds_unusable_credentials_and_preserves_tagged_hashes() {
        let mut holds = Vec::new();
        let mut warnings = Vec::new();
        for line in ["locked:!", "unknown:private-test-credential", "malformed"] {
            assert!(
                migration_mailbox("alice.example.test", line, &mut holds, &mut warnings).is_none()
            );
        }
        assert_eq!(holds.len(), 3);
        assert!(!holds.join(" ").contains("private-test-credential"));
        let hash = "{CRYPT}$6$mailfixture$examplevalue";
        let mb = migration_mailbox(
            "alice.example.test",
            &format!("working:{hash}"),
            &mut holds,
            &mut warnings,
        )
        .unwrap();
        assert_eq!(mb.password_hash, hash);
        assert!(warnings.is_empty());
    }

    #[test]
    fn ftp_import_preserves_subdirectory_and_holds_unusable_records() {
        let hash = "$6$fixturesalt$fixturehash";
        let mut accounts = Vec::new();
        let mut warnings = Vec::new();
        let mut holds = Vec::new();
        parse_ftp_lines(
            "alice",
            Some("alice.test"),
            &format!("upload=passwd={hash}&path=/home/alice/images"),
            &mut accounts,
            &mut warnings,
            &mut holds,
        );
        parse_ftp_lines("alice",None,&format!("upload@alice.test:{hash}:path=images\nlocked:!:path=.\noutside:{hash}:path=/home/alice2/images\nupload@alice.test:{hash}:path=."),&mut accounts,&mut warnings,&mut holds);
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].username, "upload@alice.test");
        assert_eq!(accounts[0].rel_home, "images");
        assert_eq!(holds.len(), 3);
        assert!(!holds.join(" ").contains(hash));
    }

    #[test]
    fn account_credential_selects_owner_and_respects_lock_state() {
        let own = "$6$fixture$accounthash";
        let other = "$6$fixture$neighborhash";
        for (passwd, shadow, want, held) in [
            (
                "alice:x".to_owned(),
                format!("bob:{other}\nalice:{own}"),
                Some(own),
                false,
            ),
            (own.to_owned(), own.to_owned(), Some(own), false),
            (own.to_owned(), other.to_owned(), None, true),
            (format!("alice:!{own}"), own.to_owned(), None, true),
            (format!("bob:{other}"), own.to_owned(), None, true),
        ] {
            let files = BTreeMap::from([
                ("backup/user.passwd".into(), passwd),
                ("backup/shadow".into(), shadow),
            ]);
            let result =
                read_account_credential("alice", &files, &["backup/user.passwd", "backup/shadow"]);
            assert_eq!(result.is_err(), held);
            assert_eq!(result.ok().flatten().map(|(value, _)| value), want);
        }
    }

    #[test]
    fn native_database_members_hold_both_source_plans() {
        for (marker, config, member) in [
            ("cp/alice", "DNS=alice.example.test", "mysql/alice_app.sql"),
            (
                "backup/user.conf",
                "username=alice\ndomain=alice.example.test",
                "backup/alice_app.sql",
            ),
        ] {
            let inputs = ArchiveSourceInputs {
                files: BTreeMap::from([(marker.into(), config.into())]),
                tree_paths: vec![member.into()],
                ..Default::default()
            };
            let plan = build_migration_plan(
                "alice",
                "root",
                "pre-mig-alice",
                &[],
                &IpRewritePlan::default(),
                &inputs,
            )
            .unwrap();
            assert!(plan.holds.iter().any(|h| h.contains("separate restore")));
            assert!(plan
                .to_agent_requests(40000, 100000, "starter", 1, 1, false)
                .is_err());
        }
    }

    #[test]
    fn refuses_mixed_account_metadata() {
        for other in ["cpmove-bob/cp/bob", "cpmove-bob/shadow", "backup/user.conf"] {
            let inputs = ArchiveSourceInputs {
                files: BTreeMap::from([
                    (
                        "cpmove-alice/cp/alice".into(),
                        "DOMAIN=alice.example.test".into(),
                    ),
                    (other.into(), "DOMAIN=bob.example.test".into()),
                ]),
                ..Default::default()
            };
            assert!(build_migration_plan(
                "alice",
                "root",
                "pre-mig-alice",
                &[],
                &IpRewritePlan::default(),
                &inputs
            )
            .is_err());
        }
    }

    #[test]
    fn account_wrapped_cpanel_keeps_mailbox_credentials_scoped() {
        let inputs = ArchiveSourceInputs {
            files: BTreeMap::from([
                ("alice/cp/alice".into(), "DNS=alice.example.test".into()),
                (
                    "alice/homedir/etc/alice.example.test/shadow".into(),
                    "info:$6$rounds=5000$saltsalt12345678$abcdefabcdefabcdefabcdefabcdefab:::::::"
                        .into(),
                ),
                (
                    "alice/homedir/etc/alice.example.test/quota".into(),
                    "info:2097152".into(),
                ),
            ]),
            ..Default::default()
        };
        let plan = build_migration_plan(
            "alice",
            "root",
            "pre-mig-alice",
            &["8.3".into()],
            &IpRewritePlan::default(),
            &inputs,
        )
        .unwrap();
        assert!(plan.account_password_hash.is_none());
        assert_eq!(plan.mailboxes.len(), 1);
        assert_eq!(plan.mailboxes[0].email, "info@alice.example.test");
        assert_eq!(plan.mailboxes[0].quota_mib, 2);
    }

    #[test]
    fn imports_cpanel_archive_with_passwords_subdomains_dns_mail_and_whmcs_detection() {
        let mut files = BTreeMap::new();
        files.insert(
            "cpmove-alice/version".to_string(),
            "11.122.0.14\n".to_string(),
        );
        files.insert(
            "cpmove-alice/cp/alice".to_string(),
            "DOMAIN=alice.example.test\nOWNER=seller\nPLAN=pro_nvme\nSUSPENDED=0\nDISK_LIMIT=20480\nPHP_VERSION=ea-php83\n".to_string(),
        );
        files.insert(
            "cpmove-alice/shadow".to_string(),
            "alice:$6$rounds=5000$saltsalt12345678$1234567890abcdef1234567890abcdef:19000:0:99999:7:::\n".to_string(),
        );
        files.insert(
            "cpmove-alice/shell".to_string(),
            "/usr/local/cpanel/bin/jailshell\n".to_string(),
        );
        files.insert(
            "cpmove-alice/sds2".to_string(),
            "blog=/home/alice/public_html/blog\n".to_string(),
        );
        files.insert(
            "cpmove-alice/pds".to_string(),
            "alice-alias.example.test\n".to_string(),
        );
        files.insert(
            "cpmove-alice/proftpdpasswd".to_string(),
            "deploy@alice.example.test:$1$saltsalt$1234567890123456789012:40000:40000::/home/alice/public_html/uploads:/bin/ftpsh\n".to_string(),
        );
        files.insert(
            "cpmove-alice/etc/alice.example.test/shadow".to_string(),
            "info:$6$rounds=5000$saltsalt12345678$abcdefabcdefabcdefabcdefabcdefab:::::::\n"
                .to_string(),
        );
        files.insert(
            "cpmove-alice/va/alice.example.test".to_string(),
            "sales: info@alice.example.test\n".to_string(),
        );
        files.insert(
            "cpmove-alice/dnszones/alice.example.test.db".to_string(),
            "$TTL 14400\n@ IN SOA ns1.old.test. hostmaster.alice.example.test. 2026010101 3600 600 604800 300\n@ IN A 198.51.100.10\nblog IN A 198.51.100.10\n".to_string(),
        );
        files.insert(
            "cpmove-alice/cron/alice".to_string(),
            "*/5 * * * * /usr/local/bin/ea-php83 /home/alice/public_html/billing/crons/cron.php\n"
                .to_string(),
        );
        files.insert(
            "cpmove-alice/mysql_grants.txt".to_string(),
            "alice_wp|alice_wp|*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9|localhost\nalice_shop|alice_shop|$A$005$incompatiblehash|\n".to_string(),
        );

        let inputs = ArchiveSourceInputs {
            product: None,
            version_hint: None,
            files,
            tree_paths: vec![
                "public_html/billing/configuration.php".to_string(),
                "public_html/billing/includes/whmcsfunctions.php".to_string(),
                "public_html/billing/modules/servers/cpanel/cpanel.php".to_string(),
            ],
        };
        let ip_plan = IpRewritePlan {
            old_ipv4: vec!["198.51.100.10".to_string()],
            new_ipv4: Some("203.0.113.50".to_string()),
            cutover_ttl: Some(300),
            ensure_service_subdomains: true,
            ..IpRewritePlan::default()
        };

        let plan = build_migration_plan(
            "alice",
            "root",
            "pre-mig-alice-001",
            &["8.4".to_string(), "8.3".to_string()],
            &ip_plan,
            &inputs,
        )
        .unwrap();

        assert_eq!(plan.settings.source_product, SourceProduct::Cpanel);
        assert_eq!(plan.settings.default_php.as_deref(), Some("8.3"));
        assert_eq!(plan.settings.shell, ShellMode::Jailed);
        assert_eq!(plan.owner, "seller");
        assert!(plan
            .account_password_hash
            .as_deref()
            .unwrap()
            .starts_with("$6$"));
        assert_eq!(plan.domains.len(), 3);
        assert_eq!(plan.ftp_accounts.len(), 1);
        assert_eq!(plan.mailboxes.len(), 1);
        assert_eq!(plan.forwarders.len(), 1);
        assert_eq!(plan.dns_zones.len(), 1);
        assert_eq!(plan.cron_jobs.len(), 1);
        assert_eq!(plan.cron_jobs[0].command, "/usr/bin/php8.3");
        assert_eq!(plan.whmcs_candidates.len(), 1);
        assert_eq!(plan.whmcs_candidates[0].suggested_panel_mode, "whm-2087");
        // MD5 FTP password triggers upgrade warning; MySQL 8 hash triggers hold.
        assert!(plan.warnings.iter().any(|w| w.contains("$1$/$5$")));
        assert!(plan
            .holds
            .iter()
            .any(|h| h.contains("caching_sha2_password")));
    }

    #[test]
    fn imports_directadmin_archive_with_subdomains_pointers_and_credentials() {
        let mut files = BTreeMap::new();
        files.insert(
            "backup/user.conf".to_string(),
            "username=alice\ncreator=admin\npackage=reseller_gold\ndomain=alice.example.test\nquota=10240\nphp1_release=8.4\nssh=OFF\n".to_string(),
        );
        files.insert(
            "backup/user.passwd".to_string(),
            "$y$j9T$saltsalt12345678$1234567890abcdef1234567890abcdef12345678\n".to_string(),
        );
        files.insert(
            "backup/alice.example.test/domain.conf".to_string(),
            "php1_select=8.4\nforce_ssl=yes\ndocroot=/home/alice/domains/alice.example.test/public_html\n".to_string(),
        );
        files.insert(
            "backup/alice.example.test/subdomains.list".to_string(),
            "api\n".to_string(),
        );
        files.insert(
            "backup/alice.example.test/pointers.list".to_string(),
            "alice-da.example.test=alias\n".to_string(),
        );
        files.insert(
            "backup/alice.example.test/email.passwd".to_string(),
            "support:$2y$10$mockbcryptsalt1234567890abcdefghijklmnopqrstuv\n".to_string(),
        );
        files.insert(
            "backup/alice.example.test/ftp.passwd".to_string(),
            "media=passwd=$6$rounds=5000$saltsalt12345678$1234567890abcdef1234567890abcdef&path=/home/alice/domains/alice.example.test/public_html/media\n".to_string(),
        );
        files.insert(
            "backup/alice.example.test/domain.db".to_string(),
            "$TTL 14400\nalice.example.test. IN SOA ns1.da.test. hostmaster.alice.example.test. 1 3600 600 604800 300\nalice.example.test. IN A 192.0.2.5\napi IN A 192.0.2.5\n".to_string(),
        );

        let inputs = ArchiveSourceInputs {
            product: None,
            version_hint: Some("1.67.5".to_string()),
            files,
            tree_paths: vec!["backup/user.conf".to_string()],
        };
        let ip_plan = IpRewritePlan {
            old_ipv4: vec!["192.0.2.5".to_string()],
            new_ipv4: Some("203.0.113.50".to_string()),
            cutover_ttl: Some(300),
            ensure_service_subdomains: true,
            ..IpRewritePlan::default()
        };

        let plan = build_migration_plan(
            "alice",
            "root",
            "pre-mig-alice-002",
            &["8.4".to_string()],
            &ip_plan,
            &inputs,
        )
        .unwrap();

        assert_eq!(plan.settings.source_product, SourceProduct::DirectAdmin);
        assert_eq!(plan.owner, "admin");
        assert!(plan.holds.is_empty());
        assert_eq!(plan.domains.len(), 3);
        assert!(plan.domains[0].force_https);
        assert_eq!(plan.ftp_accounts[0].username, "media@alice.example.test");
        assert_eq!(plan.mailboxes[0].email, "support@alice.example.test");
        assert_eq!(plan.dns_zones.len(), 1);

        let policy_json = serde_json::to_vec(&serde_json::json!({
            "PanelUID": 10003,
            "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999},
            "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4", "8.3"],
            "Plans": {
                "starter": {
                    "DiskMiB": 20480,
                    "Inodes": 100000,
                    "MemoryMaxMiB": 1024,
                    "MemoryHighMiB": 768,
                    "SwapMaxMiB": 0,
                    "CPUQuotaPercent": 100,
                    "TasksMax": 128,
                    "PhpBudgetMiB": 512,
                    "PhpReserveMiB": 64,
                    "PhpWorkerMiB": 64,
                    "PhpConcurrencyCap": 6,
                    "MaxShell": "jailed"
                }
            }
        }))
        .unwrap();
        let policy = crate::policy::AgentPolicy::from_json_bytes(&policy_json).unwrap();
        let mut store = crate::state::StoreSnapshot::default();
        let reqs = plan
            .to_agent_requests(40000, 100000, "starter", 1, 1, false)
            .unwrap();
        assert!(reqs.len() >= 7);
        for req in &reqs {
            let planned = crate::state::plan_mutation(&policy, &store, req).unwrap();
            let rec = planned.next_record.clone();
            if matches!(
                planned.kind,
                crate::state::MutationKind::CreateSnapshot { .. }
            ) && rec.account == "__system_snapshot__"
            {
                store.last_ops.insert(
                    "__system_snapshot__".to_string(),
                    crate::state::RecordedOp {
                        generation: rec.generation,
                        op: planned.op_name.to_string(),
                        fingerprint: planned.fingerprint.clone(),
                        completed: true,
                    },
                );
                continue;
            }
            store.last_ops.insert(
                rec.account.clone(),
                crate::state::RecordedOp {
                    generation: rec.generation,
                    op: planned.op_name.to_string(),
                    fingerprint: planned.fingerprint.clone(),
                    completed: true,
                },
            );
            for d in rec.all_domains() {
                store.domains.insert(d.domain, rec.account.clone());
            }
            store.accounts.insert(rec.account.clone(), rec);
        }
        assert_eq!(store.accounts["alice"].extra_domains.len(), 2);
        assert_eq!(
            store.accounts["alice"].dns_zones,
            vec!["alice.example.test"]
        );
    }
}
