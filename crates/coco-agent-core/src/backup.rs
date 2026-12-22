use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ARCHIVE_ENTRIES: usize = 200_000;
pub const MAX_ARCHIVE_MEMBER_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const MAX_ARCHIVE_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceProduct {
    Cpanel,
    DirectAdmin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    Regular,
    Directory,
    Symlink,
    Hardlink,
    Special,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ArchiveEntryMeta {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackupCategory {
    AccountMeta,
    PlansAndLimits,
    Credentials,
    HomeFiles,
    Domains,
    PhpAndWeb,
    Mailboxes,
    MailRouting,
    Dns,
    Databases,
    Tls,
    CronAndFtp,
    Webmail,
    BandwidthHistory,
    Logs,
    ExternalOrReview,
    UnsupportedLegacy,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CategoryStatus {
    Present,
    ExplicitlyEmpty,
    Omitted,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct BackupManifest {
    pub source_product: SourceProduct,
    pub source_version: Option<String>,
    pub embedded_account: String,
    pub embedded_owner: String,
    pub is_reseller: bool,
    pub entries_checked: usize,
    pub total_unpacked_bytes: u64,
    pub categories: BTreeMap<BackupCategory, CategoryStatus>,
    pub unknown_members: Vec<String>,
    pub unsupported_members: Vec<String>,
    pub hold_reasons: Vec<String>,
}

fn validate_safe_relative_archive_path(path: &str, kind: EntryKind) -> Result<Vec<&str>> {
    if path.is_empty() || path.len() > 1024 || path.starts_with('/') || path.contains('\0') {
        return Err("archive entry uses empty, oversized, absolute, or NUL path".into());
    }
    let trimmed = path.trim_end_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("archive entry escapes staging root via '..'".into());
        }
        parts.push(seg);
    }
    if parts.is_empty() && kind != EntryKind::Directory {
        return Err("archive entry resolves to empty path".into());
    }
    Ok(parts)
}

fn validate_link_stays_in_staging(entry_parts: &[&str], target: &str) -> Result<()> {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') {
        return Err("archive link target is empty, absolute, or contains NUL".into());
    }
    let mut depth: isize = entry_parts.len().saturating_sub(1) as isize;
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            depth -= 1;
            if depth < 0 {
                return Err("archive link target escapes staging root".into());
            }
        } else {
            depth += 1;
        }
    }
    Ok(())
}

fn classify_cpanel_member(top: &str, full_norm: &str) -> BackupCategory {
    match top {
        "cp"
        | "suspended"
        | "suspendinfo"
        | "resellerconfig"
        | "version"
        | "cpuser_feature_cache"
        | "features"
        | "meta" => BackupCategory::AccountMeta,
        "resellerpackages" | "resellerfeatures" | "quota" => BackupCategory::PlansAndLimits,
        "shadow" | "shell" | "ssh" | ".ssh" => BackupCategory::Credentials,
        "etc" => {
            if full_norm.ends_with("/passwd")
                || full_norm.ends_with("/shadow")
                || full_norm.contains("/@pwcache")
            {
                BackupCategory::Credentials
            } else {
                BackupCategory::MailRouting
            }
        }
        "homedir" | "homedir_paths" | "nobodyfiles" | "userconfig" => {
            if full_norm.contains("/mail/") || full_norm.ends_with("/mail") {
                BackupCategory::Mailboxes
            } else {
                BackupCategory::HomeFiles
            }
        }
        "userdata" | "httpfiles" => BackupCategory::PhpAndWeb,
        "addons" | "pds" | "sds" | "sds2" => BackupCategory::Domains,
        "va" | "vad" | "vf" | "domainkeys" => BackupCategory::MailRouting,
        "dnszones" | "dnssec_keys" | "ips" => BackupCategory::Dns,
        "mysql"
        | "mysql.sql"
        | "psql"
        | "psql_users.sql"
        | "psql_grants.sql"
        | "mysql_host_notes.json"
        | "mysql-timestamps"
        | "dbusers" => BackupCategory::Databases,
        "apache_tls" | "ssl" | "sslcerts" | "sslkeys" | "has_sslstorage" | "sslstorage"
        | "ssl_storage" | "autossl.json" => BackupCategory::Tls,
        "cron" | "proftpdpasswd" => BackupCategory::CronAndFtp,
        "horde" | "roundcube" | "squirrelmail" => BackupCategory::Webmail,
        "bandwidth" | "bandwidth_db" | "bandwidth_db.json" | "bandwidth_db.data.json" => {
            BackupCategory::BandwidthHistory
        }
        "logs" | "rawlogs" => BackupCategory::Logs,
        "customizations" | "locale" | "ccs" | "authnlinks" | "digestshadow" | "webcalls.json" => {
            BackupCategory::ExternalOrReview
        }
        "counters" | "mm" | "mma" | "mms" => BackupCategory::UnsupportedLegacy,
        _ => BackupCategory::Unknown,
    }
}

fn classify_directadmin_domain_file(file: &str) -> BackupCategory {
    match file {
        "domain.conf"
        | "subdomains.list"
        | "pointers.list"
        | "domain_pointers.list"
        | "parked.list" => BackupCategory::Domains,
        "httpd.conf" | "nginx.conf" | "openlitespeed.conf" | "custom_httpd.conf" | "php.conf" => {
            BackupCategory::PhpAndWeb
        }
        "domain.db" => BackupCategory::Dns,
        f if f.ends_with(".cert")
            || f.ends_with(".cert.combined")
            || f.ends_with(".key")
            || f.ends_with(".cacert")
            || f.ends_with(".san_config")
            || f.ends_with(".acme.conf") =>
        {
            BackupCategory::Tls
        }
        f if f.starts_with("ftp") || f.contains("crontab") => BackupCategory::CronAndFtp,
        f if f.starts_with("email")
            || f == "aliases"
            || f.starts_with("autoresponder")
            || f.starts_with("vacation")
            || f.starts_with("filter")
            || f.starts_with("dkim") =>
        {
            BackupCategory::MailRouting
        }
        "bandwidth.tally" => BackupCategory::BandwidthHistory,
        _ => BackupCategory::AccountMeta,
    }
}

fn classify_directadmin_member(parts: &[&str]) -> BackupCategory {
    match parts {
        ["backup", file] => match *file {
            "user.conf"
            | "reseller.conf"
            | "admin.conf"
            | "user_info.conf"
            | "custom_package_items.conf"
            | "ticket.conf"
            | "user_ip.list"
            | "ip.list"
            | "backup_options.list"
            | "user_suspension" => BackupCategory::AccountMeta,
            "user.passwd" | "shadow" | "ssh_keys" | "login_keys" => BackupCategory::Credentials,
            "packages.list" | "user.usage" | "reseller.usage" | "reseller_alloc.conf" => {
                BackupCategory::PlansAndLimits
            }
            "domains.list" | "subdomains.list" | "pointers.list" | "domain_pointers.list" => {
                BackupCategory::Domains
            }
            f if f.starts_with("email") || f.contains("vacation") || f.contains("filter") => {
                BackupCategory::MailRouting
            }
            f if f.ends_with(".sql")
                || f.ends_with(".sql.gz")
                || f.ends_with(".sql.zst")
                || f.starts_with("mysql") =>
            {
                BackupCategory::Databases
            }
            f if f.contains("crontab") || f.contains("ftp") => BackupCategory::CronAndFtp,
            _ => BackupCategory::AccountMeta,
        },
        ["backup", _domain, file, ..] => classify_directadmin_domain_file(file),
        ["domains", _, sub, ..] => match *sub {
            "public_html" | "private_html" | "public_ftp" => BackupCategory::HomeFiles,
            "logs" | "stats" | "awstats" | "webalizer" => BackupCategory::Logs,
            _ => BackupCategory::PhpAndWeb,
        },
        ["imap", ..] | ["Maildir", ..] => BackupCategory::Mailboxes,
        _ => BackupCategory::Unknown,
    }
}

/// Inspects an archive's entry table as hostile input, enforces archive-bomb & path-traversal limits,
/// classifies documented cPanel / DirectAdmin members without storing secrets, and detects missing
/// or unsupported categories before restore or cutover.
pub fn inspect_archive_manifest(
    product: SourceProduct,
    source_version: Option<String>,
    embedded_account: &str,
    embedded_owner: &str,
    is_reseller: bool,
    entries: &[ArchiveEntryMeta],
    expect_databases: bool,
) -> Result<BackupManifest> {
    if entries.len() > MAX_ARCHIVE_ENTRIES {
        return Err("archive entry count exceeds safety limit".into());
    }
    if embedded_account.is_empty() || embedded_owner.is_empty() {
        return Err("archive manifest requires verified embedded account and owner".into());
    }

    let mut total_bytes: u64 = 0;
    let mut present_cats = BTreeSet::new();
    let mut non_empty_cats = BTreeSet::new();
    let mut unknown_members = Vec::new();
    let mut unsupported_members = Vec::new();
    let mut hold_reasons = Vec::new();
    let mut saw_db_dump = false;

    for entry in entries {
        if entry.kind == EntryKind::Special {
            return Err("archive contains disallowed device, FIFO, or socket entry".into());
        }
        let parts = validate_safe_relative_archive_path(&entry.path, entry.kind)?;
        if matches!(entry.kind, EntryKind::Symlink | EntryKind::Hardlink) {
            let target = entry
                .link_target
                .as_deref()
                .ok_or("archive link missing target")?;
            validate_link_stays_in_staging(&parts, target)?;
        }
        if entry.size > MAX_ARCHIVE_MEMBER_BYTES {
            return Err("archive member exceeds maximum allowed size".into());
        }
        total_bytes = total_bytes
            .checked_add(entry.size)
            .ok_or("archive total size overflow")?;
        if total_bytes > MAX_ARCHIVE_TOTAL_BYTES {
            return Err("archive total unpacked size exceeds safety limit".into());
        }

        // Strip optional top-level archive wrapper folder (e.g. `cpmove-alice/`).
        let effective: &[&str] = match product {
            SourceProduct::Cpanel
                if parts.len() > 1
                    && (parts[0].starts_with("cpmove-") || parts[0].starts_with("backup-")) =>
            {
                &parts[1..]
            }
            _ => &parts,
        };
        if effective.is_empty() {
            continue;
        }
        let joined = effective.join("/");
        let cat = match product {
            SourceProduct::Cpanel => classify_cpanel_member(effective[0], &joined),
            SourceProduct::DirectAdmin => classify_directadmin_member(effective),
        };
        present_cats.insert(cat);
        if entry.kind == EntryKind::Regular && entry.size > 0 {
            non_empty_cats.insert(cat);
            if cat == BackupCategory::Databases
                && (joined.ends_with(".sql")
                    || joined.ends_with(".sql.gz")
                    || joined.ends_with(".sql.zst")
                    || joined.starts_with("mysql/")
                    || joined.starts_with("psql/"))
            {
                saw_db_dump = true;
            }
        }
        if cat == BackupCategory::Unknown && unknown_members.len() < 128 {
            unknown_members.push(joined.clone());
        }
        if cat == BackupCategory::UnsupportedLegacy && unsupported_members.len() < 128 {
            unsupported_members.push(joined);
        }
    }

    let mut categories = BTreeMap::new();
    for cat in [
        BackupCategory::AccountMeta,
        BackupCategory::PlansAndLimits,
        BackupCategory::Credentials,
        BackupCategory::HomeFiles,
        BackupCategory::Domains,
        BackupCategory::PhpAndWeb,
        BackupCategory::Mailboxes,
        BackupCategory::MailRouting,
        BackupCategory::Dns,
        BackupCategory::Databases,
        BackupCategory::Tls,
        BackupCategory::CronAndFtp,
        BackupCategory::Webmail,
        BackupCategory::BandwidthHistory,
        BackupCategory::Logs,
        BackupCategory::ExternalOrReview,
        BackupCategory::UnsupportedLegacy,
    ] {
        let status = if non_empty_cats.contains(&cat) {
            CategoryStatus::Present
        } else if present_cats.contains(&cat) {
            CategoryStatus::ExplicitlyEmpty
        } else {
            CategoryStatus::Omitted
        };
        categories.insert(cat, status);
    }

    if !unknown_members.is_empty() {
        categories.insert(BackupCategory::Unknown, CategoryStatus::Unknown);
        hold_reasons
            .push("archive contains unclassified members requiring disposition".to_string());
    }
    if !unsupported_members.is_empty() {
        hold_reasons
            .push("archive contains unsupported legacy counters or mailing lists".to_string());
    }
    if expect_databases && !saw_db_dump {
        hold_reasons
            .push("database migration requested without database dump in backup".to_string());
    }

    Ok(BackupManifest {
        source_product: product,
        source_version,
        embedded_account: embedded_account.to_string(),
        embedded_owner: embedded_owner.to_string(),
        is_reseller,
        entries_checked: entries.len(),
        total_unpacked_bytes: total_bytes,
        categories,
        unknown_members,
        unsupported_members,
        hold_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_hostile_traversal_escape_and_device_entries() {
        let traversal = [ArchiveEntryMeta {
            path: "cpmove-alice/../../etc/shadow".to_string(),
            kind: EntryKind::Regular,
            size: 10,
            link_target: None,
        }];
        assert!(inspect_archive_manifest(
            SourceProduct::Cpanel,
            None,
            "alice",
            "seller",
            false,
            &traversal,
            false
        )
        .is_err());

        let symlink_escape = [ArchiveEntryMeta {
            path: "cpmove-alice/homedir/link".to_string(),
            kind: EntryKind::Symlink,
            size: 0,
            link_target: Some("../../../etc/passwd".to_string()),
        }];
        assert!(inspect_archive_manifest(
            SourceProduct::Cpanel,
            None,
            "alice",
            "seller",
            false,
            &symlink_escape,
            false
        )
        .is_err());

        let device = [ArchiveEntryMeta {
            path: "cpmove-alice/homedir/dev".to_string(),
            kind: EntryKind::Special,
            size: 0,
            link_target: None,
        }];
        assert!(inspect_archive_manifest(
            SourceProduct::Cpanel,
            None,
            "alice",
            "seller",
            false,
            &device,
            false
        )
        .is_err());
    }

    #[test]
    fn classifies_partial_cpanel_backup_and_holds_missing_db_dump() {
        let entries = [
            ArchiveEntryMeta {
                path: "./".to_string(),
                kind: EntryKind::Directory,
                size: 0,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "./cpmove-alice/cp/alice".to_string(),
                kind: EntryKind::Regular,
                size: 120,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/homedir/public_html/index.php".to_string(),
                kind: EntryKind::Regular,
                size: 400,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/mysql-timestamps".to_string(),
                kind: EntryKind::Regular,
                size: 20,
                link_target: None,
            },
        ];
        let manifest = inspect_archive_manifest(
            SourceProduct::Cpanel,
            Some("11.120".to_string()),
            "alice",
            "seller",
            false,
            &entries,
            true,
        )
        .unwrap();
        assert_eq!(
            manifest.categories[&BackupCategory::HomeFiles],
            CategoryStatus::Present
        );
        assert_eq!(
            manifest.categories[&BackupCategory::Mailboxes],
            CategoryStatus::Omitted
        );
        assert!(manifest
            .hold_reasons
            .iter()
            .any(|r| r.contains("database migration")));
    }

    #[test]
    fn classifies_full_cpanel_and_modern_directadmin_members_without_unknowns() {
        let cpanel_entries = [
            ArchiveEntryMeta {
                path: "cpmove-alice/version".to_string(),
                kind: EntryKind::Regular,
                size: 16,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/etc/example.com/shadow".to_string(),
                kind: EntryKind::Regular,
                size: 120,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/userdata/example.com".to_string(),
                kind: EntryKind::Regular,
                size: 200,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/sslstorage/alice".to_string(),
                kind: EntryKind::Regular,
                size: 32,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/mysql/alice_app.sql".to_string(),
                kind: EntryKind::Regular,
                size: 4096,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/psql_users.sql".to_string(),
                kind: EntryKind::Regular,
                size: 0,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "cpmove-alice/psql_grants.sql".to_string(),
                kind: EntryKind::Regular,
                size: 0,
                link_target: None,
            },
        ];
        let cp_manifest = inspect_archive_manifest(
            SourceProduct::Cpanel,
            Some("11.122.0.14".to_string()),
            "alice",
            "root",
            false,
            &cpanel_entries,
            true,
        )
        .unwrap();
        assert!(cp_manifest.unknown_members.is_empty());
        assert!(cp_manifest.hold_reasons.is_empty());
        assert_eq!(
            cp_manifest.categories[&BackupCategory::Credentials],
            CategoryStatus::Present
        );
        assert_eq!(
            cp_manifest.categories[&BackupCategory::PhpAndWeb],
            CategoryStatus::Present
        );
        assert_eq!(
            cp_manifest.categories[&BackupCategory::Tls],
            CategoryStatus::Present
        );

        let da_entries = [
            ArchiveEntryMeta {
                path: "backup/user.conf".to_string(),
                kind: EntryKind::Regular,
                size: 300,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "backup/user.passwd".to_string(),
                kind: EntryKind::Regular,
                size: 80,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "backup/example.com/domain.db".to_string(),
                kind: EntryKind::Regular,
                size: 512,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "backup/example.com/email.passwd".to_string(),
                kind: EntryKind::Regular,
                size: 140,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "backup/example.com/ftp.passwd".to_string(),
                kind: EntryKind::Regular,
                size: 100,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "backup/example.com/domain.cert.combined".to_string(),
                kind: EntryKind::Regular,
                size: 900,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "backup/alice_wp.sql.zst".to_string(),
                kind: EntryKind::Regular,
                size: 2048,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "domains/example.com/public_html/index.php".to_string(),
                kind: EntryKind::Regular,
                size: 64,
                link_target: None,
            },
            ArchiveEntryMeta {
                path: "imap/example.com/info/Maildir/cur/1".to_string(),
                kind: EntryKind::Regular,
                size: 256,
                link_target: None,
            },
        ];
        let da_manifest = inspect_archive_manifest(
            SourceProduct::DirectAdmin,
            Some("1.67.5".to_string()),
            "alice",
            "admin",
            false,
            &da_entries,
            true,
        )
        .unwrap();
        assert!(da_manifest.unknown_members.is_empty());
        assert!(da_manifest.hold_reasons.is_empty());
        assert_eq!(
            da_manifest.categories[&BackupCategory::Dns],
            CategoryStatus::Present
        );
        assert_eq!(
            da_manifest.categories[&BackupCategory::Credentials],
            CategoryStatus::Present
        );
        assert_eq!(
            da_manifest.categories[&BackupCategory::CronAndFtp],
            CategoryStatus::Present
        );
        assert_eq!(
            da_manifest.categories[&BackupCategory::Tls],
            CategoryStatus::Present
        );
        assert_eq!(
            da_manifest.categories[&BackupCategory::Mailboxes],
            CategoryStatus::Present
        );
    }
}
