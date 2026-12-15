use crate::Result;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

const RESERVED_ACCOUNTS: &[&str] = &[
    "root",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "_apt",
    "nobody",
    "systemd-network",
    "systemd-resolve",
    "systemd-timesync",
    "messagebus",
    "sshd",
    "postfix",
    "dovecot",
    "dovenull",
    "rspamd",
    "_rspamd",
    "pdns",
    "unbound",
    "mysql",
    "mariadb",
    "postgres",
    "pureftpd",
    "ftp",
    "clamav",
    "adios",
    "adios-panel",
    "adios-billing",
    "adios-management-nginx",
    "adios-agent",
];

/// Validates owner, plan, and legacy quota-agent account names (`1..=64` ASCII chars).
pub fn is_valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Validates a Linux tenant login and private group name (`1..=32` bytes):
/// a letter, then letters, digits or underscores. Reserved host and panel
/// service accounts are refused.
///
/// Hyphens are refused because systemd reads a hyphen in a slice name as a
/// nesting level: `adios-acct-foo-bar.slice` would sit inside account `foo`'s
/// slice and share its limits. They would also make unit names such as
/// `adios-cron-<account>-<job>.service` ambiguous between two accounts.
/// cPanel and DirectAdmin do not allow hyphens in usernames either.
pub fn validate_account_name(s: &str) -> Result<()> {
    if !(1..=32).contains(&s.len()) {
        return Err("account name must be 1..=32 bytes".into());
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return Err("account name must start with an ASCII letter".into());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err("account name may only contain letters, digits and underscores".into());
    }
    let lower = s.to_ascii_lowercase();
    if RESERVED_ACCOUNTS.contains(&lower.as_str()) {
        return Err("account name is reserved by the host system".into());
    }
    Ok(())
}

/// Validates and normalizes a DNS domain name to lowercase ASCII without trailing dot.
pub fn normalize_domain(s: &str) -> Result<String> {
    normalize_dns_name_with_underscore(s, false)
}

/// Validates and normalizes a DNS RR owner name, permitting service/TXT underscores
/// such as `_dmarc`, `default._domainkey`, `_mta-sts`, and `_smtp._tls` in non-TLD labels.
pub fn normalize_rr_owner(s: &str) -> Result<String> {
    normalize_dns_name_with_underscore(s, true)
}

fn normalize_dns_name_with_underscore(s: &str, allow_underscore: bool) -> Result<String> {
    if s.is_empty() || s.len() > 253 {
        return Err("domain length must be 1..=253 bytes".into());
    }
    let lower = s.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err("domain must contain at least two labels".into());
    }
    let last_idx = labels.len() - 1;
    for (idx, label) in labels.iter().enumerate() {
        if !(1..=63).contains(&label.len()) {
            return Err("domain label length must be 1..=63 bytes".into());
        }
        let b = label.as_bytes();
        if b[0] == b'-' || b[b.len() - 1] == b'-' {
            return Err("domain label cannot start or end with a hyphen".into());
        }
        let label_allow_us = allow_underscore && idx < last_idx;
        if !b.iter().all(|c| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || *c == b'-'
                || (label_allow_us && *c == b'_')
        }) {
            return Err("domain contains invalid characters".into());
        }
    }
    let tld = labels[last_idx];
    if tld.bytes().all(|c| c.is_ascii_digit()) {
        return Err("domain TLD cannot be all-numeric".into());
    }
    Ok(lower)
}

/// Returns true if two normalized domains are identical or one is a subdomain of the other.
pub fn domains_overlap(a: &str, b: &str) -> bool {
    a == b
        || (a.len() > b.len() && a.ends_with(b) && a.as_bytes()[a.len() - b.len() - 1] == b'.')
        || (b.len() > a.len() && b.ends_with(a) && b.as_bytes()[b.len() - a.len() - 1] == b'.')
}

/// Validates PHP major.minor strings (`^[1-9][0-9]?\.(0|[1-9][0-9]?)$`), matching `adios-fpm-plan`.
pub fn validate_php_version(s: &str) -> Result<()> {
    let Some((major, minor)) = s.split_once('.') else {
        return Err("invalid PHP version".into());
    };
    let valid_part = |part: &str, allow_zero: bool| -> bool {
        if !(1..=2).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part == "0" {
            return allow_zero;
        }
        !part.starts_with('0')
    };
    if !valid_part(major, false) || !valid_part(minor, true) {
        return Err("invalid PHP major.minor version".into());
    }
    Ok(())
}

/// Validates a lowercase hyphenated UUID string (36 bytes).
pub fn validate_uuid(s: &str) -> Result<()> {
    let b = s.as_bytes();
    let ok = b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        });
    if !ok {
        return Err("invalid lowercase UUID".into());
    }
    Ok(())
}

/// Validates a clean non-root absolute path suitable for policy roots and unit templates.
pub fn validate_abs_clean_path(s: &str) -> Result<()> {
    if !s.starts_with('/') || s == "/" || s.ends_with('/') || s.len() > 4096 {
        return Err("expected a clean non-root absolute path".into());
    }
    if s.bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b";{}$\"'\\".contains(&b))
    {
        return Err("path contains unsafe characters".into());
    }
    for segment in s[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err("path contains empty or traversal segments".into());
        }
    }
    Ok(())
}

/// Validates a safe relative document root inside an account home directory.
pub fn validate_rel_clean_path(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 512 || s.starts_with('/') || s.ends_with('/') {
        return Err("expected a non-empty relative path".into());
    }
    for segment in s.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err("relative path contains empty or traversal segments".into());
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err("relative path contains unsafe characters".into());
        }
    }
    Ok(())
}

/// Strength classification for migrated or supplied crypt shadow hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PasswordHashStrength {
    Strong,
    LegacyUpgradeRecommended,
}

/// Validates and classifies a crypt hash (`$argon2id$`, `$y$`, `$6$`, `$2a$`/`$2b$`/`$2y$`,
/// or legacy `$5$`/`$1$` accepted for zero-downtime panel migrations).
pub fn classify_password_hash(s: &str) -> Result<PasswordHashStrength> {
    if !(16..=256).contains(&s.len()) {
        return Err("password hash length out of range".into());
    }
    if !s.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b':') {
        return Err("password hash contains invalid characters".into());
    }
    let has_three_dollar_parts = s.split('$').count() >= 4;
    if !has_three_dollar_parts {
        return Err("malformed modular crypt password hash".into());
    }
    if s.starts_with("$argon2id$")
        || s.starts_with("$y$")
        || s.starts_with("$6$")
        || s.starts_with("$2a$")
        || s.starts_with("$2b$")
        || s.starts_with("$2y$")
    {
        Ok(PasswordHashStrength::Strong)
    } else if s.starts_with("$5$") || s.starts_with("$1$") {
        Ok(PasswordHashStrength::LegacyUpgradeRecommended)
    } else {
        Err(
            "unsupported password hash scheme (expected argon2id, yescrypt, sha512, bcrypt, sha256, or md5-crypt)"
                .into(),
        )
    }
}

/// Validates a Linux/FTP/mail modular crypt password hash string.
/// Rejects plaintext passwords, DES crypt, and separator/control characters.
pub fn validate_password_hash(s: &str) -> Result<()> {
    let _ = classify_password_hash(s)?;
    Ok(())
}

/// Validates a pre-migration snapshot identifier (`[A-Za-z0-9_.-]`, 4..=64 chars).
pub fn validate_snapshot_id(s: &str) -> Result<()> {
    if !(4..=64).contains(&s.len())
        || !s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err("invalid snapshot identifier".into());
    }
    Ok(())
}

/// Validates a single OpenSSH public key line without key options or control characters.
pub fn validate_ssh_key(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 8192 {
        return Err("SSH public key length out of range".into());
    }
    if s.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err("SSH public key contains control or non-ASCII characters".into());
    }
    let mut parts = s.split_ascii_whitespace();
    let Some(algo) = parts.next() else {
        return Err("empty SSH public key".into());
    };
    if !matches!(
        algo,
        "ssh-ed25519"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "ssh-rsa"
    ) {
        return Err("unsupported SSH public key algorithm".into());
    }
    let Some(blob) = parts.next() else {
        return Err("missing SSH public key material".into());
    };
    if blob.len() < 16
        || !blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err("invalid SSH public key base64 payload".into());
    }
    Ok(())
}

fn validate_pem_blocks(
    pem: &str,
    max_bytes: usize,
    allowed_labels: &[&str],
    min_blocks: usize,
    max_blocks: usize,
) -> Result<()> {
    if pem.is_empty() || pem.len() > max_bytes {
        return Err("PEM payload length out of bounds".into());
    }
    if pem
        .bytes()
        .any(|b| b == 0 || (!(0x20..0x7f).contains(&b) && b != b'\n' && b != b'\r'))
    {
        return Err("PEM contains invalid or control characters".into());
    }
    let mut blocks = 0usize;
    let mut active_label: Option<&str> = None;
    let mut body_len = 0usize;

    for raw in pem.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(label) = active_label {
            if let Some(end_label) = line
                .strip_prefix("-----END ")
                .and_then(|s| s.strip_suffix("-----"))
            {
                if end_label != label || body_len == 0 {
                    return Err("mismatched or empty PEM block".into());
                }
                active_label = None;
                body_len = 0;
                blocks += 1;
            } else if line
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
            {
                body_len += line.len();
            } else {
                return Err("PEM body contains non-base64 characters".into());
            }
        } else if let Some(start_label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            if !allowed_labels.contains(&start_label) {
                return Err("unsupported PEM block type".into());
            }
            active_label = Some(start_label);
            body_len = 0;
        } else {
            return Err("unexpected data outside PEM block".into());
        }
    }
    if active_label.is_some() || blocks < min_blocks || blocks > max_blocks {
        return Err("incomplete or unexpected number of PEM blocks".into());
    }
    Ok(())
}

/// Validates one or more PEM X.509 certificates (up to 256 KiB).
pub fn validate_pem_cert_chain(pem: &str) -> Result<()> {
    validate_pem_blocks(pem, 256 * 1024, &["CERTIFICATE"], 1, 16)
}

/// Validates a single PEM private key block (up to 32 KiB).
pub fn validate_pem_private_key(pem: &str) -> Result<()> {
    validate_pem_blocks(
        pem,
        32 * 1024,
        &["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"],
        1,
        1,
    )
}

/// Validates a safe HTTP/HTTPS redirect target URL for nginx `return 301|302 <url>;`.
pub fn validate_redirect_url(url: &str) -> Result<()> {
    if url.is_empty() || url.len() > 512 {
        return Err("redirect URL length out of bounds".into());
    }
    if url
        .bytes()
        .any(|b| !(0x21..=0x7e).contains(&b) || b";{}$\"'\\".contains(&b))
    {
        return Err("redirect URL contains unsafe characters".into());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or("redirect URL must use http:// or https://")?;
    let host_port = rest.split('/').next().unwrap_or("");
    let host = match host_port.split_once(':') {
        Some((h, port_str)) => {
            let port: u16 = port_str.parse().map_err(|_| "invalid redirect port")?;
            if port == 0 {
                return Err("redirect port cannot be zero".into());
            }
            h
        }
        None => host_port,
    };
    normalize_domain(host)?;
    Ok(())
}

/// Validates and normalizes an IPv4 or IPv6 CIDR string (e.g. `192.0.2.0/24`).
pub fn validate_cidr(cidr: &str) -> Result<String> {
    let (addr_str, prefix_str) = cidr
        .split_once('/')
        .ok_or("CIDR must include /prefix length")?;
    let addr: IpAddr = addr_str.parse().map_err(|_| "invalid IP address in CIDR")?;
    let prefix: u8 = prefix_str.parse().map_err(|_| "invalid CIDR prefix")?;
    let max_prefix = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err("CIDR prefix length out of range".into());
    }
    Ok(format!("{addr}/{prefix}"))
}

/// Outcome of validating local `/etc/nsswitch.conf`, `/etc/passwd`, and `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NssCheckResult {
    pub known_passwd_uid: String,
    pub known_group_gid: String,
    pub already_provisioned_exact: bool,
}

/// Verifies that `/etc/nsswitch.conf` uses local `files` only for `passwd` and `group`,
/// matching `cmd/adios-account-id/preflight.go`.
pub fn check_nsswitch_files_only(config: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(config).map_err(|_| "nsswitch.conf is not valid UTF-8")?;
    let mut saw_passwd = false;
    let mut saw_group = false;
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("");
        let Some((name, sources)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name != "passwd" && name != "group" {
            continue;
        }
        if sources.trim() != "files" {
            return Err(format!("cannot verify availability for {name} NSS configuration").into());
        }
        if name == "passwd" {
            if saw_passwd {
                return Err("duplicate passwd NSS configuration".into());
            }
            saw_passwd = true;
        } else {
            if saw_group {
                return Err("duplicate group NSS configuration".into());
            }
            saw_group = true;
        }
    }
    if !saw_passwd || !saw_group {
        return Err("missing passwd or group NSS configuration".into());
    }
    Ok(())
}

/// Re-checks `/etc/nsswitch.conf`, `/etc/passwd`, and `/etc/group` at account creation time.
/// When `allow_existing_exact` is true, permits an interrupted retry only if BOTH `passwd`
/// and `group` already record `(account, uid, uid)` with no conflicting entries.
pub fn check_local_identity_databases(
    nsswitch: &[u8],
    passwd: &[u8],
    group: &[u8],
    account: &str,
    uid: u32,
    allow_existing_exact: bool,
) -> Result<NssCheckResult> {
    validate_account_name(account)?;
    check_nsswitch_files_only(nsswitch)?;

    let passwd_text = std::str::from_utf8(passwd).map_err(|_| "passwd is not valid UTF-8")?;
    let group_text = std::str::from_utf8(group).map_err(|_| "group is not valid UTF-8")?;

    let mut known_passwd_uid = String::new();
    let mut passwd_exact = false;
    for (idx, line) in passwd_text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() != 7 || cols[0].is_empty() {
            return Err(format!("invalid passwd record on line {}", idx + 1).into());
        }
        let row_uid: u32 = cols[2]
            .parse()
            .map_err(|_| format!("invalid passwd UID on line {}", idx + 1))?;
        let row_gid: u32 = cols[3]
            .parse()
            .map_err(|_| format!("invalid passwd primary GID on line {}", idx + 1))?;
        if known_passwd_uid.is_empty() {
            known_passwd_uid = row_uid.to_string();
        }
        if cols[0] == account && row_uid == uid && row_gid == uid && allow_existing_exact {
            passwd_exact = true;
            continue;
        }
        if cols[0] == account || row_uid == uid {
            return Err("reserved account name or UID already in passwd".into());
        }
        if row_gid == uid {
            return Err("proposed group ID is already a user's primary GID".into());
        }
    }
    if known_passwd_uid.is_empty() {
        return Err("cannot verify empty passwd database".into());
    }

    let mut known_group_gid = String::new();
    let mut group_exact = false;
    for (idx, line) in group_text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() != 4 || cols[0].is_empty() {
            return Err(format!("invalid group record on line {}", idx + 1).into());
        }
        let row_gid: u32 = cols[2]
            .parse()
            .map_err(|_| format!("invalid group ID on line {}", idx + 1))?;
        if known_group_gid.is_empty() {
            known_group_gid = row_gid.to_string();
        }
        if cols[0] == account && row_gid == uid && allow_existing_exact {
            group_exact = true;
        } else if cols[0] == account || row_gid == uid {
            return Err("reserved group name or GID already in group".into());
        }
        if cols[3].split(',').any(|member| member == account) {
            return Err("reserved login already appears in a group membership".into());
        }
    }
    if known_group_gid.is_empty() {
        return Err("cannot verify empty group database".into());
    }
    if passwd_exact != group_exact {
        return Err("half-created passwd/group state requires operator review".into());
    }
    Ok(NssCheckResult {
        known_passwd_uid,
        known_group_gid,
        already_provisioned_exact: passwd_exact && group_exact,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_account_names_strictly() {
        assert!(validate_account_name("alice").is_ok());
        assert!(validate_account_name("tenant_01a").is_ok());
        // A hyphen would nest `foo-bar`'s slice inside `foo`'s.
        assert!(validate_account_name("foo-bar").is_err());
        assert!(validate_account_name("tenant_01-a").is_err());
        assert!(validate_account_name("01234").is_err());
        assert!(validate_account_name("root").is_err());
        assert!(validate_account_name("adios-panel").is_err());
        assert!(validate_account_name("a.b").is_err());
        assert!(validate_account_name(&"a".repeat(33)).is_err());
    }

    #[test]
    fn normalizes_and_detects_domain_takeovers() {
        assert_eq!(normalize_domain("Example.TEST").unwrap(), "example.test");
        assert!(normalize_domain("localhost").is_err());
        assert!(normalize_domain("192.0.2.1").is_err());
        assert!(normalize_domain("-bad.test").is_err());
        assert!(domains_overlap("example.test", "sub.example.test"));
        assert!(domains_overlap("sub.example.test", "example.test"));
        assert!(!domains_overlap("notexample.test", "example.test"));
    }

    #[test]
    fn validates_hashes_keys_and_paths() {
        assert_eq!(
            classify_password_hash("$argon2id$v=19$m=65536,t=3,p=1$salt$hash").unwrap(),
            PasswordHashStrength::Strong
        );
        assert_eq!(
            classify_password_hash("$2y$10$mockbcryptsalt1234567890abcdefghijklmnopqrstuv")
                .unwrap(),
            PasswordHashStrength::Strong
        );
        assert_eq!(
            classify_password_hash("$1$saltsalt$1234567890123456789012").unwrap(),
            PasswordHashStrength::LegacyUpgradeRecommended
        );
        assert!(validate_password_hash("plaintext").is_err());
        assert!(validate_password_hash("$1$md5hash$abc").is_err());
        assert!(validate_password_hash("$argon2id$bad:colon").is_err());
        assert!(validate_snapshot_id("pre-mig-alice-001").is_ok());
        assert!(validate_snapshot_id("../bad").is_err());

        assert!(validate_ssh_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyPayloadHere user@host"
        )
        .is_ok());
        assert!(validate_ssh_key(
            "command=\"/bin/sh\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyPayloadHere"
        )
        .is_err());

        assert!(validate_abs_clean_path("/home").is_ok());
        assert!(validate_abs_clean_path("/").is_err());
        assert!(validate_abs_clean_path("/home/../etc").is_err());
        assert!(validate_rel_clean_path("public_html").is_ok());
        assert!(validate_rel_clean_path("domains/a.test/public_html").is_ok());
        assert!(validate_rel_clean_path("../outside").is_err());
    }

    #[test]
    fn checks_local_nss_databases_and_resume() {
        let nss = b"passwd: files\ngroup: files\n";
        let passwd = b"root:x:0:0:root:/root:/bin/sh\n";
        let group = b"root:x:0:\n";

        let fresh =
            check_local_identity_databases(nss, passwd, group, "alice", 40000, false).unwrap();
        assert!(!fresh.already_provisioned_exact);

        let passwd_with_alice =
            b"root:x:0:0:root:/root:/bin/sh\nalice:x:40000:40000::/home/alice:/usr/sbin/nologin\n";
        let group_with_alice = b"root:x:0:\nalice:x:40000:\n";

        assert!(check_local_identity_databases(
            nss,
            passwd_with_alice,
            group_with_alice,
            "alice",
            40000,
            false
        )
        .is_err());
        let resumed = check_local_identity_databases(
            nss,
            passwd_with_alice,
            group_with_alice,
            "alice",
            40000,
            true,
        )
        .unwrap();
        assert!(resumed.already_provisioned_exact);

        // Mismatched group must fail even on retry.
        assert!(check_local_identity_databases(
            nss,
            passwd_with_alice,
            group,
            "alice",
            40000,
            true
        )
        .is_err());
    }

    #[test]
    fn validates_pem_redirect_and_cidr() {
        let cert = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49\n-----END PRIVATE KEY-----\n";
        assert!(validate_pem_cert_chain(cert).is_ok());
        assert!(validate_pem_cert_chain(key).is_err());
        assert!(validate_pem_private_key(key).is_ok());
        assert!(validate_pem_private_key(cert).is_err());

        assert!(validate_redirect_url("https://target.example.test/path?ok=1").is_ok());
        assert!(validate_redirect_url("https://target.example.test/;bad").is_err());
        assert!(validate_redirect_url("javascript:alert(1)").is_err());

        assert_eq!(validate_cidr("192.0.2.1/32").unwrap(), "192.0.2.1/32");
        assert_eq!(validate_cidr("2001:db8::1/64").unwrap(), "2001:db8::1/64");
        assert!(validate_cidr("192.0.2.1/33").is_err());
        assert!(validate_cidr("192.0.2.1").is_err());
    }
}
