use crate::validate::{
    normalize_domain, validate_account_name, validate_password_hash, validate_rel_clean_path,
};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct FtpAccountSpec {
    pub username: String,
    pub password_hash: String,
    #[serde(default = "default_ftp_home")]
    pub rel_home: String,
    #[serde(default, rename = "QuotaMiB")]
    pub quota_mib: u32,
}

fn default_ftp_home() -> String {
    ".".to_string()
}

pub fn validate_ftp_login(login: &str) -> Result<()> {
    if !(1..=64).contains(&login.len()) {
        return Err("FTP login length must be 1..=64 bytes".into());
    }
    if login == "root" || login == "anonymous" || login == "ftp" {
        return Err("reserved FTP login name rejected".into());
    }
    if !login
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
    {
        return Err("FTP login contains unsupported characters".into());
    }
    Ok(())
}

/// Validates and renders Pure-FTPd virtual passwd entries (`pure-pw mkdb` format) strictly
/// confined within `/home/<account>`, preserving migrated crypt/sha512/bcrypt password hashes.
pub fn render_pureftpd_passwd(
    account: &str,
    uid: u32,
    home_base: &str,
    specs: &[FtpAccountSpec],
) -> Result<String> {
    validate_account_name(account)?;
    if specs.len() > 256 {
        return Err("too many FTP accounts for single account".into());
    }
    let mut seen = HashSet::new();
    let mut out = String::new();
    for spec in specs {
        validate_ftp_login(&spec.username)?;
        if !seen.insert(spec.username.as_str()) {
            return Err("duplicate FTP username".into());
        }
        validate_password_hash(&spec.password_hash)?;
        let dir = if spec.rel_home == "." {
            format!("{home_base}/{account}/./")
        } else {
            validate_rel_clean_path(&spec.rel_home)?;
            format!("{home_base}/{account}/{}/./", spec.rel_home)
        };
        let quota_col = if spec.quota_mib > 0 {
            (u64::from(spec.quota_mib) * 1024 * 1024).to_string()
        } else {
            String::new()
        };
        // Format: account:password:uid:gid:gecos:dir:ul_bw:dl_bw:ul_ratio:dl_ratio:max_conn:files_quota:size_quota:...
        out.push_str(&format!(
            "{}:{}:{uid}:{uid}::{dir}:::::::{quota_col}:::::\n",
            spec.username, spec.password_hash
        ));
    }
    Ok(out)
}

/// Checks the name of an FTP account added in the panel: `name@domain` in
/// lowercase on one of the account's own domains. Domains belong to one
/// account only, so such a login never collides with another account's, and
/// it can sign in to the panel.
pub fn validate_new_ftp_login(login: &str, owned_domains: &[String]) -> Result<()> {
    validate_ftp_login(login)?;
    let (local, domain) = login
        .split_once('@')
        .ok_or("an FTP login is name@domain, on one of the account's domains")?;
    if local.is_empty()
        || local.starts_with(['.', '-'])
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    {
        return Err(
            "the name before @ may have lowercase letters, digits, dots, dashes and underscores"
                .into(),
        );
    }
    let norm = normalize_domain(domain)?;
    if norm != domain {
        return Err("write the FTP login's domain in lowercase".into());
    }
    if !owned_domains.iter().any(|d| d == &norm) {
        return Err("the FTP login's domain does not belong to the account".into());
    }
    Ok(())
}

/// A change to one FTP account in the Pure-FTPd passwd file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FtpEdit {
    /// Adds the account with this rendered line.
    Add(String),
    Delete,
    /// Gives the account this password hash.
    SetHash(String),
}

/// Applies one change to the text of the Pure-FTPd passwd file, which holds
/// every account's FTP logins. Only the line of `login` with this account's
/// UID changes; a login another UID holds is refused, and every other line
/// stays as it was.
pub fn edit_pureftpd_passwd(text: &str, uid: u32, login: &str, edit: &FtpEdit) -> Result<String> {
    validate_ftp_login(login)?;
    let uid_col = uid.to_string();
    let mut out = String::with_capacity(text.len() + 256);
    let mut found = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.splitn(4, ':').collect();
        if cols[0] != login {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if cols.get(2) != Some(&uid_col.as_str()) {
            return Err("this FTP login belongs to another account".into());
        }
        if found {
            continue; // a second line for the login: drop it
        }
        found = true;
        match edit {
            FtpEdit::Add(new_line) => {
                out.push_str(new_line.trim_end_matches('\n'));
                out.push('\n');
            }
            FtpEdit::Delete => {}
            FtpEdit::SetHash(hash) => {
                validate_password_hash(hash)?;
                let rest = line
                    .splitn(3, ':')
                    .nth(2)
                    .ok_or("malformed line in the FTP passwd file")?;
                out.push_str(&format!("{login}:{hash}:{rest}\n"));
            }
        }
    }
    if !found {
        match edit {
            FtpEdit::Add(new_line) => {
                out.push_str(new_line.trim_end_matches('\n'));
                out.push('\n');
            }
            FtpEdit::Delete => {}
            FtpEdit::SetHash(_) => {
                return Err("this FTP login is missing from the FTP server's list".into());
            }
        }
    }
    Ok(out)
}

/// One FTP account as the panel shows it, without its password hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FtpEntryInfo {
    pub login: String,
    /// Its folder in the home; "." is the whole home.
    pub folder: String,
    /// Its disk quota; 0 for none.
    pub quota_mib: u64,
}

/// The FTP accounts of one account in the Pure-FTPd passwd file: lines with
/// its UID and a folder in its home. Lines whose folder is not a clean path
/// in the home are left out.
pub fn parse_pureftpd_entries(
    text: &str,
    uid: u32,
    home_base: &str,
    account: &str,
) -> Vec<FtpEntryInfo> {
    let uid_col = uid.to_string();
    let home = format!("{home_base}/{account}/");
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() < 6 || cols[2] != uid_col {
            continue;
        }
        let Some(rest) = cols[5].strip_prefix(&home) else {
            continue;
        };
        let folder = rest
            .strip_suffix("./")
            .unwrap_or(rest)
            .trim_end_matches('/');
        let folder = if folder.is_empty() { "." } else { folder };
        if folder != "." && validate_rel_clean_path(folder).is_err() {
            continue;
        }
        let quota_mib = cols
            .get(12)
            .and_then(|q| q.parse::<u64>().ok())
            .map_or(0, |b| b / (1024 * 1024));
        out.push(FtpEntryInfo {
            login: cols[0].to_string(),
            folder: folder.to_string(),
            quota_mib,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "$6$rounds=5000$saltsalt$1234567890abcdef1234567890abcdef";

    #[test]
    fn new_ftp_logins_are_lowercase_addresses_on_own_domains() {
        let own = vec![
            "alice.example".to_string(),
            "shop.alice.example".to_string(),
        ];
        for ok in ["deploy@alice.example", "a.b_c-1@shop.alice.example"] {
            assert!(validate_new_ftp_login(ok, &own).is_ok(), "{ok}");
        }
        for bad in [
            "deploy",
            "Deploy@alice.example",
            "deploy@Alice.example",
            "deploy@bob.example",
            "@alice.example",
            ".x@alice.example",
            "-x@alice.example",
            "a..b@alice.example",
            "a+b@alice.example",
            "a@b@alice.example",
            "root",
        ] {
            assert!(validate_new_ftp_login(bad, &own).is_err(), "{bad}");
        }
    }

    #[test]
    fn edits_only_the_accounts_own_ftp_line() {
        let text =
            "deploy@alice.example:$6$a$b:40000:40000::/home/alice/public_html/./::::::::::::\n\
                    shared:$6$c$d:40001:40001::/home/bob/./::::::::::::\n\
                    \n\
                    other@alice.example:$6$e$f:40000:40000::/home/alice/./::::::::::::\n";
        let added = render_pureftpd_passwd(
            "alice",
            40000,
            "/home",
            &[FtpAccountSpec {
                username: "new@alice.example".into(),
                password_hash: HASH.into(),
                rel_home: "public_html/new".into(),
                quota_mib: 0,
            }],
        )
        .unwrap();
        let out =
            edit_pureftpd_passwd(text, 40000, "new@alice.example", &FtpEdit::Add(added)).unwrap();
        assert_eq!(out.lines().count(), 4, "{out}");
        assert!(out.ends_with(&format!(
            "\nnew@alice.example:{HASH}:40000:40000::/home/alice/public_html/new/./{}\n",
            ":".repeat(12)
        )));
        assert!(out.contains("shared:$6$c$d:40001:40001::/home/bob/./"));

        let out = edit_pureftpd_passwd(
            text,
            40000,
            "deploy@alice.example",
            &FtpEdit::SetHash(HASH.into()),
        )
        .unwrap();
        assert!(out.starts_with(&format!(
            "deploy@alice.example:{HASH}:40000:40000::/home/alice/public_html/./:"
        )));
        assert!(!out.contains("$6$a$b"));
        assert!(out.contains("$6$e$f"), "other lines keep their hashes");

        let out =
            edit_pureftpd_passwd(text, 40000, "deploy@alice.example", &FtpEdit::Delete).unwrap();
        assert!(!out.contains("deploy@alice.example") && out.contains("other@alice.example"));
        // Deleting what is gone changes nothing.
        assert_eq!(
            edit_pureftpd_passwd(&out, 40000, "deploy@alice.example", &FtpEdit::Delete).unwrap(),
            out
        );

        // Another account's login is never touched.
        for edit in [
            FtpEdit::Delete,
            FtpEdit::SetHash(HASH.into()),
            FtpEdit::Add("shared:x:40000:40000::/home/alice/./::::::::::::".into()),
        ] {
            assert!(edit_pureftpd_passwd(text, 40000, "shared", &edit).is_err());
        }
        assert!(edit_pureftpd_passwd(
            text,
            40000,
            "gone@alice.example",
            &FtpEdit::SetHash(HASH.into())
        )
        .is_err());
        assert!(edit_pureftpd_passwd(
            text,
            40000,
            "deploy@alice.example",
            &FtpEdit::SetHash("plain:text".into())
        )
        .is_err());
    }

    #[test]
    fn lists_ftp_accounts_without_hashes() {
        let text = "deploy@alice.example:$6$a$b:40000:40000::/home/alice/public_html/./:::::::524288000:::::\n\
                    whole:$6$a$b:40000:40000::/home/alice/./::::::::::::\n\
                    odd:$6$a$b:40000:40000::/home/alice/my files/./::::::::::::\n\
                    elsewhere:$6$a$b:40000:40000::/home/bob/./::::::::::::\n\
                    bobs:$6$c$d:40001:40001::/home/bob/./::::::::::::\n";
        let got = parse_pureftpd_entries(text, 40000, "/home", "alice");
        assert_eq!(
            got,
            vec![
                FtpEntryInfo {
                    login: "deploy@alice.example".into(),
                    folder: "public_html".into(),
                    quota_mib: 500
                },
                FtpEntryInfo {
                    login: "whole".into(),
                    folder: ".".into(),
                    quota_mib: 0
                },
            ]
        );
        assert!(!serde_json::to_string(&got).unwrap().contains("$6$"));
    }

    #[test]
    fn renders_chrooted_pureftpd_entries_preserving_old_hashes() {
        let rendered = render_pureftpd_passwd(
            "alice",
            40000,
            "/home",
            &[FtpAccountSpec {
                username: "deploy@alice.example.test".to_string(),
                password_hash: "$6$rounds=5000$saltsalt$1234567890abcdef1234567890abcdef"
                    .to_string(),
                rel_home: "public_html/uploads".to_string(),
                quota_mib: 500,
            }],
        )
        .unwrap();
        assert!(rendered.contains("deploy@alice.example.test:$6$rounds=5000$"));
        assert!(rendered.contains(":/home/alice/public_html/uploads/./:"));
        assert!(rendered.contains(":524288000:::::"));

        assert!(render_pureftpd_passwd(
            "alice",
            40000,
            "/home",
            &[FtpAccountSpec {
                username: "bad".to_string(),
                password_hash: "$6$rounds=5000$saltsalt$1234567890abcdef1234567890abcdef"
                    .to_string(),
                rel_home: "../../etc".to_string(),
                quota_mib: 0,
            }],
        )
        .is_err());
    }
}
