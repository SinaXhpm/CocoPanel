use crate::validate::{validate_account_name, validate_password_hash, validate_rel_clean_path};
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

#[cfg(test)]
mod tests {
    use super::*;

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
