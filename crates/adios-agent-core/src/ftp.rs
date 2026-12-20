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

/// One change to an account's FTP logins. The others keep their passwords,
/// which only the server's password file knows.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct FtpChange {
    pub username: String,
    /// Deletes the login.
    #[serde(default)]
    pub delete: bool,
    /// A crypt hash. Left out, an existing login keeps its password.
    #[serde(default)]
    pub password_hash: Option<String>,
    /// The folder the login is limited to; `.` is the home.
    #[serde(default)]
    pub rel_home: Option<String>,
    #[serde(default, rename = "QuotaMiB")]
    pub quota_mib: Option<u32>,
}

impl FtpChange {
    pub fn validate(&self) -> Result<()> {
        validate_ftp_login(&self.username)?;
        if let Some(h) = &self.password_hash {
            validate_password_hash(h)?;
        }
        match self.rel_home.as_deref() {
            None | Some(".") => Ok(()),
            Some(dir) => validate_rel_clean_path(dir),
        }
    }

    /// Makes the change in an account's list of logins.
    pub fn apply(&self, logins: &mut Vec<FtpAccountSpec>) -> Result<()> {
        let at = logins.iter().position(|l| l.username == self.username);
        if self.delete {
            if let Some(i) = at {
                logins.remove(i);
            }
            return Ok(());
        }
        let i = match at {
            Some(i) => i,
            None => {
                let hash = self
                    .password_hash
                    .clone()
                    .ok_or("a new FTP login needs a password")?;
                logins.push(FtpAccountSpec {
                    username: self.username.clone(),
                    password_hash: hash,
                    rel_home: default_ftp_home(),
                    quota_mib: 0,
                });
                logins.len() - 1
            }
        };
        let login = &mut logins[i];
        if let Some(h) = &self.password_hash {
            login.password_hash = h.clone();
        }
        if let Some(dir) = &self.rel_home {
            login.rel_home = dir.clone();
        }
        if let Some(q) = self.quota_mib {
            login.quota_mib = q;
        }
        Ok(())
    }
}

/// Gives the account its own login: its name and its system password, for
/// the whole home, as on cPanel. It is made with the account and follows
/// its password.
pub fn set_own_login(logins: &mut Vec<FtpAccountSpec>, account: &str, password_hash: &str) {
    match logins.iter_mut().find(|l| l.username == account) {
        Some(own) => own.password_hash = password_hash.to_string(),
        None => logins.insert(
            0,
            FtpAccountSpec {
                username: account.to_string(),
                password_hash: password_hash.to_string(),
                rel_home: default_ftp_home(),
                quota_mib: 0,
            },
        ),
    }
}

/// Reads one account's logins back from Pure-FTPd's password file.
pub fn parse_pureftpd_logins(
    text: &str,
    account: &str,
    uid: u32,
    home_base: &str,
) -> Vec<FtpAccountSpec> {
    let home = format!("{home_base}/{account}/");
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 13 || f[2].parse() != Ok(uid) {
                return None;
            }
            let dir = f[5].strip_prefix(&home)?.trim_end_matches("./");
            let dir = dir.trim_end_matches('/');
            Some(FtpAccountSpec {
                username: f[0].to_string(),
                password_hash: f[1].trim_start_matches('!').to_string(),
                rel_home: if dir.is_empty() { "." } else { dir }.to_string(),
                quota_mib: f[12]
                    .parse::<u64>()
                    .map_or(0, |b| (b >> 20).min(u64::from(u32::MAX)) as u32),
            })
        })
        .collect()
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
/// `locked` logins, those of a suspended account, keep their passwords but refuse them.
pub fn render_pureftpd_passwd(
    account: &str,
    uid: u32,
    home_base: &str,
    specs: &[FtpAccountSpec],
    locked: bool,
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
        // No password matches a hash that starts with an exclamation mark.
        let lock = if locked { "!" } else { "" };
        out.push_str(&format!(
            "{}:{lock}{}:{uid}:{uid}::{dir}:::::::{quota_col}:::::\n",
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
            false,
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
            false,
        )
        .is_err());
    }

    #[test]
    fn changes_one_login_and_keeps_the_others() {
        let hash = |c: char| format!("$6$saltsalt${}", c.to_string().repeat(40));
        let login = |name: &str, h: String, dir: &str, quota: u32| FtpAccountSpec {
            username: name.to_string(),
            password_hash: h,
            rel_home: dir.to_string(),
            quota_mib: quota,
        };
        let mine = vec![
            login("deploy@alice.example", hash('a'), "public_html", 500),
            login("all@alice.example", hash('b'), ".", 0),
        ];
        let file = render_pureftpd_passwd("alice", 40000, "/home", &mine, false).unwrap()
            + &render_pureftpd_passwd(
                "bob",
                40001,
                "/home",
                &[login("x@bob.example", hash('c'), "web", 0)],
                false,
            )
            .unwrap();
        let mut logins = parse_pureftpd_logins(&file, "alice", 40000, "/home");
        assert_eq!(logins, mine);
        // Suspended: no password fits, and all come back afterwards.
        let locked = render_pureftpd_passwd("alice", 40000, "/home", &mine, true).unwrap();
        assert!(locked
            .lines()
            .all(|l| l.split(':').nth(1).unwrap().starts_with("!$6$")));
        assert_eq!(
            parse_pureftpd_logins(&locked, "alice", 40000, "/home"),
            mine
        );
        // The account's own login is made once and follows its password.
        let mut own = logins.clone();
        set_own_login(&mut own, "alice", &hash('x'));
        set_own_login(&mut own, "alice", &hash('y'));
        assert_eq!(own.len(), 3);
        assert_eq!(own[0], login("alice", hash('y'), ".", 0));

        let change = |json: &str| serde_json::from_str::<FtpChange>(json).unwrap();
        // Another folder, the same password.
        change(r#"{"Username":"deploy@alice.example","RelHome":"shop"}"#)
            .apply(&mut logins)
            .unwrap();
        assert_eq!(
            (logins[0].rel_home.as_str(), logins[0].quota_mib),
            ("shop", 500)
        );
        assert_eq!(logins[0].password_hash, hash('a'));
        let mut new = change(r#"{"Username":"new@alice.example","QuotaMiB":10}"#);
        assert!(new.apply(&mut logins).is_err(), "a login without password");
        new.password_hash = Some(hash('d'));
        new.validate().unwrap();
        new.apply(&mut logins).unwrap();
        assert_eq!((logins.len(), logins[2].rel_home.as_str()), (3, "."));
        change(r#"{"Username":"all@alice.example","Delete":true}"#)
            .apply(&mut logins)
            .unwrap();
        assert_eq!(logins.len(), 2);
        for bad in [
            r#"{"Username":"a b"}"#,
            r#"{"Username":"x","RelHome":"../bob"}"#,
            r#"{"Username":"x","PasswordHash":"plain"}"#,
        ] {
            assert!(change(bad).validate().is_err(), "{bad}");
        }
    }
}
