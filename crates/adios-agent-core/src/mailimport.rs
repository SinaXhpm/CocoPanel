//! Copying a mailbox from another provider, as cPanel's mail import does.
//!
//! Dovecot's `imapc` backend logs in to the old server as an ordinary mail
//! client; `doveadm backup` then writes every folder and message it finds into
//! the local mailbox. The old server is only ever read from.
//!
//! The old mailbox's password is the whole point of care here. It never goes
//! on a command line, where every user on the server could read it out of
//! `ps`; it goes into a root-only settings file that includes the server's own
//! configuration, which `doveadm -c` is then pointed at.

use crate::offsite::validate_host;
use crate::Result;
use serde::{Deserialize, Serialize};

/// How long an unfinished import may hold the server's attention. A large
/// mailbox over a slow link takes hours, so this is generous; it exists only
/// so a stuck transfer cannot sit there forever.
pub const IMPORT_MAX_SECS: u64 = 12 * 3600;

/// The old server's login, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
pub struct MailImportSpec {
    /// The old server's host name, for example `mail.example.com`.
    pub host: String,
    #[serde(default)]
    pub port: u16,
    /// `imaps` (TLS from the start), `starttls`, or `plain`.
    #[serde(default)]
    pub security: String,
    /// The login on the old server; usually the mailbox address itself.
    pub user: String,
    pub password: String,
    /// Copy this folder and the folders below it only; empty means all.
    #[serde(default)]
    pub folder: String,
    /// Accept a certificate that no authority vouches for, as an old server
    /// with a certificate of its own making has. The login still travels
    /// encrypted, but it is no longer proof of which server answered.
    #[serde(default)]
    pub allow_untrusted: bool,
}

impl MailImportSpec {
    /// The port to use when none was given.
    pub fn effective_port(&self) -> u16 {
        match self.port {
            0 if self.security == "imaps" => 993,
            0 => 143,
            p => p,
        }
    }
}

fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .map_or(false, |ip| ip.is_loopback())
}

/// Values go into a settings file one per line, so a line break in any of them
/// would be a setting of the caller's choosing. Nothing else may carry one.
fn validate_value(v: &str, what: &str, max: usize) -> Result<()> {
    if v.is_empty() || v.len() > max {
        return Err(format!("the {what} is missing or too long").into());
    }
    if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("the {what} may not contain control characters").into());
    }
    Ok(())
}

pub fn validate_import(spec: &MailImportSpec) -> Result<()> {
    validate_host(&spec.host).map_err(|_| "the old server's host name is invalid")?;
    validate_value(&spec.user, "login on the old server", 255)?;
    validate_value(&spec.password, "password for the old server", 512)?;
    match spec.security.as_str() {
        "imaps" | "starttls" => {}
        // Plain IMAP hands the mailbox's password to anyone on the way, so it
        // is allowed only where there is no way: this server talking to itself.
        "plain" if is_loopback(&spec.host) => {}
        "plain" => {
            return Err(
                "plain IMAP would send the old mailbox's password unencrypted; \
                 use starttls or imaps"
                    .into(),
            )
        }
        _ => return Err("the connection must be imaps, starttls or plain".into()),
    }
    if !spec.folder.is_empty() {
        validate_value(&spec.folder, "folder", 255)?;
        if spec.folder.contains('"') || spec.folder.starts_with('-') {
            return Err("the folder name may not start with - or contain quotes".into());
        }
    }
    Ok(())
}

/// Dovecot settings for one import, to be written root-only and passed to
/// `doveadm -c`. The server's own configuration is included first, so the
/// mailbox's location, quota and everything else stay as they are.
pub fn render_import_config(spec: &MailImportSpec, main_conf: &str) -> Result<String> {
    validate_import(spec)?;
    let verify = if spec.allow_untrusted { "no" } else { "yes" };
    // imapc_features: Dovecot asks the old server for the flags doveadm needs
    // to tell messages apart without downloading them twice.
    Ok(format!(
        "!include {main_conf}\n\
         imapc_host = {host}\n\
         imapc_port = {port}\n\
         imapc_ssl = {ssl}\n\
         imapc_ssl_verify = {verify}\n\
         imapc_user = {user}\n\
         imapc_password = {password}\n\
         imapc_features = rfc822.size fetch-headers\n\
         imapc_max_idle_time = 29 mins\n\
         mail_prefetch_count = 20\n",
        host = spec.host,
        port = spec.effective_port(),
        ssl = match spec.security.as_str() {
            "imaps" => "imaps",
            "starttls" => "starttls",
            _ => "no",
        },
        user = spec.user,
        password = spec.password,
    ))
}

/// `doveadm backup` copies the old server's folders into the local mailbox and
/// leaves the old server untouched. `-R` makes the remote side the source.
///
/// The local mailbox becomes a copy of the old one: anything in it that the
/// old server does not have is removed. The caller is responsible for only
/// running this on a mailbox whose contents may go.
pub fn doveadm_args(conf: &str, email: &str, folder: &str) -> Vec<String> {
    let mut args = vec![
        "-c".to_string(),
        conf.to_string(),
        // Errors go to the job's log, not to syslog under another name.
        "-o".to_string(),
        "log_path=/dev/stderr".to_string(),
        "backup".to_string(),
        "-R".to_string(),
        "-u".to_string(),
        email.to_string(),
    ];
    if !folder.is_empty() {
        args.push("-m".to_string());
        args.push(folder.to_string());
    }
    args.push("imapc:".to_string());
    args
}

/// A running import is named by one random token, which also names its files.
/// Nothing else may be, or a job name could reach out of its folder.
pub fn validate_job_id(id: &str) -> Result<()> {
    if id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err("invalid mail import job".into())
    }
}

/// `doveadm mailbox status -u <address> messages '*'` prints one line per
/// folder, `<folder> messages=<n>`. The total says whether an import would
/// throw away mail that is already there.
pub fn parse_message_counts(out: &str) -> u64 {
    out.lines()
        .filter_map(|l| l.rsplit_once("messages="))
        .filter_map(|(_, n)| n.split_whitespace().next())
        .filter_map(|n| n.parse::<u64>().ok())
        .sum()
}

/// What `doveadm` says when it could not finish, in words an account can act
/// on. Dovecot's own wording names internals the panel should not repeat.
pub fn explain_failure(stderr: &str, code: i32) -> String {
    let low = stderr.to_ascii_lowercase();
    let reason = if low.contains("authentication failed") || low.contains("invalid credentials") {
        "the old server refused the login"
    } else if low.contains("certificate") {
        "the old server's certificate is not trusted; allow an untrusted certificate to go on"
    } else if low.contains("connection refused") || low.contains("no route to host") {
        "the old server did not answer on that port"
    } else if low.contains("name or service not known") || low.contains("temporary failure") {
        "the old server's name could not be looked up"
    } else if low.contains("timed out") || low.contains("timeout") {
        "the old server stopped answering"
    } else if low.contains("quota") {
        "the mailbox ran out of space before every message arrived"
    } else {
        return format!("the import failed (doveadm exit {code})");
    };
    format!("the import failed: {reason}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> MailImportSpec {
        MailImportSpec {
            host: "mail.old.example".into(),
            port: 0,
            security: "imaps".into(),
            user: "info@old.example".into(),
            password: "old-secret".into(),
            folder: String::new(),
            allow_untrusted: false,
        }
    }

    #[test]
    fn renders_settings_without_the_password_on_a_command_line() {
        let conf = render_import_config(&spec(), "/etc/dovecot/dovecot.conf").unwrap();
        assert!(conf.starts_with("!include /etc/dovecot/dovecot.conf\n"));
        assert!(conf.contains("imapc_host = mail.old.example\n"));
        // No port given, and TLS from the start: the IMAPS port.
        assert!(conf.contains("imapc_port = 993\n"));
        assert!(conf.contains("imapc_ssl = imaps\n"));
        assert!(conf.contains("imapc_ssl_verify = yes\n"));
        assert!(conf.contains("imapc_password = old-secret\n"));
        let args = doveadm_args("/run/adios-mail-import/ab.conf", "info@new.example", "");
        assert_eq!(
            args,
            vec![
                "-c",
                "/run/adios-mail-import/ab.conf",
                "-o",
                "log_path=/dev/stderr",
                "backup",
                "-R",
                "-u",
                "info@new.example",
                "imapc:",
            ]
        );
        assert!(!args.iter().any(|a| a.contains("old-secret")));
    }

    #[test]
    fn plain_text_imap_is_only_allowed_against_this_server() {
        let mut s = spec();
        s.security = "plain".into();
        assert!(validate_import(&s).is_err());
        for host in ["localhost", "127.0.0.1", "::1"] {
            s.host = host.into();
            assert!(validate_import(&s).is_ok(), "{host}");
            // Plain IMAP keeps the ordinary port.
            assert!(render_import_config(&s, "/etc/dovecot/dovecot.conf")
                .unwrap()
                .contains("imapc_port = 143\n"));
        }
        s.security = "tls".into();
        assert!(validate_import(&s).is_err());
    }

    #[test]
    fn a_line_break_cannot_add_settings() {
        for bad in [
            "pass\nimapc_host = evil.example",
            "pass\r\nmail_location = maildir:/etc",
            "pass\u{7f}",
        ] {
            let mut s = spec();
            s.password = bad.into();
            assert!(validate_import(&s).is_err(), "{bad:?}");
        }
        let mut s = spec();
        s.user = "u\nimapc_ssl = no".into();
        assert!(validate_import(&s).is_err());
        s = spec();
        s.folder = "INBOX\nimapc_ssl = no".into();
        assert!(validate_import(&s).is_err());
        s.folder = "-m".into();
        assert!(validate_import(&s).is_err());
        s.folder = "INBOX/Old mail".into();
        assert!(validate_import(&s).is_ok());
        assert_eq!(
            doveadm_args("/tmp/c", "a@b.test", "INBOX").last().unwrap(),
            "imapc:"
        );
        assert!(doveadm_args("/tmp/c", "a@b.test", "INBOX").contains(&"-m".to_string()));
    }

    #[test]
    fn rejects_an_unusable_server() {
        for host in ["", "not a host", "mail..example", "-x.example", "a/b"] {
            let mut s = spec();
            s.host = host.into();
            assert!(validate_import(&s).is_err(), "{host:?}");
        }
        let mut s = spec();
        s.password = String::new();
        assert!(validate_import(&s).is_err());
        s = spec();
        s.user = String::new();
        assert!(validate_import(&s).is_err());
    }

    #[test]
    fn an_untrusted_certificate_is_a_choice_not_a_default() {
        let mut s = spec();
        s.allow_untrusted = true;
        assert!(render_import_config(&s, "/etc/dovecot/dovecot.conf")
            .unwrap()
            .contains("imapc_ssl_verify = no\n"));
        s.security = "starttls".into();
        s.port = 143;
        let conf = render_import_config(&s, "/etc/dovecot/dovecot.conf").unwrap();
        assert!(conf.contains("imapc_ssl = starttls\n"));
        assert!(conf.contains("imapc_port = 143\n"));
    }

    #[test]
    fn job_ids_are_exactly_one_random_token() {
        assert!(validate_job_id(&"a1b2c3d4".repeat(4)).is_ok());
        assert!(validate_job_id(&"A".repeat(32)).is_err());
        assert!(validate_job_id(&"a".repeat(31)).is_err());
        assert!(validate_job_id(&"a".repeat(33)).is_err());
        assert!(validate_job_id("../../../etc/passwd").is_err());
        assert!(validate_job_id("").is_err());
    }

    #[test]
    fn counts_the_mail_already_in_the_mailbox() {
        let out = "INBOX messages=12\nINBOX/Sent messages=3\nTrash messages=0\n";
        assert_eq!(parse_message_counts(out), 15);
        assert_eq!(parse_message_counts(""), 0);
        // A folder whose name carries the word, and a line without a number.
        assert_eq!(
            parse_message_counts("old messages=2\nbroken messages=\n"),
            2
        );
    }

    #[test]
    fn failures_are_explained_in_the_words_of_the_account() {
        assert!(
            explain_failure("imapc(mail.old): Authentication failed", 75)
                .contains("refused the login")
        );
        assert!(
            explain_failure("ssl: Received invalid SSL certificate: self signed", 75)
                .contains("not trusted")
        );
        assert!(
            explain_failure("net_connect() failed: Connection refused", 75)
                .contains("did not answer on that port")
        );
        assert!(
            explain_failure("Quota exceeded (mailbox for user is full)", 68)
                .contains("ran out of space")
        );
        assert!(explain_failure("something else entirely", 64).contains("doveadm exit 64"));
    }
}
