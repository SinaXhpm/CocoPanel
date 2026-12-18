use crate::policy::ShellMode;
use crate::validate::{validate_account_name, validate_ssh_key};
use crate::Result;

/// Root-owned keys of the panel's web terminal, one file per account: a
/// single short-lived key the panel made for one session.
pub const TERMINAL_KEYS_DIR: &str = "/etc/adios/terminal-keys";

/// `expiry-time` for `authorized_keys`: YYYYMMDDHHMM in UTC.
pub fn expiry_stamp(unix_secs: i64) -> String {
    let (y, m, d) = crate::account_backup::civil_from_days(unix_secs.div_euclid(86_400));
    let secs = unix_secs.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}",
        secs / 3600,
        secs % 3600 / 60
    )
}

/// The `authorized_keys` line of a web terminal session: an ed25519 key
/// that only the panel on this server may use (from localhost), with a
/// terminal and nothing else, until `expires` (UTC, YYYYMMDDHHMM).
pub fn render_terminal_key(public_key: &str, expires: &str) -> Result<String> {
    let mut parts = public_key.trim().split(' ');
    let (Some("ssh-ed25519"), Some(body), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("the terminal key must be one ssh-ed25519 key".into());
    };
    if !(60..=100).contains(&body.len())
        || !body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
    {
        return Err("the terminal key must be one ssh-ed25519 key".into());
    }
    if expires.len() != 12 || !expires.bytes().all(|b| b.is_ascii_digit()) {
        return Err("bad expiry time".into());
    }
    Ok(format!(
        "restrict,pty,from=\"127.0.0.1,::1\",expiry-time=\"{expires}Z\" ssh-ed25519 {body} adios-terminal\n"
    ))
}

/// Renders a deterministic OpenSSH `Match User <account>` drop-in enforcing shell confinement,
/// forwarding bans, optional key-only authentication, and SFTP/jail restrictions.
pub fn render_sshd_account_dropin(
    account: &str,
    shell: ShellMode,
    keys_only: bool,
) -> Result<String> {
    validate_account_name(account)?;

    let mut lines = vec![
        format!("Match User {account}"),
        "    AllowTcpForwarding no".to_string(),
        "    AllowAgentForwarding no".to_string(),
        "    X11Forwarding no".to_string(),
        "    PermitTunnel no".to_string(),
    ];
    if keys_only {
        lines.push("    PasswordAuthentication no".to_string());
        lines.push("    KbdInteractiveAuthentication no".to_string());
    }
    // SFTP and shell sessions run through the account jail
    // (`deploy/jail/adios-jail`): only the account's own home, processes and
    // name are visible, with a private /tmp. `internal-sftp` would instead see
    // the whole host filesystem, /proc and /etc/passwd.
    match shell {
        ShellMode::None => {
            lines.push("    PermitTTY no".to_string());
            lines.push("    ForceCommand /usr/sbin/nologin".to_string());
        }
        ShellMode::Sftp => {
            lines.push("    PermitTTY no".to_string());
            lines.push(format!("    ForceCommand {}", shell.login_shell_path()));
        }
        ShellMode::Jailed => {
            // The web terminal's session key sits beside the account's own.
            lines.push(format!(
                "    AuthorizedKeysFile .ssh/authorized_keys {TERMINAL_KEYS_DIR}/%u"
            ));
            lines.push(format!("    ForceCommand {}", shell.login_shell_path()));
        }
    }
    Ok(lines.join("\n") + "\n")
}

/// Validates and renders a deduplicated `authorized_keys` file with strict `no-port-forwarding`
/// style safety boundaries for SFTP-only or restricted accounts.
pub fn render_authorized_keys(keys: &[String], restrict_forwarding: bool) -> Result<String> {
    if keys.len() > 32 {
        return Err("too many SSH public keys".into());
    }
    let mut out = String::new();
    for key in keys {
        let trimmed = key.trim();
        validate_ssh_key(trimmed)?;
        if restrict_forwarding {
            out.push_str("no-port-forwarding,no-agent-forwarding,no-X11-forwarding ");
        }
        out.push_str(trimmed);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_sshd_dropin_for_all_shell_modes() {
        let sftp = render_sshd_account_dropin("alice", ShellMode::Sftp, true).unwrap();
        assert!(sftp.contains("Match User alice"));
        assert!(sftp.contains("ForceCommand /usr/local/bin/adios-sftp-shell"));
        assert!(!sftp.contains("internal-sftp"));
        assert!(sftp.contains("PasswordAuthentication no"));

        let none = render_sshd_account_dropin("bob", ShellMode::None, false).unwrap();
        assert!(none.contains("ForceCommand /usr/sbin/nologin"));
        assert!(!none.contains("PasswordAuthentication no"));

        let jailed = render_sshd_account_dropin("carol", ShellMode::Jailed, true).unwrap();
        assert!(jailed.contains("ForceCommand /usr/local/bin/adios-jail-shell"));
        assert!(jailed
            .contains("    AuthorizedKeysFile .ssh/authorized_keys /etc/adios/terminal-keys/%u\n"));
        assert!(!sftp.contains("terminal-keys"));
    }

    #[test]
    fn stamps_expiry_in_utc() {
        assert_eq!(
            expiry_stamp(1_797_552_000 + 3600 * 13 + 60 * 7),
            "202612181307"
        );
    }

    #[test]
    fn renders_terminal_keys() {
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1mXqR3y0ZpZ8f2b5yq0m7G7cN3c8m1n7m0yq2a9b2";
        assert_eq!(
            render_terminal_key(key, "202612181200").unwrap(),
            format!("restrict,pty,from=\"127.0.0.1,::1\",expiry-time=\"202612181200Z\" {key} adios-terminal\n")
        );
        for bad in [
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ",
            "ssh-ed25519 AAAA command=\"x\"",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1mXqR3y0ZpZ8f2b5yq0m7G7cN3c8m1n7m0yq2a9b2\nssh-ed25519 x",
            "",
        ] {
            assert!(render_terminal_key(bad, "202612181200").is_err(), "{bad:?}");
        }
        assert!(render_terminal_key(key, "2026121812").is_err());
    }

    #[test]
    fn renders_restricted_authorized_keys_and_rejects_bad_keys() {
        let keys = vec![
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterialForTestingOnly user@host"
                .to_string(),
        ];
        let rendered = render_authorized_keys(&keys, true).unwrap();
        assert!(rendered
            .starts_with("no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 "));

        assert!(
            render_authorized_keys(&["command=\"id\" ssh-ed25519 AAAA".to_string()], true).is_err()
        );
    }
}
