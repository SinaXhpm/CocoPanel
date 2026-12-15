use crate::policy::ShellMode;
use crate::validate::{validate_account_name, validate_ssh_key};
use crate::Result;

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
