//! Single sign-on from the panel into webmail.
//!
//! The panel never learns a mailbox's password, only Dovecot's hash of it,
//! so it cannot simply log a mailbox into webmail. Dovecot gets one master
//! login instead, and webmail uses it on the mailbox's behalf: the login
//! `<address>*adios-sso` with the master password opens the mailbox, and
//! Dovecot then works as the mailbox itself.
//!
//! The master password is one secret for the whole server, so it never
//! reaches a browser. The panel asks the agent for a ticket, the agent
//! leaves the address and the password in a file only webmail can read, and
//! webmail reads that file once and deletes it.

use crate::mail::validate_mail_local_part;
use crate::validate::normalize_domain;
use crate::Result;

/// The one master login webmail uses. A mailbox of this name cannot be made
/// (it has no `@`), and it is only ever accepted after the separator.
pub const SSO_MASTER_USER: &str = "adios-sso";

/// How long a ticket is worth redeeming, in seconds. The browser follows
/// the panel's redirect at once, so this only has to cover a slow page
/// load, and a ticket is good for one login in any case.
pub const SSO_TICKET_TTL_SECS: u64 = 30;

/// Dovecot's `passwd-file` for the master login.
///
/// The password is stored as it is, not hashed: the agent has to read it
/// back to make a ticket, and a hash would not protect it anyway, since
/// whoever can read this file can already read every mailbox's hash next to
/// it. The file is given to Dovecot's group and to no one else.
pub fn render_master_passdb(password: &str) -> Result<String> {
    validate_master_password(password)?;
    Ok(format!("{SSO_MASTER_USER}:{{PLAIN}}{password}\n"))
}

/// The master password out of the file above, or `None` where the file is
/// missing, empty or not the one line this module writes. A caller that
/// gets `None` makes a new password and writes the file again.
pub fn parse_master_password(file: &str) -> Option<String> {
    for line in file.lines() {
        let (user, rest) = line.split_once(':')?;
        if user != SSO_MASTER_USER {
            continue;
        }
        let pass = rest.strip_prefix("{PLAIN}")?;
        let pass = pass.split(':').next().unwrap_or_default();
        return validate_master_password(pass)
            .ok()
            .map(|()| pass.to_string());
    }
    None
}

/// Rejects anything that is not the hex text the agent generates, so that a
/// hand-edited file cannot end a field early or add a second line.
fn validate_master_password(password: &str) -> Result<()> {
    if !(32..=128).contains(&password.len()) || !password.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid webmail single sign-on password".into());
    }
    Ok(())
}

/// Rejects anything that is not a ticket name the agent generates. The name
/// becomes a file name, so this is what keeps a redeemer from naming a path
/// of its own.
pub fn validate_ticket_id(id: &str) -> Result<()> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid webmail single sign-on ticket".into());
    }
    Ok(())
}

/// The ticket file webmail reads: the mailbox to open and the password to
/// open it with.
pub fn render_ticket(address: &str, password: &str) -> Result<String> {
    let address = validate_sso_address(address)?;
    validate_master_password(password)?;
    Ok(format!("{address}\n{password}\n"))
}

/// The address and password out of a ticket file.
pub fn parse_ticket(body: &str) -> Result<(String, String)> {
    let mut lines = body.lines();
    let address = validate_sso_address(lines.next().unwrap_or_default())?;
    let password = lines.next().unwrap_or_default();
    validate_master_password(password)?;
    Ok((address, password.to_string()))
}

/// The address a ticket may name. Beyond the usual mailbox rules this turns
/// down a local part holding the master separator: Dovecot would read the
/// first `*` as the separator, so `a*b@example.com` could not be logged in
/// this way and must fall back to its own password.
pub fn validate_sso_address(address: &str) -> Result<String> {
    let (local, domain) = address
        .split_once('@')
        .ok_or("single sign-on needs a full mailbox address")?;
    validate_mail_local_part(local)?;
    if local.contains('*') {
        return Err("mailbox cannot use webmail single sign-on".into());
    }
    let domain = normalize_domain(domain)?;
    Ok(format!("{}@{domain}", local.to_ascii_lowercase()))
}

/// The login webmail hands to Dovecot for `address`.
pub fn sso_login_name(address: &str) -> Result<String> {
    Ok(format!(
        "{}*{SSO_MASTER_USER}",
        validate_sso_address(address)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn the_master_file_is_one_line_dovecot_can_read() {
        assert_eq!(
            render_master_passdb(PW).unwrap(),
            format!("adios-sso:{{PLAIN}}{PW}\n")
        );
        assert_eq!(
            parse_master_password(&render_master_passdb(PW).unwrap()).as_deref(),
            Some(PW)
        );
    }

    #[test]
    fn a_master_file_the_agent_did_not_write_is_made_again() {
        // Missing, empty, another login, a scheme we do not write, and a
        // password with characters that would end the field early.
        for bad in [
            "",
            "\n",
            "someone-else:{PLAIN}0123456789abcdef0123456789abcdef\n",
            "adios-sso:{SHA512-CRYPT}$6$salt$hash\n",
            "adios-sso:{PLAIN}short\n",
            "adios-sso:{PLAIN}not-hex-not-hex-not-hex-not-hex!\n",
            "adios-sso\n",
        ] {
            assert_eq!(parse_master_password(bad), None, "accepted {bad:?}");
        }
    }

    #[test]
    fn a_password_cannot_carry_a_second_login_or_field() {
        for bad in [
            "",
            "short",
            &format!("{PW}:extra"),
            &format!("{PW}\nroot:{{PLAIN}}x"),
            &"a".repeat(129),
        ] {
            assert!(render_master_passdb(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn a_ticket_names_one_mailbox_and_one_password() {
        let t = render_ticket("Info@Alice.Example", PW).unwrap();
        assert_eq!(t, format!("info@alice.example\n{PW}\n"));
        let (addr, pass) = parse_ticket(&t).unwrap();
        assert_eq!((addr.as_str(), pass.as_str()), ("info@alice.example", PW));
    }

    #[test]
    fn a_ticket_cannot_name_a_mailbox_the_master_login_would_not_open() {
        // No domain, a local part holding the separator Dovecot splits on,
        // and the line breaks that would let one ticket name two mailboxes.
        for bad in [
            "alice",
            "a*b@alice.example",
            "a\nb@alice.example",
            "@x.example",
        ] {
            assert!(render_ticket(bad, PW).is_err(), "accepted {bad:?}");
            assert!(validate_sso_address(bad).is_err(), "accepted {bad:?}");
        }
        assert!(parse_ticket(&format!("alice\n{PW}\n")).is_err());
        assert!(parse_ticket("info@alice.example\n").is_err());
    }

    #[test]
    fn only_the_agents_own_ticket_names_are_taken() {
        assert!(validate_ticket_id(&"a1".repeat(32)).is_ok());
        for bad in [
            "",
            "..",
            &"a1".repeat(31),
            &"a1".repeat(33),
            "../../etc/dovecot/adios-master",
            &format!("{}/x", "a1".repeat(31)),
        ] {
            assert!(validate_ticket_id(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn the_login_webmail_uses_names_the_mailbox_then_the_master() {
        assert_eq!(
            sso_login_name("info@alice.example").unwrap(),
            "info@alice.example*adios-sso"
        );
    }
}
