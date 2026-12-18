//! Calendars and contacts (CalDAV and CardDAV) for mailboxes, served by
//! Radicale with the mailbox's own address and password. Radicale's users
//! file is made from Dovecot's, so it changes with every mailbox and
//! password change.

/// Radicale's htpasswd lines from Dovecot's passwd-file: the address and
/// the password hash, for the crypt hashes Radicale reads (SHA-512,
/// SHA-256, MD5 and bcrypt). Other schemes are left out until the
/// password changes.
pub fn render_dav_users(dovecot: &str) -> String {
    let mut out = String::new();
    for line in dovecot.lines() {
        let mut f = line.splitn(3, ':');
        let (Some(addr), Some(pass)) = (f.next(), f.next()) else {
            continue;
        };
        let hash = [
            "{SHA512-CRYPT}",
            "{SHA256-CRYPT}",
            "{MD5-CRYPT}",
            "{BLF-CRYPT}",
            "{CRYPT}",
        ]
        .iter()
        .find_map(|s| pass.strip_prefix(s))
        .unwrap_or(pass);
        let addr_ok = addr.contains('@')
            && addr.len() <= 254
            && addr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@.-_+".contains(&b));
        let hash_ok = ["$6$", "$5$", "$1$", "$2y$", "$2b$", "$2a$"]
            .iter()
            .any(|p| hash.starts_with(p))
            && hash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./$".contains(&b));
        if addr_ok && hash_ok {
            out.push_str(&format!("{}:{hash}\n", addr.to_ascii_lowercase()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_crypt_hashes_from_dovecot() {
        let dovecot = "info@alice.example:{SHA512-CRYPT}$6$salt$hash.v/1:40001:40001::/home/alice::userdb_mail_driver=maildir\n\
                       Sales@Alice.example:{BLF-CRYPT}$2y$10$abcdefghijklmnopqrstuv:40001:40001::/home/alice::\n\
                       old@alice.example:{PLAIN}secret:40001:40001::/home/alice::\n\
                       bad line\n\
                       x@y.example:{SHA512-CRYPT}$6$s$h\\nother:1:1::/::\n";
        assert_eq!(
            render_dav_users(dovecot),
            "info@alice.example:$6$salt$hash.v/1\nsales@alice.example:$2y$10$abcdefghijklmnopqrstuv\n"
        );
    }
}
