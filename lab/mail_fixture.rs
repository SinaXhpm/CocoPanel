//! Emit synthetic inputs for the private Debian SMTP/IMAP fixture.
use adios_agent_core::mail::{
    render_dovecot_passwd, render_postfix_virtual_maps, MailForwarderSpec, MailboxSpec,
};
use adios_agent_core::Result;

fn main() -> Result<()> {
    let domains = vec!["mailbox.example.test".to_owned()];
    let boxes: Vec<_> = ["info", "other"]
        .iter()
        .map(|name| MailboxSpec {
            email: format!("{name}@{}", domains[0]),
            // SHA512-CRYPT of the local test password "local-test".
            password_hash: "$6$labtest$m4S6ZVylPOrf0.nfyzrEfJTSQe1ydwLfKzGN93uu8HBH2mWqwPVLCMlU5N2cIaGXEuh3EubWrMvYmUVswDOk3.".to_owned(),
            quota_mib: 8,
        })
        .collect();
    let aliases = [MailForwarderSpec {
        source: "alias@mailbox.example.test".to_owned(),
        destinations: vec![boxes[0].email.clone()],
    }];
    let passwd =
        render_dovecot_passwd("alice", 48201, "/run/adios-mail-lab/home", &domains, &boxes)?;
    let (domains, mailboxes, aliases) = render_postfix_virtual_maps(&domains, &boxes, &aliases)?;
    println!(
        "{}",
        serde_json::json!({"passwd":passwd, "domains":domains,
                                     "mailboxes":mailboxes, "aliases":aliases})
    );
    Ok(())
}
