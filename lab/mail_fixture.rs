//! Emit synthetic inputs for the private Debian SMTP/IMAP fixture.
use adios_agent_core::mail::{
    build_deliverability_autofix_zone, render_dovecot_passwd, render_postfix_virtual_maps,
    DeliverabilityInput, MailForwarderSpec, MailboxSpec,
};
use adios_agent_core::Result;

fn main() -> Result<()> {
    let domains = vec!["mailbox.example.test".to_owned()];
    let (_, mail_zone, _) = build_deliverability_autofix_zone(&DeliverabilityInput {
        domain: domains[0].clone(),
        server_hostname: format!("mail.{}", domains[0]),
        server_ipv4: Some("192.0.2.25".into()),
        zone_text: Some(concat!(
            "$TTL 300\n",
            "@ IN SOA ns.mailbox.example.test. hostmaster.mailbox.example.test. 1 3600 600 86400 300\n",
            "@ IN NS ns.mailbox.example.test.\nns IN A 192.0.2.53\n",
            "@ IN TXT \"v=spf1 mx -all\"\n",
        ).into()),
        dkim_selector: Some("lab".into()),
        dkim_public_txt: Some("v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".into()),
        ..Default::default()
    })?;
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
                                     "mailboxes":mailboxes, "aliases":aliases, "mail_zone":mail_zone})
    );
    Ok(())
}
