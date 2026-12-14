//! Writes the per-domain mail host files from every account when they
//! changed: the TLS certificate Postfix and Dovecot present for each mail
//! hostname (SNI), and Rspamd's DKIM selector map.

use crate::exec::run_timeout;
use crate::tx::ConfigTransaction;
use adios_agent_core::mailhost::{render_mail_hosts, MailHost};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::protocol::DomainKind;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::{AccountRecord, AccountStatus, StoreSnapshot};
use adios_agent_core::Result;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Dovecot `local_name` blocks, included from conf.d/99-adios.conf.
const DOVECOT_SNI: &str = "/etc/dovecot/adios-sni.conf";

fn unchanged(path: &Path, text: &str) -> bool {
    fs::read_to_string(path).ok().as_deref() == Some(text)
}

pub fn refresh(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    changed: Option<&AccountRecord>,
) -> Result<()> {
    if !policy.manage_mail {
        return Ok(());
    }
    let mut recs: BTreeMap<&str, &AccountRecord> = snapshot
        .accounts
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    if let Some(r) = changed {
        recs.insert(r.account.as_str(), r);
    }
    let mut hosts = Vec::new();
    for r in recs
        .values()
        .filter(|r| r.status != AccountStatus::Terminated && !r.account.starts_with("__"))
    {
        let paths = AccountPaths::for_account(policy, r);
        for d in r.all_domains() {
            if d.kind == DomainKind::Redirect {
                continue;
            }
            let (cert, key) = paths.tls_cert_and_key(&d.domain);
            let tls = d.has_tls && Path::new(&cert).is_file() && Path::new(&key).is_file();
            hosts.push(MailHost {
                domain: d.domain,
                cert_file: tls.then_some(cert),
                key_file: tls.then_some(key),
                dkim_selector: r.mail_policy.dkim_selector.clone(),
            });
        }
    }
    let rendered = render_mail_hosts(&hosts)?;
    let deadline = Instant::now() + Duration::from_secs(20);

    // Rspamd notices a changed map by itself.
    let selectors = Path::new(&policy.rspamd_maps_dir).join("dkim-selectors.map");
    if !unchanged(&selectors, &rendered.dkim_selectors) {
        ConfigTransaction::default().write_atomic(
            &selectors,
            rendered.dkim_selectors.as_bytes(),
            0o644,
        )?;
    }

    // Postfix stores the key and chain in the table itself (postmap -F), so
    // the table is root-only; Postfix opens it before dropping privileges.
    let sni = Path::new(&policy.postfix_virtual_dir).join("_all.sni");
    let sni_db = Path::new(&policy.postfix_virtual_dir).join("_all.sni.db");
    if !unchanged(&sni, &rendered.postfix_sni) || !sni_db.exists() {
        let mut tx = ConfigTransaction::default();
        tx.write_atomic(&sni, rendered.postfix_sni.as_bytes(), 0o600)?;
        let table = format!("hash:{}", sni.to_str().ok_or("non-UTF8 path")?);
        if let Err(e) = run_timeout(deadline, "/usr/sbin/postmap", &["-F", &table], None) {
            let _ = tx.rollback();
            return Err(e);
        }
        fs::set_permissions(&sni_db, fs::Permissions::from_mode(0o600))?;
    }

    // Dovecot: check the configuration before reloading; restore on error.
    let dovecot = Path::new(DOVECOT_SNI);
    if !unchanged(dovecot, &rendered.dovecot_sni) {
        let mut tx = ConfigTransaction::default();
        tx.write_atomic(dovecot, rendered.dovecot_sni.as_bytes(), 0o644)?;
        if policy.manage_services {
            let checked =
                run_timeout(deadline, "/usr/bin/doveconf", &["-n"], None).and_then(|_| {
                    run_timeout(
                        deadline,
                        "/usr/bin/systemctl",
                        &["reload", "dovecot.service"],
                        None,
                    )
                });
            if let Err(e) = checked {
                let _ = tx.rollback();
                return Err(e);
            }
        }
    }
    Ok(())
}
