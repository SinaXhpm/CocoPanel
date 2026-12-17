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
use std::time::{Duration, Instant, SystemTime};

/// Dovecot `local_name` blocks, included from conf.d/99-adios.conf.
const DOVECOT_SNI: &str = "/etc/dovecot/adios-sni.conf";

fn unchanged(path: &Path, text: &str) -> bool {
    fs::read_to_string(path).ok().as_deref() == Some(text)
}

fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// A file built from certificates is stale when it is missing or older than
/// one of them. Renewals keep the file names, so the text alone does not
/// change: Postfix keeps the old certificate inside its table (`postmap -F`)
/// and Dovecot keeps it in memory until it reloads.
fn stale(built: Option<SystemTime>, newest_cert: Option<SystemTime>) -> bool {
    match (built, newest_cert) {
        (None, _) => true,
        (Some(b), Some(c)) => c > b,
        (Some(_), None) => false,
    }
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
    let newest_cert = hosts
        .iter()
        .flat_map(|h| [&h.cert_file, &h.key_file])
        .flatten()
        .filter_map(|p| modified(Path::new(p)))
        .max();
    let deadline = Instant::now() + Duration::from_secs(20);

    // postsrsd reads its exclude list only when it starts.
    let srs = Path::new(&policy.postfix_virtual_dir).join("srs-exclude");
    if !unchanged(&srs, &rendered.srs_exclude) {
        ConfigTransaction::default().write_atomic(&srs, rendered.srs_exclude.as_bytes(), 0o644)?;
        if policy.manage_services {
            run_timeout(
                deadline,
                "/usr/bin/systemctl",
                &["try-restart", "postsrsd.service"],
                None,
            )?;
        }
    }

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
    if !unchanged(&sni, &rendered.postfix_sni) || stale(modified(&sni_db), newest_cert) {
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
    if !unchanged(dovecot, &rendered.dovecot_sni) || stale(modified(dovecot), newest_cert) {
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

#[cfg(test)]
mod tests {
    use super::stale;
    use std::time::{Duration, SystemTime};

    #[test]
    fn renewed_certificates_rebuild_mail_tables() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let later = t + Duration::from_secs(60);
        assert!(stale(None, None), "a missing table is built");
        assert!(
            stale(Some(t), Some(later)),
            "a renewed certificate is newer"
        );
        assert!(!stale(Some(later), Some(t)));
        assert!(!stale(Some(t), Some(t)));
        assert!(!stale(Some(t), None), "no certificates, nothing to rebuild");
    }
}
