//! The server's own certificate (hostname and panel addresses), and DNS-01
//! answers in the local PowerDNS for wildcard certificates.

use crate::offsite::run_with_error;
use crate::tx::ConfigTransaction;
use adios_agent_core::dns::{acme_challenge_args, zone_for};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::state::AccountRecord;
use adios_agent_core::validate::normalize_domain;
use adios_agent_core::Result;
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(20);

/// Installs the server's certificate. The management web server checks the
/// pair first (`nginx -t` refuses a key that does not match), and the old
/// files come back if it fails. Postfix and Dovecot read the same files for
/// mail hostnames without a certificate of their own; the FTP server wants
/// key and certificate in one file.
pub fn install(policy: &AgentPolicy, cert_pem: &str, key_pem: &str) -> Result<serde_json::Value> {
    let ftp = policy.manage_ftp && Path::new("/usr/sbin/pure-ftpd").exists();
    let mut tx = ConfigTransaction::default();
    let checked = (|| -> Result<()> {
        tx.write_atomic(&policy.host_key_file, key_pem.as_bytes(), 0o600)?;
        tx.write_atomic(&policy.host_cert_file, cert_pem.as_bytes(), 0o644)?;
        if ftp {
            let both = format!("{}\n{}\n", key_pem.trim_end(), cert_pem.trim_end());
            tx.write_atomic(&policy.ftp_cert_file, both.as_bytes(), 0o600)?;
        }
        if policy.manage_services {
            run_with_error(
                "/usr/sbin/nginx",
                &["-t", "-q", "-c", &policy.management_nginx_conf],
                LIMIT,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = checked {
        let _ = tx.rollback();
        return Err(format!("the certificate was not installed: {e}").into());
    }
    let mut reloaded = Vec::new();
    let mut failed = Vec::new();
    if policy.manage_services {
        let mut units = vec![policy.management_nginx_unit.as_str()];
        if policy.manage_mail {
            units.extend(["postfix.service", "dovecot.service"]);
        }
        if ftp {
            units.push("pure-ftpd.service");
        }
        // Units that are not running are left alone.
        for unit in units {
            match run_with_error(
                "/usr/bin/systemctl",
                &["try-reload-or-restart", unit],
                LIMIT,
            ) {
                Ok(()) => reloaded.push(unit),
                Err(e) => failed.push(format!("{unit}: {e}")),
            }
        }
    }
    if !failed.is_empty() {
        return Err(format!(
            "the certificate is installed, but reloading failed: {}",
            failed.join("; ")
        )
        .into());
    }
    Ok(json!({ "reloaded": reloaded }))
}

/// Publishes, or with no values removes, the DNS-01 answers of one of the
/// account's domains, in a DNS zone the account keeps on this server.
pub fn set_challenge(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    domain: &str,
    values: &[String],
) -> Result<serde_json::Value> {
    if !policy.manage_dns {
        return Err("this server does not host DNS".into());
    }
    let domain = normalize_domain(domain)?;
    if !rec.all_domains().iter().any(|d| d.domain == domain) {
        return Err("the domain does not belong to this account".into());
    }
    let zone = zone_for(&domain, &rec.dns_zones)
        .ok_or_else(|| format!("the DNS zone of {domain} is not hosted on this server"))?;
    let args = acme_challenge_args(zone, &domain, values)?;
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    crate::pdns::pdnsutil(&argv)?;
    // PowerDNS may still hold the old answer, or "no such name", in its
    // caches; drop them so the CA sees the new record at once. The CA may
    // ask a secondary name server too, so they get the change at once.
    let name = format!("_acme-challenge.{domain}");
    let purged = crate::pdns::purge(&name, true);
    crate::pdns::changed(policy, zone)?;
    Ok(json!({ "name": name, "zone": zone, "values": values.len(), "purged": purged }))
}
