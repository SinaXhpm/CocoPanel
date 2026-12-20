//! PowerDNS operations. pdnsutil runs as PowerDNS's own user: its SQLite
//! database uses WAL, and files root left behind would stop the server,
//! which runs as that user, from reading its own zones.

use crate::exec::run_timeout;
use crate::tx::ConfigTransaction;
use adios_agent_core::dns::parse_listed_zone;
use adios_agent_core::dnstransfer::{
    listed_serial, tsig_secret, DnsTransfers, TSIG_ALGORITHM, TSIG_KEY,
};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::state::AccountRecord;
use adios_agent_core::validate::normalize_domain;
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PDNS_USER: &str = "pdns";

/// Runs pdnsutil with a time limit and returns its output; a failure
/// carries its last error line.
pub fn pdnsutil(args: &[&str]) -> Result<String> {
    let out = Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "30",
            "/usr/sbin/runuser",
            "-u",
            PDNS_USER,
            "--",
        ])
        .arg("/usr/bin/pdnsutil")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let line = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        return Err(format!("pdnsutil {} failed ({}): {line}", args[0], out.status).into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Drops a name from PowerDNS's caches (best effort): `name` and, with
/// `subtree`, everything below it.
pub fn purge(name: &str, subtree: bool) -> bool {
    let pattern = if subtree {
        format!("{name}$")
    } else {
        name.to_string()
    };
    Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "10",
            "/usr/bin/pdns_control",
            "purge",
            &pattern,
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Loads a zone file, keeping its DNSSEC keys, re-signs it when it is
/// signed, checks it, and tells the secondaries.
pub fn load_zone(policy: &AgentPolicy, domain: &str, zone_path: &str) -> Result<()> {
    pdnsutil(&["load-zone", domain, zone_path])?;
    pdnsutil(&["rectify-zone", domain])?;
    pdnsutil(&["check-zone", domain])?;
    let t = transfers(policy);
    apply_transfers(domain, &t, false)?;
    purge(domain, true);
    if t.enabled() {
        notify(domain);
    }
    Ok(())
}

/// The records of one of the account's zones, as PowerDNS has them now.
pub fn zone_records(rec: &AccountRecord, domain: &str) -> Result<Value> {
    let domain = normalize_domain(domain)?;
    if !rec.dns_zones.contains(&domain) {
        return Err("this server does not keep the DNS zone of this domain".into());
    }
    let zone = parse_listed_zone(&domain, &pdnsutil(&["list-zone", &domain])?)?;
    let records: Vec<Value> = zone
        .records
        .iter()
        .map(|r| {
            json!({
                "name": r.name, "ttl": r.ttl, "type": r.kind.as_str(),
                "value": r.value, "priority": r.priority,
            })
        })
        .collect();
    Ok(json!({ "domain": domain, "records": records }))
}

/// The serial of the zone PowerDNS has now, if it has the zone.
pub fn zone_serial(domain: &str) -> Option<u32> {
    listed_serial(&pdnsutil(&["list-zone", domain]).ok()?)
}

/// After a change made in place (DNS-01 answers, DNSSEC): a new serial and
/// a NOTIFY when secondaries copy the zone, and fresh answers here.
pub fn changed(policy: &AgentPolicy, zone: &str) -> Result<()> {
    let t = transfers(policy);
    if t.enabled() {
        pdnsutil(&["increase-serial", zone])?;
    }
    purge(zone, true);
    if t.enabled() {
        notify(zone);
    }
    Ok(())
}

/// Asks PowerDNS to notify a zone's secondaries now (best effort; it also
/// does by itself within a minute). Its cache must be purged first, or a
/// secondary asking at once still sees the old serial.
pub fn notify(zone: &str) -> bool {
    Command::new("/usr/bin/timeout")
        .args([
            "--signal=KILL",
            "10",
            "/usr/bin/pdns_control",
            "notify",
            zone,
        ])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The zone transfer settings; none when the file is missing.
pub fn transfers(policy: &AgentPolicy) -> DnsTransfers {
    crate::fs_ops::read_optional_regular_bounded(
        std::path::Path::new(&policy.dns_transfers_file),
        1 << 16,
    )
    .ok()
    .filter(|b| !b.is_empty())
    .and_then(|b| serde_json::from_slice::<DnsTransfers>(&b).ok())
    .filter(|t| t.validate().is_ok())
    .unwrap_or_default()
}

/// Puts one zone under the transfer settings: a primary zone (which
/// PowerDNS notifies secondaries about), in the catalog, with the TSIG key.
/// `full` also undoes settings that are now off.
pub fn apply_transfers(zone: &str, t: &DnsTransfers, full: bool) -> Result<()> {
    if t.enabled() {
        pdnsutil(&["set-kind", zone, "primary"])?;
        if !t.catalog.is_empty() {
            pdnsutil(&["set-catalog", zone, &t.catalog])?;
        } else if full {
            pdnsutil(&["set-catalog", zone, ""])?;
        }
        if t.tsig {
            pdnsutil(&["activate-tsig-key", zone, TSIG_KEY, "primary"])?;
        } else if full {
            let _ = pdnsutil(&["deactivate-tsig-key", zone, TSIG_KEY, "primary"]);
        }
    } else if full {
        pdnsutil(&["set-kind", zone, "native"])?;
        pdnsutil(&["set-catalog", zone, ""])?;
        let _ = pdnsutil(&["deactivate-tsig-key", zone, TSIG_KEY, "primary"]);
    }
    Ok(())
}

/// Saves new transfer settings: PowerDNS's own (restarted when they
/// change), the TSIG key and the catalog zone. Hosted zones follow in the
/// background (`-apply-dns-transfers`). Answers with the TSIG key, which
/// the secondaries need.
pub fn configure_transfers(policy: &AgentPolicy, t: &DnsTransfers) -> Result<Value> {
    let json_text = serde_json::to_string_pretty(t)?;
    ConfigTransaction::default().write_atomic(
        &policy.dns_transfers_file,
        json_text.as_bytes(),
        0o600,
    )?;
    let conf = t.render_pdns_conf();
    let old = std::fs::read_to_string(&policy.pdns_transfers_conf).unwrap_or_default();
    if conf != old {
        if conf.is_empty() {
            std::fs::remove_file(&policy.pdns_transfers_conf)?;
        } else {
            ConfigTransaction::default().write_atomic(
                &policy.pdns_transfers_conf,
                conf.as_bytes(),
                0o644,
            )?;
        }
        run_timeout(
            Instant::now() + Duration::from_secs(60),
            "/usr/bin/systemctl",
            &["restart", "pdns"],
            None,
        )?;
    }
    let mut key = Value::Null;
    if t.tsig {
        let mut secret = tsig_secret(&pdnsutil(&["list-tsig-keys"])?, TSIG_KEY);
        if secret.is_none() {
            pdnsutil(&["generate-tsig-key", TSIG_KEY, TSIG_ALGORITHM])?;
            secret = tsig_secret(&pdnsutil(&["list-tsig-keys"])?, TSIG_KEY);
        }
        let secret = secret.ok_or("PowerDNS did not keep the TSIG key")?;
        key = json!({ "name": TSIG_KEY, "algorithm": TSIG_ALGORITHM, "secret": secret });
    }
    if !t.catalog.is_empty() {
        let producers = pdnsutil(&["list-all-zones", "producer"])?;
        if !producers.lines().any(|z| z.trim() == t.catalog) {
            if zone_serial(&t.catalog).is_some() {
                return Err(format!("{} is already a zone here", t.catalog).into());
            }
            pdnsutil(&["create-zone", &t.catalog])?;
            pdnsutil(&["set-kind", &t.catalog, "producer"])?;
        }
        if t.tsig {
            pdnsutil(&["activate-tsig-key", &t.catalog, TSIG_KEY, "primary"])?;
        }
    }
    Ok(json!({
        "secondaries": t.secondaries,
        "catalog": t.catalog,
        "tsig_key": key,
    }))
}

/// Brings every hosted zone under the current settings, then drops
/// catalogs and the TSIG key no longer used. Returns the zones that failed.
pub fn apply_transfers_all(t: &DnsTransfers, zones: &[String]) -> Vec<String> {
    let mut failed = Vec::new();
    for z in zones {
        if let Err(e) = apply_transfers(z, t, true) {
            eprintln!("{z}: {e}");
            failed.push(z.clone());
        } else if t.enabled() {
            notify(z);
        }
    }
    if let Ok(producers) = pdnsutil(&["list-all-zones", "producer"]) {
        for p in producers.lines().map(str::trim).filter(|p| !p.is_empty()) {
            if p != t.catalog {
                let _ = delete_zone(p);
            }
        }
    }
    if !t.catalog.is_empty() {
        notify(&t.catalog);
    }
    if !t.tsig {
        let _ = pdnsutil(&["delete-tsig-key", TSIG_KEY]);
    }
    failed
}

pub fn delete_zone(domain: &str) -> Result<()> {
    pdnsutil(&["delete-zone", domain])?;
    purge(domain, true);
    Ok(())
}

/// A signed zone's DS records ("<zone>. IN DS ..."), or an error when the
/// zone is not signed.
pub fn ds_records(domain: &str) -> Result<Vec<String>> {
    let out = pdnsutil(&["export-zone-ds", domain])?;
    let ds: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter(|l| l.contains(" DS "))
        .map(String::from)
        .collect();
    if ds.is_empty() {
        return Err("the zone is not signed".into());
    }
    Ok(ds)
}

/// Signs a zone (keeping keys it already has), publishes CDS/CDNSKEY so
/// registries that read them (RFC 8078) can add the DS record themselves,
/// and returns the DS records for the registrar.
pub fn secure(policy: &AgentPolicy, domain: &str) -> Result<Vec<String>> {
    if ds_records(domain).is_err() {
        pdnsutil(&["secure-zone", domain])?;
    }
    pdnsutil(&["set-publish-cds", domain])?;
    pdnsutil(&["set-publish-cdnskey", domain])?;
    // The served serial moves with each week's signatures, so secondaries
    // copy them before the old ones expire.
    pdnsutil(&["set-meta", domain, "SOA-EDIT", "INCEPTION-INCREMENT"])?;
    pdnsutil(&["rectify-zone", domain])?;
    changed(policy, domain)?;
    ds_records(domain)
}

/// Stops signing a zone.
pub fn unsecure(policy: &AgentPolicy, domain: &str) -> Result<()> {
    if ds_records(domain).is_ok() {
        pdnsutil(&["disable-dnssec", domain])?;
    }
    let _ = pdnsutil(&["unset-publish-cds", domain]);
    let _ = pdnsutil(&["unset-publish-cdnskey", domain]);
    let _ = pdnsutil(&["set-meta", domain, "SOA-EDIT"]);
    pdnsutil(&["rectify-zone", domain])?;
    changed(policy, domain)
}
