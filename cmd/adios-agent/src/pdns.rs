//! PowerDNS operations. pdnsutil runs as PowerDNS's own user: its SQLite
//! database uses WAL, and files root left behind would stop the server,
//! which runs as that user, from reading its own zones.

use adios_agent_core::Result;
use std::process::{Command, Stdio};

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
/// signed, and checks it.
pub fn load_zone(domain: &str, zone_path: &str) -> Result<()> {
    pdnsutil(&["load-zone", domain, zone_path])?;
    pdnsutil(&["rectify-zone", domain])?;
    pdnsutil(&["check-zone", domain])?;
    purge(domain, true);
    Ok(())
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
pub fn secure(domain: &str) -> Result<Vec<String>> {
    if ds_records(domain).is_err() {
        pdnsutil(&["secure-zone", domain])?;
    }
    pdnsutil(&["set-publish-cds", domain])?;
    pdnsutil(&["set-publish-cdnskey", domain])?;
    pdnsutil(&["rectify-zone", domain])?;
    purge(domain, true);
    ds_records(domain)
}

/// Stops signing a zone.
pub fn unsecure(domain: &str) -> Result<()> {
    if ds_records(domain).is_ok() {
        pdnsutil(&["disable-dnssec", domain])?;
    }
    let _ = pdnsutil(&["unset-publish-cds", domain]);
    let _ = pdnsutil(&["unset-publish-cdnskey", domain]);
    pdnsutil(&["rectify-zone", domain])?;
    purge(domain, true);
    Ok(())
}
