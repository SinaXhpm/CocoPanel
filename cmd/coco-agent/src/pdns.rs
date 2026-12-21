//! PowerDNS operations. pdnsutil runs as PowerDNS's own user: its SQLite
//! database uses WAL, and files root left behind would stop the server,
//! which runs as that user, from reading its own zones.

use crate::exec::run_timeout;
use crate::tx::ConfigTransaction;
use coco_agent_core::dns::parse_listed_zone;
use coco_agent_core::dnssec::{
    add_key_args, import_key_args, key_identity, parse_show_zone, plan_key_op, validate_import,
    validate_private_key, zone_timing, KeyMaterial, KeyOp, KeyStep, ZoneKey, SEP, ZONE,
};
use coco_agent_core::dnstransfer::{
    listed_serial, tsig_secret, DnsTransfers, TSIG_ALGORITHM, TSIG_KEY,
};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::state::AccountRecord;
use coco_agent_core::validate::normalize_domain;
use coco_agent_core::Result;
use serde_json::{json, Value};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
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

/// A zone's DNSSEC keys (`pdnsutil show-zone`); none when it is unsigned.
pub fn zone_keys(domain: &str) -> Result<Vec<ZoneKey>> {
    parse_show_zone(&pdnsutil(&["show-zone", domain])?)
}

/// A signed zone's DS records ("<zone>. IN DS ..."): those of its active
/// keys with the SEP flag, one of which the parent's DS must name. Keys
/// waiting to sign, or retired, have DS records too, but a parent naming
/// only them breaks the zone. An error when the zone is not signed.
pub fn ds_records(domain: &str) -> Result<Vec<String>> {
    let ds: Vec<String> = zone_keys(domain)?
        .into_iter()
        .filter(|k| k.active && k.flags == SEP)
        .flat_map(|k| k.ds)
        .collect();
    if ds.is_empty() {
        return Err("the zone is not signed".into());
    }
    Ok(ds)
}

fn run_args(args: &[String]) -> Result<String> {
    pdnsutil(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

/// What a signed zone needs besides its keys: CDS/CDNSKEY so registries
/// that read them (RFC 8078) can update the DS record themselves, and a
/// served serial that moves with each week's signatures, so secondaries
/// copy them before the old ones expire.
fn sign_settings(domain: &str) -> Result<()> {
    pdnsutil(&["set-publish-cds", domain])?;
    pdnsutil(&["set-publish-cdnskey", domain])?;
    pdnsutil(&["set-meta", domain, "SOA-EDIT", "INCEPTION-INCREMENT"])?;
    pdnsutil(&["rectify-zone", domain])?;
    Ok(())
}

/// Signs a zone (keeping keys it already has) and returns the DS records
/// for the registrar. A zone signed afresh gets a ZSK beside its key with
/// the SEP flag, so later rollovers change the ZSK alone; with no DS at
/// the parent yet, the ZSK may sign at once.
pub fn secure(policy: &AgentPolicy, domain: &str) -> Result<Vec<String>> {
    if !zone_keys(domain)?.iter().any(|k| k.active) {
        pdnsutil(&["secure-zone", domain])?;
        let keys = zone_keys(domain)?;
        if !keys.iter().any(|k| k.active && k.flags == ZONE) {
            if let KeyStep::Add {
                algorithm, bits, ..
            } = plan_key_op(&keys, KeyOp::AddZsk, None, None)?
            {
                run_args(&add_key_args(domain, false, true, algorithm, bits)?)?;
            }
        }
    }
    sign_settings(domain)?;
    changed(policy, domain)?;
    ds_records(domain)
}

/// A signed zone's keys and the TTLs a rollover waits for.
pub fn key_info(policy: &AgentPolicy, domain: &str) -> Result<Value> {
    let keys = zone_keys(domain)?;
    let timing = zone_timing(&pdnsutil(&["list-zone", domain])?)
        .ok_or("the zone has no SOA record PowerDNS lists")?;
    Ok(json!({
        "domain": domain,
        "keys": keys,
        "soa_minimum": timing.soa_minimum,
        "soa_refresh": timing.soa_refresh,
        "max_ttl": timing.max_ttl,
        "secondaries": transfers(policy).enabled(),
    }))
}

/// One step of a key rollover (`dnssec::plan_key_op` says whether it is
/// safe), then a new serial and NOTIFY for secondaries and fresh answers
/// here: `pdns_control purge` also drops PowerDNS's cached keys
/// (dynhandler.cc, DLPurgeHandler), so a transfer right after the NOTIFY
/// carries the change. Answers the keys afterwards, and a new key's id.
pub fn key_step(
    policy: &AgentPolicy,
    domain: &str,
    op: KeyOp,
    id: Option<u32>,
    retire: Option<u32>,
) -> Result<Value> {
    let before = zone_keys(domain)?;
    if !before.iter().any(|k| k.active) {
        return Err("the zone is not signed".into());
    }
    let mut added = None;
    match plan_key_op(&before, op, id, retire)? {
        KeyStep::Nothing => {}
        KeyStep::Add {
            sep,
            algorithm,
            bits,
        } => {
            let out = run_args(&add_key_args(domain, sep, false, algorithm, bits)?)?;
            let after = zone_keys(domain)?;
            let new: Vec<&ZoneKey> = after
                .iter()
                .filter(|k| !before.iter().any(|b| b.id == k.id))
                .collect();
            // pdnsutil prints the new id, unless the backend cannot tell,
            // and exits 0 even when it added nothing.
            let key = match out.trim().parse::<u32>() {
                Ok(id) => new.iter().find(|k| k.id == id),
                Err(_) if new.len() == 1 => new.first(),
                Err(_) => None,
            }
            .ok_or("PowerDNS did not add the key")?;
            if key.active || !key.published || key.flags != if sep { SEP } else { ZONE } {
                let _ = pdnsutil(&["remove-zone-key", domain, &key.id.to_string()]);
                changed(policy, domain)?;
                return Err("PowerDNS added the key in another state; it was removed".into());
            }
            added = Some(key.id);
        }
        KeyStep::Activate { id, retire } => {
            pdnsutil(&["activate-zone-key", domain, &id.to_string()])?;
            if let Some(old) = retire {
                pdnsutil(&["deactivate-zone-key", domain, &old.to_string()])?;
            }
        }
        KeyStep::Deactivate { id } => {
            pdnsutil(&["deactivate-zone-key", domain, &id.to_string()])?;
        }
        KeyStep::Unpublish { id } => {
            pdnsutil(&["unpublish-zone-key", domain, &id.to_string()])?;
        }
        KeyStep::Remove { id } => {
            pdnsutil(&["remove-zone-key", domain, &id.to_string()])?;
        }
    }
    changed(policy, domain)?;
    let mut info = key_info(policy, domain)?;
    if let Some(id) = added {
        info["id"] = json!(id);
    }
    Ok(info)
}

/// A signed zone's keys for a backup, as pdnsutil exports them. Fails on
/// a key the agent would not import again, such as one kept in an HSM.
pub fn export_keys(domain: &str) -> Result<Vec<KeyMaterial>> {
    let mut out = Vec::new();
    for k in zone_keys(domain)? {
        let text = pdnsutil(&["export-zone-key", domain, &k.id.to_string()])?;
        let private = format!("{}\n", text.trim_end());
        validate_private_key(&private, k.algorithm)?;
        out.push(KeyMaterial {
            flags: k.flags,
            algorithm: k.algorithm,
            active: k.active,
            published: k.published,
            private,
        });
    }
    validate_import(&out)?;
    Ok(out)
}

/// A folder in /run (memory only) that only PowerDNS's user can enter,
/// for key files on their way to pdnsutil, which runs as that user and
/// reads them by name. Removed with its files when dropped.
struct KeyDir(std::path::PathBuf);

impl KeyDir {
    fn create() -> Result<Self> {
        let path = std::path::PathBuf::from(format!(
            "/run/coco-dnssec-{}",
            crate::backupjob::random_hex(8)?
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let dir = KeyDir(path);
        let (uid, gid) = pdns_ids()?;
        std::os::unix::fs::chown(&dir.0, Some(uid), Some(gid))?;
        Ok(dir)
    }

    /// Writes one key file, readable by PowerDNS's user only.
    fn write(&self, n: usize, text: &str) -> Result<String> {
        let path = self.0.join(format!("{n}.private"));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&path)?;
        f.write_all(text.as_bytes())?;
        let (uid, gid) = pdns_ids()?;
        std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        Ok(path.to_str().ok_or("non-UTF8 key path")?.to_string())
    }
}

impl Drop for KeyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pdns_ids() -> Result<(u32, u32)> {
    let u = nix::unistd::User::from_name(PDNS_USER)?.ok_or("PowerDNS's user is missing")?;
    Ok((u.uid.as_raw(), u.gid.as_raw()))
}

/// Signs a zone with the keys a backup brought, when it has no keys here.
/// A zone signed here already keeps its own keys: the same keys again are
/// fine, others are reported. Should PowerDNS not take every key as it
/// was, the zone is left unsigned, as it was.
pub fn import_keys(policy: &AgentPolicy, domain: &str, keys: &[KeyMaterial]) -> Result<Value> {
    validate_import(keys)?;
    let have = zone_keys(domain)?;
    if !have.is_empty() {
        let mut theirs = Vec::new();
        for k in &have {
            let text = pdnsutil(&["export-zone-key", domain, &k.id.to_string()])?;
            theirs.push((k.flags, k.algorithm, key_identity(&text).map(String::from)));
        }
        let mut ours: Vec<_> = keys
            .iter()
            .map(|k| {
                (
                    k.flags,
                    k.algorithm,
                    key_identity(&k.private).map(String::from),
                )
            })
            .collect();
        theirs.sort();
        ours.sort();
        if theirs != ours {
            return Ok(json!({
                "domain": domain,
                "imported": 0,
                "kept": true,
                "ds": ds_records(domain).unwrap_or_default(),
            }));
        }
        sign_settings(domain)?;
        changed(policy, domain)?;
        return Ok(json!({ "domain": domain, "imported": 0, "ds": ds_records(domain)? }));
    }
    let dir = KeyDir::create()?;
    let imported = (|| -> Result<()> {
        for (n, k) in keys.iter().enumerate() {
            let file = dir.write(n, &k.private)?;
            run_args(&import_key_args(domain, &file, k))?;
        }
        let mut got: Vec<_> = zone_keys(domain)?
            .iter()
            .map(|k| (k.flags, k.algorithm, k.active, k.published))
            .collect();
        let mut want: Vec<_> = keys
            .iter()
            .map(|k| (k.flags, k.algorithm, k.active, k.published))
            .collect();
        got.sort();
        want.sort();
        if got != want {
            return Err("PowerDNS did not take the keys as they were".into());
        }
        Ok(())
    })();
    drop(dir);
    if let Err(e) = imported {
        for id in listed_key_ids(domain).unwrap_or_default() {
            let _ = pdnsutil(&["remove-zone-key", domain, &id]);
        }
        purge(domain, true);
        return Err(e);
    }
    sign_settings(domain)?;
    changed(policy, domain)?;
    Ok(json!({ "domain": domain, "imported": keys.len(), "ds": ds_records(domain)? }))
}

/// The ids of all of a zone's keys, even ones PowerDNS cannot use or
/// parse_show_zone would refuse.
fn listed_key_ids(domain: &str) -> Result<Vec<String>> {
    Ok(pdnsutil(&["show-zone", domain])?
        .lines()
        .filter_map(|l| l.strip_prefix("ID = "))
        .filter_map(|r| r.split(' ').next())
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        .map(String::from)
        .collect())
}

/// Stops signing a zone.
pub fn unsecure(policy: &AgentPolicy, domain: &str) -> Result<()> {
    let ids = listed_key_ids(domain)?;
    // disable-dnssec refuses a zone none of whose keys signs ("Zone is not
    // secured"); its keys then go one by one.
    if !ids.is_empty() && pdnsutil(&["disable-dnssec", domain]).is_err() {
        for id in &ids {
            pdnsutil(&["remove-zone-key", domain, id])?;
        }
    }
    let _ = pdnsutil(&["unset-publish-cds", domain]);
    let _ = pdnsutil(&["unset-publish-cdnskey", domain]);
    let _ = pdnsutil(&["set-meta", domain, "SOA-EDIT"]);
    pdnsutil(&["rectify-zone", domain])?;
    changed(policy, domain)
}
