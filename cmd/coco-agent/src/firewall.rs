//! Firewall changes on trial, the rules at boot, and keeping the country
//! data in force (the rules themselves: `coco_agent_core::firewall`).
//!
//! The agent's state database holds the record (`firewall-state`): the
//! committed spec, a trial and the last undo. The rules in force are
//! rendered from it, with the country data kept now. Every trial gets a
//! transient systemd timer that runs `coco-agent -firewall-undo=<id>`
//! after `TRIAL_SECS`, so the undo needs neither the panel nor a browser.
//! Boot runs `-restore-firewall` (coco-firewall.service): the committed
//! rules, and any trial undone.

use crate::exec::run_timeout;
use coco_agent_core::firewall::{self as fw, FirewallSpec, FirewallState, IpSet, RangeCounts};
use coco_agent_core::geoip;
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STATE_KEY: &str = "firewall-state";
const UPDATE_KEY: &str = "countries-update";
const ACCOUNT: &str = "__host_firewall__";
/// The script nft loads, in the agent's state folder (root only).
const SCRIPT: &str = "firewall-apply.nft";
const UNDO_NFT: &str = "nftables did not take the rules";

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn load_state(db: &Connection) -> Result<FirewallState> {
    let raw: Option<String> = db
        .query_row(
            "SELECT value FROM host_config WHERE key=?",
            [STATE_KEY],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match raw {
        Some(json) => serde_json::from_str(&json)?,
        None => FirewallState::default(),
    })
}

fn save_state(db: &Connection, st: &FirewallState) -> Result<()> {
    db.execute(
        "INSERT INTO host_config(key,generation,value) VALUES(?,0,?)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![STATE_KEY, serde_json::to_string(st)?],
    )?;
    Ok(())
}

fn audit(db: &Connection, caller_uid: u32, op: &str, event: &str) -> Result<()> {
    db.execute(
        "INSERT INTO audit(caller_uid,account,generation,op,event) VALUES(?,?,0,?,?)",
        params![caller_uid, ACCOUNT, op, event],
    )?;
    Ok(())
}

fn refused(why: impl Into<String>) -> Value {
    json!({ "refused": why.into() })
}

/// The ranges of the spec's blocked countries in the kept data, and their
/// counts.
fn blocked_sets(policy: &AgentPolicy, spec: &FirewallSpec) -> Result<(IpSet, RangeCounts)> {
    if spec.blocked_countries.is_empty() {
        return Ok((IpSet::new(), RangeCounts::new()));
    }
    let Some((_, parsed)) = crate::countries::load(policy, &spec.blocked_countries)? else {
        return Err("there is no country data yet: download it first".into());
    };
    let counts = spec
        .blocked_countries
        .iter()
        .map(|c| {
            let n = parsed.summary.countries.get(c).copied().unwrap_or([0, 0]);
            (c.clone(), n)
        })
        .collect();
    Ok((parsed.ranges, counts))
}

/// The hosting accounts' UIDs, kept off the services on loopback that only
/// the panel's own users may reach.
fn account_uids(policy: &AgentPolicy) -> Option<(u32, u32)> {
    Some((policy.uid_range.first, policy.uid_range.last))
}

/// Both tables of a spec with the kept country data.
fn render(policy: &AgentPolicy, spec: &FirewallSpec) -> Result<(String, IpSet, RangeCounts)> {
    let (blocked, counts) = blocked_sets(policy, spec)?;
    let script = fw::render_ruleset(spec, policy.postfix_uid, account_uids(policy), &blocked)?;
    Ok((script, blocked, counts))
}

/// Writes a root-only file in a root-owned folder, then renames it in place.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().ok_or("no parent folder")?;
    fs::DirBuilder::new().recursive(true).create(parent)?;
    let meta = fs::symlink_metadata(parent)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be root's and not writable by others",
            parent.display()
        )
        .into());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid file name")?;
    let tmp = parent.join(format!(".{name}.coco-tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(bytes)?;
        f.set_permissions(Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// A copy of the committed rules for people to read (`FirewallPath`). The
/// record is the agent's state; a failed copy changes nothing.
fn write_copy(policy: &AgentPolicy, script: &str) {
    if let Err(e) = write_atomic(Path::new(&policy.firewall_path), script.as_bytes(), 0o600) {
        eprintln!("firewall: could not write {}: {e}", policy.firewall_path);
    }
}

/// Puts a script in force: one nftables transaction, all or nothing.
fn nft_apply(state_dir: &Path, policy: &AgentPolicy, script: &str) -> Result<()> {
    if !policy.manage_firewall {
        return Ok(());
    }
    let path = state_dir.join(SCRIPT);
    write_atomic(&path, script.as_bytes(), 0o600)?;
    // Large country sets take a while to load on older nftables.
    run_timeout(
        Instant::now() + Duration::from_secs(45),
        "/usr/sbin/nft",
        &["-f", path.to_str().ok_or("non-UTF-8 state path")?],
        None,
    )?;
    Ok(())
}

fn timer_unit(id: &str) -> String {
    format!("coco-firewall-undo-{id}")
}

/// A transient timer that undoes trial `id` when it is due, as
/// `coco-agent -firewall-undo=<id>`, whatever becomes of the panel.
fn start_timer(policy: &AgentPolicy, id: &str) -> Result<()> {
    if !policy.manage_firewall {
        return Ok(());
    }
    let (policy_path, state_dir) = crate::backupjob::JOB_CONTEXT
        .get()
        .ok_or("job context not set")?;
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().ok_or("non-UTF-8 agent path")?;
    run_timeout(
        Instant::now() + Duration::from_secs(20),
        "/usr/bin/systemd-run",
        &[
            "--quiet",
            "--collect",
            &format!("--unit={}", timer_unit(id)),
            &format!("--on-active={}", fw::TRIAL_SECS),
            "--timer-property=AccuracySec=1s",
            "--property=Slice=coco-system.slice",
            "--property=RuntimeMaxSec=300",
            "--property=UMask=0077",
            "--",
            exe,
            &format!("-policy={}", policy_path.display()),
            &format!("-state={}", state_dir.display()),
            &format!("-firewall-undo={id}"),
        ],
        None,
    )?;
    Ok(())
}

/// Best effort: a timer left behind finds no trial to undo.
fn stop_timer(policy: &AgentPolicy, id: &str) {
    if policy.manage_firewall {
        let _ = run_timeout(
            Instant::now() + Duration::from_secs(10),
            "/usr/bin/systemctl",
            &["stop", &format!("{}.timer", timer_unit(id))],
            None,
        );
    }
}

/// Puts the committed rules in force again: rendered from the committed
/// spec with the country data kept now, else the rules an older release
/// saved, else no CocoPanel firewall at all. Without usable country data
/// the committed rules apply without their country blocks, rather than
/// not at all.
fn put_committed_back(
    state_dir: &Path,
    db: &Connection,
    policy: &AgentPolicy,
    st: &mut FirewallState,
) -> Result<()> {
    let Some(c) = st.committed.as_mut() else {
        let script = match crate::store::load_firewall_ruleset(db)? {
            Some(legacy) => format!("{}{legacy}", fw::REMOVE_GEO),
            None => fw::REMOVE_ALL.to_string(),
        };
        return nft_apply(state_dir, policy, &script);
    };
    let rendered = blocked_sets(policy, &c.spec).and_then(|(blocked, counts)| {
        let script =
            fw::render_ruleset(&c.spec, policy.postfix_uid, account_uids(policy), &blocked)?;
        Ok((script, counts))
    });
    let (script, counts, country_error) = match rendered {
        Ok((script, counts)) => (script, counts, None),
        Err(e) => {
            // The country data is missing, unreadable or now too large.
            eprintln!("firewall: country blocks left out: {e}");
            let script = fw::render_ruleset(
                &c.spec,
                policy.postfix_uid,
                account_uids(policy),
                &IpSet::new(),
            )?;
            let none = c
                .spec
                .blocked_countries
                .iter()
                .map(|cc| (cc.clone(), [0, 0]));
            (script, none.collect(), Some(e.to_string()))
        }
    };
    nft_apply(state_dir, policy, &script)?;
    c.counts = counts;
    c.country_error = country_error;
    write_copy(policy, &script);
    Ok(())
}

/// Undoes the trial `id` (any trial with `None`): the committed rules come
/// back first, then the record says so.
#[allow(clippy::too_many_arguments)]
fn undo_now(
    state_dir: &Path,
    db: &Connection,
    policy: &AgentPolicy,
    st: &mut FirewallState,
    now: u64,
    id: Option<&str>,
    reason: &str,
    caller_uid: u32,
) -> Result<bool> {
    let Some(trial_id) = st
        .trial
        .as_ref()
        .filter(|t| id.is_none_or(|id| t.id == id))
        .map(|t| t.id.clone())
    else {
        return Ok(false);
    };
    put_committed_back(state_dir, db, policy, st)?;
    st.undo(now, Some(&trial_id), reason);
    save_state(db, st)?;
    stop_timer(policy, &trial_id);
    audit(
        db,
        caller_uid,
        "undo-firewall",
        &format!("{trial_id}: {reason}"),
    )?;
    Ok(true)
}

/// A trial whose timer did not run is undone by the next firewall request.
fn settle_overdue(
    state_dir: &Path,
    db: &Connection,
    policy: &AgentPolicy,
    st: &mut FirewallState,
    now: u64,
) -> Result<()> {
    if st.overdue(now) {
        undo_now(state_dir, db, policy, st, now, None, fw::UNDO_TIMEOUT, 0)?;
    }
    Ok(())
}

fn client_of(
    ip: Option<&str>,
    port: Option<u16>,
) -> std::result::Result<Option<(IpAddr, u16)>, String> {
    match (ip, port) {
        (None, None) => Ok(None),
        (Some(ip), Some(port)) if port > 0 => ip
            .parse()
            .map(|ip| Some((ip, port)))
            .map_err(|_| "invalid client address".to_string()),
        _ => Err("the client needs an address and a port".into()),
    }
}

pub struct ApplyArgs<'a> {
    pub spec: &'a FirewallSpec,
    pub label: Option<&'a str>,
    pub client_ip: Option<&'a str>,
    pub client_port: Option<u16>,
    pub dry_run: bool,
    pub accept_lockout: bool,
}

/// `apply-firewall`: checks a spec, and unless `dry_run` puts it in force
/// on trial. Problems with the spec, the country data or the admin's
/// access come back as `refused`.
pub fn apply(
    state_dir: &Path,
    db: &Connection,
    policy: &AgentPolicy,
    caller_uid: u32,
    a: &ApplyArgs,
) -> Result<Value> {
    let now = now();
    let mut st = load_state(db)?;
    settle_overdue(state_dir, db, policy, &mut st, now)?;
    if let Some(Err(e)) = a.label.map(fw::validate_label) {
        return Ok(refused(e.to_string()));
    }
    let client = match client_of(a.client_ip, a.client_port) {
        Ok(c) => c,
        Err(e) => return Ok(refused(e)),
    };
    let (script, blocked, counts) = match render(policy, a.spec) {
        Ok(r) => r,
        Err(e) => return Ok(refused(e.to_string())),
    };
    let check = fw::check(a.spec, &blocked, client)?;
    if a.dry_run {
        return Ok(json!({
            "dry_run": true, "warnings": check.warnings, "lockout": check.lockout,
            "counts": counts, "pending": st.trial.as_ref().map(|t| &t.id),
        }));
    }
    if let Some(t) = &st.trial {
        return Ok(json!({
            "refused": "another firewall change is on trial; confirm or undo it first",
            "pending": t.id,
        }));
    }
    if check.lockout && !a.accept_lockout {
        return Ok(json!({
            "refused": "this change would shut your address out of the panel",
            "lockout": true, "warnings": check.warnings,
        }));
    }
    let id = crate::backupjob::random_hex(8)?;
    // The undo timer exists, and the trial is recorded, before the rules
    // change: whatever happens next, they are undone unless confirmed.
    if let Err(e) = start_timer(policy, &id) {
        eprintln!("firewall: trial {id}: no undo timer: {e}");
        return Ok(refused(
            "the undo timer could not be started (systemd-run); nothing changed",
        ));
    }
    let label = a.label.map(str::to_string);
    let trial = match st.begin(now, &id, a.spec.clone(), label, counts) {
        Ok(t) => t.clone(),
        Err(e) => {
            stop_timer(policy, &id);
            return Ok(refused(e));
        }
    };
    if let Err(e) = save_state(db, &st) {
        stop_timer(policy, &id);
        return Err(e);
    }
    let what = match a.label {
        Some(l) => format!("trial {id} ({l})"),
        None => format!("trial {id}"),
    };
    audit(db, caller_uid, "apply-firewall", &what)?;
    if let Err(e) = nft_apply(state_dir, policy, &script) {
        // Whatever nft did, the committed rules go back in force now (or,
        // should that fail too, when the timer runs).
        eprintln!("firewall: trial {id}: {e}");
        undo_now(
            state_dir,
            db,
            policy,
            &mut st,
            now,
            Some(&id),
            UNDO_NFT,
            caller_uid,
        )?;
        return Ok(refused("nftables did not take the rules; nothing changed"));
    }
    Ok(json!({ "trial": trial, "warnings": check.warnings, "now": now }))
}

/// `confirm-firewall`: keeps the trial `id` when its rules let the
/// confirming address open a new connection to the panel port it uses.
/// The rules are applied once more as they are committed, so what is in
/// force is what the record says.
pub fn confirm(
    state_dir: &Path,
    db: &Connection,
    policy: &AgentPolicy,
    caller_uid: u32,
    id: &str,
    client_ip: &str,
    client_port: u16,
) -> Result<Value> {
    if !fw::valid_trial_id(id) {
        return Ok(refused("invalid trial id"));
    }
    let now = now();
    let mut st = load_state(db)?;
    settle_overdue(state_dir, db, policy, &mut st, now)?;
    let Ok(ip) = client_ip.parse::<IpAddr>() else {
        return Ok(refused("invalid client address"));
    };
    let Some(trial) = st.trial.clone().filter(|t| t.id == id) else {
        return Ok(refused("this change is no longer on trial"));
    };
    let (script, blocked, counts) = match render(policy, &trial.spec) {
        Ok(r) => r,
        Err(e) => return Ok(refused(e.to_string())),
    };
    let reaches = fw::admits(&trial.spec, &blocked, ip, client_port)?;
    if let Err(e) = st.confirm(now, id, reaches) {
        return Ok(refused(e));
    }
    nft_apply(state_dir, policy, &script)?;
    if let Some(c) = st.committed.as_mut() {
        c.counts = counts;
    }
    write_copy(policy, &script);
    save_state(db, &st)?;
    stop_timer(policy, id);
    audit(db, caller_uid, "confirm-firewall", id)?;
    Ok(json!({ "confirmed": id, "committed": st.committed }))
}

/// `undo-firewall`: takes the trial `id` back now.
pub fn undo(
    state_dir: &Path,
    db: &Connection,
    policy: &AgentPolicy,
    caller_uid: u32,
    id: &str,
) -> Result<Value> {
    if !fw::valid_trial_id(id) {
        return Ok(refused("invalid trial id"));
    }
    let now = now();
    let mut st = load_state(db)?;
    settle_overdue(state_dir, db, policy, &mut st, now)?;
    if !undo_now(
        state_dir,
        db,
        policy,
        &mut st,
        now,
        Some(id),
        fw::UNDO_ASKED,
        caller_uid,
    )? {
        return Ok(refused("this change is no longer on trial"));
    }
    Ok(json!({ "undone": id }))
}

/// `-firewall-undo=<id>`, from the trial's timer.
pub fn timer_undo(
    state_dir: &Path,
    db: &Connection,
    policy: &AgentPolicy,
    id: &str,
) -> Result<Value> {
    let mut st = load_state(db)?;
    let done = undo_now(
        state_dir,
        db,
        policy,
        &mut st,
        now(),
        Some(id),
        fw::UNDO_TIMEOUT,
        0,
    )?;
    Ok(json!({ "undone": done }))
}

/// `-restore-firewall`, at boot: the committed rules, and a trial undone.
pub fn restore(state_dir: &Path, db: &Connection, policy: &AgentPolicy) -> Result<Value> {
    let mut st = load_state(db)?;
    let pending = st.trial.as_ref().map(|t| t.id.clone());
    put_committed_back(state_dir, db, policy, &mut st)?;
    if let Some(id) = &pending {
        st.undo(now(), Some(id), fw::UNDO_RESTART);
        // Gone with a reboot; still there when only this service restarted.
        stop_timer(policy, id);
        audit(
            db,
            0,
            "undo-firewall",
            &format!("{id}: {}", fw::UNDO_RESTART),
        )?;
    }
    save_state(db, &st)?;
    Ok(json!({ "restored": true, "undone": pending }))
}

/// `-reconcile`: the committed rules again, unless a trial is in force.
pub fn reconcile(state_dir: &Path, db: &Connection, policy: &AgentPolicy) -> Result<()> {
    let now = now();
    let mut st = load_state(db)?;
    settle_overdue(state_dir, db, policy, &mut st, now)?;
    if st.trial.is_none() {
        put_committed_back(state_dir, db, policy, &mut st)?;
        save_state(db, &st)?;
    }
    Ok(())
}

/// `firewall-status`: the record, the kept country data and its last
/// update. A trial left past its deadline is undone first.
pub fn status(state_dir: &Path, db: &Connection, policy: &AgentPolicy) -> Result<Value> {
    let now = now();
    let mut st = load_state(db)?;
    settle_overdue(state_dir, db, policy, &mut st, now)?;
    let legacy = st.committed.is_none() && crate::store::load_firewall_ruleset(db)?.is_some();
    let data = match crate::countries::header(policy) {
        Ok(h) => json!(h),
        Err(e) => json!({ "error": e.to_string() }),
    };
    let update: Option<String> = db
        .query_row(
            "SELECT value FROM host_config WHERE key=?",
            [UPDATE_KEY],
            |r| r.get(0),
        )
        .optional()?;
    let update: Value = match update {
        Some(raw) => serde_json::from_str(&raw)?,
        None => Value::Null,
    };
    Ok(json!({
        "committed": st.committed, "trial": st.trial, "last_undone": st.last_undone,
        "legacy": legacy, "now": now, "trial_secs": fw::TRIAL_SECS,
        "managed": policy.manage_firewall, "countries": data, "update": update,
        "source": { "name": geoip::SOURCE, "license": geoip::LICENSE, "url": geoip::ATTRIBUTION_URL },
    }))
}

/// Records how the last country data update went.
pub fn record_update(
    db: &Connection,
    now: u64,
    release: Option<&str>,
    error: Option<&str>,
) -> Result<()> {
    let value =
        json!({ "attempted": now, "ok": error.is_none(), "release": release, "error": error });
    db.execute(
        "INSERT INTO host_config(key,generation,value) VALUES(?,0,?)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![UPDATE_KEY, value.to_string()],
    )?;
    Ok(())
}

/// The countries the rules in force block, for the weekly update.
pub fn countries_in_use(db: &Connection) -> Result<Vec<String>> {
    let st = load_state(db)?;
    let mut all: Vec<String> = [
        st.committed.as_ref().map(|c| &c.spec),
        st.trial.as_ref().map(|t| &t.spec),
    ]
    .into_iter()
    .flatten()
    .flat_map(|s| s.blocked_countries.iter().cloned())
    .collect();
    all.sort();
    all.dedup();
    Ok(all)
}

/// After new country data: the committed rules with it, unless a trial is
/// in force (its confirmation renders with the new data anyway).
pub fn after_update(state_dir: &Path, db: &Connection, policy: &AgentPolicy) -> Result<()> {
    let mut st = load_state(db)?;
    let blocks = st
        .committed
        .as_ref()
        .is_some_and(|c| !c.spec.blocked_countries.is_empty());
    if st.trial.is_none() && blocks {
        put_committed_back(state_dir, db, policy, &mut st)?;
        save_state(db, &st)?;
        audit(db, 0, "update-countries", "country blocks reloaded")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Without ManageFirewall nothing runs nft or systemd: these check the
    // record the agent keeps. coco_agent_core::firewall tests the rules.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("coco-fw-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn policy(dir: &Path) -> AgentPolicy {
        AgentPolicy::from_json_bytes(
            json!({
                "PanelUID": 10003,
                "VolumeUUID": "00000000-0000-4000-8000-000000000001",
                "FirewallPath": dir.join("coco.nft").to_str().unwrap(),
                "CountryDataDir": dir.join("countries").to_str().unwrap(),
                "UIDRange": {"First": 40000, "Last": 49999},
                "ProjectRange": {"First": 100000, "Last": 109999},
                "Plans": {"starter": {
                    "DiskMiB": 1024, "Inodes": 50000, "MemoryMaxMiB": 512,
                    "MemoryHighMiB": 384, "CPUQuotaPercent": 100, "PhpBudgetMiB": 256,
                    "PhpReserveMiB": 64, "PhpWorkerMiB": 64, "PhpConcurrencyCap": 4
                }}
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap()
    }

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE host_config (key TEXT PRIMARY KEY, generation INTEGER NOT NULL, value TEXT NOT NULL);
             CREATE TABLE audit (seq INTEGER PRIMARY KEY, at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               caller_uid INTEGER NOT NULL, account TEXT NOT NULL, generation INTEGER NOT NULL,
               op TEXT NOT NULL, event TEXT NOT NULL);",
        )
        .unwrap();
        db
    }

    fn spec(v: Value) -> FirewallSpec {
        serde_json::from_value(v).unwrap()
    }

    fn args<'a>(spec: &'a FirewallSpec, client: Option<&'a str>) -> ApplyArgs<'a> {
        ApplyArgs {
            spec,
            label: None,
            client_ip: client,
            client_port: client.map(|_| 2087),
            dry_run: false,
            accept_lockout: false,
        }
    }

    fn trial_of(out: &Value) -> String {
        out["trial"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("no trial: {out}"))
            .to_string()
    }

    fn audit_ops(db: &Connection) -> Vec<String> {
        let mut stmt = db.prepare("SELECT op FROM audit ORDER BY seq").unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    }

    #[test]
    fn a_change_stays_on_trial_until_kept() {
        let dir = scratch("trial");
        let (p, db) = (policy(&dir), db());
        let office = spec(json!({"AdminAllowCidrs": ["192.0.2.0/24"], "TcpPorts": [80, 443]}));

        // Shutting the admin out needs consent.
        let out = apply(&dir, &db, &p, 10003, &args(&office, Some("198.51.100.7"))).unwrap();
        assert_eq!(out["lockout"], true, "{out}");
        assert!(load_state(&db).unwrap().trial.is_none());

        let mut a = args(&office, Some("192.0.2.10"));
        a.label = Some("office");
        let out = apply(&dir, &db, &p, 10003, &a).unwrap();
        let id = trial_of(&out);
        assert!(fw::valid_trial_id(&id));
        assert_eq!(out["trial"]["label"], "office");
        assert_eq!(load_state(&db).unwrap().live(), Some(&office));

        // One change at a time; a dry run still answers.
        let out = apply(&dir, &db, &p, 10003, &args(&office, None)).unwrap();
        assert_eq!(out["pending"], id.as_str(), "{out}");
        let mut dry = args(&office, Some("198.51.100.7"));
        dry.dry_run = true;
        let out = apply(&dir, &db, &p, 10003, &dry).unwrap();
        assert_eq!(out["lockout"], true, "{out}");
        assert_eq!(out["pending"], id.as_str(), "{out}");

        // Kept only from an address the new rules let in.
        let out = confirm(&dir, &db, &p, 10003, &id, "198.51.100.7", 2087).unwrap();
        assert!(out["refused"].is_string(), "{out}");
        let out = confirm(&dir, &db, &p, 10003, "../../etc", "192.0.2.10", 2087).unwrap();
        assert!(out["refused"].is_string(), "{out}");
        let out = confirm(&dir, &db, &p, 10003, &id, "192.0.2.10", 2087).unwrap();
        assert_eq!(out["confirmed"], id.as_str(), "{out}");
        let st = load_state(&db).unwrap();
        assert!(st.trial.is_none());
        assert_eq!(
            st.committed.as_ref().and_then(|c| c.label.as_deref()),
            Some("office")
        );
        // Its timer, running later, finds nothing to undo.
        assert_eq!(timer_undo(&dir, &db, &p, &id).unwrap()["undone"], false);
        assert_eq!(load_state(&db).unwrap().live(), Some(&office));

        // Undone from the panel: the kept rules are back.
        let open = spec(json!({"TcpPorts": [80, 443, 8080]}));
        let id2 = trial_of(&apply(&dir, &db, &p, 10003, &args(&open, Some("192.0.2.10"))).unwrap());
        assert_eq!(load_state(&db).unwrap().live(), Some(&open));
        assert_eq!(
            undo(&dir, &db, &p, 10003, &id2).unwrap()["undone"],
            id2.as_str()
        );
        assert!(undo(&dir, &db, &p, 10003, &id2).unwrap()["refused"].is_string());
        let st = load_state(&db).unwrap();
        assert_eq!(st.live(), Some(&office));
        assert_eq!(
            st.last_undone.as_ref().map(|u| u.reason.as_str()),
            Some(fw::UNDO_ASKED)
        );

        // Nobody keeps it: its timer undoes it.
        let id3 = trial_of(&apply(&dir, &db, &p, 10003, &args(&open, None)).unwrap());
        assert_eq!(timer_undo(&dir, &db, &p, &id3).unwrap()["undone"], true);
        let st = load_state(&db).unwrap();
        assert_eq!(st.live(), Some(&office));
        assert_eq!(
            st.last_undone
                .as_ref()
                .map(|u| (u.id.as_str(), u.reason.as_str())),
            Some((id3.as_str(), fw::UNDO_TIMEOUT))
        );

        // A restart undoes it too.
        let id4 = trial_of(&apply(&dir, &db, &p, 10003, &args(&open, None)).unwrap());
        assert_eq!(restore(&dir, &db, &p).unwrap()["undone"], id4.as_str());
        let st = load_state(&db).unwrap();
        assert_eq!(st.live(), Some(&office));
        assert_eq!(
            st.last_undone.as_ref().map(|u| u.reason.as_str()),
            Some(fw::UNDO_RESTART)
        );
        assert_eq!(
            audit_ops(&db),
            [
                "apply-firewall",
                "confirm-firewall",
                "apply-firewall",
                "undo-firewall",
                "apply-firewall",
                "undo-firewall",
                "apply-firewall",
                "undo-firewall"
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_settles_an_overdue_trial() {
        let dir = scratch("status");
        let (p, db) = (policy(&dir), db());
        let late = now() - fw::TRIAL_SECS - fw::OVERDUE_SECS - 1;
        let mut st = FirewallState::default();
        st.begin(
            late,
            "00112233445566aa",
            spec(json!({})),
            None,
            RangeCounts::new(),
        )
        .unwrap();
        save_state(&db, &st).unwrap();
        let out = status(&dir, &db, &p).unwrap();
        assert!(out["trial"].is_null(), "{out}");
        assert_eq!(out["last_undone"]["reason"], fw::UNDO_TIMEOUT);
        assert!(
            out["committed"].is_null() && out["countries"].is_null() && out["update"].is_null()
        );
        assert_eq!(out["legacy"], false);
        assert_eq!(out["managed"], false);

        // A trial within its time stays.
        let mut st = FirewallState::default();
        st.begin(
            now(),
            "00112233445566bb",
            spec(json!({})),
            None,
            RangeCounts::new(),
        )
        .unwrap();
        save_state(&db, &st).unwrap();
        assert_eq!(
            status(&dir, &db, &p).unwrap()["trial"]["id"],
            "00112233445566bb"
        );

        record_update(&db, 5, None, Some("the download timed out")).unwrap();
        let out = status(&dir, &db, &p).unwrap();
        assert_eq!(out["update"]["ok"], false);
        assert_eq!(out["update"]["error"], "the download timed out");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn country_blocks_need_the_data() {
        let dir = scratch("geo");
        let (p, db) = (policy(&dir), db());
        let geo = spec(json!({"BlockedCountries": ["CN"]}));
        let out = apply(&dir, &db, &p, 10003, &args(&geo, Some("192.0.2.10"))).unwrap();
        assert!(
            out["refused"]
                .as_str()
                .is_some_and(|r| r.contains("no country data")),
            "{out}"
        );
        assert!(load_state(&db).unwrap().trial.is_none());
        assert!(countries_in_use(&db).unwrap().is_empty());

        // Rules kept before the data went missing still go back in force,
        // without their country blocks, and the record says so.
        let st = FirewallState {
            committed: Some(fw::Applied {
                spec: geo,
                label: None,
                at: 1,
                counts: RangeCounts::new(),
                country_error: None,
            }),
            ..FirewallState::default()
        };
        save_state(&db, &st).unwrap();
        assert_eq!(countries_in_use(&db).unwrap(), ["CN"]);
        reconcile(&dir, &db, &p).unwrap();
        let c = load_state(&db).unwrap().committed.unwrap();
        assert!(
            c.country_error
                .as_deref()
                .is_some_and(|e| e.contains("no country data")),
            "{c:?}"
        );
        assert_eq!(c.counts.get("CN"), Some(&[0, 0]));
        let _ = fs::remove_dir_all(&dir);
    }
}
