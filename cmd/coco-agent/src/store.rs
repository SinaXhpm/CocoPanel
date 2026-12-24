use crate::fs_ops::open_root_dir_locked;
use coco_agent_core::mailcount::MailLedger;
use coco_agent_core::state::{
    is_host_key, AccountRecord, AccountStatus, MutationKind, PlannedMutation, RecordedOp,
    RetiredIdentity, StoreSnapshot, HOST_KEY_PREFIX,
};
use coco_agent_core::usage::TrafficLedger;
use coco_agent_core::Result;
use nix::fcntl::Flock;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use std::fs::File;
use std::path::Path;

pub fn open_state(path: &Path) -> Result<(Flock<File>, Connection)> {
    let lock = open_root_dir_locked(path, 0o700)?;
    let db = Connection::open(path.join("agent.sqlite3"))?;
    prepare(&db)?;
    Ok((lock, db))
}

/// Sets the connection up and brings the tables to this release's shape.
fn prepare(db: &Connection) -> Result<()> {
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        PRAGMA busy_timeout=5000;
        PRAGMA foreign_keys=ON;
        PRAGMA temp_store=MEMORY;
        PRAGMA cache_size=-8192;
        PRAGMA auto_vacuum=INCREMENTAL;
        PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS accounts (
            account TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            uid INTEGER UNIQUE NOT NULL,
            project INTEGER UNIQUE NOT NULL,
            status TEXT NOT NULL,
            generation INTEGER NOT NULL,
            record_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS domains (
            domain TEXT PRIMARY KEY,
            account TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS retired_identities (
            uid INTEGER UNIQUE NOT NULL,
            project INTEGER UNIQUE NOT NULL,
            account TEXT NOT NULL,
            owner TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS operations (
            account TEXT PRIMARY KEY,
            generation INTEGER NOT NULL,
            op TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            completed INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS host_config (
            key TEXT PRIMARY KEY,
            generation INTEGER NOT NULL,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit (
            seq INTEGER PRIMARY KEY,
            at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            caller_uid INTEGER NOT NULL,
            account TEXT NOT NULL,
            generation INTEGER NOT NULL,
            op TEXT NOT NULL,
            event TEXT NOT NULL
        );",
    )?;
    // Releases before this one kept a placeholder account (uid and project
    // 0) for each kind of server-wide change: the second kind then failed
    // on the unique uid, and reconciliation, log rotation and the process
    // list took the placeholders for accounts.
    let stale: i64 = db.query_row(
        "SELECT count(*) FROM accounts WHERE instr(account, ?1) = 1",
        [HOST_KEY_PREFIX],
        |r| r.get(0),
    )?;
    if stale > 0 {
        for table in ["accounts", "retired_identities"] {
            db.execute(
                &format!("DELETE FROM {table} WHERE instr(account, ?1) = 1"),
                [HOST_KEY_PREFIX],
            )?;
        }
    }
    Ok(())
}

pub fn load_snapshot(db: &Connection) -> Result<StoreSnapshot> {
    let mut snap = StoreSnapshot::default();
    {
        let mut stmt = db.prepare("SELECT record_json FROM accounts")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            let rec: AccountRecord = serde_json::from_str(&row?)?;
            snap.accounts.insert(rec.account.clone(), rec);
        }
    }
    {
        let mut stmt = db.prepare("SELECT domain, account FROM domains")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (domain, account) = row?;
            snap.domains.insert(domain, account);
        }
    }
    {
        let mut stmt = db.prepare("SELECT uid, project, account, owner FROM retired_identities")?;
        let rows = stmt.query_map([], |r| {
            Ok(RetiredIdentity {
                uid: r.get(0)?,
                project: r.get(1)?,
                account: r.get(2)?,
                owner: r.get(3)?,
            })
        })?;
        for row in rows {
            let id = row?;
            snap.by_uid.insert(id.uid, id.clone());
            snap.by_project.insert(id.project, id);
        }
    }
    {
        let mut stmt =
            db.prepare("SELECT account, generation, op, fingerprint, completed FROM operations")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                RecordedOp {
                    generation: r.get(1)?,
                    op: r.get(2)?,
                    fingerprint: r.get(3)?,
                    completed: r.get::<_, i64>(4)? != 0,
                },
            ))
        })?;
        for row in rows {
            let (account, op) = row?;
            snap.last_ops.insert(account, op);
        }
    }
    Ok(snap)
}

fn load_ledger<T: DeserializeOwned + Default>(db: &Connection, key: &str) -> Result<T> {
    let raw = db
        .query_row("SELECT value FROM host_config WHERE key=?", [key], |r| {
            r.get::<_, String>(0)
        })
        .optional()?;
    match raw {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(T::default()),
    }
}

fn save_ledger<T: Serialize>(db: &Connection, key: &str, ledger: &T) -> Result<()> {
    db.execute(
        "INSERT INTO host_config(key,generation,value) VALUES(?,0,?)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, serde_json::to_string(ledger)?],
    )?;
    Ok(())
}

/// Monthly traffic counters and the read position in the front server's log.
pub fn load_traffic_ledger(db: &Connection) -> Result<TrafficLedger> {
    load_ledger(db, "traffic")
}

pub fn save_traffic_ledger(db: &Connection, ledger: &TrafficLedger) -> Result<()> {
    save_ledger(db, "traffic", ledger)
}

/// Counters of sent mail and the read position in the journal.
pub fn load_mail_ledger(db: &Connection) -> Result<MailLedger> {
    load_ledger(db, "mail-sent")
}

pub fn save_mail_ledger(db: &Connection, ledger: &MailLedger) -> Result<()> {
    save_ledger(db, "mail-sent", ledger)
}

/// The firewall rules releases before trials saved (no spec with them).
pub fn load_firewall_ruleset(db: &Connection) -> Result<Option<String>> {
    db.query_row(
        "SELECT value FROM host_config WHERE key='firewall'",
        [],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(Into::into)
}

/// Creates a transactionally consistent, compacted snapshot copy of `agent.sqlite3`
/// using SQLite's `VACUUM INTO` before any destructive migration runs.
pub fn backup_agent_db_to(db: &Connection, dest_file: &Path) -> Result<()> {
    let dest_str = dest_file
        .to_str()
        .ok_or("snapshot destination path must be valid UTF-8")?;
    db.execute("VACUUM INTO ?", params![dest_str])?;
    Ok(())
}

pub fn record_planned(db: &mut Connection, caller_uid: u32, plan: &PlannedMutation) -> Result<()> {
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO operations(account,generation,op,fingerprint,completed) VALUES(?,?,?,?,0)
         ON CONFLICT(account) DO UPDATE SET generation=excluded.generation, op=excluded.op, fingerprint=excluded.fingerprint, completed=0",
        params![
            plan.next_record.account,
            plan.next_record.generation,
            plan.op_name,
            plan.fingerprint
        ],
    )?;
    tx.execute(
        "INSERT INTO audit(caller_uid,account,generation,op,event) VALUES(?,?,?,?,?)",
        params![
            caller_uid,
            plan.next_record.account,
            plan.next_record.generation,
            plan.op_name,
            "applying"
        ],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn record_applied(db: &mut Connection, caller_uid: u32, plan: &PlannedMutation) -> Result<()> {
    let rec = &plan.next_record;
    let tx = db.transaction()?;
    if let MutationKind::ApplyHostTuning {
        ref host_slice_dropin,
        ..
    } = plan.kind
    {
        tx.execute(
            "INSERT INTO host_config(key,generation,value) VALUES('tuning',?,?)
             ON CONFLICT(key) DO UPDATE SET generation=excluded.generation, value=excluded.value",
            params![rec.generation, host_slice_dropin],
        )?;
    } else if let MutationKind::SetUnderAttackAll { on } = plan.kind {
        // A host switch, not an account: saved with the operation, so the
        // two never disagree.
        tx.execute(
            "INSERT INTO host_config(key,generation,value) VALUES(?,?,?)
             ON CONFLICT(key) DO UPDATE SET generation=excluded.generation, value=excluded.value",
            params![
                crate::underattack::KEY,
                rec.generation,
                crate::underattack::value(on)
            ],
        )?;
    } else if let MutationKind::CreateSnapshot {
        ref snapshot_id,
        ref root_rel,
        ..
    } = plan.kind
    {
        tx.execute(
            "INSERT INTO host_config(key,generation,value) VALUES('last_snapshot',?,?)
             ON CONFLICT(key) DO UPDATE SET generation=excluded.generation, value=excluded.value",
            params![rec.generation, format!("{snapshot_id}:{root_rel}")],
        )?;
        if rec.account != "__system_snapshot__" {
            let rec_json = serde_json::to_string(rec)?;
            tx.execute(
                "UPDATE accounts SET generation=?, record_json=? WHERE account=?",
                params![rec.generation, rec_json, rec.account],
            )?;
        }
    } else if !is_host_key(&rec.account) {
        // An account. A server-wide change has none: the operation below is
        // its whole record.
        let rec_json = serde_json::to_string(rec)?;
        tx.execute(
            "INSERT INTO accounts(account,owner,uid,project,status,generation,record_json) VALUES(?,?,?,?,?,?,?)
             ON CONFLICT(account) DO UPDATE SET owner=excluded.owner, uid=excluded.uid, project=excluded.project,
             status=excluded.status, generation=excluded.generation, record_json=excluded.record_json",
            params![
                rec.account,
                rec.owner,
                rec.uid,
                rec.project,
                rec.status.as_str(),
                rec.generation,
                rec_json
            ],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO retired_identities(uid,project,account,owner) VALUES(?,?,?,?)",
            params![rec.uid, rec.project, rec.account, rec.owner],
        )?;
        tx.execute("DELETE FROM domains WHERE account=?", [&rec.account])?;
        if rec.status != AccountStatus::Terminated {
            for dom in rec.all_domains() {
                tx.execute(
                    "INSERT INTO domains(domain,account) VALUES(?,?)",
                    params![dom.domain, rec.account],
                )?;
            }
        }
    }
    tx.execute(
        "UPDATE operations SET completed=1 WHERE account=? AND generation=?",
        params![rec.account, rec.generation],
    )?;
    tx.execute(
        "INSERT INTO audit(caller_uid,account,generation,op,event) VALUES(?,?,?,?,?)",
        params![
            caller_uid,
            rec.account,
            rec.generation,
            plan.op_name,
            "applied"
        ],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn record_failed(db: &Connection, caller_uid: u32, plan: &PlannedMutation) -> Result<()> {
    db.execute(
        "INSERT INTO audit(caller_uid,account,generation,op,event) VALUES(?,?,?,?,?)",
        params![
            caller_uid,
            plan.next_record.account,
            plan.next_record.generation,
            plan.op_name,
            "failed"
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use coco_agent_core::policy::AgentPolicy;
    use coco_agent_core::protocol::AgentRequest;
    use coco_agent_core::state::plan_mutation;
    use serde_json::json;

    fn policy() -> AgentPolicy {
        AgentPolicy::from_json_bytes(
            json!({
                "PanelUID": 10003,
                "VolumeUUID": "00000000-0000-4000-8000-000000000001",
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

    fn count(db: &Connection, table: &str) -> i64 {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn server_wide_changes_keep_no_account() {
        let mut db = Connection::open_in_memory().unwrap();
        prepare(&db).unwrap();
        let policy = policy();
        let request = |v: serde_json::Value| AgentRequest::parse(v.to_string().as_bytes()).unwrap();
        let tls = request(json!({
            "Action": "install-host-certificate",
            "Owner": "root",
            "CertPem": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
            "KeyPem": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49\n-----END PRIVATE KEY-----\n",
            "Generation": 1
        }));
        let plan = serde_json::to_value(&policy.plans["starter"]).unwrap();
        let save = request(json!(
            {"Action": "save-plan", "Owner": "root", "Name": "gold", "Plan": plan, "Generation": 1}
        ));

        // What a release before this one left behind: a placeholder account
        // and its retired identity. Opening the store removes both.
        let old = plan_mutation(&policy, &load_snapshot(&db).unwrap(), &save).unwrap();
        let rec = &old.next_record;
        db.execute(
            "INSERT INTO accounts(account,owner,uid,project,status,generation,record_json) VALUES(?,?,0,0,'active',1,?)",
            params![rec.account, rec.owner, serde_json::to_string(rec).unwrap()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO retired_identities(uid,project,account,owner) VALUES(0,0,?,?)",
            params![rec.account, rec.owner],
        )
        .unwrap();
        prepare(&db).unwrap();
        assert_eq!(
            (count(&db, "accounts"), count(&db, "retired_identities")),
            (0, 0)
        );

        // Two kinds of server-wide change, one after the other: the second
        // used to fail on the unique uid.
        for req in [&tls, &save] {
            let p = plan_mutation(&policy, &load_snapshot(&db).unwrap(), req).unwrap();
            record_planned(&mut db, 0, &p).unwrap();
            record_applied(&mut db, 0, &p).unwrap();
        }
        assert_eq!(
            (count(&db, "accounts"), count(&db, "retired_identities")),
            (0, 0)
        );
        let snap = load_snapshot(&db).unwrap();
        for key in ["__host_tls__", "__host_plans__"] {
            let op = &snap.last_ops[key];
            assert!(op.completed && op.generation == 1, "{key}: {op:?}");
        }
        // Their generations still count.
        assert!(
            plan_mutation(&policy, &snap, &tls)
                .unwrap()
                .is_idempotent_noop
        );
    }
}
