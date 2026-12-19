//! Under-attack mode for every site of the server at once. A site's own
//! switch is in its web settings; this one is the agent's own record
//! (`host_config` `under-attack-all`), read into the policy before any
//! request is planned, so every account's front configuration is rendered
//! with it. Turning it on or off writes them all again, tests the front
//! server's configuration once and reloads it.

use crate::exec::run_timeout;
use crate::tx::ConfigTransaction;
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::state::{render_front_config, AccountStatus, StoreSnapshot};
use adios_agent_core::Result;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::time::Instant;

pub const KEY: &str = "under-attack-all";

/// The record's value for the switch.
pub fn value(on: bool) -> &'static str {
    if on {
        "on"
    } else {
        "off"
    }
}

/// Whether every site is in under-attack mode.
pub fn load(db: &Connection) -> Result<bool> {
    let raw: Option<String> = db
        .query_row("SELECT value FROM host_config WHERE key=?", [KEY], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(raw.as_deref() == Some(value(true)))
}

/// Writes every account's front configuration with
/// `policy.under_attack_all`, then tests and reloads the front server once.
/// Nothing changes unless all of it works. An account whose plan is gone
/// keeps its file and is listed in `failed`; the next change to it writes
/// the file with the switch.
pub fn apply_all(
    deadline: Instant,
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
) -> Result<Value> {
    let mut accounts: Vec<_> = snapshot
        .accounts
        .values()
        .filter(|r| r.status != AccountStatus::Terminated && !r.account.starts_with("__"))
        .collect();
    accounts.sort_by(|a, b| a.account.cmp(&b.account));
    let mut tx = ConfigTransaction::default();
    let mut written = 0usize;
    let mut failed = Vec::new();
    let res = (|| -> Result<()> {
        for rec in accounts {
            match render_front_config(policy, rec) {
                Ok((path, vhost)) => {
                    tx.write_atomic(&path, vhost.as_bytes(), 0o644)?;
                    written += 1;
                }
                Err(e) => {
                    eprintln!("{}: {e}", rec.account);
                    failed.push(rec.account.clone());
                }
            }
        }
        if policy.manage_services {
            run_timeout(
                deadline,
                "/usr/sbin/nginx",
                &["-t", "-c", &policy.customer_nginx_conf],
                None,
            )?;
            run_timeout(
                deadline,
                "/usr/bin/systemctl",
                &["reload", &policy.customer_nginx_unit],
                None,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(json!({
        "on": policy.under_attack_all,
        "accounts": written,
        "failed": failed,
    }))
}
