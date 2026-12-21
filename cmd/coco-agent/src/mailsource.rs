//! Lets mail of accounts with an IPv4 address of their own leave from it:
//! one service per account in Postfix's `master.cf`, and the table that
//! leads the account's domains to it. See `coco_agent_core::addresses`.
//!
//! Servers where no account has such an address keep Postfix's settings
//! exactly as they are.

use crate::exec::run_timeout;
use crate::tx::ConfigTransaction;
use coco_agent_core::addresses::{
    mail_sources, master_changes, render_transport_map, transport_maps_with, TRANSPORT_MAP,
};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::state::{AccountRecord, StoreSnapshot};
use coco_agent_core::Result;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const POSTCONF: &str = "/usr/sbin/postconf";
const PARAMETER: &str = "sender_dependent_default_transport_maps";

/// Brings Postfix in line with the accounts, with `changed` in place of its
/// stored record. `check` looks at `master.cf` even if the table is current:
/// someone may have edited it.
pub fn refresh(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    changed: Option<&AccountRecord>,
    check: bool,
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
    let sources = mail_sources(recs.into_values());
    let map = Path::new(&policy.postfix_virtual_dir).join(TRANSPORT_MAP);
    if sources.is_empty() && !map.exists() {
        return Ok(());
    }
    let text = render_transport_map(&sources);
    let built = map.with_file_name(format!("{TRANSPORT_MAP}.db")).exists();
    let current = built && fs::read_to_string(&map).ok().as_deref() == Some(text.as_str());
    if current && !check {
        return Ok(());
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    let master = run_timeout(deadline, POSTCONF, &["-M"], None)?;
    let changes = master_changes(&master, &sources);
    // A service exists before the table names it, and goes after.
    if !changes.set.is_empty() {
        postconf(deadline, "-M", &changes.set)?;
        reload(deadline, policy);
    }
    let table = format!("hash:{}", map.to_str().ok_or("non-UTF8 postfix map path")?);
    if !current {
        let mut tx = ConfigTransaction::default();
        tx.write_atomic(&map, text.as_bytes(), 0o644)?;
        if let Err(e) = run_timeout(deadline, "/usr/sbin/postmap", &[&table], None) {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    let have = run_timeout(deadline, POSTCONF, &["-h", PARAMETER], None)?;
    if let Some(value) = transport_maps_with(&have, &table) {
        postconf(deadline, "-e", &[format!("{PARAMETER} = {value}")])?;
        reload(deadline, policy);
    }
    if !changes.remove.is_empty() {
        postconf(deadline, "-MX", &changes.remove)?;
        reload(deadline, policy);
    }
    Ok(())
}

fn postconf(deadline: Instant, mode: &str, args: &[String]) -> Result<()> {
    let args: Vec<&str> = std::iter::once(mode)
        .chain(args.iter().map(String::as_str))
        .collect();
    run_timeout(deadline, POSTCONF, &args, None).map(|_| ())
}

/// A Postfix that is not running reads its settings when it starts.
fn reload(deadline: Instant, policy: &AgentPolicy) {
    if policy.manage_services {
        let _ = run_timeout(
            deadline,
            "/usr/bin/systemctl",
            &["reload", "postfix.service"],
            None,
        );
    }
}
