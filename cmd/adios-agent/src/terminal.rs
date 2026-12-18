//! The panel's web terminal: one short-lived SSH key per session, which
//! sshd accepts from localhost only, for accounts whose plan has a shell.
//! The session then runs like any SSH login: in the account's jail.

use crate::tx::ConfigTransaction;
use adios_agent_core::policy::ShellMode;
use adios_agent_core::ssh::{expiry_stamp, render_terminal_key, TERMINAL_KEYS_DIR};
use adios_agent_core::state::{AccountRecord, AccountStatus};
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn authorize(rec: &AccountRecord, public_key: &str) -> Result<Value> {
    if rec.status != AccountStatus::Active {
        return Err("the account is suspended".into());
    }
    if rec.shell != ShellMode::Jailed {
        return Err("this account has no shell: its plan allows SFTP only".into());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    // Minutes are the finest step; the panel logs in at once.
    let expires = expiry_stamp(now + 180);
    let line = render_terminal_key(public_key, &expires)?;
    // sshd reads it only when root owns it and no one else may write.
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(TERMINAL_KEYS_DIR)?;
    fs::set_permissions(TERMINAL_KEYS_DIR, fs::Permissions::from_mode(0o755))?;
    ConfigTransaction::default().write_atomic(
        format!("{TERMINAL_KEYS_DIR}/{}", rec.account),
        line.as_bytes(),
        0o644,
    )?;
    Ok(json!({ "user": rec.account, "expires": expires }))
}
