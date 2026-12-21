//! `coco-agent -pam-session`: pam_exec runs it as root when sshd opens the
//! session of an account's SSH or SFTP login (`deploy/pam/coco-account`).
//! It moves sshd's process for the login into a scope in the account's
//! slice, before sshd starts anything for the login. See
//! `coco_agent_core::sshscope`.
//!
//! It takes no lock and opens no database: a login never waits for a
//! request the panel has running. When it fails, sshd runs nothing for the
//! login. pam_exec drops what programs print, so the reason goes to the
//! journal from here.

use crate::fs_ops::load_root_file;
use coco_agent_core::dbus::{self, Reply};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::render::account_slice_name;
use coco_agent_core::sshscope::{in_scope, pam_account, scope_name, start_scope_call};
use coco_agent_core::Result;
use std::fs;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// systemd's own socket, where only root may connect.
const SYSTEMD_SOCKET: &str = "/run/systemd/private";
const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
/// How long a login waits for systemd before it is refused. pam_exec has
/// no limit of its own.
const WAIT: Duration = Duration::from_secs(20);

pub fn open(policy_path: &Path) -> Result<()> {
    let result = (|| -> Result<()> {
        let account = pam_account(|name| std::env::var(name).ok())?;
        let policy = AgentPolicy::from_json_bytes(&load_root_file(policy_path, 1 << 20)?)?;
        enter_slice(&policy, &account).map_err(|e| format!("{account}: {e}").into())
    })();
    if let Err(e) = &result {
        journal(&format!(
            "SSH login refused, it could not be placed in the account's slice: {e}"
        ));
    }
    result
}

fn enter_slice(policy: &AgentPolicy, account: &str) -> Result<()> {
    let deadline = Instant::now() + WAIT;
    // Without the unit, systemd would make up a slice that has no limits.
    let slice = account_slice_name(account);
    if !Path::new(&policy.systemd_unit_dir).join(&slice).is_file() {
        return Err(format!("{slice} does not exist").into());
    }
    // pam_exec starts this program directly from the process that opens
    // the session: sshd's own for this login, which waits for it.
    let sshd = std::os::unix::process::parent_id();
    let scope = scope_name(account, sshd, &crate::backupjob::random_hex(8)?)?;
    let call = start_scope_call(1, &scope, account, sshd)?;

    let mut systemd = UnixStream::connect(SYSTEMD_SOCKET)?;
    systemd.set_read_timeout(Some(WAIT))?;
    systemd.set_write_timeout(Some(WAIT))?;
    let uid = nix::unistd::Uid::effective().as_raw();
    if let Reply::Error(name, message) = dbus::call(&mut systemd, uid, &call, deadline)? {
        return Err(format!("systemd did not start {scope}: {message} ({name})").into());
    }

    // The answer means the start is queued. sshd may go on only once its
    // process is inside, or what it starts would be outside.
    let cgroup = format!("/proc/{sshd}/cgroup");
    while !in_scope(&fs::read_to_string(&cgroup)?, account, &scope) {
        if Instant::now() >= deadline {
            return Err(format!("systemd did not start {scope} in time").into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Writes one error line to the journal, beside sshd's own messages.
fn journal(message: &str) {
    let line = message.replace(['\n', '\r'], " ");
    let entry =
        format!("PRIORITY=3\nSYSLOG_FACILITY=10\nSYSLOG_IDENTIFIER=coco-agent\nMESSAGE={line}\n");
    if let Ok(socket) = UnixDatagram::unbound() {
        let _ = socket.send_to(entry.as_bytes(), JOURNAL_SOCKET);
    }
}
