//! Calendars and address books: the agent's side of `coco_agent_core::dav`.
//!
//! Radicale's files belong to Radicale's user, so the agent never changes
//! them as root. It runs a copy of itself as that user (`-dav-store`), which
//! takes Radicale's own lock, does one thing and answers.
//!
//! Radicale keeps calendars by login name, and the login is the mailbox's
//! address, so calendars would outlive their mailbox and pass to the next
//! mailbox with the same address, perhaps another customer's. They go with
//! the mailbox instead: when it is deleted, when its account is removed,
//! and before an address starts over as a new mailbox.

use crate::exec::{run_capped_as, shown};
use coco_agent_core::dav::{self, StoreOp, StoreReply, StoreRequest};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::state::{AccountRecord, AccountStatus};
use coco_agent_core::Result;
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_REQUEST: usize = 64 << 10;
const MAX_REPLY: usize = 4 << 20;
/// How long the helper waits for Radicale to let go of its storage.
const LOCK_WAIT: Duration = Duration::from_secs(10);
/// How long the helper may take when nothing else is waiting on it (the
/// agent itself has a minute).
const HELPER_TIME: Duration = Duration::from_secs(45);
/// Mailboxes per purge, so that a request stays small.
const PURGE_BATCH: usize = 100;

/// The helper (`coco-agent -dav-store`): one request on stdin, the answer
/// on stdout. It runs as Radicale's user and refuses root.
pub fn serve_store() -> String {
    let reply = StoreReply::from_result(serve_store_request());
    serde_json::to_string(&reply).unwrap_or_else(|_| r#"{"ok":false}"#.to_string())
}

fn serve_store_request() -> Result<serde_json::Value> {
    if nix::unistd::Uid::effective().is_root() || nix::unistd::Uid::current().is_root() {
        return Err("the calendar helper does not run as root".into());
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take(MAX_REQUEST as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_REQUEST {
        return Err("calendar request too large".into());
    }
    let req: StoreRequest = serde_json::from_slice(&raw)?;
    coco_agent_core::validate::validate_abs_clean_path(&req.storage)?;
    let storage = Path::new(&req.storage);
    let _lock = lock_storage(storage, req.op.writes())?;
    dav::run(storage, &req.op)
}

/// Takes Radicale's lock as Radicale does (flock on `.Radicale.lock` in
/// the storage folder): shared to read, exclusive to change.
fn lock_storage(storage: &Path, exclusive: bool) -> Result<Flock<File>> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o640)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(storage.join(dav::LOCK))?;
    let arg = if exclusive {
        FlockArg::LockExclusiveNonblock
    } else {
        FlockArg::LockSharedNonblock
    };
    let until = Instant::now() + LOCK_WAIT;
    loop {
        match Flock::lock(file, arg) {
            Ok(lock) => return Ok(lock),
            Err((f, Errno::EAGAIN)) if Instant::now() < until => {
                file = f;
                std::thread::sleep(Duration::from_millis(100));
            }
            Err((_, Errno::EAGAIN)) => {
                return Err(Box::new(dav::Refused(
                    "calendars are busy; try again in a minute".into(),
                )))
            }
            Err((_, e)) => return Err(e.into()),
        }
    }
}

/// Whether Radicale is on this server: its storage folder and its user.
fn installed(policy: &AgentPolicy) -> Result<bool> {
    Ok(Path::new(&policy.dav_storage_dir).is_dir()
        && nix::unistd::User::from_name(&policy.dav_user)?.is_some())
}

/// Runs one operation on Radicale's storage, as Radicale's user.
pub fn run_store(
    policy: &AgentPolicy,
    op: &StoreOp,
    deadline: Instant,
) -> Result<serde_json::Value> {
    let user = nix::unistd::User::from_name(&policy.dav_user)?;
    let (Some(user), true) = (user, Path::new(&policy.dav_storage_dir).is_dir()) else {
        return Err(shown("calendars are not set up on this server".into()));
    };
    if user.uid.is_root() {
        return Err("Radicale's user is root, so the agent leaves its files alone".into());
    }
    let req = serde_json::to_vec(&StoreRequest {
        storage: policy.dav_storage_dir.clone(),
        op: op.clone(),
    })?;
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().ok_or("non-UTF-8 agent path")?;
    let (code, out) = run_capped_as(
        deadline.min(Instant::now() + HELPER_TIME),
        exe,
        &["-dav-store"],
        Some(req),
        MAX_REPLY,
        Some((user.uid.as_raw(), user.gid.as_raw())),
    )?;
    let reply: StoreReply = serde_json::from_slice(&out)
        .map_err(|_| format!("the calendar helper failed (exit {code:?})"))?;
    if reply.ok {
        Ok(reply.result)
    } else if reply.refused {
        Err(shown(reply.error.into()))
    } else {
        Err(format!("calendar helper: {}", reply.error).into())
    }
}

/// Who each mailbox address belongs to, as Dovecot knows it: the account
/// UID on its first line.
pub fn mailbox_owners(policy: &AgentPolicy) -> Result<BTreeMap<String, u32>> {
    let raw = crate::fs_ops::read_optional_regular_bounded(
        Path::new(&policy.dovecot_passwd_file),
        8 << 20,
    )?;
    Ok(dav::passwd_owners(&String::from_utf8_lossy(&raw)))
}

/// A mailbox's calendars are shown and changed only while the mailbox is
/// this account's, in its record and in Dovecot's file (the logins
/// Radicale checks), and changed only while the account is active.
pub fn check_mailbox(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    email: &str,
    writes: bool,
) -> Result<()> {
    if !policy.manage_mail {
        return Err(shown("mail is not managed on this server".into()));
    }
    if !rec.mailbox_addresses.iter().any(|a| a == email)
        || mailbox_owners(policy)?.get(email) != Some(&rec.uid)
    {
        return Err(shown("no such mailbox".into()));
    }
    if writes && rec.status != AccountStatus::Active {
        return Err(shown("the account is suspended".into()));
    }
    Ok(())
}

/// Removes every calendar and address book of these mailboxes. Without
/// Radicale on this server there is nothing to remove.
pub fn purge(policy: &AgentPolicy, addrs: &[String], deadline: Instant) -> Result<()> {
    let mut users: Vec<String> = addrs
        .iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| dav::valid_user(a))
        .collect();
    users.sort();
    users.dedup();
    if users.is_empty() || !installed(policy)? {
        return Ok(());
    }
    for batch in users.chunks(PURGE_BATCH) {
        run_store(
            policy,
            &StoreOp::Purge {
                users: batch.to_vec(),
            },
            deadline,
        )?;
    }
    Ok(())
}
