//! Copying a mailbox from another provider into a local one.
//!
//! A request only validates the old server's login and starts a job:
//! `systemd-run` launches this binary again (`-mail-import=<account>:<id>`)
//! as a transient unit, because copying a mailbox can take hours.
//!
//! Layout, all root-only and on tmpfs:
//!   <mail_import_dir>/<id>.conf   Dovecot settings, with the old password
//!   <mail_import_dir>/<id>.json   the job's state, which the panel reads
//!
//! The password is written to a file and never passed on a command line,
//! where every user of the server could read it out of `ps`. The file is
//! removed as soon as the transfer ends, and `/run` loses it at a reboot;
//! an unfinished import does not survive one either.

use crate::backupjob::{now, random_hex, write_status_file, JOB_CONTEXT};
use crate::exec::{run_output, run_timeout};
use adios_agent_core::mailimport::{
    doveadm_args, explain_failure, parse_message_counts, render_import_config, validate_job_id,
    MailImportSpec, IMPORT_MAX_SECS,
};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::state::AccountRecord;
use adios_agent_core::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DOVEADM: &str = "/usr/bin/doveadm";
/// A finished import is kept this long so the panel can still show how it
/// went; the folder is on tmpfs, so a reboot clears it in any case.
const KEEP_FINISHED_SECS: i64 = 7 * 24 * 3600;
const MAX_STATUS_BYTES: u64 = 64 << 10;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ImportStatus {
    pub job: String,
    pub account: String,
    pub email: String,
    /// The old server, so an account can tell two imports apart.
    pub host: String,
    /// The one folder to copy, if the import was asked for only one. The
    /// settings file holds the password and is deleted when the transfer
    /// ends, so what the job still needs afterwards is kept here.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub folder: String,
    /// queued, running, done or failed.
    pub state: String,
    pub started: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Messages in the mailbox when the import ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub messages: Option<u64>,
}

impl ImportStatus {
    fn running(&self) -> bool {
        self.state == "queued" || self.state == "running"
    }
}

fn import_dir(policy: &AgentPolicy) -> PathBuf {
    PathBuf::from(&policy.mail_import_dir)
}

/// A root-only folder: the settings inside it hold another server's password.
fn ensure_dir(policy: &AgentPolicy) -> Result<PathBuf> {
    let dir = import_dir(policy);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn read_status(path: &Path) -> Option<ImportStatus> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut raw = Vec::new();
    f.take(MAX_STATUS_BYTES).read_to_end(&mut raw).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn statuses(policy: &AgentPolicy) -> Vec<(PathBuf, ImportStatus)> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(import_dir(policy)) else {
        return out;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(id) = name.strip_suffix(".json") else {
            continue;
        };
        if validate_job_id(id).is_err() {
            continue;
        }
        if let Some(st) = read_status(&e.path()) {
            out.push((e.path(), st));
        }
    }
    out.sort_by_key(|(_, st)| st.started);
    out
}

/// Drops the records of imports that ended long ago, and the settings of
/// jobs that are no longer running: those files hold a password.
fn sweep(policy: &AgentPolicy) {
    let cutoff = now() - KEEP_FINISHED_SECS;
    let mut live = Vec::new();
    for (path, st) in statuses(policy) {
        // A job whose unit died without writing its end would hold a slot
        // for this mailbox forever, so give up on it after its time limit.
        let stale = st.running() && st.started < now() - IMPORT_MAX_SECS as i64;
        if stale || st.finished.unwrap_or(i64::MAX) < cutoff {
            let _ = fs::remove_file(&path);
            continue;
        }
        if st.running() {
            live.push(st.job.clone());
        }
    }
    let Ok(entries) = fs::read_dir(import_dir(policy)) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(id) = name.strip_suffix(".conf") {
            if !live.iter().any(|j| j == id) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// How much mail the local mailbox already holds. An import replaces it, so
/// this is what the caller has to agree to lose. A mailbox that was never
/// opened has no folders yet and counts as empty.
fn local_messages(email: &str) -> u64 {
    run_output(
        Instant::now() + Duration::from_secs(30),
        DOVEADM,
        &["mailbox", "status", "-u", email, "messages", "*"],
        None,
    )
    .ok()
    .map(|o| parse_message_counts(&String::from_utf8_lossy(&o.stdout)))
    .unwrap_or(0)
}

/// Validates the old server's login, writes it root-only and starts the job.
pub fn start(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    email: &str,
    spec: &MailImportSpec,
    force: bool,
) -> Result<Value> {
    let dir = ensure_dir(policy)?;
    sweep(policy);
    if statuses(policy)
        .iter()
        .any(|(_, st)| st.running() && st.email == email)
    {
        return Err("an import into this mailbox is already running".into());
    }
    let conf = render_import_config(spec, &policy.dovecot_conf)?;
    if !force {
        let held = local_messages(email);
        if held > 0 {
            return Err(format!(
                "the mailbox already holds {held} messages, which the import would replace; \
                 empty it first or confirm the replacement"
            )
            .into());
        }
    }
    let id = random_hex(16)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(dir.join(format!("{id}.conf")))?;
    f.write_all(conf.as_bytes())?;
    f.sync_all()?;
    let st = ImportStatus {
        job: id.clone(),
        account: rec.account.clone(),
        email: email.to_string(),
        host: spec.host.clone(),
        folder: spec.folder.clone(),
        state: "queued".into(),
        started: now(),
        ..Default::default()
    };
    write_status_file(&dir, &format!("{id}.json"), &st)?;

    let (policy_path, state_dir) = JOB_CONTEXT.get().ok_or("job context not set")?;
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().ok_or("non-UTF-8 agent path")?;
    if policy.manage_services {
        let started = run_timeout(
            Instant::now() + Duration::from_secs(20),
            "/usr/bin/systemd-run",
            &[
                "--no-block",
                "--collect",
                "--quiet",
                &format!("--unit=adios-mail-import-{id}"),
                &format!("--property=RuntimeMaxSec={IMPORT_MAX_SECS}"),
                "--property=Nice=10",
                "--property=IOSchedulingClass=idle",
                "--property=Slice=adios-system.slice",
                "--",
                exe,
                &format!("-policy={}", policy_path.display()),
                &format!("-state={}", state_dir.display()),
                &format!("-mail-import={}:{id}", rec.account),
            ],
            None,
        );
        if let Err(e) = started {
            // Without a job the settings file would keep a password for
            // nothing, and the panel would wait on an import that never runs.
            let _ = fs::remove_file(dir.join(format!("{id}.conf")));
            let _ = fs::remove_file(dir.join(format!("{id}.json")));
            return Err(e);
        }
    }
    Ok(json!({"job": id, "email": email, "state": "queued"}))
}

/// Runs the transfer. Started by systemd-run, never by a request.
pub fn run(policy: &AgentPolicy, rec: &AccountRecord, id: &str) -> Result<()> {
    validate_job_id(id)?;
    let dir = import_dir(policy);
    let status_file = format!("{id}.json");
    let conf = dir.join(format!("{id}.conf"));
    let mut st = read_status(&dir.join(&status_file)).ok_or("unknown mail import job")?;
    if st.account != rec.account {
        return Err("the job belongs to another account".into());
    }
    st.state = "running".into();
    write_status_file(&dir, &status_file, &st)?;

    let conf_path = conf.to_str().ok_or("non-UTF-8 import settings path")?;
    let args = doveadm_args(conf_path, &st.email, &st.folder);
    let mut child = Command::new(DOVEADM)
        .args(&args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut err = String::new();
    if let Some(e) = child.stderr.take() {
        let _ = e.take(64 << 10).read_to_string(&mut err);
    }
    let status = child.wait()?;
    // The password has done its work; it does not outlive the transfer.
    let _ = fs::remove_file(&conf);

    st.finished = Some(now());
    if status.success() {
        st.state = "done".into();
        st.messages = Some(local_messages(&st.email));
    } else {
        st.state = "failed".into();
        st.error = Some(explain_failure(&err, status.code().unwrap_or(-1)));
    }
    write_status_file(&dir, &status_file, &st)?;
    Ok(())
}

/// This account's imports, newest last.
pub fn list(policy: &AgentPolicy, rec: &AccountRecord) -> Result<Value> {
    sweep(policy);
    let mine: Vec<ImportStatus> = statuses(policy)
        .into_iter()
        .map(|(_, st)| st)
        .filter(|st| st.account == rec.account)
        .collect();
    Ok(json!({"imports": mine}))
}

/// Forgets an account's imports, for example when it is deleted.
pub fn forget_account(policy: &AgentPolicy, account: &str) {
    for (path, st) in statuses(policy) {
        if st.account == account {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(import_dir(policy).join(format!("{}.conf", st.job)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_knows_whether_it_is_still_going() {
        let mut st = ImportStatus {
            state: "queued".into(),
            ..Default::default()
        };
        assert!(st.running());
        st.state = "running".into();
        assert!(st.running());
        for done in ["done", "failed"] {
            st.state = done.into();
            assert!(!st.running());
        }
    }

    /// The settings file holds the password and is deleted as soon as the
    /// transfer ends, so the job reads everything else it needs from the
    /// status record. A folder left out of it would copy the whole mailbox
    /// when one folder was asked for.
    #[test]
    fn the_job_copies_the_folder_that_was_asked_for() {
        let st = ImportStatus {
            email: "info@new.example".into(),
            folder: "INBOX".into(),
            ..Default::default()
        };
        let args = doveadm_args("/run/adios-mail-import/ab.conf", &st.email, &st.folder);
        assert!(args.windows(2).any(|w| w == ["-m", "INBOX"]));

        // Read back from disk the folder is still there, and an import of
        // everything still asks for everything.
        let round: ImportStatus =
            serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(round.folder, "INBOX");
        let all = ImportStatus {
            email: "info@new.example".into(),
            ..Default::default()
        };
        assert!(!doveadm_args("/c", &all.email, &all.folder).contains(&"-m".to_string()));
    }
}
