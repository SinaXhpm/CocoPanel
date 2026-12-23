//! Account backup and restore jobs.
//!
//! A request only validates and starts a job: `systemd-run` launches this
//! binary again (`-job=...`) as a transient unit with its own time limit and
//! idle IO priority, because a backup can run far longer than a request.
//!
//! Layout, all root-only:
//!   <backup_dir>/<account>/<id>/<archive>     the backup
//!   <backup_dir>/<account>/<id>/status.json   backup job state
//!   <backup_dir>/<account>/<id>/inspect.json  what the backup holds
//!   <backup_dir>/<account>/<id>/restore.json  restore job state
//!
//! Website files and mail are packed and unpacked by `coco-backup` running
//! as the account's own user. Root only dumps and imports databases.

use crate::exec::{run_timeout, run_unchecked};
use crate::fs_ops::{load_etc_file, read_optional_regular_bounded};
use coco_agent_core::account_backup::{
    archive_suffix, backup_id_at, render_bundle, restore_block, restore_fields, shadow_hash,
    strip_definer, validate_backup_id, validate_incoming_name, BackupFormat, BackupInputs,
    CheckSummary, JobTimes, RestoreBlock, ARCHIVE_SUFFIXES,
};
use coco_agent_core::apps::run_command;
use coco_agent_core::db::{grant_name, DbEngine};
use coco_agent_core::pg_import::{
    bounded_lines, dump_kind, import_login, owner_query, pump_script, DumpKind, ImportTarget,
    PsqlLog,
};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::render::AccountPaths;
use coco_agent_core::state::{AccountRecord, AccountStatus};
use coco_agent_core::webprotect::{htpasswd_path, parse_htpasswd};
use coco_agent_core::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Policy and state paths, so a job can start this binary again.
pub static JOB_CONTEXT: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();

const MAX_REPORT: u64 = 8 << 20;

const CUT_OFF: &str = "the job was cut off before it ended; start it again";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobKind {
    Backup(BackupFormat),
    Inspect,
    Restore,
    /// Runs after each restore, however that ended.
    Restored,
    /// Copies an off-server snapshot back as a new local backup.
    Fetch(String),
}

impl JobKind {
    fn name(&self) -> &'static str {
        match self {
            JobKind::Backup(_) => "backup",
            JobKind::Inspect => "inspect",
            JobKind::Restore => "restore",
            JobKind::Restored => "restored",
            JobKind::Fetch(_) => "fetch",
        }
    }
    fn status_file(&self) -> &'static str {
        match self {
            JobKind::Backup(_) | JobKind::Fetch(_) => "status.json",
            JobKind::Inspect => "inspect.json",
            JobKind::Restore | JobKind::Restored => "restore.json",
        }
    }
    /// The job makes a new backup folder (and its archive).
    fn creates_backup(&self) -> bool {
        matches!(self, JobKind::Backup(_) | JobKind::Fetch(_))
    }
}

/// Parses `-job=<kind>:<account>:<id>[:<format or snapshot>]`.
pub fn parse_job(spec: &str) -> Result<(JobKind, String, String)> {
    let parts: Vec<&str> = spec.split(':').collect();
    let kind = match (parts.first().copied(), parts.len()) {
        (Some("backup"), 4) => {
            JobKind::Backup(BackupFormat::from_name(parts[3]).ok_or("unknown backup format")?)
        }
        (Some("fetch"), 4) => {
            coco_agent_core::offsite::validate_snapshot_id(parts[3])?;
            JobKind::Fetch(parts[3].to_string())
        }
        (Some("inspect"), 3) => JobKind::Inspect,
        (Some("restore"), 3) => JobKind::Restore,
        (Some("restored"), 3) => JobKind::Restored,
        _ => return Err("invalid job specification".into()),
    };
    coco_agent_core::validate::validate_account_name(parts[1])?;
    validate_backup_id(parts[2])?;
    Ok((kind, parts[1].to_string(), parts[2].to_string()))
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct JobStatus {
    pub id: String,
    pub kind: String,
    pub state: String, // queued, running, done, failed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    pub started: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Inspect: the backup's contents. Restore: what was restored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn root_dir(p: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// A root-owned folder others may pass through but not list, so an account's
/// user can reach its own staging folder inside it.
pub(crate) fn traverse_dir(p: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o711)
        .create(p)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o711))?;
    Ok(())
}

pub(crate) fn account_dir(policy: &AgentPolicy, account: &str) -> PathBuf {
    Path::new(&policy.backup_dir).join(account)
}

/// Where a deleted account's backups go when its name is used again:
/// `<backup_dir>/<account>.<uid>`. No account is called that (names have no
/// dot), so the admin keeps them and the new account never sees them.
pub(crate) fn set_aside_dir(policy: &AgentPolicy, old: &AccountRecord) -> PathBuf {
    Path::new(&policy.backup_dir).join(format!("{}.{}", old.account, old.uid))
}

/// Moves a deleted account's backups (and its off-server status) out of the
/// way of the new account of its name. Repeated after a stop, it finds
/// nothing left to move.
pub(crate) fn set_aside(policy: &AgentPolicy, old: &AccountRecord) -> Result<()> {
    let from = account_dir(policy, &old.account);
    match fs::symlink_metadata(&from) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let to = set_aside_dir(policy, old);
    if fs::symlink_metadata(&to).is_ok() {
        return Err(format!(
            "{} and {} both exist; move the deleted account's backups by hand",
            from.display(),
            to.display()
        )
        .into());
    }
    fs::rename(&from, &to)?;
    Ok(())
}

fn new_backup_id(acct_dir: &Path) -> String {
    let mut id = backup_id_at(now());
    let mut n = 1;
    while acct_dir.join(&id).exists() {
        n += 1;
        id = format!("{}-{n}", backup_id_at(now()));
    }
    id
}

fn write_status(dir: &Path, kind: &JobKind, st: &JobStatus) -> Result<()> {
    write_status_file(dir, kind.status_file(), st)
}

pub(crate) fn write_status_file<T: Serialize>(dir: &Path, file: &str, st: &T) -> Result<()> {
    let tmp = dir.join(format!(".{file}.tmp"));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(st)?)?;
    f.sync_all()?;
    fs::rename(&tmp, dir.join(file))?;
    Ok(())
}

fn read_status(dir: &Path, file: &str) -> Option<JobStatus> {
    let raw = read_optional_regular_bounded(&dir.join(file), MAX_REPORT).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// The systemd unit a job runs in.
fn job_unit(kind: &str, account: &str, id: &str) -> String {
    format!("coco-{kind}-{account}-{id}.service")
}

/// Whether a job that calls itself unfinished was cut off: by a restart of
/// the server, or by its time limit. A job is given a minute to start.
fn cut_off(st: &JobStatus, now: i64, runs: impl FnOnce() -> bool) -> bool {
    (st.state == "running" || st.state == "queued") && now - st.started > 60 && !runs()
}

/// A job's status as it is now. One that was cut off has failed, so that it
/// can be started again and its backup can be deleted.
fn job_status(policy: &AgentPolicy, account: &str, dir: &Path, file: &str) -> Option<JobStatus> {
    let mut st = read_status(dir, file)?;
    let alive = || crate::apps::is_running(&job_unit(&st.kind, account, &st.id));
    if policy.manage_services && cut_off(&st, now(), alive) {
        st.state = "failed".into();
        st.error = Some(CUT_OFF.into());
    }
    Some(st)
}

fn busy(st: &Option<JobStatus>) -> bool {
    st.as_ref()
        .is_some_and(|s| s.state == "queued" || s.state == "running")
}

fn times(st: &JobStatus) -> JobTimes<'_> {
    JobTimes {
        state: &st.state,
        started: st.started,
        finished: st.finished,
    }
}

/// The restore rule (`restore_block`) for a backup, from its status files:
/// `backup` is status.json, `check` inspect.json with its result.
fn refusal(
    backup: Option<&JobStatus>,
    check: Option<&JobStatus>,
    account: &str,
) -> Option<RestoreBlock> {
    let summary = check
        .and_then(|c| c.result.as_ref())
        .and_then(CheckSummary::from_report);
    restore_block(
        backup.map(times),
        check.map(|c| (times(c), summary.as_ref())),
        account,
    )
}

/// Refuses an inspect or restore before the request is recorded, so a
/// refusal leaves the account's generation free for the next request. The
/// backup must be complete and no job of the same kind may run on it. A
/// restore also needs a current check without holds (`restore_block`),
/// unless `skip_check`: the migration tool plans and holds accounts itself.
pub fn precheck(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    kind: &JobKind,
    id: &str,
    skip_check: bool,
) -> Result<()> {
    validate_backup_id(id)?;
    let dir = account_dir(policy, &rec.account).join(id);
    find_archive(&dir)?;
    // A job that a restart cut off counts as failed, not as running.
    let backup = job_status(policy, &rec.account, &dir, "status.json");
    if backup.as_ref().is_some_and(|s| s.state != "done") {
        return Err("the backup is not complete".into());
    }
    if busy(&job_status(policy, &rec.account, &dir, kind.status_file())) {
        return Err("a job for this backup is already running".into());
    }
    if *kind != JobKind::Restore || skip_check {
        return Ok(());
    }
    let check = job_status(policy, &rec.account, &dir, "inspect.json");
    match refusal(backup.as_ref(), check.as_ref(), &rec.account) {
        None => Ok(()),
        Some(block) => Err(block.message().into()),
    }
}

/// The archive inside a backup folder.
fn find_archive(dir: &Path) -> Result<PathBuf> {
    let mut found = None;
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || !e.file_type()?.is_file() {
            continue;
        }
        if ARCHIVE_SUFFIXES.iter().any(|s| name.ends_with(s)) {
            if found.is_some() {
                return Err("the backup folder holds more than one archive".into());
            }
            found = Some(e.path());
        }
    }
    found.ok_or_else(|| "the backup folder has no archive".into())
}

/// Takes a file from the incoming folder as a new backup of the account,
/// for example one copied from an old server during a migration. The file is
/// moved, never copied or followed: it must be a plain file of the panel user
/// with a single link. Afterwards it belongs to root.
pub fn import_file(policy: &AgentPolicy, rec: &AccountRecord, name: &str) -> Result<Value> {
    validate_incoming_name(name)?;
    let suffix = archive_suffix(name).ok_or("unknown archive type")?;
    let plain_file_of_panel =
        |m: &fs::Metadata| m.is_file() && m.uid() == policy.panel_uid && m.nlink() == 1;
    let incoming = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_PATH | nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(&policy.backup_incoming_dir)?;
    if incoming.metadata()?.uid() != policy.panel_uid {
        return Err("the incoming folder must belong to the panel user".into());
    }
    let src = format!("/proc/self/fd/{}/{name}", incoming.as_raw_fd());
    if !plain_file_of_panel(&fs::symlink_metadata(&src)?) {
        return Err("the incoming file must be a plain file of the panel user".into());
    }
    let acct_dir = account_dir(policy, &rec.account);
    root_dir(Path::new(&policy.backup_dir))?;
    root_dir(&acct_dir)?;
    let id = new_backup_id(&acct_dir);
    let dir = acct_dir.join(&id);
    root_dir(&dir)?;
    let file = format!("{}-import{suffix}", rec.account);
    let dest = dir.join(&file);
    if let Err(e) = fs::rename(&src, &dest) {
        let _ = fs::remove_dir(&dir);
        if e.raw_os_error() == Some(nix::libc::EXDEV) {
            return Err(
                "the incoming folder must be on the same filesystem as the backup folder".into(),
            );
        }
        return Err(e.into());
    }
    // The panel user could swap the file between the check and the move, so
    // check what arrived. The folder is root-only from here on.
    let arrived = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(&dest)
        .ok()
        .and_then(|f| {
            let m = f.metadata().ok()?;
            plain_file_of_panel(&m).then_some((f, m.len()))
        });
    let Some((f, bytes)) = arrived else {
        let _ = fs::remove_file(&dest).or_else(|_| fs::remove_dir_all(&dest));
        let _ = fs::remove_dir_all(&dir);
        return Err("the incoming file changed while it was moved".into());
    };
    std::os::unix::fs::fchown(&f, Some(0), Some(0))?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    write_status_file(
        &dir,
        "status.json",
        &JobStatus {
            id: id.clone(),
            kind: "import".into(),
            state: "done".into(),
            file: Some(file.clone()),
            bytes: Some(bytes),
            started: now(),
            finished: Some(now()),
            ..Default::default()
        },
    )?;
    Ok(json!({"backup_id": id, "file": file, "bytes": bytes}))
}

/// Starts a job unit and returns at once.
pub fn start(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    kind: JobKind,
    id: Option<&str>,
) -> Result<Value> {
    let acct_dir = account_dir(policy, &rec.account);
    root_dir(Path::new(&policy.backup_dir))?;
    root_dir(&acct_dir)?;
    let id = match (&kind, id) {
        (k, _) if k.creates_backup() => new_backup_id(&acct_dir),
        (_, Some(id)) => {
            validate_backup_id(id)?;
            find_archive(&acct_dir.join(id))?;
            id.to_string()
        }
        _ => return Err("a restore needs a backup ID".into()),
    };
    let dir = acct_dir.join(&id);
    root_dir(&dir)?;
    if let Some(st) = job_status(policy, &rec.account, &dir, kind.status_file()) {
        if st.state == "running" || st.state == "queued" {
            return Err("a job for this backup is already running".into());
        }
    }
    let format = match &kind {
        JobKind::Backup(f) => Some(f.as_str().to_string()),
        _ => None,
    };
    let extra = match &kind {
        JobKind::Fetch(snapshot) => Some(snapshot.clone()),
        _ => format.clone(),
    };
    write_status(
        &dir,
        &kind,
        &JobStatus {
            id: id.clone(),
            kind: kind.name().into(),
            state: "queued".into(),
            format: format.clone(),
            started: now(),
            ..Default::default()
        },
    )?;
    let (policy_path, state_dir) = JOB_CONTEXT.get().ok_or("job context not set")?;
    let exe = std::env::current_exe()?;
    let spec = match &extra {
        Some(f) => format!("-job={}:{}:{id}:{f}", kind.name(), rec.account),
        None => format!("-job={}:{}:{id}", kind.name(), rec.account),
    };
    let unit = format!("--unit={}", job_unit(kind.name(), &rec.account, &id));
    let policy_arg = format!("-policy={}", policy_path.display());
    let state_arg = format!("-state={}", state_dir.display());
    let exe = exe.to_str().ok_or("non-UTF-8 agent path")?;
    if policy.manage_services {
        let mut args = vec![
            "--no-block",
            "--collect",
            "--quiet",
            &unit,
            "--property=RuntimeMaxSec=86400",
            "--property=Nice=10",
            "--property=IOSchedulingClass=idle",
            "--property=Slice=coco-system.slice",
        ];
        let after = [
            exe.to_string(),
            policy_arg.clone(),
            state_arg.clone(),
            format!("-job={}:{}:{id}", JobKind::Restored.name(), rec.account),
        ];
        let after = format!("--property=ExecStopPost={}", run_command("-", &after));
        if kind == JobKind::Restore {
            args.push(&after);
        }
        args.extend(["--", exe, &policy_arg, &state_arg, &spec]);
        run_timeout(
            Instant::now() + Duration::from_secs(20),
            "/usr/bin/systemd-run",
            &args,
            None,
        )?;
    }
    Ok(json!({"job": id, "kind": kind.name(), "state": "queued"}))
}

/// Lists backups and job states. Results (with password hashes) only for
/// `with_result`; a finished check always shows its summary (`check`).
/// `restorable` says whether the restore rule (`restore_block`, which
/// `precheck` applies) allows a restore, and `restore_refused` why not.
pub fn list(policy: &AgentPolicy, rec: &AccountRecord, with_result: Option<&str>) -> Result<Value> {
    let acct_dir = account_dir(policy, &rec.account);
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&acct_dir) else {
        return Ok(json!({"backups": []}));
    };
    for e in entries.flatten() {
        let id = e.file_name().to_string_lossy().into_owned();
        if validate_backup_id(&id).is_err() || !e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let dir = e.path();
        let archive = find_archive(&dir).ok();
        let size = archive
            .as_ref()
            .and_then(|a| fs::metadata(a).ok())
            .map(|m| m.len());
        let mut item = json!({
            "id": id,
            "file": archive.as_ref().and_then(|a| a.file_name()).map(|n| n.to_string_lossy().into_owned()),
            "bytes": size,
        });
        let statuses = ["status.json", "inspect.json", "restore.json"]
            .map(|f| job_status(policy, &rec.account, &dir, f));
        let block = match &archive {
            Some(_) => refusal(statuses[0].as_ref(), statuses[1].as_ref(), &rec.account),
            None => Some(RestoreBlock::Incomplete),
        };
        if let Value::Object(fields) = restore_fields(block.as_ref()) {
            for (k, v) in fields {
                item[k] = v;
            }
        }
        for (file, st) in ["status", "inspect", "restore"].into_iter().zip(statuses) {
            if let Some(mut st) = st {
                let check = match (file, st.result.as_ref()) {
                    ("inspect", Some(r)) => CheckSummary::from_report(r),
                    _ => None,
                };
                if with_result != Some(id.as_str()) || file != "inspect" {
                    st.result = None;
                }
                let mut v = serde_json::to_value(st)?;
                if let Some(c) = check {
                    v["check"] = serde_json::to_value(c)?;
                }
                item[file] = v;
            }
        }
        out.push(item);
    }
    out.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    Ok(json!({"backups": out}))
}

pub fn delete(policy: &AgentPolicy, rec: &AccountRecord, id: &str) -> Result<Value> {
    validate_backup_id(id)?;
    let dir = account_dir(policy, &rec.account).join(id);
    for file in ["status.json", "inspect.json", "restore.json"] {
        if job_status(policy, &rec.account, &dir, file)
            .is_some_and(|s| s.state == "running" || s.state == "queued")
        {
            return Err("a job for this backup is still running".into());
        }
    }
    fs::remove_dir_all(&dir)?;
    Ok(json!({"deleted": id}))
}

/// Runs a job inside its transient unit.
pub fn run_job(policy: &AgentPolicy, rec: &AccountRecord, kind: JobKind, id: &str) -> Result<()> {
    let dir = account_dir(policy, &rec.account).join(id);
    if kind == JobKind::Restored {
        return after_restore(policy, rec, &dir);
    }
    let mut st = read_status(&dir, kind.status_file()).unwrap_or_default();
    st.id = id.to_string();
    st.kind = kind.name().into();
    st.state = "running".into();
    write_status(&dir, &kind, &st)?;
    let staging =
        Path::new(&policy.backup_staging_dir).join(format!("{}-{id}-{}", rec.account, kind.name()));
    let outcome = match &kind {
        JobKind::Backup(f) => backup(policy, rec, &dir, &staging, *f),
        JobKind::Inspect => inspect(policy, rec, &dir),
        JobKind::Restore | JobKind::Restored => restore(policy, rec, &dir, &staging),
        JobKind::Fetch(snapshot) => fetch(policy, rec, &dir, snapshot),
    };
    let _ = fs::remove_dir_all(&staging);
    st.finished = Some(now());
    match outcome {
        Ok(done) => {
            st.state = "done".into();
            st.file = done.file;
            st.bytes = done.bytes;
            st.warnings = done.warnings;
            st.result = done.result;
        }
        Err(e) => {
            st.state = "failed".into();
            st.error = Some(e.to_string());
            if kind.creates_backup() {
                if let Ok(a) = find_archive(&dir) {
                    let _ = fs::remove_file(a);
                }
            }
        }
    }
    write_status(&dir, &kind, &st)
}

#[derive(Default)]
struct Done {
    file: Option<String>,
    bytes: Option<u64>,
    warnings: Vec<String>,
    result: Option<Value>,
}

fn staging_for_tenant(staging: &Path, uid: u32) -> Result<()> {
    traverse_dir(staging.parent().ok_or("staging has no parent")?)?;
    let _ = fs::remove_dir_all(staging);
    fs::DirBuilder::new().mode(0o700).create(staging)?;
    std::os::unix::fs::chown(staging, Some(uid), Some(uid))?;
    Ok(())
}

pub(crate) fn random_hex(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// `systemd-run` arguments that run coco-backup as the account's user, with
/// the files of its containers' users in reach. It has no user namespace of
/// its own (`TenantUsers`): it could not enter the containers' from there,
/// and coco-backup runs no program of the account.
pub(crate) fn tenant_cmd(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
    staging: &Path,
    home_writable: bool,
) -> Vec<String> {
    let home_bind = if home_writable {
        "BindPaths"
    } else {
        "BindReadOnlyPaths"
    };
    let mut cmd: Vec<String> = vec![
        "--quiet".into(),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        format!("--uid={}", rec.uid),
        format!("--gid={}", rec.uid),
        format!("--slice={}", paths.slice_name),
        "--property=NoNewPrivileges=yes".into(),
        "--property=PrivateNetwork=yes".into(),
        "--property=PrivateTmp=yes".into(),
        "--property=ProtectSystem=strict".into(),
        "--property=ProtectHome=tmpfs".into(),
        format!("--property={home_bind}={}", paths.home_dir),
        format!("--property=BindPaths={}", staging.display()),
        "--property=Nice=10".into(),
        "--property=IOSchedulingClass=idle".into(),
        "--".into(),
    ];
    cmd.extend(crate::containers::in_namespace(paths));
    cmd.push(policy.backup_bin.clone());
    cmd
}

/// Says which containers may have written while their files were copied.
pub(crate) fn container_warning(rec: &AccountRecord) -> Option<String> {
    let apps = crate::containers::apps_with_files(rec);
    (!apps.is_empty()).then(|| {
        format!(
            "the files of these containers were copied while they ran, which a database may not survive: {}; have it write a dump of its own before the backup",
            apps.join(", ")
        )
    })
}

fn run_capture(args: &[String], stdin: Option<File>, stdout: Option<File>) -> Result<Vec<u8>> {
    let mut cmd = Command::new("/usr/bin/systemd-run");
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stderr(Stdio::piped());
    cmd.stdin(stdin.map(Stdio::from).unwrap_or_else(Stdio::null));
    let to_file = stdout.is_some();
    cmd.stdout(stdout.map(Stdio::from).unwrap_or_else(Stdio::piped));
    let mut child = cmd.spawn()?;
    let mut out = Vec::new();
    if !to_file {
        if let Some(o) = child.stdout.take() {
            o.take(MAX_REPORT).read_to_end(&mut out)?;
        }
    }
    let mut err = String::new();
    if let Some(e) = child.stderr.take() {
        let _ = e.take(64 << 10).read_to_string(&mut err);
    }
    let status = child.wait()?;
    if !status.success() {
        let msg = err
            .lines()
            .rev()
            .find(|l| l.contains("coco-backup:"))
            .unwrap_or("backup helper failed")
            .trim();
        return Err(msg.to_string().into());
    }
    Ok(if to_file { err.into_bytes() } else { out })
}

fn dump_database(engine: DbEngine, db: &str, out: File) -> Result<()> {
    let mut cmd = match engine {
        DbEngine::MariaDb => {
            let mut c = Command::new("/usr/bin/mariadb-dump");
            c.args([
                "--single-transaction",
                "--quick",
                // Same bytes for an unchanged database, for deduplication.
                "--skip-dump-date",
                "--routines",
                "--triggers",
                "--events",
                "--hex-blob",
                "--default-character-set=utf8mb4",
                "--",
                db,
            ]);
            c
        }
        DbEngine::PostgreSql => {
            // Without owners: a restore makes the database's owner own
            // everything. With privileges: they are how the database's other
            // users reach its tables.
            let mut c = Command::new("/usr/sbin/runuser");
            c.args([
                "-u",
                "postgres",
                "--",
                "/usr/bin/pg_dump",
                "--no-owner",
                "--format=plain",
                "--",
                db,
            ]);
            c
        }
    };
    let status = cmd
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(format!("dumping database {db} failed").into());
    }
    Ok(())
}

fn safe_ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn backup(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    dir: &Path,
    staging: &Path,
    format: BackupFormat,
) -> Result<Done> {
    let paths = AccountPaths::for_account(policy, rec);
    let (bundle_path, mut warnings) = prepare_staging(policy, rec, staging)?;
    let name = format.file_name(rec, now());
    let archive = dir.join(&name);
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&archive)?;
    let mut args = tenant_cmd(policy, rec, &paths, staging, false);
    args.extend(pack_args(format, &bundle_path, &paths, staging, false));
    let stats = run_capture(&args, None, Some(out));
    crate::containers::leave_namespace(rec, &paths);
    warnings.extend(pack_warnings(&String::from_utf8_lossy(&stats?)));
    warnings.extend(container_warning(rec));
    let bytes = fs::metadata(&archive)?.len();
    Ok(Done {
        file: Some(name),
        bytes: Some(bytes),
        warnings,
        result: None,
    })
}

/// The folder in the staging folder for coco-backup's temporary files: the
/// archives inside a DirectAdmin or Hestia backup are written there first.
/// The job's own /tmp is private and, on Debian 13, in memory, where a large
/// site would not fit.
const STAGING_TMP: &str = "tmp";

/// `coco-backup pack` arguments, after `tenant_cmd`. `plain` writes an
/// uncompressed tar for restic.
pub(crate) fn pack_args(
    format: BackupFormat,
    bundle_path: &Path,
    paths: &AccountPaths,
    staging: &Path,
    plain: bool,
) -> Vec<String> {
    let mut a: Vec<String> = vec!["pack".into(), "--format".into(), format.as_str().into()];
    if plain {
        a.extend(["--compress".into(), "none".into()]);
    }
    a.extend([
        "--bundle".into(),
        bundle_path.display().to_string(),
        "--home".into(),
        paths.home_dir.clone(),
        "--dumps".into(),
        staging.display().to_string(),
        "--temp".into(),
        staging.join(STAGING_TMP).display().to_string(),
    ]);
    a
}

/// Warnings from the statistics `coco-backup pack` prints on stderr.
pub(crate) fn pack_warnings(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .filter(|v| v.get("files").is_some())
        .flat_map(|v| {
            v["warnings"]
                .as_array()
                .map(|w| {
                    w.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .collect()
}

/// What only the panel knows about an account, from the panel's own program,
/// run as the panel's user. It is data of the account for its backup, and is
/// checked like any other when it is put back.
fn panel_settings(policy: &AgentPolicy, account: &str) -> Result<Value> {
    let uid = nix::unistd::Uid::from_raw(policy.panel_uid);
    let user = nix::unistd::User::from_uid(uid)?.ok_or("the panel's user is missing")?;
    let out = run_timeout(
        Instant::now() + Duration::from_secs(60),
        "/usr/sbin/runuser",
        &[
            "-u",
            &user.name,
            "--",
            &policy.panel_bin,
            "account-settings",
            "-state",
            &policy.panel_state_dir,
            "-account",
            account,
        ],
        None,
    )?;
    if out.len() as u64 > MAX_REPORT {
        return Err("the panel's answer is too long".into());
    }
    Ok(serde_json::from_str(&out)?)
}

/// Dumps the databases and writes account.json into a fresh staging folder,
/// then hands it to the account's user. Returns account.json's path and the
/// warnings so far.
pub(crate) fn prepare_staging(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    staging: &Path,
) -> Result<(PathBuf, Vec<String>)> {
    let paths = AccountPaths::for_account(policy, rec);
    traverse_dir(Path::new(&policy.backup_staging_dir))?;
    let _ = fs::remove_dir_all(staging);
    root_dir(staging)?;
    root_dir(&staging.join(STAGING_TMP))?;

    // Databases: one dump each, made by root.
    let mut inputs = BackupInputs::default();
    for b in &rec.databases {
        if !safe_ident(&b.db_name) {
            return Err(format!("unsafe database name {}", b.db_name).into());
        }
        let sub = match b.engine {
            DbEngine::MariaDb => "mysql",
            DbEngine::PostgreSql => "postgresql",
        };
        root_dir(&staging.join(sub))?;
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(staging.join(sub).join(format!("{}.sql", b.db_name)))?;
        dump_database(b.engine, &b.db_name, f)?;
        inputs.dumped.push(b.db_name.clone());
        if b.engine == DbEngine::PostgreSql && safe_ident(&b.db_user) {
            let sql = format!(
                "SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname = '{}';\n",
                b.db_user
            );
            if let Ok(h) = pg_admin(Instant::now() + Duration::from_secs(20), None, &sql, true) {
                if let Some(h) = h.lines().next().filter(|h| !h.is_empty()) {
                    inputs
                        .db_hashes
                        .insert((b.engine, b.db_user.clone(), b.host.clone()), h.to_string());
                }
            }
        }
        if b.engine == DbEngine::MariaDb
            && safe_ident(&b.db_user)
            && b.host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-%:".contains(&c))
        {
            let sql = format!(
                "SELECT authentication_string FROM mysql.user WHERE User='{}' AND Host='{}'",
                b.db_user, b.host
            );
            if let Ok(h) = run_timeout(
                Instant::now() + Duration::from_secs(20),
                "/usr/bin/mariadb",
                &["-N", "-B", "-e", &sql],
                None,
            ) {
                if !h.is_empty() {
                    inputs.db_hashes.insert(
                        (b.engine, b.db_user.clone(), b.host.clone()),
                        h.lines().next().unwrap_or("").to_string(),
                    );
                }
            }
        }
    }

    // Settings the agent keeps outside its own records.
    let shadow =
        String::from_utf8_lossy(&load_etc_file(Path::new("/etc/shadow"), 16 << 20)?).into_owned();
    inputs.account_hash = shadow_hash(&shadow, &rec.account);
    inputs.dovecot_passwd = String::from_utf8_lossy(&read_optional_regular_bounded(
        Path::new(&policy.dovecot_passwd_file),
        64 << 20,
    )?)
    .into_owned();
    inputs.valias = String::from_utf8_lossy(&read_optional_regular_bounded(
        &Path::new(&policy.postfix_virtual_dir).join(format!("{}.valias", rec.account)),
        16 << 20,
    )?)
    .into_owned();
    inputs.ftp_passwd = String::from_utf8_lossy(&read_optional_regular_bounded(
        Path::new(&policy.pureftpd_passwd_file),
        64 << 20,
    )?)
    .into_owned();
    for zone in &rec.dns_zones {
        let z = read_optional_regular_bounded(
            &Path::new(&policy.dns_zone_dir).join(format!("{zone}.zone")),
            4 << 20,
        )?;
        if !z.is_empty() {
            inputs
                .zones
                .push((zone.clone(), String::from_utf8_lossy(&z).into_owned()));
            // A signed zone's keys, so a move to another server keeps the
            // registrar's DS record valid.
            if policy.manage_dns && rec.dnssec_zones.contains(zone) {
                inputs.dnssec.push((
                    zone.clone(),
                    crate::pdns::export_keys(zone).map_err(|e| e.to_string()),
                ));
            }
        }
    }
    for d in rec.all_domains() {
        if d.has_tls {
            let (cert, key) = paths.tls_cert_and_key(&d.domain);
            let (c, k) = (
                read_optional_regular_bounded(Path::new(&cert), 1 << 20)?,
                read_optional_regular_bounded(Path::new(&key), 1 << 20)?,
            );
            if !c.is_empty() && !k.is_empty() {
                inputs.tls.push((
                    d.domain.clone(),
                    String::from_utf8_lossy(&c).into_owned(),
                    String::from_utf8_lossy(&k).into_owned(),
                ));
            }
        }
    }
    for (domain, settings) in &rec.web_settings {
        for d in &settings.protected_dirs {
            let file = htpasswd_path(&paths.htpasswd_dir, domain, &d.path);
            let text = read_optional_regular_bounded(Path::new(&file), 1 << 20)?;
            inputs.dir_passwords.insert(
                (domain.clone(), d.path.clone()),
                parse_htpasswd(&String::from_utf8_lossy(&text)),
            );
        }
    }
    let mut lost = Vec::new();
    match panel_settings(policy, &rec.account) {
        Ok(v) => inputs.panel = v,
        Err(e) => {
            eprintln!("{}: settings from the panel: {e}", rec.account);
            lost.push("mail filters, Git repositories, Web Disk logins and the file manager's preferences are not in this backup: the panel did not answer".to_string());
        }
    }
    let bundle = render_bundle(rec, &inputs, now())?;
    let mut warnings: Vec<String> = bundle["warnings"]
        .as_array()
        .map(|w| {
            w.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    warnings.extend(lost);
    let bundle_path = staging.join("account.json");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&bundle_path)?;
    f.write_all(&serde_json::to_vec(&bundle)?)?;
    drop(f);

    // Hand the staging folder to the account's user for packing.
    for entry in walk_files(staging)? {
        std::os::unix::fs::chown(&entry, Some(rec.uid), Some(rec.uid))?;
    }
    Ok((bundle_path, warnings))
}

/// Copies an off-server snapshot of this account into the backup folder.
fn fetch(policy: &AgentPolicy, rec: &AccountRecord, dir: &Path, snapshot: &str) -> Result<Done> {
    let name = coco_agent_core::offsite::stdin_file(&rec.account);
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(dir.join(&name))?;
    crate::offsite::dump_snapshot(policy, rec, snapshot, out)?;
    let bytes = fs::metadata(dir.join(&name))?.len();
    Ok(Done {
        file: Some(name),
        bytes: Some(bytes),
        ..Default::default()
    })
}

pub(crate) fn walk_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut out = vec![root.to_path_buf()];
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d)? {
            let e = e?;
            let t = e.file_type()?;
            if t.is_symlink() {
                continue;
            }
            if t.is_dir() {
                stack.push(e.path());
            }
            out.push(e.path());
        }
    }
    Ok(out)
}

/// Reads the backup and checks it for a restore into this account: the
/// report's `check` lists the holds, as the restore will meet them (it
/// unpacks with the same `--account`).
fn inspect(policy: &AgentPolicy, rec: &AccountRecord, dir: &Path) -> Result<Done> {
    let archive = File::open(find_archive(dir)?)?;
    // The account's user is not needed to read a backup: a throwaway user does it.
    let args: Vec<String> = vec![
        "--quiet".into(),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        "--property=DynamicUser=yes".into(),
        "--property=PrivateNetwork=yes".into(),
        "--property=ProtectSystem=strict".into(),
        "--property=ProtectHome=yes".into(),
        "--property=Nice=10".into(),
        "--property=IOSchedulingClass=idle".into(),
        "--".into(),
        policy.backup_bin.clone(),
        "inspect".into(),
        "--account".into(),
        rec.account.clone(),
    ];
    let report = run_capture(&args, Some(archive), None)?;
    let v: Value =
        serde_json::from_slice(&report).map_err(|_| "backup helper returned invalid output")?;
    let warnings = v["bundle"]["warnings"]
        .as_array()
        .map(|w| {
            w.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    Ok(Done {
        warnings,
        result: Some(v),
        ..Default::default()
    })
}

/// Opens a file in a folder the account owns without following links.
fn open_nofollow(base: &Path, rel: &str) -> Result<File> {
    let flags = nix::libc::O_PATH | nix::libc::O_NOFOLLOW;
    let mut fd = OpenOptions::new()
        .read(true)
        .custom_flags(flags | nix::libc::O_DIRECTORY)
        .open(base)?;
    let parts: Vec<&str> = rel.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || *part == "." || *part == ".." {
            return Err("unsafe dump path".into());
        }
        let p = format!("/proc/self/fd/{}/{part}", fd.as_raw_fd());
        fd = if i + 1 == parts.len() {
            OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                .open(p)?
        } else {
            OpenOptions::new()
                .read(true)
                .custom_flags(flags | nix::libc::O_DIRECTORY)
                .open(p)?
        };
    }
    if !fd.metadata()?.is_file() {
        return Err("dump is not a regular file".into());
    }
    Ok(fd)
}

/// Imports a dump with a temporary user limited to `db`, so the dump cannot
/// touch any other database. DEFINER clauses are removed on the way. The
/// user's name (`import_login`) is one no account can create.
fn import_mysql(db: &str, dump: File) -> Result<()> {
    if !safe_ident(db) {
        return Err("unsafe database name".into());
    }
    let user = import_login(&random_hex(5)?)?;
    let pass = random_hex(16)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    run_timeout(deadline, "/usr/bin/mariadb", &[], Some(format!(
        "CREATE USER '{user}'@'localhost' IDENTIFIED BY '{pass}';\nGRANT ALL PRIVILEGES ON `{}`.* TO '{user}'@'localhost';\n",
        grant_name(db)
    ).as_bytes()))?;
    let cnf = PathBuf::from(format!("/run/{user}.cnf"));
    let result = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cnf)?;
        f.write_all(format!("[client]\nuser={user}\npassword={pass}\n").as_bytes())?;
        drop(f);
        let mut child = Command::new("/usr/bin/mariadb")
            .arg(format!("--defaults-extra-file={}", cnf.display()))
            .args([
                "--binary-mode",
                "--default-character-set=utf8mb4",
                "--database",
                db,
            ])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("no stdin")?;
        let mut r = BufReader::with_capacity(1 << 20, dump);
        let mut line = Vec::with_capacity(1 << 16);
        loop {
            line.clear();
            if r.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            let definer = line.starts_with(b"CREATE") || line.starts_with(b"/*!500");
            if definer && line.windows(8).any(|w| w == b"DEFINER=") {
                stdin.write_all(strip_definer(&String::from_utf8_lossy(&line)).as_bytes())?;
            } else {
                stdin.write_all(&line)?;
            }
        }
        drop(stdin);
        let mut err = String::new();
        if let Some(e) = child.stderr.take() {
            let _ = e.take(4096).read_to_string(&mut err);
        }
        if !child.wait()?.success() {
            return Err(format!(
                "importing {db} failed: {}",
                err.lines().next().unwrap_or("").trim()
            )
            .into());
        }
        Ok(())
    })();
    let _ = fs::remove_file(&cnf);
    let _ = run_timeout(
        Instant::now() + Duration::from_secs(30),
        "/usr/bin/mariadb",
        &[],
        Some(format!("DROP USER IF EXISTS '{user}'@'localhost';\n").as_bytes()),
    );
    result
}

/// Starts containers again that a restore stopped: the units in `stopped`, or
/// every one the account has turned on. A restore can take hours, so this
/// asks what the account is now, and holds the state lock meanwhile: one that
/// was suspended stays quiet.
fn start_containers(policy: &AgentPolicy, account: &str, stopped: Option<&[String]>) -> Result<()> {
    let (_, state_dir) = JOB_CONTEXT.get().ok_or("job context not set")?;
    let (_lock, db) = crate::store::open_state(state_dir)?;
    let snapshot = crate::store::load_snapshot(&db)?;
    let Some(rec) = snapshot
        .accounts
        .get(account)
        .filter(|r| r.status == AccountStatus::Active)
    else {
        return Ok(());
    };
    let paths = AccountPaths::for_account(policy, rec);
    let mut units = crate::containers::units_turned_on(&paths, rec);
    units.retain(|u| stopped.is_none_or(|s| s.contains(u)));
    crate::apps::start_units(&units);
    Ok(())
}

/// A restore that ended by itself has seen to everything. One that was cut
/// off (its time was up, or the memory) left the containers stopped.
fn after_restore(policy: &AgentPolicy, rec: &AccountRecord, dir: &Path) -> Result<()> {
    let file = JobKind::Restore.status_file();
    let Some(mut st) = read_status(dir, file) else {
        return Ok(());
    };
    if st.state != "running" && st.state != "queued" {
        return Ok(());
    }
    st.state = "failed".into();
    st.error = Some(CUT_OFF.into());
    st.finished = Some(now());
    write_status_file(dir, file, &st)?;
    start_containers(policy, &rec.account, None)
}

/// Runs SQL as PostgreSQL's administrator, in `db` or else the `postgres`
/// database, and stops at the first error, which it returns. With `rows`,
/// returns the rows unaligned and without headers.
fn pg_admin(deadline: Instant, db: Option<&str>, sql: &str, rows: bool) -> Result<String> {
    let mut args = vec![
        "-u",
        "postgres",
        "--",
        "/usr/bin/psql",
        "-X",
        "-q",
        "-v",
        "ON_ERROR_STOP=1",
    ];
    if rows {
        args.extend(["-A", "-t"]);
    }
    if let Some(db) = db {
        args.extend(["-d", db]);
    }
    let out = run_unchecked(deadline, "/usr/sbin/runuser", &args, Some(sql.as_bytes()))?;
    if !out.status.success() {
        // Only the message: psql's context lines quote the SQL, and the
        // SQL may hold a password.
        let mut log = PsqlLog::default();
        bounded_lines(&out.stderr[..], 4096, |l| log.line(l))?;
        return Err(match log.first_error.or(log.last_line) {
            Some(why) => why,
            None => format!("psql failed ({})", out.status),
        }
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// `systemd-run` arguments that run a PostgreSQL client program as the
/// account's user: the confinement of `tenant_cmd`, but without any home.
/// With `staging` (psql, which reads its password file there), the only
/// addresses it can reach are this server's own loopback addresses, where
/// PostgreSQL listens; without (pg_restore), none at all.
fn pg_client_cmd(
    rec: &AccountRecord,
    paths: &AccountPaths,
    staging: Option<&Path>,
    env: &[String],
) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--quiet".into(),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        format!("--uid={}", rec.uid),
        format!("--gid={}", rec.uid),
        format!("--slice={}", paths.slice_name),
        "--property=NoNewPrivileges=yes".into(),
        // A dump can tell psql to run programs.
        paths.tenant_users.run_property().into(),
        "--property=PrivateTmp=yes".into(),
        "--property=PrivateDevices=yes".into(),
        "--property=ProtectSystem=strict".into(),
        "--property=ProtectHome=tmpfs".into(),
        "--property=Nice=10".into(),
        "--property=IOSchedulingClass=idle".into(),
        // English messages: the agent reads psql's.
        "--setenv=LC_ALL=C".into(),
    ];
    match staging {
        Some(dir) => a.extend([
            format!("--property=BindReadOnlyPaths={}", dir.display()),
            "--property=IPAddressDeny=any".into(),
            "--property=IPAddressAllow=localhost".into(),
            "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".into(),
        ]),
        None => a.push("--property=PrivateNetwork=yes".into()),
    }
    a.extend(env.iter().map(|e| format!("--setenv={e}")));
    a.push("--".into());
    a
}

fn spawn_sandboxed(args: &[String], stdin: Stdio, stdout: Stdio) -> Result<Child> {
    Ok(Command::new("/usr/bin/systemd-run")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(stdin)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()?)
}

/// Reads a child's error output on a thread of its own, so the child never
/// waits on a full pipe while the agent writes to it.
fn log_reader(err: Option<ChildStderr>) -> JoinHandle<PsqlLog> {
    std::thread::spawn(move || {
        let mut log = PsqlLog::default();
        if let Some(e) = err {
            let _ = bounded_lines(BufReader::new(e), 4096, |l| log.line(l));
        }
        log
    })
}

/// Runs psql as the account's user, logged in to `t`'s database as its
/// temporary login with the password file `passfile` in `staging`, and
/// gives it what `feed` writes. Returns psql's exit status, what it
/// reported and whether `feed` wrote everything.
fn run_psql(
    rec: &AccountRecord,
    paths: &AccountPaths,
    t: &ImportTarget,
    port: u16,
    staging: &Path,
    passfile: &Path,
    feed: impl FnOnce(&mut ChildStdin) -> std::io::Result<()>,
) -> Result<(ExitStatus, PsqlLog, std::io::Result<()>)> {
    let env = [
        format!("PGPASSFILE={}", passfile.display()),
        "PGAPPNAME=coco-restore".to_string(),
        "PGCONNECT_TIMEOUT=30".to_string(),
    ];
    let mut args = pg_client_cmd(rec, paths, Some(staging), &env);
    let port = port.to_string();
    args.extend(
        [
            "/usr/bin/psql",
            "-X",
            "-q",
            "-w",
            "-h",
            "127.0.0.1",
            "-p",
            port.as_str(),
            "-U",
            t.login.as_str(),
            "-d",
            t.db.as_str(),
            "-f",
            "-",
        ]
        .map(String::from),
    );
    let mut child = spawn_sandboxed(&args, Stdio::piped(), Stdio::null())?;
    let log = log_reader(child.stderr.take());
    let fed = match child.stdin.take() {
        Some(mut stdin) => feed(&mut stdin),
        None => Err(std::io::Error::other("psql has no input")),
    };
    let status = child.wait()?;
    let log = log.join().map_err(|_| "reading psql's output failed")?;
    Ok((status, log, fed))
}

/// What became of one PostgreSQL import. A dump that did not go in left
/// its database as it was; the warnings say why.
struct PgImport {
    imported: bool,
    warnings: Vec<String>,
}

/// Imports a PostgreSQL dump into `db`, a database of this account, as
/// `coco_agent_core::pg_import` describes: the database is created again
/// empty and the dump runs in psql as the account's user, logged in as a
/// temporary login that can only act as the database's owner. An archive
/// (cPanel keeps tar archives) goes through pg_restore, also as the
/// account's user. Statements that fail are skipped and reported. Every
/// check that can fail runs before the database is dropped; when one
/// fails, the database is left alone and the restore goes on.
fn import_postgres(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    staging: &Path,
    db: &str,
    rel: &str,
) -> Result<PgImport> {
    let paths = AccountPaths::for_account(policy, rec);
    let soon = || Instant::now() + Duration::from_secs(60);
    let skipped = |why: String| PgImport {
        imported: false,
        warnings: vec![format!(
            "database {db} was not imported and was left unchanged: {why}"
        )],
    };

    let ready = (|| -> Result<(ImportTarget, u16, DumpKind)> {
        let owner = pg_admin(soon(), None, &owner_query(&rec.account, db)?, true)?;
        if owner.is_empty() {
            return Err("it does not exist on this server".into());
        }
        let users: Vec<String> = rec
            .databases
            .iter()
            .filter(|b| b.engine == DbEngine::PostgreSql && b.db_name == db)
            .map(|b| b.db_user.clone())
            .collect();
        let t = ImportTarget::new(
            &rec.account,
            db,
            &owner,
            &users,
            &import_login(&random_hex(5)?)?,
        )?;
        let port: u16 = pg_admin(soon(), None, "SHOW port;\n", true)?
            .parse()
            .map_err(|_| "PostgreSQL reported no port")?;
        let mut head = Vec::with_capacity(512);
        open_nofollow(staging, rel)?
            .take(512)
            .read_to_end(&mut head)?;
        let kind = dump_kind(&head);
        if kind == DumpKind::Archive {
            // Read the archive's contents list once.
            let mut args = pg_client_cmd(rec, &paths, None, &[]);
            args.extend(["/usr/bin/pg_restore", "--list"].map(String::from));
            let null = OpenOptions::new().write(true).open("/dev/null")?;
            let mut child = spawn_sandboxed(
                &args,
                Stdio::from(open_nofollow(staging, rel)?),
                Stdio::from(null),
            )?;
            let log = log_reader(child.stderr.take());
            let status = child.wait()?;
            let log = log
                .join()
                .map_err(|_| "reading pg_restore's output failed")?;
            if !status.success() {
                return Err(format!("pg_restore cannot read its dump: {}", log.reason()).into());
            }
        }
        Ok((t, port, kind))
    })();
    let (t, port, kind) = match ready {
        Ok(r) => r,
        Err(e) => return Ok(skipped(e.to_string())),
    };

    let password = random_hex(16)?;
    if let Err(e) = pg_admin(
        soon(),
        None,
        &t.setup_sql(&password, now() + 2 * 86_400)?,
        false,
    ) {
        return Ok(skipped(format!("preparing the import failed: {e}")));
    }
    // The login exists from here on, so it is removed whatever happens.
    let passfile = staging.join(format!(".pgpass-{}", random_hex(8)?));
    let result = (|| -> Result<PgImport> {
        // psql must log in, switch to the owner and lock out its commands
        // before the database is dropped.
        let checked = (|| -> Result<String> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&passfile)?;
            f.write_all(t.passfile(port, &password)?.as_bytes())?;
            std::os::unix::fs::fchown(&f, Some(rec.uid), Some(rec.uid))?;
            drop(f);
            let prefix = t.prefix(&random_hex(16)?)?;
            let (status, log, _) = run_psql(rec, &paths, &t, port, staging, &passfile, |w| {
                w.write_all(prefix.as_bytes())
            })?;
            if log.too_old {
                return Err("psql on this server does not know \\restrict, which locks out its commands while it reads a dump; update the PostgreSQL client to 17.6, 16.10, 15.14, 14.19, 13.22 or later".into());
            }
            if !status.success() || !log.restricted {
                return Err(format!("psql could not log in to it: {}", log.reason()).into());
            }
            Ok(prefix)
        })();
        let prefix = match checked {
            Ok(p) => p,
            Err(e) => return Ok(skipped(e.to_string())),
        };

        pg_admin(
            Instant::now() + Duration::from_secs(900),
            None,
            &t.reset_sql(),
            false,
        )
        .map_err(|e| format!("creating database {db} again for the import failed: {e}"))?;

        // From here on, a failure leaves the database empty or incomplete.
        let (status, log, fed, restore) = match kind {
            DumpKind::Script => {
                let dump = open_nofollow(staging, rel)?;
                let (s, l, f) = run_psql(rec, &paths, &t, port, staging, &passfile, |w| {
                    w.write_all(prefix.as_bytes())?;
                    pump_script(dump, w)
                })?;
                (s, l, f, None)
            }
            DumpKind::Archive => {
                let mut args = pg_client_cmd(rec, &paths, None, &[]);
                args.extend(["/usr/bin/pg_restore", "--no-owner", "--file=-"].map(String::from));
                let mut pr = spawn_sandboxed(
                    &args,
                    Stdio::from(open_nofollow(staging, rel)?),
                    Stdio::piped(),
                )?;
                let pr_log = log_reader(pr.stderr.take());
                let out = pr.stdout.take();
                // The closure owns pg_restore's output, so it is closed
                // when psql is done, and pg_restore cannot wait on it.
                let ran = run_psql(rec, &paths, &t, port, staging, &passfile, move |w| {
                    w.write_all(prefix.as_bytes())?;
                    match out {
                        Some(out) => pump_script(out, w),
                        None => Err(std::io::Error::other("pg_restore has no output")),
                    }
                });
                let pr_status = pr.wait()?;
                let pr_log = pr_log
                    .join()
                    .map_err(|_| "reading pg_restore's output failed")?;
                let (s, l, f) = ran?;
                (s, l, f, Some((pr_status, pr_log)))
            }
        };
        let broken = |why: String| -> Result<PgImport> {
            Err(
                format!("importing database {db} failed, so it is empty or incomplete: {why}")
                    .into(),
            )
        };
        if !status.success() {
            return broken(log.reason());
        }
        if !log.restricted {
            return broken("psql did not lock out its commands, so it read nothing".into());
        }
        if let Err(e) = fed {
            return broken(format!("psql stopped reading the dump ({e})"));
        }
        if let Some((s, l)) = restore {
            if !s.success() {
                return broken(format!(
                    "pg_restore could not read the dump: {}",
                    l.reason()
                ));
            }
        }
        let mut warnings = Vec::new();
        if log.errors > 0 {
            warnings.push(format!(
                "database {db}: {} statement(s) of its dump failed and were skipped; the first: {}",
                log.errors,
                log.first_error.as_deref().unwrap_or("")
            ));
        }
        Ok(PgImport {
            imported: true,
            warnings,
        })
    })();
    let _ = fs::remove_file(&passfile);
    let cleaned = pg_admin(soon(), Some(db), &t.cleanup_sql(true), false)
        .or_else(|_| pg_admin(soon(), None, &t.cleanup_sql(false), false));
    match (result, cleaned) {
        (Ok(mut r), Err(e)) => {
            r.warnings.push(format!(
                "the temporary database login {} could not be removed: {e}",
                t.login
            ));
            Ok(r)
        }
        (Err(e), Err(c)) => {
            eprintln!("removing {}: {c}", t.login);
            Err(e)
        }
        (r, Ok(_)) => r,
    }
}

fn restore(policy: &AgentPolicy, rec: &AccountRecord, dir: &Path, staging: &Path) -> Result<Done> {
    let paths = AccountPaths::for_account(policy, rec);
    let archive = File::open(find_archive(dir)?)?;
    staging_for_tenant(staging, rec.uid)?;
    let mut args = tenant_cmd(policy, rec, &paths, staging, true);
    args.extend([
        "unpack".into(),
        "--home".into(),
        paths.home_dir.clone(),
        "--dumps".into(),
        staging.display().to_string(),
        "--account".into(),
        rec.account.clone(),
    ]);
    let stopped = crate::containers::stop_for_restore(&paths, rec);
    let report = run_capture(&args, Some(archive), None);
    crate::containers::leave_namespace(rec, &paths);
    if !stopped.is_empty() {
        start_containers(policy, &rec.account, Some(&stopped))?;
    }
    let report = report?;
    let v: Value =
        serde_json::from_slice(&report).map_err(|_| "backup helper returned invalid output")?;
    let mut warnings: Vec<String> = v["bundle"]["warnings"]
        .as_array()
        .map(|w| {
            w.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    // Databases: only into databases this account already owns.
    let mut imported = Vec::new();
    for d in v["dumps"].as_array().cloned().unwrap_or_default() {
        let (Some(engine), Some(name), Some(path)) =
            (d["engine"].as_str(), d["name"].as_str(), d["path"].as_str())
        else {
            continue;
        };
        let engine = match engine {
            "mysql" => DbEngine::MariaDb,
            "postgresql" => DbEngine::PostgreSql,
            _ => continue,
        };
        let owned = rec
            .databases
            .iter()
            .any(|b| b.db_name == name && b.engine == engine);
        if !owned {
            warnings.push(format!("database {name} was not imported: create it in the account first, then restore again"));
            continue;
        }
        match engine {
            DbEngine::MariaDb => import_mysql(name, open_nofollow(staging, path)?)?,
            DbEngine::PostgreSql => {
                let r = import_postgres(policy, rec, staging, name, path)?;
                warnings.extend(r.warnings);
                if !r.imported {
                    continue;
                }
            }
        }
        imported.push(name.to_string());
    }
    crate::apps::restart_running(&paths);
    let summary = json!({
        "product": v["product"], "files": v["files"], "bytes": v["bytes"],
        "skipped": v["skipped"], "databases_imported": imported,
    });
    Ok(Done {
        warnings,
        result: Some(summary),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_specs() {
        assert_eq!(
            parse_job("backup:alice:20261214-100000:cpanel").unwrap().0,
            JobKind::Backup(BackupFormat::Cpanel)
        );
        for f in BackupFormat::ALL {
            let spec = format!("backup:alice:20261214-100000:{}", f.as_str());
            assert_eq!(parse_job(&spec).unwrap().0, JobKind::Backup(f));
        }
        assert_eq!(
            parse_job("restore:alice:upload-1").unwrap().0,
            JobKind::Restore
        );
        assert_eq!(
            parse_job("fetch:alice:20261217-023000:0123abcd").unwrap().0,
            JobKind::Fetch("0123abcd".into())
        );
        assert!(parse_job("fetch:alice:1:latest").is_err());
        assert!(parse_job("fetch:alice:1:../../x").is_err());
        for bad in [
            "backup:alice:x",
            "restore:../x:1",
            "inspect:alice:../1",
            "backup:alice:1:plesk",
            "nope:alice:1",
        ] {
            assert!(parse_job(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_reused_name_starts_without_the_old_backups() {
        let base = std::env::temp_dir().join(format!("coco-set-aside-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut policy: AgentPolicy = serde_json::from_value(json!({
            "PanelUID": 65534, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {}
        }))
        .unwrap();
        policy.backup_dir = base.display().to_string();
        let old: AccountRecord = serde_json::from_value(json!({
            "account": "alice", "owner": "root", "uid": 40001, "project": 100001, "domain": "example.com",
            "docroot_rel": "public_html", "plan": "starter", "shell": "sftp", "php_version": null,
            "htaccess": null, "status": "terminated", "suspend_reason": "", "keep_dns": false, "generation": 3
        }))
        .unwrap();
        // Nothing kept: nothing to move.
        set_aside(&policy, &old).unwrap();
        assert!(!base.exists());

        let dir = account_dir(&policy, "alice");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("offsite.json"), "{}").unwrap();
        set_aside(&policy, &old).unwrap();
        assert!(!dir.exists());
        assert!(base.join("alice.40001/offsite.json").is_file());
        // Repeated after a stop: done already.
        set_aside(&policy, &old).unwrap();

        // Both there: left for the admin.
        fs::create_dir_all(&dir).unwrap();
        assert!(set_aside(&policy, &old)
            .unwrap_err()
            .to_string()
            .ends_with("both exist; move the deleted account's backups by hand"));
        assert!(dir.exists() && base.join("alice.40001/offsite.json").is_file());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_job_that_was_cut_off_does_not_run_forever() {
        let st = |state: &str| JobStatus {
            state: state.into(),
            started: 1000,
            ..Default::default()
        };
        for state in ["queued", "running"] {
            assert!(cut_off(&st(state), 1061, || false), "{state}");
            assert!(!cut_off(&st(state), 90_000, || true), "{state}");
            assert!(!cut_off(&st(state), 1060, || false), "{state}");
        }
        assert!(!cut_off(&st("done"), 90_000, || panic!("not asked")));
        assert_eq!(
            job_unit(JobKind::Restore.name(), "alice", "20261214-100000"),
            "coco-restore-alice-20261214-100000.service"
        );
    }

    #[test]
    fn pg_clients_are_confined() {
        let policy: AgentPolicy = serde_json::from_value(json!({
            "PanelUID": 65534, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {}
        }))
        .unwrap();
        let rec: AccountRecord = serde_json::from_value(json!({
            "account": "alice", "owner": "root", "uid": 40001, "project": 100001, "domain": "example.com",
            "docroot_rel": "public_html", "plan": "starter", "shell": "sftp", "php_version": null,
            "htaccess": null, "status": "active", "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap();
        let paths = AccountPaths::for_account(&policy, &rec);
        let staging = Path::new("/var/lib/coco/backup-staging/alice-1-restore");
        let psql = pg_client_cmd(&rec, &paths, Some(staging), &["PGPASSFILE=/x".into()]);
        let restore = pg_client_cmd(&rec, &paths, None, &[]);
        let has = |a: &[String], s: &str| a.iter().any(|x| x == s);
        for a in [&psql, &restore] {
            assert!(has(a, "--uid=40001") && has(a, "--gid=40001"));
            assert!(
                has(a, "--property=NoNewPrivileges=yes") && has(a, "--property=ProtectHome=tmpfs")
            );
            assert!(has(a, &format!("--slice={}", paths.slice_name)));
            assert!(!a.iter().any(|x| x.contains(&paths.home_dir)));
            assert_eq!(a.last().map(String::as_str), Some("--"));
        }
        // psql reaches only loopback and reads its password file in the
        // staging folder; pg_restore has no network at all.
        assert!(
            has(&psql, "--property=IPAddressDeny=any")
                && has(&psql, "--property=IPAddressAllow=localhost")
        );
        assert!(has(
            &psql,
            &format!("--property=BindReadOnlyPaths={}", staging.display())
        ));
        assert!(
            has(&psql, "--setenv=PGPASSFILE=/x") && !has(&psql, "--property=PrivateNetwork=yes")
        );
        assert!(has(&restore, "--property=PrivateNetwork=yes"));
        assert!(!restore
            .iter()
            .any(|x| x.contains("IPAddress") || x.contains("BindReadOnlyPaths")));
    }

    /// Needs root (it changes file owners): `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn import_takes_only_plain_files_of_the_panel_user() {
        use std::os::unix::fs::{chown, symlink};
        let base = std::env::temp_dir().join(format!("coco-import-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (incoming, backups) = (base.join("incoming"), base.join("backups"));
        fs::create_dir_all(&incoming).unwrap();
        let panel_uid = 65534;
        chown(&incoming, Some(panel_uid), Some(panel_uid)).unwrap();
        let mut policy: AgentPolicy = serde_json::from_value(json!({
            "PanelUID": panel_uid, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {}
        }))
        .unwrap();
        policy.backup_dir = backups.to_string_lossy().into_owned();
        policy.backup_incoming_dir = incoming.to_string_lossy().into_owned();
        let rec: AccountRecord = serde_json::from_value(json!({
            "account": "alice", "owner": "root", "uid": 40001, "project": 100001, "domain": "example.com",
            "docroot_rel": "public_html", "plan": "starter", "shell": "sftp", "php_version": null,
            "htaccess": null, "status": "active", "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap();
        let put = |name: &str, uid: u32| {
            let p = incoming.join(name);
            fs::write(&p, b"archive").unwrap();
            chown(&p, Some(uid), Some(uid)).unwrap();
            p
        };

        // A plain file of the panel user is moved in and becomes root's.
        put("r1-alice.tar.zst", panel_uid);
        let v = import_file(&policy, &rec, "r1-alice.tar.zst").unwrap();
        let id = v["backup_id"].as_str().unwrap().to_string();
        let dest = backups.join("alice").join(&id).join("alice-import.tar.zst");
        let m = fs::symlink_metadata(&dest).unwrap();
        assert!(m.is_file() && m.uid() == 0 && m.mode() & 0o777 == 0o600);
        assert!(!incoming.join("r1-alice.tar.zst").exists());
        assert_eq!(
            read_status(&dest.parent().unwrap().to_path_buf(), "status.json")
                .unwrap()
                .state,
            "done"
        );
        assert_eq!(find_archive(dest.parent().unwrap()).unwrap(), dest);

        // A link to a root file, a hard link, another user's file and a
        // path with folders are all refused, and the target is untouched.
        let secret = base.join("secret");
        fs::write(&secret, b"root only").unwrap();
        symlink(&secret, incoming.join("r2-alice.tar.zst")).unwrap();
        assert!(import_file(&policy, &rec, "r2-alice.tar.zst").is_err());
        let own = put("r3-alice.tar.zst", panel_uid);
        fs::hard_link(&own, incoming.join("r4-alice.tar.zst")).unwrap();
        assert!(import_file(&policy, &rec, "r4-alice.tar.zst").is_err());
        put("r5-alice.tar.zst", 0);
        assert!(import_file(&policy, &rec, "r5-alice.tar.zst").is_err());
        assert!(import_file(&policy, &rec, "../secret.tar").is_err());
        assert_eq!(fs::read(&secret).unwrap(), b"root only");
        assert_eq!(fs::read_dir(backups.join("alice")).unwrap().count(), 1);

        // An incoming folder that is not the panel user's is refused.
        chown(&incoming, Some(0), Some(0)).unwrap();
        put("r6-alice.tar.zst", panel_uid);
        assert!(import_file(&policy, &rec, "r6-alice.tar.zst").is_err());
        fs::remove_dir_all(&base).unwrap();
    }
}
