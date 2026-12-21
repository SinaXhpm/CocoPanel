//! Scheduled off-server backups with restic (see `coco_agent_core::offsite`).
//!
//! Files, all root-only:
//!   <offsite_dir>/offsite.json         target and schedule, no password
//!   <offsite_dir>/repo.pass            restic repository password
//!   <offsite_dir>/ssh/id_ed25519       this server's key for SFTP targets
//!   <offsite_dir>/ssh/known_hosts      the SFTP server's key, kept on first use
//!   <backup_dir>/offsite-run.json      the last nightly run
//!   <backup_dir>/<account>/offsite.json  the account's last off-server backup
//!
//! restic runs as root but never reads an account's files: it reads the tar
//! stream that `coco-backup pack` writes as the account's own user.

use crate::backupjob::{
    account_dir, container_warning, now, pack_args, pack_warnings, prepare_staging, root_dir,
    tenant_cmd, traverse_dir,
};
use crate::exec::run_timeout;
use crate::fs_ops::read_optional_regular_bounded;
use coco_agent_core::account_backup::BackupFormat;
use coco_agent_core::offsite::{
    self, account_tag, explain_exit, parse_backup_summary, parse_snapshots, stdin_file, uid_tag,
    OffsiteConfig, OffsiteSpec,
};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::render::AccountPaths;
use coco_agent_core::state::AccountRecord;
use coco_agent_core::Result;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The nightly service and its timer.
pub const UNIT: &str = "coco-offsite-backup";

/// restic calls made while the panel waits (the agent has 60 seconds).
const QUICK: Duration = Duration::from_secs(25);
/// One account's nightly backup.
const ACCOUNT_LIMIT: Duration = Duration::from_secs(12 * 3600);
/// Retention, pruning and the weekly check.
const MAINTENANCE_LIMIT: Duration = Duration::from_secs(8 * 3600);

struct Files {
    dir: PathBuf,
    config: PathBuf,
    pass: PathBuf,
    ssh: PathBuf,
    key: PathBuf,
}

fn files(policy: &AgentPolicy) -> Files {
    let dir = PathBuf::from(&policy.offsite_dir);
    let ssh = dir.join("ssh");
    Files {
        config: dir.join("offsite.json"),
        pass: dir.join("repo.pass"),
        key: ssh.join("id_ed25519"),
        ssh,
        dir,
    }
}

/// This server's name, the default restic host of its snapshots.
fn hostname() -> String {
    let h = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let h = h.trim();
    if !h.is_empty()
        && h.len() <= 64
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
    {
        h.to_string()
    } else {
        "server".to_string()
    }
}

/// Folders a local repository must not be in.
fn forbidden(policy: &AgentPolicy) -> Vec<&str> {
    vec![
        policy.home_base.as_str(),
        policy.backup_dir.as_str(),
        policy.backup_staging_dir.as_str(),
        policy.backup_incoming_dir.as_str(),
        policy.offsite_dir.as_str(),
        policy.restic_cache_dir.as_str(),
    ]
}

/// Writes a root-only file atomically, never through a link.
fn write_private(path: &Path, body: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(body)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// The saved settings.
pub fn load(policy: &AgentPolicy) -> Result<OffsiteConfig> {
    let raw = read_optional_regular_bounded(&files(policy).config, 1 << 20)?;
    if raw.is_empty() {
        return Err("off-server backups are not set up".into());
    }
    Ok(serde_json::from_slice(&raw)?)
}

/// Runs restic against the repository. Does not fail on a non-zero exit;
/// see `check`.
fn restic(
    policy: &AgentPolicy,
    cfg: &OffsiteConfig,
    pass: &Path,
    args: &[String],
    limit: Duration,
    stdout: Option<File>,
) -> Result<Output> {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.arg("--signal=KILL")
        .arg(limit.as_secs().max(1).to_string())
        .arg(&policy.restic_bin)
        .args(["-r", &cfg.repository])
        .arg("--password-file")
        .arg(pass)
        .args(["--cache-dir", &policy.restic_cache_dir]);
    for o in &cfg.options {
        cmd.args(["-o", o]);
    }
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("HOME", "/root")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in &cfg.env {
        cmd.env(k, v);
    }
    match stdout {
        Some(f) => cmd.stdout(Stdio::from(f)),
        None => cmd.stdout(Stdio::piped()),
    };
    Ok(cmd.spawn()?.wait_with_output()?)
}

/// Turns a failed restic run into plain words.
fn check(out: Output) -> Result<Output> {
    if out.status.success() {
        return Ok(out);
    }
    if let Some(msg) = explain_exit(out.status.code()) {
        return Err(msg.into());
    }
    if out.status.code() == Some(137) {
        return Err("the backup target did not answer in time".into());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let line = err
        .lines()
        .rev()
        .find(|l| l.contains("Fatal:"))
        .or_else(|| err.lines().rev().find(|l| !l.trim().is_empty()))
        .unwrap_or("restic failed")
        .trim();
    Err(line.chars().take(400).collect::<String>().into())
}

/// Why off-server backups cannot run on this server (no restic, or one older
/// than 0.17), or None.
fn restic_problem(policy: &AgentPolicy) -> Option<String> {
    let out = run_timeout(
        Instant::now() + Duration::from_secs(10),
        &policy.restic_bin,
        &["version"],
        None,
    );
    offsite::restic_problem(&policy.restic_bin, out.as_deref().ok())
}

/// The SSH key this server uses for SFTP targets, made on first use.
fn ensure_ssh_key(f: &Files) -> Result<String> {
    root_dir(&f.ssh)?;
    if !f.key.exists() {
        let comment = format!("coco-backup@{}", hostname());
        run_timeout(
            Instant::now() + Duration::from_secs(20),
            "/usr/bin/ssh-keygen",
            &[
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                &comment,
                "-f",
                &f.key.display().to_string(),
            ],
            None,
        )?;
    }
    let public = read_optional_regular_bounded(&f.key.with_extension("pub"), 4096)?;
    Ok(String::from_utf8_lossy(&public).trim().to_string())
}

/// A local repository folder: created root-only, or an existing folder of root.
fn ensure_local_repo(path: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            if !m.is_dir() || m.uid() != 0 {
                return Err(format!("{path} must be a folder that belongs to root").into());
            }
            Ok(())
        }
        Err(_) => Ok(root_dir(Path::new(path))?),
    }
}

/// Writes the timer's start time and the service's CPU cap, and turns the
/// timer on or off.
fn apply_schedule(policy: &AgentPolicy, cfg: &OffsiteConfig) -> Result<()> {
    if !policy.manage_services {
        return Ok(());
    }
    let units = Path::new(&policy.systemd_unit_dir);
    for (unit, body) in [
        (format!("{UNIT}.timer.d"), cfg.timer_dropin()),
        (format!("{UNIT}.service.d"), cfg.service_dropin()),
    ] {
        let d = units.join(unit);
        fs::create_dir_all(&d)?;
        let tmp = d.join(".coco.conf.tmp");
        fs::write(&tmp, body)?;
        fs::rename(&tmp, d.join("coco.conf"))?;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    run_timeout(deadline, "/usr/bin/systemctl", &["daemon-reload"], None)?;
    let timer = format!("{UNIT}.timer");
    if cfg.enabled {
        run_timeout(
            deadline,
            "/usr/bin/systemctl",
            &["enable", "--now", &timer],
            None,
        )?;
    } else {
        let _ = run_timeout(
            deadline,
            "/usr/bin/systemctl",
            &["disable", "--now", &timer],
            None,
        );
    }
    Ok(())
}

/// Saves the admin's settings. An enabled target is checked first, and a
/// new repository is created when the target has none. The old settings stay
/// until the new target answered.
pub fn configure(policy: &AgentPolicy, spec: &OffsiteSpec) -> Result<Value> {
    let f = files(policy);
    root_dir(&f.dir)?;
    root_dir(Path::new(&policy.restic_cache_dir))?;
    let ssh_dir = f.ssh.display().to_string();
    let cfg = offsite::render(spec, &ssh_dir, &hostname(), &forbidden(policy))?;
    let mut ssh_public_key = None;
    let mut initialized = false;
    let new_pass = f.dir.join("repo.pass.new");
    if cfg.kind.is_empty() {
        let _ = fs::remove_file(&f.pass);
    } else {
        // Turning them on needs a restic that works; turning them off not.
        if cfg.enabled {
            if let Some(why) = restic_problem(policy) {
                return Err(why.into());
            }
        }
        if cfg.kind == "sftp" {
            ssh_public_key = Some(ensure_ssh_key(&f)?);
        }
        if cfg.kind == "local" {
            ensure_local_repo(&cfg.repository)?;
        }
        write_private(&new_pass, spec.password.as_bytes())?;
        if cfg.enabled {
            let tested = (|| -> Result<bool> {
                let out = restic(
                    policy,
                    &cfg,
                    &new_pass,
                    &["cat".into(), "config".into()],
                    QUICK,
                    None,
                )?;
                if out.status.code() == Some(10) {
                    check(restic(
                        policy,
                        &cfg,
                        &new_pass,
                        &["init".into()],
                        QUICK,
                        None,
                    )?)?;
                    return Ok(true);
                }
                check(out)?;
                Ok(false)
            })();
            match tested {
                Ok(init) => initialized = init,
                Err(e) => {
                    let _ = fs::remove_file(&new_pass);
                    let mut msg = format!("the backup target did not work: {e}");
                    if let Some(k) = &ssh_public_key {
                        msg.push_str(&format!(
                            ". If the SFTP server asks for a key, add this one to the user's ~/.ssh/authorized_keys there: {k}"
                        ));
                    }
                    return Err(msg.into());
                }
            }
        }
        fs::rename(&new_pass, &f.pass)?;
    }
    write_private(&f.config, &serde_json::to_vec_pretty(&cfg)?)?;
    apply_schedule(policy, &cfg)?;
    Ok(json!({
        "settings": cfg.summary(),
        "initialized": initialized,
        "ssh_public_key": ssh_public_key,
    }))
}

fn read_json(path: &Path) -> Value {
    read_optional_regular_bounded(path, 8 << 20)
        .ok()
        .filter(|b| !b.is_empty())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

/// Settings without secrets, this server's SSH key, the last nightly run,
/// and why off-server backups cannot run here (`unavailable`), if they
/// cannot.
pub fn status(policy: &AgentPolicy) -> Result<Value> {
    let f = files(policy);
    let public = read_optional_regular_bounded(&f.key.with_extension("pub"), 4096)
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default();
    Ok(json!({
        "unavailable": restic_problem(policy),
        "settings": load(policy).ok().map(|c| c.summary()),
        "server_name": hostname(),
        "ssh_public_key": (!public.is_empty()).then_some(public),
        "last_run": read_json(&Path::new(&policy.backup_dir).join("offsite-run.json")),
    }))
}

fn ready(policy: &AgentPolicy) -> Result<(OffsiteConfig, PathBuf)> {
    let cfg = load(policy)?;
    if cfg.kind.is_empty() {
        return Err("off-server backups are not set up".into());
    }
    Ok((cfg, files(policy).pass))
}

/// The UID whose tag marks the account's own snapshots, when its name was
/// used before on this server.
fn own_uid(rec: &AccountRecord) -> Option<u32> {
    (!rec.previous_uids.is_empty()).then_some(rec.uid)
}

/// One account's off-server backups, newest first, and its last nightly result.
pub fn list(policy: &AgentPolicy, rec: &AccountRecord) -> Result<Value> {
    let last = read_json(&account_dir(policy, &rec.account).join("offsite.json"));
    let Ok((cfg, pass)) = ready(policy) else {
        return Ok(json!({"configured": false, "snapshots": [], "last": last}));
    };
    if let Some(why) = restic_problem(policy) {
        return Ok(json!({"configured": true, "unavailable": why, "snapshots": [], "last": last}));
    }
    let out = check(restic(
        policy,
        &cfg,
        &pass,
        &[
            "snapshots".into(),
            "--json".into(),
            "--host".into(),
            cfg.server_name.clone(),
            "--tag".into(),
            account_tag(&rec.account),
        ],
        QUICK,
        None,
    )?)?;
    let snapshots = parse_snapshots(&out.stdout, &rec.account, own_uid(rec), &cfg.server_name)?;
    Ok(json!({"configured": true, "snapshots": snapshots, "last": last}))
}

/// Writes an account's snapshot (its tar stream) to `out`. The snapshot
/// must be this account's, from this server.
pub fn dump_snapshot(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    snapshot: &str,
    out: File,
) -> Result<()> {
    offsite::validate_snapshot_id(snapshot)?;
    let (cfg, pass) = ready(policy)?;
    let listed = list(policy, rec)?;
    if let Some(why) = listed["unavailable"].as_str() {
        return Err(why.into());
    }
    let id = listed["snapshots"]
        .as_array()
        .and_then(|s| {
            s.iter()
                .filter_map(|x| x["id"].as_str())
                .find(|id| id.starts_with(snapshot))
        })
        .ok_or("no such off-server backup of this account")?
        .to_string();
    let path = format!("/{}", stdin_file(&rec.account));
    check(restic(
        policy,
        &cfg,
        &pass,
        &["dump".into(), id, path],
        ACCOUNT_LIMIT,
        Some(out),
    )?)?;
    Ok(())
}

/// Starts the nightly run now.
pub fn run_now(policy: &AgentPolicy) -> Result<Value> {
    let cfg = load(policy)?;
    if !cfg.enabled {
        return Err("off-server backups are turned off".into());
    }
    if let Some(why) = restic_problem(policy) {
        return Err(why.into());
    }
    if policy.manage_services {
        run_timeout(
            Instant::now() + Duration::from_secs(20),
            "/usr/bin/systemctl",
            &["start", "--no-block", &format!("{UNIT}.service")],
            None,
        )?;
    }
    Ok(json!({"started": true}))
}

/// Backs up one account: databases and settings into staging, then the
/// account's own user packs a plain tar that restic reads from a pipe.
fn backup_account(
    policy: &AgentPolicy,
    cfg: &OffsiteConfig,
    pass: &Path,
    rec: &AccountRecord,
) -> Result<Value> {
    let paths = AccountPaths::for_account(policy, rec);
    let staging = Path::new(&policy.backup_staging_dir).join(format!("{}-offsite", rec.account));
    let result = (|| -> Result<Value> {
        let (bundle, mut warnings) = prepare_staging(policy, rec, &staging)?;
        let mut args: Vec<String> = vec![
            "backup".into(),
            "--stdin-from-command".into(),
            "--stdin-filename".into(),
            stdin_file(&rec.account),
            "--tag".into(),
            account_tag(&rec.account),
            "--host".into(),
            cfg.server_name.clone(),
            "--json".into(),
            "--quiet".into(),
            "--retry-lock".into(),
            "30m".into(),
        ];
        if let Some(uid) = own_uid(rec) {
            args.extend(["--tag".into(), uid_tag(uid)]);
        }
        args.extend(["--".into(), "/usr/bin/systemd-run".into()]);
        args.extend(tenant_cmd(policy, rec, &paths, &staging, false));
        args.extend(pack_args(
            BackupFormat::Coco,
            &bundle,
            &paths,
            &staging,
            true,
        ));
        let out = restic(policy, cfg, pass, &args, ACCOUNT_LIMIT, None);
        crate::containers::leave_namespace(rec, &paths);
        let out = check(out?)?;
        warnings.extend(pack_warnings(&String::from_utf8_lossy(&out.stderr)));
        warnings.extend(container_warning(rec));
        let summary = parse_backup_summary(&String::from_utf8_lossy(&out.stdout))
            .ok_or("restic did not report a snapshot")?;
        Ok(json!({"summary": summary, "warnings": warnings}))
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Runs a program with a time limit; a failure carries its error line:
/// nginx's `[emerg]` line when there is one, else the last line.
pub(crate) fn run_with_error(program: &str, args: &[&str], limit: Duration) -> Result<()> {
    let out = Command::new("/usr/bin/timeout")
        .arg("--signal=KILL")
        .arg(limit.as_secs().to_string())
        .arg(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let line = err
        .lines()
        .find(|l| l.contains("[emerg]"))
        .or_else(|| err.lines().rev().find(|l| !l.trim().is_empty()))
        .unwrap_or("")
        .trim();
    Err(format!("{program} failed ({}): {line}", out.status).into())
}

/// Where the server's own settings are: the agent's state folder and the
/// configuration folder (`/etc/coco`).
pub struct ServerFiles<'a> {
    pub state_dir: &'a Path,
    pub config_dir: &'a Path,
}

/// Copies a file of the panel's user without following a link, and only a
/// plain file with one name: the panel's folder is not root's.
fn copy_panel_file(policy: &AgentPolicy, src: &Path, dest: &Path) -> Result<bool> {
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(src)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != policy.panel_uid || m.nlink() != 1 {
        return Err(format!("{} is not a plain file of the panel's user", src.display()).into());
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(dest)?;
    std::io::copy(&mut std::io::BufReader::new(f), &mut out)?;
    out.sync_all()?;
    Ok(true)
}

/// The server's own settings as one snapshot: the agent's database, the
/// panel's database and secret key (without it the panel's sealed secrets
/// cannot be read after a restore), and the configuration folder without
/// the backup target's own secrets.
fn backup_server(
    policy: &AgentPolicy,
    cfg: &OffsiteConfig,
    pass: &Path,
    files: &ServerFiles,
) -> Result<Value> {
    traverse_dir(Path::new(&policy.backup_staging_dir))?;
    let staging = Path::new(&policy.backup_staging_dir).join("server-offsite");
    let _ = fs::remove_dir_all(&staging);
    root_dir(&staging)?;
    let result = (|| -> Result<Value> {
        let mut warnings: Vec<String> = Vec::new();
        // The agent's database, copied in one transaction.
        let db = rusqlite::Connection::open(files.state_dir.join("agent.sqlite3"))?;
        db.busy_timeout(Duration::from_secs(30))?;
        crate::store::backup_agent_db_to(&db, &staging.join("agent.sqlite3"))?;
        drop(db);
        // The panel copies its own database, as its own user.
        let panel_dir = Path::new(&policy.panel_state_dir);
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(policy.panel_uid))?;
        match (
            Path::new(&policy.panel_bin).is_file(),
            panel_dir.is_dir(),
            user,
        ) {
            (true, true, Some(user)) => {
                let copy = panel_dir.join("nightly-backup.sqlite3");
                let _ = fs::remove_file(&copy);
                let made = run_with_error(
                    "/usr/sbin/runuser",
                    &[
                        "-u",
                        &user.name,
                        "--",
                        &policy.panel_bin,
                        "backup-db",
                        "-state",
                        &policy.panel_state_dir,
                        "-dest",
                        &copy.display().to_string(),
                    ],
                    Duration::from_secs(600),
                );
                match made {
                    Ok(_) => {
                        copy_panel_file(policy, &copy, &staging.join("panel.sqlite3"))?;
                        let _ = fs::remove_file(&copy);
                        if !copy_panel_file(
                            policy,
                            &panel_dir.join("secrets.key"),
                            &staging.join("panel-secrets.key"),
                        )? {
                            warnings.push("the panel's secret key file was not found; it may come from a systemd credential".into());
                        }
                    }
                    Err(e) => warnings.push(format!("the panel's database was not copied: {e}")),
                }
            }
            _ => {
                warnings.push("the panel is not installed here; its database was not copied".into())
            }
        }
        let mut args: Vec<String> = vec![
            "backup".into(),
            "--tag".into(),
            SERVER_TAG.into(),
            "--host".into(),
            cfg.server_name.clone(),
            "--json".into(),
            "--quiet".into(),
            "--retry-lock".into(),
            "30m".into(),
            "--exclude".into(),
            policy.offsite_dir.clone(),
            staging.display().to_string(),
        ];
        if files.config_dir.is_dir() {
            args.push(files.config_dir.display().to_string());
        }
        let out = check(restic(policy, cfg, pass, &args, ACCOUNT_LIMIT, None)?)?;
        let summary = parse_backup_summary(&String::from_utf8_lossy(&out.stdout))
            .ok_or("restic did not report a snapshot")?;
        Ok(
            json!({"state": "done", "snapshot": summary["snapshot"], "added": summary["added"], "warnings": warnings}),
        )
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Tag of the snapshots of the server's own settings.
pub const SERVER_TAG: &str = "coco-server";

fn is_sunday(unix: i64) -> bool {
    // 1970-01-01 was a Thursday.
    (unix.div_euclid(86_400) + 4).rem_euclid(7) == 0
}

/// The nightly run: every account, the server's own settings, then
/// retention and pruning, and a check of the repository on Sundays. Each
/// account's result goes into its own folder; the run's summary into
/// `offsite-run.json`.
pub fn nightly(
    policy: &AgentPolicy,
    accounts: &[AccountRecord],
    server: Option<&ServerFiles>,
) -> Result<Value> {
    let (cfg, pass) = ready(policy)?;
    if !cfg.enabled {
        return Ok(json!({"skipped": "off-server backups are turned off"}));
    }
    // The unit fails with the reason; the panel's alert names it too.
    if let Some(why) = restic_problem(policy) {
        return Err(why.into());
    }
    root_dir(Path::new(&policy.backup_dir))?;
    let started = now();
    // Locks left by a run that was killed.
    let _ = restic(policy, &cfg, &pass, &["unlock".into()], QUICK, None);
    let mut results = Vec::new();
    let mut failed = 0;
    for rec in accounts {
        let t0 = now();
        let outcome = backup_account(policy, &cfg, &pass, rec);
        let item = match &outcome {
            Ok(v) => json!({
                "account": rec.account, "state": "done", "started": t0, "finished": now(),
                "snapshot": v["summary"]["snapshot"], "bytes": v["summary"]["bytes"],
                "added": v["summary"]["added"], "warnings": v["warnings"],
            }),
            Err(e) => {
                failed += 1;
                json!({"account": rec.account, "state": "failed", "started": t0, "finished": now(), "error": e.to_string()})
            }
        };
        let dir = account_dir(policy, &rec.account);
        if root_dir(&dir).is_ok() {
            let _ = write_private(
                &dir.join("offsite.json"),
                &serde_json::to_vec_pretty(&item)?,
            );
        }
        results.push(item);
    }
    let server_result = match server {
        Some(files) => backup_server(policy, &cfg, &pass, files)
            .unwrap_or_else(|e| json!({"state": "failed", "error": e.to_string()})),
        None => json!({"state": "skipped"}),
    };
    let step = |args: Vec<String>| -> Value {
        match restic(policy, &cfg, &pass, &args, MAINTENANCE_LIMIT, None).and_then(check) {
            Ok(_) => json!("done"),
            Err(e) => json!(format!("failed: {e}")),
        }
    };
    let forget = step(cfg.forget_args());
    let checked = if is_sunday(started) {
        step(vec!["check".into()])
    } else {
        json!("not today")
    };
    let summary = json!({
        "started": started, "finished": now(), "accounts": results.len(), "failed": failed,
        "results": results, "server": server_result, "retention": forget, "check": checked,
    });
    write_private(
        &Path::new(&policy.backup_dir).join("offsite-run.json"),
        &serde_json::to_vec_pretty(&summary)?,
    )?;
    if failed > 0 || forget != json!("done") || server_result["state"] == "failed" {
        return Err(format!(
            "off-server backup: {failed} of {} accounts failed, server settings {}, retention {forget}",
            results.len(),
            server_result["state"]
        )
        .into());
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sundays() {
        assert!(is_sunday(1_797_724_800)); // 2026-12-20, a Sunday
        assert!(!is_sunday(1_797_638_400)); // 2026-12-19, a Saturday
    }

    /// A missing, broken or old restic is named in the status, and nothing
    /// that needs restic runs; turning nightly backups off still works. A
    /// script stands in for restic and reads its answer from a file.
    #[test]
    fn needs_restic_0_17() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("coco-restic-check-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let answer = base.join("answer");
        let answer_with = |line: &str| fs::write(&answer, line).unwrap();
        let script = base.join("restic");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ \"$1\" = version ] || exit 2\n. {}\n",
                answer.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        answer_with("echo 'restic 0.18.1 compiled with go1.24.4 on linux/amd64'");
        // A temporary folder mounted noexec, or a file just written that is
        // still busy: skipped rather than failed.
        let runs = (0..5).any(|_| {
            let ok = Command::new(&script)
                .arg("version")
                .output()
                .is_ok_and(|o| o.status.success());
            if !ok {
                std::thread::sleep(Duration::from_millis(50));
            }
            ok
        });
        if !runs || !Path::new("/usr/bin/timeout").exists() {
            eprintln!("skipped: cannot run a script in {}", base.display());
            let _ = fs::remove_dir_all(&base);
            return;
        }
        let mut policy: AgentPolicy = serde_json::from_value(json!({
            "PanelUID": 65534, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {}
        }))
        .unwrap();
        let sub = |s: &str| base.join(s).display().to_string();
        policy.offsite_dir = sub("backup");
        policy.restic_cache_dir = sub("cache");
        policy.backup_dir = sub("backups");
        policy.manage_services = false;
        policy.restic_bin = script.display().to_string();

        assert_eq!(restic_problem(&policy), None);
        assert_eq!(status(&policy).unwrap()["unavailable"], Value::Null);
        answer_with("exit 1");
        assert!(restic_problem(&policy)
            .unwrap()
            .ends_with("or it does not run; off-server backups need restic 0.17 or later."));
        answer_with("echo 'rustic 0.9.5'");
        assert!(restic_problem(&policy)
            .unwrap()
            .contains("did not report a restic version"));
        policy.restic_bin = sub("no-restic");
        assert!(restic_problem(&policy)
            .unwrap()
            .starts_with("There is no restic at "));
        policy.restic_bin = script.display().to_string();
        answer_with("echo 'restic 0.16.4 compiled with go1.22.2 on linux/amd64'");
        let why = format!(
            "{} is restic 0.16.4; off-server backups need restic 0.17 or later.",
            script.display()
        );
        assert_eq!(restic_problem(&policy).as_deref(), Some(why.as_str()));
        assert_eq!(status(&policy).unwrap()["unavailable"], why.as_str());

        // Turning nightly backups on is refused before anything is saved;
        // turning them off is saved.
        let mut spec = OffsiteSpec {
            enabled: true,
            kind: "s3".into(),
            endpoint: "s3.example.com".into(),
            bucket: "acme-backups".into(),
            access_key: "AKIAEXAMPLE".into(),
            secret_key: "secret-key-1".into(),
            password: "correct-horse-battery-staple".into(),
            ..Default::default()
        };
        let f = files(&policy);
        assert_eq!(configure(&policy, &spec).unwrap_err().to_string(), why);
        assert!(!f.config.exists() && !f.pass.exists());
        spec.enabled = false;
        assert_eq!(
            configure(&policy, &spec).unwrap()["settings"]["enabled"],
            false
        );
        assert!(f.config.exists() && f.pass.exists());

        // Turned on before restic went away: nothing runs, and each says why.
        spec.enabled = true;
        let cfg = offsite::render(&spec, &f.ssh.display().to_string(), "web1", &[]).unwrap();
        write_private(&f.config, &serde_json::to_vec(&cfg).unwrap()).unwrap();
        assert_eq!(run_now(&policy).unwrap_err().to_string(), why);
        assert_eq!(nightly(&policy, &[], None).unwrap_err().to_string(), why);
        let alice: AccountRecord = serde_json::from_value(json!({
            "account": "alice", "owner": "root", "uid": 65534, "project": 100001, "domain": "example.com",
            "docroot_rel": "public_html", "plan": "starter", "shell": "sftp", "php_version": null,
            "htaccess": null, "status": "active", "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap();
        let listed = list(&policy, &alice).unwrap();
        assert_eq!(
            (&listed["configured"], &listed["unavailable"]),
            (&json!(true), &json!(why))
        );
        let out = File::create(base.join("dump.tar")).unwrap();
        assert_eq!(
            dump_snapshot(&policy, &alice, "0123abcd", out)
                .unwrap_err()
                .to_string(),
            why
        );
        let _ = fs::remove_dir_all(&base);
    }

    /// The whole path for real, as root with systemd: restic, and the pack
    /// running as an unprivileged user in its sandbox. Needs
    /// `COCO_RESTIC_BIN` and `COCO_BACKUP_BIN` (outside /root and /home):
    /// `cargo test -p coco-agent -- --ignored offsite_round_trip`.
    #[test]
    #[ignore]
    fn offsite_round_trip() {
        use std::os::unix::fs::chown;
        let (Ok(restic_bin), Ok(backup_bin)) = (
            std::env::var("COCO_RESTIC_BIN"),
            std::env::var("COCO_BACKUP_BIN"),
        ) else {
            eprintln!("skipped: set COCO_RESTIC_BIN and COCO_BACKUP_BIN");
            return;
        };
        let base = PathBuf::from(format!("/srv/coco-offsite-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sub = |s: &str| base.join(s).display().to_string();
        let mut policy: AgentPolicy = serde_json::from_value(json!({
            "PanelUID": 65534, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {}
        }))
        .unwrap();
        policy.home_base = sub("home");
        policy.backup_dir = sub("backups");
        policy.backup_staging_dir = sub("staging");
        policy.backup_incoming_dir = sub("incoming");
        // As on a server: the backup target's secrets inside the config folder.
        policy.offsite_dir = sub("config/backup");
        policy.restic_cache_dir = sub("cache");
        policy.restic_bin = restic_bin;
        policy.backup_bin = backup_bin;
        policy.manage_services = false;
        policy.panel_state_dir = sub("panel");
        policy.panel_bin = std::env::var("COCO_PANEL_BIN").unwrap_or_else(|_| sub("no-panel"));
        // "nobody" stands in for the account's user.
        let account = |name: &str| -> AccountRecord {
            serde_json::from_value(json!({
                "account": name, "owner": "root", "uid": 65534, "project": 100001, "domain": "example.com",
                "docroot_rel": "public_html", "plan": "starter", "shell": "sftp", "php_version": null,
                "htaccess": null, "status": "active", "suspend_reason": "", "keep_dns": false, "generation": 1
            }))
            .unwrap()
        };
        let alice = account("alice");
        let home = base.join("home/alice");
        let put = |rel: &str, body: &[u8]| {
            let p = home.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
        };
        // 24 MiB that does not compress. restic's chunks are at most 8 MiB, so
        // a small change can cost at most a few of them.
        let mut big = vec![0u8; 24 << 20];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for b in big.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        put("public_html/index.php", b"<?php echo 'hi';");
        put("public_html/big.bin", &big);
        put(
            "mail/example.com/info/cur/1.host:2,S",
            b"Subject: one\n\nfirst",
        );
        for p in [base.join("home"), home.clone()] {
            fs::create_dir_all(&p).unwrap();
        }
        for e in crate::backupjob::walk_files(&home).unwrap() {
            chown(&e, Some(65534), Some(65534)).unwrap();
        }

        let mut spec = OffsiteSpec {
            enabled: true,
            kind: "local".into(),
            path: sub("repo"),
            password: "correct-horse-battery-staple".into(),
            time: "02:30".into(),
            keep_daily: 7,
            ..Default::default()
        };
        let made = configure(&policy, &spec).unwrap();
        assert_eq!(made["initialized"], true, "{made}");
        assert_eq!(configure(&policy, &spec).unwrap()["initialized"], false);
        let mut wrong = spec.clone();
        wrong.password = "a-different-password-123".into();
        let err = configure(&policy, &wrong).unwrap_err().to_string();
        assert!(err.contains("password is wrong"), "{err}");
        // The refused change kept the working password.
        assert_eq!(
            fs::read(files(&policy).pass).unwrap(),
            spec.password.as_bytes()
        );

        // The server's own files: the agent's database, a config folder and
        // the panel's state folder (of "nobody", like the panel's user).
        let state = base.join("agent-state");
        fs::create_dir_all(&state).unwrap();
        let db = rusqlite::Connection::open(state.join("agent.sqlite3")).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE t(x TEXT); INSERT INTO t VALUES('agent row');",
        )
        .unwrap();
        let config = base.join("config");
        fs::write(config.join("agent.json"), b"{}").unwrap();
        let panel = base.join("panel");
        fs::create_dir_all(&panel).unwrap();
        fs::set_permissions(&panel, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        chown(&panel, Some(65534), Some(65534)).unwrap();
        let server = ServerFiles {
            state_dir: &state,
            config_dir: &config,
        };

        let first = nightly(&policy, &[alice.clone()], Some(&server)).unwrap();
        assert_eq!(first["failed"], 0, "{first}");
        assert_eq!(first["server"]["state"], "done", "{first}");
        // What the server snapshot holds: the agent's database, the config,
        // the panel's database and key when the panel is there, and never
        // the backup target's secrets.
        let snap = first["server"]["snapshot"].as_str().unwrap().to_string();
        let listed = check(
            restic(
                &policy,
                &load(&policy).unwrap(),
                &files(&policy).pass,
                &["ls".into(), "--json".into(), snap],
                QUICK,
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let names: Vec<String> = String::from_utf8_lossy(&listed.stdout)
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v["path"].as_str().map(String::from))
            .collect();
        let has = |suffix: &str| names.iter().any(|n| n.ends_with(suffix));
        assert!(
            has("/server-offsite/agent.sqlite3") && has("/config/agent.json"),
            "{names:?}"
        );
        assert!(
            !names.iter().any(|n| n.contains("/config/backup")),
            "the target's secrets were backed up: {names:?}"
        );
        if std::env::var("COCO_PANEL_BIN").is_ok() {
            assert!(
                has("/server-offsite/panel.sqlite3") && has("/server-offsite/panel-secrets.key"),
                "{names:?} {}",
                first["server"]["warnings"]
            );
        }
        eprintln!(
            "server snapshot: {} entries, warnings {}",
            names.len(),
            first["server"]["warnings"]
        );
        let added_first = first["results"][0]["added"].as_u64().unwrap();
        assert!(
            added_first > 20 << 20,
            "the first run stores the data: {first}"
        );

        // One new mail: the next night adds little.
        put(
            "mail/example.com/info/cur/2.host:2,S",
            b"Subject: two\n\nsecond",
        );
        chown(
            home.join("mail/example.com/info/cur/2.host:2,S"),
            Some(65534),
            Some(65534),
        )
        .unwrap();
        let second = nightly(&policy, &[alice.clone()], None).unwrap();
        let added_second = second["results"][0]["added"].as_u64().unwrap();
        assert!(
            added_second < added_first / 2,
            "deduplicated: {added_second} bytes added"
        );
        eprintln!("first night stored {added_first} bytes, second {added_second}");

        let listed = list(&policy, &alice).unwrap();
        let snaps = listed["snapshots"].as_array().unwrap().clone();
        assert_eq!(snaps.len(), 2, "{listed}");
        assert_eq!(listed["last"]["state"], "done");
        // Another account sees none of them.
        assert_eq!(
            list(&policy, &account("bob")).unwrap()["snapshots"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        // The newest snapshot comes back as a plain tar that coco-backup reads.
        let newest = snaps[0]["short_id"].as_str().unwrap().to_string();
        let tar = base.join("fetched.tar");
        dump_snapshot(&policy, &alice, &newest, File::create(&tar).unwrap()).unwrap();
        let report = Command::new(&policy.backup_bin)
            .arg("inspect")
            .stdin(File::open(&tar).unwrap())
            .output()
            .unwrap();
        assert!(
            report.status.success(),
            "{}",
            String::from_utf8_lossy(&report.stderr)
        );
        let report: Value = serde_json::from_slice(&report.stdout).unwrap();
        assert_eq!(report["bundle"]["account"], "alice");
        assert!(report["files"].as_u64().unwrap() >= 4, "{report}");
        assert!(dump_snapshot(
            &policy,
            &account("bob"),
            &newest,
            File::create(base.join("x")).unwrap()
        )
        .is_err());

        // Retention: one daily backup kept.
        spec.keep_daily = 1;
        configure(&policy, &spec).unwrap();
        let third = nightly(&policy, &[alice.clone()], None).unwrap();
        assert_eq!(third["retention"], "done", "{third}");
        assert_eq!(
            list(&policy, &alice).unwrap()["snapshots"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(status(&policy).unwrap()["last_run"]["accounts"], 1);
        fs::remove_dir_all(&base).unwrap();
    }
}
