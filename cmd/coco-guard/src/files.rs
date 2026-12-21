//! Malware scanning and file actions inside one account's home.
//!
//! The root agent runs these commands as the account's own user, in the
//! account's slice, with the home as the only writable path. The process can
//! therefore touch nothing the customer could not, and the CPU it uses is
//! charged to that account.
//!
//! Every path step is opened with `O_NOFOLLOW` through `/proc/self/fd`, so a
//! symlink placed in the tree cannot redirect a scan or a move. Quarantine is
//! `~/.coco-quarantine/`: same filesystem (moves are atomic renames), and the
//! per-account web server refuses dot-paths, so nothing there can be served.

use coco_guard_core::malware::{classify_path, is_scannable, Cleanup, Scanner, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::sync::mpsc::sync_channel;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = coco_guard_core::Result<T>;

pub const QUARANTINE_DIR: &str = ".coco-quarantine";
/// Top-level directories that are never scanned: mail is filtered by the
/// mail stack, logs are written by the server.
const SKIP_TOP: [&str; 3] = ["mail", "logs", QUARANTINE_DIR];
/// The images of the account's containers are not scanned either: no web
/// server sends them, and one file in quarantine would break an image. What
/// containers keep is in their apps' folders.
const SKIP_IMAGES: &str = ".local/share/containers";
const MAX_SCAN_BYTES: u64 = 8 << 20;
const MAX_ACTION_BYTES: u64 = 64 << 20;
const MAX_ENTRIES: u64 = 1_000_000;
const MAX_DEPTH: usize = 64;
const MAX_FLAGGED: usize = 1000;
const MAX_SKIPPED: usize = 100;

fn proc_path(f: &File, name: &str) -> String {
    format!("/proc/self/fd/{}/{name}", f.as_raw_fd())
}

fn open_path_nofollow(dir: &File, name: &str) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(proc_path(dir, name))
}

fn reopen(pinned: &File, flags: i32) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
}

fn open_root(root: &str) -> Result<File> {
    if !root.starts_with('/') || root.contains("/../") || root.ends_with("/..") {
        return Err("root must be an absolute path".into());
    }
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)?)
}

/// Validates a path relative to the home and splits it into directories and a name.
fn split_rel(rel: &str) -> Result<(Vec<&str>, &str)> {
    let parts: Vec<&str> = rel.split('/').collect();
    let ok = !rel.is_empty()
        && rel.len() <= 4096
        && parts.iter().all(|p| {
            !p.is_empty() && *p != "." && *p != ".." && p.len() <= 255 && !p.contains('\0')
        });
    if !ok || parts[0] == QUARANTINE_DIR {
        return Err("invalid relative path".into());
    }
    let (name, dirs) = parts.split_last().ok_or("empty path")?;
    Ok((dirs.to_vec(), name))
}

/// Opens the parent directory of `rel` without following any symlink.
fn open_parent<'a>(root: &File, rel: &'a str) -> Result<(File, &'a str)> {
    let (dirs, name) = split_rel(rel)?;
    let mut cur = reopen(root, libc::O_PATH | libc::O_DIRECTORY)?;
    for d in dirs {
        let next = open_path_nofollow(&cur, d)?;
        if !next.metadata()?.is_dir() {
            return Err("path component is not a directory".into());
        }
        cur = next;
    }
    Ok((cur, name))
}

fn quarantine_dir(root: &File) -> Result<File> {
    match open_path_nofollow(root, QUARANTINE_DIR) {
        Ok(f) => {
            let m = f.metadata()?;
            if !m.is_dir() {
                return Err("quarantine path is not a directory".into());
            }
            Ok(f)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let p = proc_path(root, QUARANTINE_DIR);
            fs::create_dir(&p)?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
            Ok(open_path_nofollow(root, QUARANTINE_DIR)?)
        }
        Err(e) => Err(e.into()),
    }
}

fn new_id() -> Result<String> {
    let mut b = [0u8; 6];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{secs}-{hex}"))
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    id: String,
    /// Original path relative to the home.
    path: String,
    size: u64,
    mode: u32,
    /// `quarantined` (file removed) or `cleaned` (original kept, cleaned copy in place).
    kind: String,
    at: u64,
    verdict: Verdict,
    score: u32,
    findings: Vec<String>,
}

fn read_regular_nofollow(parent: &File, name: &str, max: u64) -> Result<(Vec<u8>, fs::Metadata)> {
    let pinned = open_path_nofollow(parent, name)?;
    let meta = pinned.metadata()?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > max {
        return Err("file is too large for this action".into());
    }
    let mut f = reopen(&pinned, 0)?;
    let mut data = Vec::with_capacity(meta.len() as usize);
    (&mut f).take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err("file grew during the action".into());
    }
    Ok((data, meta))
}

fn write_manifest(qdir: &File, m: &Manifest) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(proc_path(qdir, &format!("{}.json", m.id)))?;
    f.write_all(&serde_json::to_vec(m)?)?;
    f.sync_all()?;
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Moves a file into quarantine. The stored copy has no permissions.
pub fn quarantine(root: &str, rel: &str) -> Result<Value> {
    let root = open_root(root)?;
    let (parent, name) = open_parent(&root, rel)?;
    let (data, meta) = read_regular_nofollow(&parent, name, MAX_ACTION_BYTES)?;
    let report = Scanner::get().scan(rel, &data);
    let qdir = quarantine_dir(&root)?;
    let id = new_id()?;
    let stored = proc_path(&qdir, &format!("{id}.q"));
    fs::rename(proc_path(&parent, name), &stored)?;
    fs::set_permissions(&stored, fs::Permissions::from_mode(0o000))?;
    write_manifest(
        &qdir,
        &Manifest {
            id: id.clone(),
            path: rel.to_string(),
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            kind: "quarantined".into(),
            at: now_secs(),
            verdict: report.verdict,
            score: report.score,
            findings: report.findings.iter().map(|f| f.id.to_string()).collect(),
        },
    )?;
    Ok(json!({"action": "quarantined", "quarantine_id": id, "path": rel}))
}

/// Removes injected code when the rest of the file scans clean, keeping the
/// original in quarantine. Malicious files that cannot be cleaned are
/// quarantined; suspicious ones are left for a person to review.
pub fn clean(root_path: &str, rel: &str) -> Result<Value> {
    let root = open_root(root_path)?;
    let (parent, name) = open_parent(&root, rel)?;
    let (data, meta) = read_regular_nofollow(&parent, name, MAX_ACTION_BYTES)?;
    let scanner = Scanner::get();
    match scanner.plan_cleanup(rel, &data) {
        Cleanup::Nothing => {
            Ok(json!({"action": "none", "reason": "the file scans clean", "path": rel}))
        }
        Cleanup::Review => Ok(
            json!({"action": "none", "reason": "the file is suspicious and needs a person to review it", "path": rel}),
        ),
        Cleanup::Quarantine => {
            drop(parent);
            quarantine(root_path, rel)
        }
        Cleanup::Rewrite(cleaned) => {
            let report = scanner.scan(rel, &data);
            let qdir = quarantine_dir(&root)?;
            let id = new_id()?;
            let mode = meta.mode() & 0o777;
            let tmp_name = format!(".coco-clean-{id}.tmp");
            let tmp = proc_path(&parent, &tmp_name);
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(mode)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&tmp)?;
                f.write_all(&cleaned)?;
                f.set_permissions(fs::Permissions::from_mode(mode))?;
                f.sync_all()?;
            }
            let original = proc_path(&parent, name);
            let stored = proc_path(&qdir, &format!("{id}.q"));
            if let Err(e) = fs::rename(&original, &stored) {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            if let Err(e) = fs::rename(&tmp, &original) {
                // Put the original back rather than leave the path empty.
                let _ = fs::rename(&stored, &original);
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            fs::set_permissions(&stored, fs::Permissions::from_mode(0o000))?;
            write_manifest(
                &qdir,
                &Manifest {
                    id: id.clone(),
                    path: rel.to_string(),
                    size: meta.len(),
                    mode,
                    kind: "cleaned".into(),
                    at: now_secs(),
                    verdict: report.verdict,
                    score: report.score,
                    findings: report.findings.iter().map(|f| f.id.to_string()).collect(),
                },
            )?;
            Ok(json!({
                "action": "cleaned",
                "quarantine_id": id,
                "path": rel,
                "removed_bytes": data.len() - cleaned.len(),
            }))
        }
    }
}

/// Puts a quarantined or pre-cleanup original back.
pub fn restore(root: &str, id: &str) -> Result<Value> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid quarantine ID".into());
    }
    let root = open_root(root)?;
    let qdir = quarantine_dir(&root)?;
    let (mbytes, _) = read_regular_nofollow(&qdir, &format!("{id}.json"), 1 << 20)?;
    let m: Manifest = serde_json::from_slice(&mbytes)?;
    if m.id != id {
        return Err("quarantine manifest does not match its ID".into());
    }
    let (parent, name) = open_parent(&root, &m.path)?;
    let target = proc_path(&parent, name);
    let exists = open_path_nofollow(&parent, name).is_ok();
    if exists && m.kind != "cleaned" {
        return Err("a file already exists at the original path".into());
    }
    let stored = proc_path(&qdir, &format!("{id}.q"));
    if !open_path_nofollow(&qdir, &format!("{id}.q"))?
        .metadata()?
        .is_file()
    {
        return Err("quarantined data is not a regular file".into());
    }
    fs::set_permissions(&stored, fs::Permissions::from_mode(m.mode & 0o777))?;
    fs::rename(&stored, &target)?;
    fs::remove_file(proc_path(&qdir, &format!("{id}.json")))?;
    Ok(json!({"action": "restored", "path": m.path}))
}

/// Lists quarantine entries.
pub fn list(root: &str) -> Result<Value> {
    let root = open_root(root)?;
    let qdir = match open_path_nofollow(&root, QUARANTINE_DIR) {
        Ok(d) => reopen(&d, libc::O_DIRECTORY)?,
        Err(_) => return Ok(json!({"entries": []})),
    };
    let mut entries = Vec::new();
    for e in fs::read_dir(format!("/proc/self/fd/{}", qdir.as_raw_fd()))?.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(id) = name.strip_suffix(".json") else {
            continue;
        };
        if let Ok((b, _)) = read_regular_nofollow(&qdir, name, 1 << 20) {
            if let Ok(m) = serde_json::from_slice::<Manifest>(&b) {
                if m.id == id {
                    entries.push(m);
                }
            }
        }
        if entries.len() >= 10_000 {
            break;
        }
    }
    entries.sort_by_key(|m| std::cmp::Reverse(m.at));
    Ok(json!({ "entries": entries }))
}

struct Job {
    rel: String,
    file: File,
}

#[derive(Default)]
struct Totals {
    files: u64,
    bytes: u64,
    partial: u64,
    flagged: Vec<Value>,
}

/// Scans every scannable file under `root` on `threads` threads, stopping
/// when `budget` runs out. Returns a JSON report.
pub fn scan_tree(root_path: &str, budget: Duration, threads: usize) -> Result<Value> {
    let started = Instant::now();
    let root = open_root(root_path)?;
    let root_dev = root.metadata()?.dev();
    let totals = Mutex::new(Totals::default());
    let mut skipped: Vec<Value> = Vec::new();
    let mut truncated = None;
    let mut entries = 0u64;
    let scanner = Scanner::get();

    let (tx, rx) = sync_channel::<Job>(256);
    let rx = Mutex::new(rx);
    std::thread::scope(|sc| -> Result<()> {
        for _ in 0..threads.clamp(1, 16) {
            let rx = &rx;
            let totals = &totals;
            sc.spawn(move || {
                let mut buf = Vec::new();
                loop {
                    let job = match rx.lock() {
                        Ok(r) => r.recv(),
                        Err(_) => return,
                    };
                    let Ok(mut job) = job else { return };
                    buf.clear();
                    if (&mut job.file)
                        .take(MAX_SCAN_BYTES)
                        .read_to_end(&mut buf)
                        .is_err()
                    {
                        continue;
                    }
                    let full = job
                        .file
                        .metadata()
                        .map(|m| m.len() <= MAX_SCAN_BYTES)
                        .unwrap_or(true);
                    let report = scanner.scan(&job.rel, &buf);
                    let mut t = totals.lock().unwrap_or_else(|e| e.into_inner());
                    t.files += 1;
                    t.bytes += buf.len() as u64;
                    if !full {
                        t.partial += 1;
                    }
                    if report.verdict != Verdict::Clean && t.flagged.len() < MAX_FLAGGED {
                        drop(t);
                        let action = match scanner.plan_cleanup(&job.rel, &buf) {
                            Cleanup::Rewrite(_) => "clean",
                            Cleanup::Quarantine => "quarantine",
                            _ => "review",
                        };
                        let entry = json!({
                            "path": job.rel,
                            "verdict": report.verdict,
                            "score": report.score,
                            "findings": report.findings.iter().map(|f| f.id).collect::<Vec<_>>(),
                            "signals": report.signals,
                            "suggested": action,
                        });
                        totals
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .flagged
                            .push(entry);
                    }
                }
            });
        }

        let mut visited = HashSet::new();
        let mut stack: Vec<(File, String, usize)> = vec![(root.try_clone()?, String::new(), 0)];
        'walk: while let Some((dir, rel_dir, depth)) = stack.pop() {
            let dm = dir.metadata()?;
            if !visited.insert((dm.dev(), dm.ino())) {
                continue;
            }
            let Ok(rd) = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) else {
                if skipped.len() < MAX_SKIPPED {
                    skipped.push(json!({"path": rel_dir, "reason": "unreadable directory"}));
                }
                continue;
            };
            for e in rd.flatten() {
                entries += 1;
                if entries > MAX_ENTRIES {
                    truncated = Some("entry limit reached");
                    break 'walk;
                }
                if started.elapsed() > budget {
                    truncated = Some("time limit reached");
                    break 'walk;
                }
                let os_name = e.file_name();
                let Some(name) = os_name.to_str() else {
                    if skipped.len() < MAX_SKIPPED {
                        skipped.push(json!({"path": rel_dir, "reason": "non-UTF-8 name"}));
                    }
                    continue;
                };
                if depth == 0 && SKIP_TOP.contains(&name) {
                    continue;
                }
                let rel = if rel_dir.is_empty() {
                    name.to_string()
                } else {
                    format!("{rel_dir}/{name}")
                };
                if rel == SKIP_IMAGES {
                    continue;
                }
                let Ok(pinned) = open_path_nofollow(&dir, name) else {
                    continue;
                };
                let Ok(m) = pinned.metadata() else { continue };
                let ft = m.file_type();
                if ft.is_dir() {
                    if m.dev() != root_dev || depth + 1 > MAX_DEPTH {
                        if skipped.len() < MAX_SKIPPED {
                            skipped.push(
                                json!({"path": rel, "reason": "other filesystem or too deep"}),
                            );
                        }
                        continue;
                    }
                    if let Ok(d) = reopen(&pinned, libc::O_DIRECTORY) {
                        stack.push((d, rel, depth + 1));
                    }
                } else if ft.is_file() && m.len() > 0 && is_scannable(classify_path(name)) {
                    if let Ok(file) = reopen(&pinned, 0) {
                        if tx.send(Job { rel, file }).is_err() {
                            break 'walk;
                        }
                    }
                }
            }
        }
        drop(tx);
        Ok(())
    })?;

    let t = totals.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut flagged = t.flagged;
    flagged.sort_by_key(|f| std::cmp::Reverse(f["score"].as_u64()));
    Ok(json!({
        "files_scanned": t.files,
        "bytes_scanned": t.bytes,
        "files_partly_scanned": t.partial,
        "flagged": flagged,
        "skipped": skipped,
        "truncated": truncated,
        "elapsed_ms": started.elapsed().as_millis() as u64,
    }))
}
