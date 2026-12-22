#![forbid(unsafe_code)]

mod policy;

#[cfg(unix)]
use coco_agent_core::Result;

#[cfg(unix)]
mod unix_agent {
    use crate::policy::{load_policy, Desired, Policy, Request};
    use crate::Result;
    use coco_agent_core::quota::{enforced, file_system};
    use nix::fcntl::{Flock, FlockArg};
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    use nix::unistd::Uid;
    use rusqlite::{params, Connection, OptionalExtension};
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::io::{self, Read};
    use std::os::fd::AsFd;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn receive(uid: u32) -> Result<Request> {
        let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
        socket.peer_addr()?;
        if getsockopt(&socket, PeerCredentials)?.uid() != uid {
            return Err("unauthorized Unix peer".into());
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut data = Vec::new();
        let mut buf = [0; 1024];
        loop {
            socket.set_read_timeout(Some(
                deadline
                    .checked_duration_since(Instant::now())
                    .ok_or("request timed out")?,
            ))?;
            let n = socket.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if data.len() + n > 4096 {
                return Err("request too large".into());
            }
            data.extend_from_slice(&buf[..n]);
        }
        Request::parse(&data)
    }

    fn open_state(path: &Path) -> Result<(Flock<File>, Connection)> {
        DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
            .open(path)?;
        let meta = directory.metadata()?;
        if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            return Err("unsafe state directory".into());
        }
        let lock = Flock::lock(directory, FlockArg::LockExclusive).map_err(|(_, e)| e)?;
        let db = Connection::open(path.join("quota.sqlite3"))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS desired(account TEXT PRIMARY KEY, generation INTEGER NOT NULL, binding TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                uid INTEGER NOT NULL, account TEXT NOT NULL, generation INTEGER NOT NULL, event TEXT NOT NULL);",
        )?;
        Ok((lock, db))
    }

    fn helper(deadline: Instant, program: &str, args: &[&str]) -> Result<String> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or("quota operation timed out")?;
        // GNU timeout bounds the complete helper process. Its input is never the panel socket.
        let output = Command::new("/usr/bin/timeout")
            .arg("--signal=KILL")
            .arg(format!("{:.6}", remaining.as_secs_f64().max(0.000001)))
            .arg(program)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin")
            .stdin(Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(format!("{program} failed ({})", output.status).into());
        }
        Ok(String::from_utf8(output.stdout)?.trim().to_owned())
    }

    fn apply(d: &Desired) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        let dev = format!("/dev/disk/by-uuid/{}", d.volume);
        if !fs::metadata(&dev)?.file_type().is_block_device() {
            return Err("configured block device unavailable".into());
        }
        let fs_type = file_system(&helper(
            deadline,
            "/usr/sbin/blkid",
            &["-p", "-s", "TYPE", "-o", "value", &dev],
        )?)?;
        let options = helper(
            deadline,
            "/usr/bin/findmnt",
            &[
                "--kernel",
                "--first-only",
                "--noheadings",
                "--raw",
                "--source",
                &format!("UUID={}", d.volume),
                "--types",
                fs_type,
                "--output",
                "OPTIONS",
            ],
        )?;
        if !enforced(&options) {
            return Err("project quotas unavailable".into());
        }
        helper(
            deadline,
            "/usr/sbin/setquota",
            &[
                "-P",
                &d.project.to_string(),
                "0",
                &(u64::from(d.disk) * 1024).to_string(),
                "0",
                &d.inodes.to_string(),
                &dev,
            ],
        )?;
        Ok(())
    }

    fn apply_logged(db: &Connection, policy: &Policy, d: &Desired, uid: u32) -> Result<()> {
        if policy.bind(&d.request)? != *d {
            return Err("saved quota binding differs from policy".into());
        }
        let record = |event| {
            db.execute(
                "INSERT INTO audit(uid,account,generation,event) VALUES(?,?,?,?)",
                params![uid, d.request.account, d.request.generation, event],
            )
        };
        record("applying")?;
        let result = apply(d);
        record(if result.is_ok() { "applied" } else { "failed" })?;
        result
    }

    fn submit(db: &Connection, policy: &Policy, req: Request) -> Result<()> {
        let d = policy.bind(&req)?;
        let saved = db
            .query_row(
                "SELECT generation,binding FROM desired WHERE account=?",
                [&req.account],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        if let Some((generation, binding)) = saved {
            if generation > req.generation
                || (generation == req.generation && serde_json::from_str::<Desired>(&binding)? != d)
            {
                return Err("stale or conflicting generation".into());
            }
            if generation == req.generation {
                return apply_logged(db, policy, &d, policy.panel_uid);
            }
        }
        db.execute(
            "INSERT INTO desired VALUES(?,?,?) ON CONFLICT(account) DO UPDATE SET generation=excluded.generation,binding=excluded.binding",
            params![req.account, req.generation, serde_json::to_string(&d)?],
        )?;
        apply_logged(db, policy, &d, policy.panel_uid)
    }

    pub fn run() -> Result<()> {
        let mut policy_path = PathBuf::from("/etc/coco/quota.json");
        let mut state = PathBuf::from("/var/lib/coco-quota-agent");
        let mut reconcile = false;
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            if let Some((key, value)) = arg.to_str().and_then(|s| s.split_once('=')) {
                match key {
                    "-policy" | "--policy" => policy_path = value.into(),
                    "-state" | "--state" => state = value.into(),
                    "-reconcile" | "--reconcile" => reconcile = value.parse()?,
                    _ => return Err("unknown argument".into()),
                }
                continue;
            }
            match arg.to_str() {
                Some("-policy" | "--policy") => {
                    policy_path = args.next().ok_or("missing policy path")?.into()
                }
                Some("-state" | "--state") => {
                    state = args.next().ok_or("missing state path")?.into()
                }
                Some("-reconcile" | "--reconcile") => reconcile = true,
                _ => return Err("unknown argument".into()),
            }
        }
        if !Uid::effective().is_root() || !state.is_absolute() || !policy_path.is_absolute() {
            return Err("root and absolute policy/state paths required".into());
        }
        let request = if reconcile {
            None
        } else {
            let uid = load_policy(&policy_path)?.panel_uid;
            Some((uid, receive(uid)?))
        };
        let (_lock, db) = open_state(&state)?;
        let policy = load_policy(&policy_path)?;
        if let Some((uid, req)) = request {
            if uid != policy.panel_uid {
                return Err("panel UID changed while waiting".into());
            }
            return submit(&db, &policy, req);
        }
        let mut query = db.prepare("SELECT binding FROM desired ORDER BY account")?;
        let rows = query.query_map([], |r| r.get::<_, String>(0))?;
        let mut failed = false;
        for row in rows {
            let binding = serde_json::from_str(&row?)?;
            if let Err(e) = apply_logged(&db, &policy, &binding, 0) {
                eprintln!("{}: {e}", binding.request.account);
                failed = true;
            }
        }
        if failed {
            return Err("reconciliation incomplete".into());
        }
        Ok(())
    }
}

#[cfg(unix)]
fn main() {
    if let Err(e) = unix_agent::run() {
        eprintln!("{e}");
        println!("{{\"ok\":false}}");
        std::process::exit(1);
    }
    println!("{{\"ok\":true}}");
}

#[cfg(not(unix))]
fn unsupported() -> coco_agent_core::Result<()> {
    Err("coco-quota-agent requires Linux".into())
}

#[cfg(not(unix))]
fn main() {
    if let Err(e) = unsupported() {
        eprintln!("{e}");
    }
    println!("{{\"ok\":false}}");
    std::process::exit(1);
}
