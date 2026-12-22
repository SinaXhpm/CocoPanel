//! Linux runtime: sockets, worker threads, journal and audit-log followers,
//! and the nftables writer.
//!
//! Threads hold the shared lock only to update state; process spawning, file
//! writes and socket I/O happen outside it.

use crate::config::Config;
use crate::shared::{Persisted, Shared};
use crate::{control, http, journal};
use coco_guard_core::engine::Engine;
use coco_guard_core::gate::{Gate, GateLimits, TOKEN_BYTES};
use coco_guard_core::net::IpSet;
use coco_guard_core::proxy::Proxied;
use coco_guard_core::{logparse, nft, phpguard, waf};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = coco_guard_core::Result<T>;
type SharedRef = Arc<Mutex<Shared>>;

const NFT: &str = "/usr/sbin/nft";
const JOURNALCTL: &str = "/usr/bin/journalctl";
const INCIDENT_LOG_MAX: u64 = 64 << 20;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn lock(s: &SharedRef) -> MutexGuard<'_, Shared> {
    // A panic in one thread must not stop the others.
    s.lock().unwrap_or_else(|p| p.into_inner())
}

fn random16() -> Option<[u8; TOKEN_BYTES]> {
    static URANDOM: OnceLock<Option<Mutex<File>>> = OnceLock::new();
    let f = URANDOM
        .get_or_init(|| File::open("/dev/urandom").ok().map(Mutex::new))
        .as_ref()?;
    let mut b = [0u8; TOKEN_BYTES];
    f.lock().ok()?.read_exact(&mut b).ok()?;
    Some(b)
}

fn group_id(name: &str) -> Option<u32> {
    let text = fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == name).then_some(())?;
        f.next()?;
        f.next()?.parse().ok()
    })
}

fn secure_socket(path: &str, gid: u32) -> Result<()> {
    std::os::unix::fs::chown(path, None, Some(gid))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(())
}

fn bind_listener(path: &str, gid: u32) -> Result<UnixListener> {
    let _ = fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    secure_socket(path, gid)?;
    Ok(l)
}

fn bind_datagram(path: &str, gid: u32) -> Result<UnixDatagram> {
    let _ = fs::remove_file(path);
    let d = UnixDatagram::bind(path)?;
    secure_socket(path, gid)?;
    Ok(d)
}

/// Runs `nft -f -` with the script on standard input.
pub fn nft_apply(script: &str) -> Result<()> {
    let mut child = Command::new(NFT)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("nft stdin unavailable")?
        .write_all(script.as_bytes())?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() {
                return Ok(());
            }
            let mut err = String::new();
            if let Some(e) = child.stderr.take() {
                let _ = e.take(4096).read_to_string(&mut err);
            }
            return Err(format!("nft failed: {}", err.trim()).into());
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err("nft timed out".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn load_lists(cfg: &Config) -> Result<IpSet> {
    let mut set = IpSet::new();
    for p in &cfg.deny_lists {
        let text = fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
        let list = IpSet::parse_list(&text, crate::config::MAX_LIST_ENTRIES)
            .map_err(|e| format!("{p}: {e}"))?;
        set = set.union(&list);
    }
    Ok(set)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn read_request(c: &mut UnixStream) -> Option<http::Request> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(p) = find(&buf, b"\r\n\r\n") {
            break p;
        }
        if buf.len() > http::MAX_HEAD {
            return None;
        }
        let n = c.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let (mut req, len) = http::parse_head(&buf[..head_end])?;
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = c.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    req.body = body;
    Some(req)
}

fn gate_worker(l: UnixListener, s: SharedRef, wait: u64) {
    for conn in l.incoming() {
        let Ok(mut c) = conn else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = c.set_write_timeout(Some(Duration::from_secs(2)));
        let Some(req) = read_request(&mut c) else {
            continue;
        };
        let resp = {
            let mut g = lock(&s);
            http::route(&mut g, &req, now(), random16, wait)
        };
        let _ = c.write_all(&resp.to_bytes());
    }
}

/// The longest log line nginx can send: a request line of 8 KiB with every
/// byte escaped as `\xXX`, and the rest. A shorter buffer would cut the
/// status off the end, and the login would not count.
const WEBLOG_MAX: usize = 64 * 1024;

fn weblog_loop(sock: UnixDatagram, s: SharedRef) {
    let mut buf = vec![0u8; WEBLOG_MAX];
    loop {
        let Ok(n) = sock.recv(&mut buf) else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        let Ok(text) = std::str::from_utf8(&buf[..n]) else {
            continue;
        };
        let Some(msg) = logparse::strip_nginx_syslog(text) else {
            continue;
        };
        if let Some(ev) = logparse::parse_web_login(msg) {
            lock(&s).on_web(ev, now());
        }
    }
}

fn control_loop(l: UnixListener, s: SharedRef) {
    for conn in l.incoming() {
        let Ok(c) = conn else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = c.set_write_timeout(Some(Duration::from_secs(5)));
        let mut line = Vec::new();
        let mut r = BufReader::new((&c).take(control::MAX_REQUEST as u64 + 1));
        if r.read_until(b'\n', &mut line).is_err() {
            continue;
        }
        let reply = {
            let mut g = lock(&s);
            control::handle(&mut g, line.trim_ascii(), now())
        };
        let mut out = serde_json::to_vec(&reply).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        out.push(b'\n');
        let _ = (&c).write_all(&out);
    }
}

fn journal_loop(s: SharedRef, trusted: crate::config::TrustedUnits) {
    let pre = journal::Prefilter::new();
    loop {
        let child = Command::new(JOURNALCTL)
            .args(journal::journalctl_args(now()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        match child {
            Ok(mut child) => {
                if let Some(out) = child.stdout.take() {
                    let mut r = BufReader::with_capacity(64 * 1024, out);
                    let mut line = Vec::with_capacity(1024);
                    loop {
                        line.clear();
                        match r.read_until(b'\n', &mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                        if !pre.wants(&line) {
                            continue;
                        }
                        let Ok(text) = std::str::from_utf8(&line) else {
                            continue;
                        };
                        if let Some(e) = journal::parse_line(text) {
                            handle_entry(&s, &trusted, &e);
                        }
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                eprintln!("coco-guard: journalctl stopped; restarting");
            }
            Err(e) => eprintln!("coco-guard: cannot start journalctl: {e}"),
        }
        thread::sleep(Duration::from_secs(2));
    }
}

fn handle_entry(s: &SharedRef, trusted: &crate::config::TrustedUnits, e: &journal::Entry) {
    if e.message.starts_with("[snuffleupagus]") {
        // Only PHP-FPM units of accounts produce these; the unit names the account.
        if e.unit
            .as_deref()
            .is_some_and(|u| u.starts_with("coco-fpm-"))
        {
            if let Some(ev) = phpguard::parse_log(&e.message) {
                lock(s).on_php(e.unit.as_deref(), ev, now());
            }
        }
        return;
    }
    if !trusted.allows(&e.ident, e.unit.as_deref(), e.uid) {
        return;
    }
    if let Some(ev) = logparse::parse_syslog(&e.ident, &e.message) {
        lock(s).on_auth(&ev, now());
    }
}

/// Follows the ModSecurity JSON audit log, including rotation.
fn waf_loop(path: String, s: SharedRef) {
    let (mut ino, mut pos) = match fs::metadata(&path) {
        Ok(m) => (m.ino(), m.len()),
        Err(_) => (0, 0),
    };
    let mut pending = Vec::new();
    loop {
        thread::sleep(Duration::from_millis(500));
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.ino() != ino || meta.len() < pos {
            ino = meta.ino();
            pos = 0;
            pending.clear();
        }
        if meta.len() == pos {
            continue;
        }
        let Ok(mut f) = File::open(&path) else {
            continue;
        };
        if f.seek(SeekFrom::Start(pos)).is_err() {
            continue;
        }
        let mut chunk = Vec::new();
        let Ok(n) = (&mut f).take(4 << 20).read_to_end(&mut chunk) else {
            continue;
        };
        pos += n as u64;
        pending.extend_from_slice(&chunk);
        let Some(last_nl) = pending.iter().rposition(|&b| b == b'\n') else {
            if pending.len() > 4 << 20 {
                pending.clear();
            }
            continue;
        };
        let complete: Vec<u8> = pending.drain(..=last_nl).collect();
        let t = now();
        let events: Vec<waf::WafEvent> = complete
            .split(|&b| b == b'\n')
            .filter_map(|l| std::str::from_utf8(l).ok())
            .filter_map(waf::parse_audit_line)
            .collect();
        if !events.is_empty() {
            let mut g = lock(&s);
            for ev in events {
                g.on_waf(ev, t);
            }
        }
    }
}

fn append_incidents(dir: &str, lines: &[String]) -> Result<()> {
    let path = format!("{dir}/incidents.jsonl");
    if fs::metadata(&path)
        .map(|m| m.len() > INCIDENT_LOG_MAX)
        .unwrap_or(false)
    {
        fs::rename(&path, format!("{path}.1"))?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(&path)?;
    let mut buf = String::new();
    for l in lines {
        buf.push_str(l);
        buf.push('\n');
    }
    f.write_all(buf.as_bytes())?;
    Ok(())
}

fn save_state(path: &str, json: &str) -> Result<()> {
    let tmp = format!("{path}.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn spawn<F: FnOnce() + Send + 'static>(name: &str, f: F) -> Result<()> {
    thread::Builder::new().name(name.into()).spawn(f)?;
    Ok(())
}

pub fn run(cfg: Config) -> Result<()> {
    let lists = load_lists(&cfg)?;
    let spec = cfg.table_spec(lists)?;
    let engine = Engine::new(cfg.policy(), cfg.allow_set()?)?;
    let gate = Gate::new(GateLimits {
        min_wait_secs: cfg.challenge_wait_secs,
        ..GateLimits::default()
    });
    let proxied = Proxied::new(cfg.proxy_set()?);
    let shared: SharedRef = Arc::new(Mutex::new(Shared::new(engine, gate, proxied)));

    let state_path = format!("{}/state.json", cfg.state_dir.trim_end_matches('/'));
    if let Ok(text) = fs::read_to_string(&state_path) {
        match serde_json::from_str::<Persisted>(&text) {
            Ok(p) => lock(&shared).restore(p, now()),
            Err(e) => eprintln!("coco-guard: ignoring unreadable state file: {e}"),
        }
    }
    if cfg.manage_firewall {
        nft_apply(&nft::render_table(&spec)?)?;
    }

    let web_gid = group_id(&cfg.web_group).ok_or("web group not found")?;
    let panel_gid = group_id(&cfg.panel_group).ok_or("panel group not found")?;
    let gate_l = bind_listener(&cfg.socket("gate.sock"), web_gid)?;
    let weblog = bind_datagram(&cfg.socket("weblog.sock"), web_gid)?;
    let control_l = bind_listener(&cfg.socket("control.sock"), panel_gid)?;

    for _ in 0..cfg.gate_threads {
        let l = gate_l.try_clone()?;
        let s = shared.clone();
        let wait = cfg.challenge_wait_secs;
        spawn("gate", move || gate_worker(l, s, wait))?;
    }
    {
        let s = shared.clone();
        spawn("weblog", move || weblog_loop(weblog, s))?;
    }
    {
        let s = shared.clone();
        spawn("control", move || control_loop(control_l, s))?;
    }
    {
        let s = shared.clone();
        let trusted = cfg.trusted_units.clone();
        spawn("journal", move || journal_loop(s, trusted))?;
    }
    if let Some(path) = cfg.waf_audit_log.clone() {
        let s = shared.clone();
        spawn("waf", move || waf_loop(path, s))?;
    }
    eprintln!("coco-guard: running");

    let mut last_sweep = Instant::now();
    let mut last_save = Instant::now();
    loop {
        thread::sleep(Duration::from_millis(200));
        let t = now();
        let (bans, unbans, lines, snapshot) = {
            let mut g = lock(&shared);
            if last_sweep.elapsed() >= Duration::from_secs(10) {
                g.engine.sweep(t);
                g.gate.sweep(t);
                last_sweep = Instant::now();
            }
            let snapshot = if g.dirty && last_save.elapsed() >= Duration::from_secs(5) {
                g.dirty = false;
                last_save = Instant::now();
                serde_json::to_string(&g.snapshot(t)).ok()
            } else {
                None
            };
            (
                std::mem::take(&mut g.pending_bans),
                std::mem::take(&mut g.pending_unbans),
                std::mem::take(&mut g.log_queue),
                snapshot,
            )
        };
        if cfg.manage_firewall && (!bans.is_empty() || !unbans.is_empty()) {
            let mut script = String::new();
            for k in &unbans {
                script.push_str(&nft::render_unban(*k));
            }
            script.push_str(&nft::render_bans(&bans));
            if let Err(e) = nft_apply(&script) {
                eprintln!("coco-guard: {e}");
                lock(&shared).stats.firewall_errors += 1;
            }
        }
        if !lines.is_empty() {
            if let Err(e) = append_incidents(&cfg.log_dir, &lines) {
                eprintln!("coco-guard: cannot write incident log: {e}");
            }
        }
        if let Some(json) = snapshot {
            if let Err(e) = save_state(&state_path, &json) {
                eprintln!("coco-guard: cannot save state: {e}");
            }
        }
    }
}
