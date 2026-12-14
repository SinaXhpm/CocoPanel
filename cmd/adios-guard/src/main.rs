#![forbid(unsafe_code)]
// The runtime that uses most helpers is Linux-only.
#![cfg_attr(not(unix), allow(dead_code))]

//! `adios-guard`: brute-force protection, browser challenge and security
//! event collection for AdiosPanel.
//!
//! ```text
//! adios-guard run            [--config PATH]   start the daemon (Linux)
//! adios-guard check-config   [--config PATH]   validate the configuration
//! adios-guard render-table   [--config PATH]   print the nftables table
//! adios-guard render-nginx   [--config PATH]   print the front nginx http snippet
//! adios-guard scan FILE...                     scan files for malware, print JSON
//!
//! Run by the root agent as an account's own user (Linux):
//! adios-guard scan-tree HOME [--budget-secs N] [--threads N]
//! adios-guard file-action quarantine|clean HOME RELPATH
//! adios-guard file-action restore HOME QUARANTINE_ID
//! adios-guard file-action list HOME
//! ```

mod config;
mod control;
mod http;
mod journal;
mod shared;

#[cfg(unix)]
mod daemon;
#[cfg(target_os = "linux")]
mod files;

use adios_guard_core::malware::{is_scannable, Scanner};
use adios_guard_core::net::IpSet;
use std::process::ExitCode;

const DEFAULT_CONFIG: &str = "/etc/adios/guard.json";
/// Bytes of each file the `scan` command reads.
const SCAN_LIMIT: u64 = 16 << 20;

fn load_config(args: &[String]) -> config::Result<config::Config> {
    let path = match args.iter().position(|a| a == "--config") {
        Some(i) => args.get(i + 1).ok_or("--config needs a path")?.as_str(),
        None => DEFAULT_CONFIG,
    };
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    config::Config::parse(&text)
}

/// Scans files on all CPU cores. Prints one JSON line per flagged file.
fn scan(paths: &[String]) -> config::Result<bool> {
    use std::io::Read;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;
    let scanner = Scanner::get();
    let started = std::time::Instant::now();
    let next = AtomicUsize::new(0);
    let bytes = AtomicU64::new(0);
    let files = AtomicU64::new(0);
    let flagged = Mutex::new(Vec::new());
    let errors = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(paths.len().max(1));
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                let mut data = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(p) = paths.get(i) else { break };
                    if !is_scannable(adios_guard_core::malware::classify_path(p)) {
                        continue;
                    }
                    data.clear();
                    let read = std::fs::File::open(p)
                        .and_then(|f| f.take(SCAN_LIMIT).read_to_end(&mut data));
                    if let Err(e) = read {
                        errors
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(format!("{p}: {e}"));
                        continue;
                    }
                    bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    files.fetch_add(1, Ordering::Relaxed);
                    let report = scanner.scan(p, &data);
                    if report.verdict != adios_guard_core::malware::Verdict::Clean {
                        let line = serde_json::json!({"path": p, "report": report}).to_string();
                        flagged.lock().unwrap_or_else(|e| e.into_inner()).push(line);
                    }
                }
            });
        }
    });
    let flagged = flagged.into_inner().unwrap_or_else(|e| e.into_inner());
    for l in &flagged {
        println!("{l}");
    }
    for e in errors.into_inner().unwrap_or_else(|e| e.into_inner()) {
        eprintln!("adios-guard: {e}");
    }
    let secs = started.elapsed().as_secs_f64().max(1e-9);
    let mib = bytes.load(Ordering::Relaxed) as f64 / 1048576.0;
    eprintln!(
        "scanned {} files, {mib:.1} MiB in {secs:.3}s ({:.0} MiB/s, {threads} threads)",
        files.load(Ordering::Relaxed),
        mib / secs
    );
    Ok(!flagged.is_empty())
}

fn real_main(args: Vec<String>) -> config::Result<ExitCode> {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest = &args[1.min(args.len())..];
    match cmd {
        "run" => {
            let cfg = load_config(rest)?;
            #[cfg(unix)]
            {
                daemon::run(cfg)?;
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(not(unix))]
            {
                let _ = cfg;
                Err("adios-guard run requires Linux".into())
            }
        }
        "check-config" => {
            load_config(rest)?;
            println!("configuration is valid");
            Ok(ExitCode::SUCCESS)
        }
        "render-table" => {
            let cfg = load_config(rest)?;
            print!("{}", adios_guard_core::nft::render_table(&cfg.table_spec(IpSet::new())?)?);
            Ok(ExitCode::SUCCESS)
        }
        "render-nginx" => {
            let cfg = load_config(rest)?;
            print!(
                "{}",
                adios_guard_core::logparse::render_nginx_log_snippet(&cfg.socket("weblog.sock"))?
            );
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(target_os = "linux")]
        "scan-tree" => {
            let root = rest.first().ok_or("scan-tree needs a directory")?;
            let num = |flag: &str, default: u64| -> config::Result<u64> {
                match rest.iter().position(|a| a == flag) {
                    Some(i) => Ok(rest.get(i + 1).ok_or("missing value")?.parse()?),
                    None => Ok(default),
                }
            };
            let budget = std::time::Duration::from_secs(num("--budget-secs", 25)?.clamp(1, 3600));
            let threads = num("--threads", 4)?.clamp(1, 16) as usize;
            println!("{}", files::scan_tree(root, budget, threads)?);
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(target_os = "linux")]
        "file-action" => {
            let (op, root) = match (rest.first(), rest.get(1)) {
                (Some(op), Some(root)) => (op.as_str(), root.as_str()),
                _ => return Err("file-action needs an action and a directory".into()),
            };
            let arg = rest.get(2).map(String::as_str);
            let out = match (op, arg) {
                ("quarantine", Some(rel)) => files::quarantine(root, rel)?,
                ("clean", Some(rel)) => files::clean(root, rel)?,
                ("restore", Some(id)) => files::restore(root, id)?,
                ("list", None) => files::list(root)?,
                _ => return Err("unknown file action".into()),
            };
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        "scan" => {
            if rest.is_empty() {
                return Err("scan needs at least one file".into());
            }
            Ok(if scan(rest)? { ExitCode::from(3) } else { ExitCode::SUCCESS })
        }
        _ => Err("usage: adios-guard run|check-config|render-table|render-nginx [--config PATH] | scan FILE...".into()),
    }
}

fn main() -> ExitCode {
    match real_main(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("adios-guard: {e}");
            ExitCode::from(2)
        }
    }
}
