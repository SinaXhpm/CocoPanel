//! The firewall's country data: downloads DB-IP's monthly release over
//! HTTPS, checks it (`adios_agent_core::geoip`) and keeps it in place of
//! the last good one. A failed or suspicious download keeps the old data.

use crate::exec::run_capped;
use crate::fs_ops::load_root_file;
use adios_agent_core::geoip::{self, Header, Parsed};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::Result;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const FILE: &str = "dbip-country-lite.csv";

pub fn data_path(policy: &AgentPolicy) -> PathBuf {
    Path::new(&policy.country_data_dir).join(FILE)
}

/// The kept data's header, or `None` without data.
pub fn header(policy: &AgentPolicy) -> Result<Option<Header>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(data_path(policy))
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("the country data file is not root's".into());
    }
    let mut head = Vec::new();
    file.take(512).read_to_end(&mut head)?;
    Ok(Some(geoip::split_stored(&head)?.0))
}

/// The kept data, with the ranges of `wanted`; `None` without data.
pub fn load(policy: &AgentPolicy, wanted: &[String]) -> Result<Option<(Header, Parsed)>> {
    let path = data_path(policy);
    if fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let bytes = load_root_file(&path, (geoip::MAX_CSV_BYTES + 512) as u64)?;
    Ok(Some(geoip::parse_stored(&bytes, wanted)?))
}

/// Why a download failed, from curl's exit code; `true` when the server
/// has no such file (the month's release is not out yet).
fn curl_error(code: Option<i32>) -> (bool, &'static str) {
    match code {
        Some(22) => (true, "the server has no such file"),
        Some(6) => (false, "could not resolve download.db-ip.com"),
        Some(7) => (false, "could not connect to download.db-ip.com"),
        Some(35) | Some(60) => (false, "the TLS connection or certificate check failed"),
        Some(63) => (false, "the file is larger than allowed"),
        Some(28) | Some(124) | Some(137) | None => (false, "the download timed out"),
        _ => (false, "the download failed"),
    }
}

/// Downloads and unpacks one release: HTTPS only, bounded in size and time.
/// The error says whether the release is simply not published.
fn fetch(release: &str) -> std::result::Result<Vec<u8>, (bool, String)> {
    let url = geoip::download_url(release);
    let max = geoip::MAX_GZ_BYTES.to_string();
    let (code, gz) = run_capped(
        Instant::now() + Duration::from_secs(150),
        "/usr/bin/curl",
        &[
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--fail",
            "--silent",
            "--location",
            "--max-redirs",
            "3",
            "--connect-timeout",
            "20",
            "--max-time",
            "120",
            "--max-filesize",
            &max,
            "--user-agent",
            "AdiosPanel",
            "--output",
            "-",
            &url,
        ],
        None,
        geoip::MAX_GZ_BYTES,
    )
    .map_err(|e| (false, format!("{release}: {e}")))?;
    if code != Some(0) {
        let (missing, why) = curl_error(code);
        return Err((missing, format!("{release}: {why}")));
    }
    // gzip checks the stream's CRC and length: a damaged or cut file fails.
    let (code, csv) = run_capped(
        Instant::now() + Duration::from_secs(60),
        "/usr/bin/gzip",
        &["-dc"],
        Some(gz),
        geoip::MAX_CSV_BYTES,
    )
    .map_err(|e| (false, format!("{release}: {e}")))?;
    if code != Some(0) {
        return Err((
            false,
            format!("{release}: the download is not a whole gzip file"),
        ));
    }
    Ok(csv)
}

pub enum Refreshed {
    /// The kept release is the newest there is.
    Current(String),
    New(Header),
}

/// Fetches this month's release, or last month's when this month's is not
/// out yet, unless the kept data is as new. A new release replaces the
/// kept one only when it parses in full and has about as many ranges.
pub fn refresh(policy: &AgentPolicy, now: u64) -> std::result::Result<Refreshed, String> {
    // Unreadable kept data is replaced, without comparing with it.
    let current = header(policy).ok().flatten();
    let mut errors = Vec::new();
    for release in geoip::releases_at(now) {
        if let Some(h) = current.as_ref().filter(|h| h.release >= release) {
            return Ok(Refreshed::Current(h.release.clone()));
        }
        let csv = match fetch(&release) {
            Ok(csv) => csv,
            Err((true, e)) => {
                errors.push(e);
                continue;
            }
            Err((false, e)) => return Err(e),
        };
        let h = geoip::vet(&csv, &release, now, current.as_ref())
            .map_err(|e| format!("{release}: {e}"))?;
        keep(policy, &h, &csv).map_err(|e| format!("keeping the country data: {e}"))?;
        return Ok(Refreshed::New(h));
    }
    Err(errors.join("; "))
}

/// Creates the folder and any missing parent, root's with mode 0755, and
/// checks that nobody else can write to it or its parent.
fn ensure_dir(dir: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut p = dir;
    while fs::symlink_metadata(p).is_err() {
        missing.push(p.to_path_buf());
        p = p.parent().ok_or("the country data folder has no parent")?;
    }
    for d in missing.iter().rev() {
        fs::create_dir(d)?;
        fs::set_permissions(d, Permissions::from_mode(0o755))?;
    }
    for d in [Some(dir), dir.parent()].into_iter().flatten() {
        let meta = fs::symlink_metadata(d)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(
                format!("{} must be root's and not writable by others", d.display()).into(),
            );
        }
    }
    Ok(())
}

/// Swaps the new data in: written beside the old file, then renamed over it.
fn keep(policy: &AgentPolicy, h: &Header, csv: &[u8]) -> Result<()> {
    let dir = Path::new(&policy.country_data_dir);
    ensure_dir(dir)?;
    let tmp = dir.join(format!(".{FILE}.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&tmp)?;
    let res = (|| -> Result<()> {
        f.write_all(h.line().as_bytes())?;
        f.write_all(csv)?;
        f.set_permissions(Permissions::from_mode(0o644))?;
        f.sync_all()?;
        fs::rename(&tmp, data_path(policy))?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}
