use crate::exec::run_timeout;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::ssh::render_authorized_keys;
use adios_agent_core::validate::validate_rel_clean_path;
use adios_agent_core::Result;
use nix::fcntl::{Flock, FlockArg};
use nix::unistd::{fchown, Gid, Uid};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Instant;

pub fn load_root_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > max_bytes {
        return Err("invalid root-owned file ownership, mode or size".into());
    }
    let mut data = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max_bytes {
        return Err("file exceeds maximum size".into());
    }
    Ok(data)
}

pub fn load_etc_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.len() > max_bytes {
        return Err("invalid system file ownership or size".into());
    }
    let mut data = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max_bytes {
        return Err("system file exceeds maximum size".into());
    }
    Ok(data)
}

pub fn open_root_dir_locked(path: &Path, mode: u32) -> Result<Flock<File>> {
    DirBuilder::new().recursive(true).mode(mode).create(path)?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(path)?;
    let meta = directory.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err("unsafe root state directory".into());
    }
    let lock = Flock::lock(directory, FlockArg::LockExclusive).map_err(|(_, e)| e)?;
    Ok(lock)
}

/// Verifies the configured ext4 block device has `prjquota` enabled AND that `home_base`
/// resides on that exact volume UUID so tenant files cannot bypass disk quotas.
pub fn verify_ext4_prjquota(
    deadline: Instant,
    volume_uuid: &str,
    home_base: &str,
) -> Result<String> {
    let dev = format!("/dev/disk/by-uuid/{volume_uuid}");
    if !fs::metadata(&dev)?.file_type().is_block_device()
        || run_timeout(
            deadline,
            "/usr/sbin/blkid",
            &["-p", "-s", "TYPE", "-o", "value", &dev],
            None,
        )? != "ext4"
    {
        return Err("configured ext4 block device unavailable".into());
    }
    let options = run_timeout(
        deadline,
        "/usr/bin/findmnt",
        &[
            "--kernel",
            "--first-only",
            "--noheadings",
            "--raw",
            "--source",
            &format!("UUID={volume_uuid}"),
            "--types",
            "ext4",
            "--output",
            "OPTIONS",
        ],
        None,
    )?;
    if !options.split(',').any(|opt| opt == "prjquota") {
        return Err("project quotas unavailable on volume".into());
    }
    let home_uuid = run_timeout(
        deadline,
        "/usr/bin/findmnt",
        &[
            "--kernel",
            "--noheadings",
            "--raw",
            "--target",
            home_base,
            "--output",
            "UUID",
        ],
        None,
    )?;
    if home_uuid != volume_uuid {
        return Err("HomeBase is not mounted on configured prjquota volume".into());
    }
    Ok(dev)
}

fn ensure_owned_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    match DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(path)?;
    let meta = dir.metadata()?;
    if meta.uid() != 0 && meta.uid() != uid {
        return Err("directory owned by unexpected UID".into());
    }
    fchown(
        dir.as_raw_fd(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
    )?;
    dir.set_permissions(Permissions::from_mode(mode))?;
    Ok(())
}

/// Prepares the tenant home tree, applying ext4 project inheritance (`chattr -p <proj> +P`)
/// to the root directory BEFORE creating subdirectories or SSH keys.
pub fn prepare_account_storage(
    deadline: Instant,
    home_base: &str,
    paths: &AccountPaths,
    docroot_rels: &[&str],
    uid: u32,
    project: u32,
    ssh_keys: &[String],
) -> Result<()> {
    for rel in docroot_rels {
        validate_rel_clean_path(rel)?;
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(home_base)?;
    let base_dir = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(home_base)?;
    let base_meta = base_dir.metadata()?;
    if base_meta.uid() != 0 || base_meta.mode() & 0o022 != 0 {
        return Err("HomeBase must be owned by root and not group/world writable".into());
    }

    let home = Path::new(&paths.home_dir);
    match DirBuilder::new().mode(0o750).create(home) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let home_fd = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(home)?;
    let home_meta = home_fd.metadata()?;
    if home_meta.uid() != 0 && home_meta.uid() != uid {
        return Err("existing tenant home owned by unexpected UID".into());
    }

    // Assign project inheritance before creating child paths so all tenant storage shares project accounting.
    run_timeout(
        deadline,
        "/usr/bin/chattr",
        &["-p", &project.to_string(), "+P", &paths.home_dir],
        None,
    )?;

    fchown(
        home_fd.as_raw_fd(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(uid)),
    )?;
    home_fd.set_permissions(Permissions::from_mode(0o750))?;

    for rel in docroot_rels {
        let mut cur = home.to_path_buf();
        for segment in rel.split('/') {
            cur.push(segment);
            ensure_owned_dir(&cur, uid, uid, 0o750)?;
        }
    }
    ensure_owned_dir(Path::new(&paths.logs_dir), uid, uid, 0o750)?;
    ensure_owned_dir(Path::new(&paths.tmp_dir), uid, uid, 0o700)?;
    for sub in [
        "nginx-body",
        "nginx-proxy",
        "nginx-fastcgi",
        "nginx-uwsgi",
        "nginx-scgi",
    ] {
        ensure_owned_dir(&Path::new(&paths.tmp_dir).join(sub), uid, uid, 0o700)?;
    }
    ensure_owned_dir(Path::new(&paths.mail_dir), uid, uid, 0o750)?;

    if !ssh_keys.is_empty() {
        let content = render_authorized_keys(ssh_keys, false)?;
        write_authorized_keys_body(paths, uid, &content)?;
    }
    Ok(())
}

/// Atomically writes or clears `/home/<account>/.ssh/authorized_keys` without following symlinks.
pub fn write_authorized_keys_body(paths: &AccountPaths, uid: u32, content: &str) -> Result<()> {
    ensure_owned_dir(Path::new(&paths.ssh_dir), uid, uid, 0o700)?;
    let ssh_dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(&paths.ssh_dir)?;
    let ssh_meta = ssh_dir_fd.metadata()?;
    if ssh_meta.uid() != uid && ssh_meta.uid() != 0 {
        return Err("SSH directory owned by unexpected UID".into());
    }
    if content.is_empty() {
        match fs::remove_file(&paths.authorized_keys_file) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    let tmp_keys =
        Path::new(&paths.ssh_dir).join(format!(".authorized_keys.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_keys);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_keys)?;
    f.write_all(content.as_bytes())?;
    fchown(
        f.as_raw_fd(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(uid)),
    )?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp_keys, &paths.authorized_keys_file)?;
    Ok(())
}

/// Reads an optional regular file without following symlinks, capped at `max_bytes`.
pub fn read_optional_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err("expected a regular file".into());
    }
    let mut data = Vec::new();
    file.take(max_bytes).read_to_end(&mut data)?;
    Ok(data)
}

/// Ensures log files used by per-account nginx and PHP-FPM are pre-created with tenant
/// ownership before running `nginx -t` or `php-fpm -t` as root.
pub fn ensure_owned_log_file(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .mode(0o640)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || (meta.uid() != 0 && meta.uid() != uid) {
        return Err("log file has unexpected type or owner".into());
    }
    fchown(
        f.as_raw_fd(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
    )?;
    f.set_permissions(Permissions::from_mode(0o640))?;
    Ok(())
}

/// Ensures `/run/adios-accounts` restricts traversal to root and `customer_nginx_group` (`www-data`)
/// while pre-creating `<run_dir>` for non-systemd tests or systemd RuntimeDirectory.
pub fn ensure_run_base(
    run_base: &str,
    customer_nginx_group: &str,
    group_lookup: Option<u32>,
) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(run_base)?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(run_base)?;
    let meta = dir.metadata()?;
    if meta.uid() != 0 {
        return Err("RunBase must be owned by root".into());
    }
    if let Some(gid) = group_lookup {
        fchown(
            dir.as_raw_fd(),
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(gid)),
        )?;
        dir.set_permissions(Permissions::from_mode(0o750))?;
    } else if !customer_nginx_group.is_empty() {
        dir.set_permissions(Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Atomically writes the project access marker file used by `adios-web-access` and customer nginx.
pub fn write_web_access_state(
    web_access_dir: &str,
    project: u32,
    generation: i64,
    enabled: bool,
    panel_uid: u32,
) -> Result<()> {
    let dir_path = Path::new(web_access_dir);
    match DirBuilder::new()
        .recursive(true)
        .mode(0o711)
        .create(dir_path)
    {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(dir_path)?;
    let meta = dir.metadata()?;
    if (meta.uid() != 0 && meta.uid() != panel_uid)
        || meta.mode() & 0o022 != 0
        || meta.mode() & 0o001 == 0
    {
        return Err("WebAccessDir has unsafe ownership or mode".into());
    }
    let _lock = Flock::lock(dir, FlockArg::LockExclusive).map_err(|(_, e)| e)?;

    let target = dir_path.join(project.to_string());
    let tmp = dir_path.join(format!(".web-access-agent-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mode = if enabled { 0o711 } else { 0o600 };
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(generation.to_string().as_bytes())?;
    fchown(
        f.as_raw_fd(),
        Some(Uid::from_raw(meta.uid())),
        Some(Gid::from_raw(meta.gid())),
    )?;
    f.set_permissions(Permissions::from_mode(mode))?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, &target)?;

    let sync_dir = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(dir_path)?;
    sync_dir.sync_all()?;
    Ok(())
}

pub fn remove_web_access_state(web_access_dir: &str, project: u32) -> Result<()> {
    let target = Path::new(web_access_dir).join(project.to_string());
    match fs::remove_file(target) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub fn remove_account_storage(home_base: &str, account: &str, expected_uid: u32) -> Result<()> {
    let base = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(home_base)?;
    let base_meta = base.metadata()?;
    if base_meta.uid() != 0 || base_meta.mode() & 0o022 != 0 {
        return Err("HomeBase has unsafe ownership or mode".into());
    }
    let home = Path::new(home_base).join(account);
    let meta = match fs::symlink_metadata(&home) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("refusing to remove non-directory or symlinked tenant home".into());
    }
    if meta.uid() != expected_uid && meta.uid() != 0 {
        return Err("refusing to remove directory owned by unexpected UID".into());
    }
    fs::remove_dir_all(&home)?;
    Ok(())
}

pub fn remove_domain_tls_dir(tls_dir: &str, domain: &str) -> Result<()> {
    let dir = Path::new(tls_dir).join(domain);
    if !dir.exists() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(&dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != 0 {
        return Err("refusing to remove unsafe TLS domain directory".into());
    }
    fs::remove_dir_all(&dir)?;
    Ok(())
}
