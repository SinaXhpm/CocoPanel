use crate::exec::{run_timeout, shown};
use coco_agent_core::quota::{enforced, file_system};
use coco_agent_core::render::AccountPaths;
use coco_agent_core::ssh::render_authorized_keys;
use coco_agent_core::validate::validate_rel_clean_path;
use coco_agent_core::Result;
use nix::fcntl::{Flock, FlockArg};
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

/// The volume the homes are on, checked by [`verify_quota_volume`].
pub struct QuotaVolume {
    pub dev: String,
    pub fs_type: &'static str,
}

/// Verifies the configured ext4 or XFS block device has `prjquota` enabled AND that `home_base`
/// resides on that exact volume UUID so tenant files cannot bypass disk quotas.
pub fn verify_quota_volume(
    deadline: Instant,
    volume_uuid: &str,
    home_base: &str,
) -> Result<QuotaVolume> {
    let dev = format!("/dev/disk/by-uuid/{volume_uuid}");
    if !fs::metadata(&dev)?.file_type().is_block_device() {
        return Err("configured block device unavailable".into());
    }
    let fs_type = file_system(&run_timeout(
        deadline,
        "/usr/sbin/blkid",
        &["-p", "-s", "TYPE", "-o", "value", &dev],
        None,
    )?)?;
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
            fs_type,
            "--output",
            "OPTIONS",
        ],
        None,
    )?;
    if !enforced(&options) {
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
    Ok(QuotaVolume { dev, fs_type })
}

/// Whether something could not be written because the account's disk space or
/// number of files is used up. ext4 answers `EDQUOT` and lets root write on;
/// XFS answers `ENOSPC`, as for a full disk, and holds root to the limits too.
pub fn is_full(e: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    e.downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::raw_os_error)
        .is_some_and(|c| c == nix::libc::EDQUOT || c == nix::libc::ENOSPC)
}

/// For writes into a home: says so when there was no room for them.
pub fn explain_full(
    e: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    if !is_full(e.as_ref()) {
        return e;
    }
    shown(
        "there is no room for this in the account: its disk space or number of files is used up, or the server's disk is full. Make room, then do this again"
            .into(),
    )
}

/// Creates `path` and hands it to `uid:gid`, for directories under
/// root-controlled parents only (for example `/run/coco-accounts/<account>`).
///
/// Every ancestor must be a root-owned directory that group and others cannot
/// write, so no account can swap a path component for a symlink between the
/// steps below. Paths inside a home must use [`ensure_child_dir`] instead.
pub fn ensure_owned_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let parent = path.parent().ok_or("directory has no parent")?;
    for ancestor in parent.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let meta = fs::symlink_metadata(ancestor)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("parent directories must be root-owned and not writable by others".into());
        }
    }
    match DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let dir = open_dir_nofollow(path)?;
    let meta = dir.metadata()?;
    if meta.uid() != 0 && meta.uid() != uid {
        return Err("directory owned by unexpected UID".into());
    }
    std::os::unix::fs::fchown(&dir, Some(uid), Some(gid))?;
    dir.set_permissions(Permissions::from_mode(mode))?;
    Ok(())
}

/// Opens a directory without following a symlink as its last component.
fn open_dir_nofollow(path: impl AsRef<Path>) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(path)
}

/// `/proc/self/fd/<fd>/<name>`: `name` inside the directory `dir` is open on,
/// wherever that directory is now. No earlier path component is looked up
/// again, so a symlink swapped in after `dir` was opened cannot redirect it.
fn at(dir: &File, name: &str) -> Result<String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 255
        || name.contains('/')
        || name.contains('\0')
    {
        return Err("unsafe path component".into());
    }
    Ok(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))
}

/// Creates (if missing) and opens directory `name` inside `parent`, owned by
/// `uid:gid` with `mode`. Every step goes through an open directory, and the
/// last one uses `O_NOFOLLOW`, so a symlink planted by the account (even one
/// swapped in mid-way) cannot make root create or chown anything outside the
/// home. The directory must be on the parent's filesystem.
///
/// A root-owned directory found this way is one the agent created before it
/// could chown it: accounts cannot move root's directories into their home.
pub fn ensure_child_dir(parent: &File, name: &str, uid: u32, gid: u32, mode: u32) -> Result<File> {
    let path = at(parent, name)?;
    match DirBuilder::new().mode(mode).create(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let dir = open_dir_nofollow(&path)?;
    let meta = dir.metadata()?;
    if meta.dev() != parent.metadata()?.dev() {
        return Err("account directory is on another filesystem".into());
    }
    if meta.uid() != 0 && meta.uid() != uid {
        return Err("directory owned by unexpected UID".into());
    }
    std::os::unix::fs::fchown(&dir, Some(uid), Some(gid))?;
    dir.set_permissions(Permissions::from_mode(mode))?;
    Ok(dir)
}

/// Splits a home directory path into the `HomeBase` and the account name.
fn split_home(home_dir: &str) -> Result<(&str, &str)> {
    match home_dir.rsplit_once('/') {
        Some((base, account)) if base.starts_with('/') && !account.is_empty() => {
            Ok((base, account))
        }
        _ => Err("invalid account home path".into()),
    }
}

/// Opens `HomeBase`, which must be root-owned and not writable by group or others.
fn open_home_base(home_base: &str) -> Result<File> {
    let base = open_dir_nofollow(home_base)?;
    let meta = base.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("HomeBase must be owned by root and not group/world writable".into());
    }
    Ok(base)
}

/// Opens an existing account home through `HomeBase` without following links.
fn open_account_home(home_dir: &str, uid: u32) -> Result<File> {
    let (home_base, account) = split_home(home_dir)?;
    let base = open_home_base(home_base)?;
    let home = open_dir_nofollow(at(&base, account)?)?;
    let meta = home.metadata()?;
    if meta.uid() != 0 && meta.uid() != uid {
        return Err("tenant home owned by unexpected UID".into());
    }
    if meta.dev() != base.metadata()?.dev() {
        return Err("tenant home is not on the HomeBase filesystem".into());
    }
    Ok(home)
}

/// Prepares the tenant home tree, applying project inheritance (`chattr -p <proj> +P`)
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
    let (base_path, account) = split_home(&paths.home_dir)?;
    if base_path != home_base {
        return Err("account home is not inside HomeBase".into());
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(home_base)?;
    let base = open_home_base(home_base)?;

    let home_path = at(&base, account)?;
    match DirBuilder::new().mode(0o750).create(&home_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let home = open_dir_nofollow(&home_path)?;
    let home_meta = home.metadata()?;
    if home_meta.uid() != 0 && home_meta.uid() != uid {
        return Err("existing tenant home owned by unexpected UID".into());
    }
    if home_meta.dev() != base.metadata()?.dev() {
        return Err("tenant home is not on the HomeBase filesystem".into());
    }

    // Assign project inheritance before creating child paths so all tenant
    // storage shares project accounting. `chattr` takes a path, which is safe
    // here: the home's parent is root-owned, so the account cannot replace it.
    run_timeout(
        deadline,
        "/usr/bin/chattr",
        &["-p", &project.to_string(), "+P", &paths.home_dir],
        None,
    )?;

    std::os::unix::fs::fchown(&home, Some(uid), Some(uid))?;
    home.set_permissions(Permissions::from_mode(0o750))?;

    // Every directory below the home is created through an open handle on its
    // parent. A path such as `a/system` cannot be redirected to `/etc/systemd`
    // by swapping `a` for a symlink while the agent works.
    for rel in docroot_rels {
        let mut cur =
            ensure_child_dir(&home, rel.split('/').next().unwrap_or(""), uid, uid, 0o750)?;
        for segment in rel.split('/').skip(1) {
            cur = ensure_child_dir(&cur, segment, uid, uid, 0o750)?;
        }
    }
    ensure_child_dir(&home, "logs", uid, uid, 0o750)?;
    let tmp = ensure_child_dir(&home, "tmp", uid, uid, 0o700)?;
    for sub in [
        "nginx-body",
        "nginx-proxy",
        "nginx-fastcgi",
        "nginx-uwsgi",
        "nginx-scgi",
        "sessions",
    ] {
        ensure_child_dir(&tmp, sub, uid, uid, 0o700)?;
    }
    ensure_child_dir(&home, "mail", uid, uid, 0o750)?;

    if !ssh_keys.is_empty() {
        let content = render_authorized_keys(ssh_keys, false)?;
        write_keys_in_home(&home, uid, &content)?;
    }
    Ok(())
}

/// Atomically writes or clears `/home/<account>/.ssh/authorized_keys` without following symlinks.
pub fn write_authorized_keys_body(paths: &AccountPaths, uid: u32, content: &str) -> Result<()> {
    let home = open_account_home(&paths.home_dir, uid)?;
    write_keys_in_home(&home, uid, content)
}

/// Writes one mailbox's Sieve script to `/home/<account>/.sieve/<email>/coco.sieve`
/// and points the active link `.sieve/<email>.sieve` at it, as the account's
/// user and without following links (see Dovecot's `sieve_script personal`).
/// `None` removes the script and the link.
pub fn write_sieve_script(
    home_dir: &str,
    uid: u32,
    email: &str,
    script: Option<&str>,
) -> Result<()> {
    let home = open_account_home(home_dir, uid)?;
    let sieve = ensure_child_dir(&home, ".sieve", uid, uid, 0o700)?;
    let link = at(&sieve, &format!("{email}.sieve"))?;
    let Some(text) = script else {
        for p in [
            link,
            at(
                &ensure_child_dir(&sieve, email, uid, uid, 0o700)?,
                "coco.sieve",
            )?,
        ] {
            match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        return Ok(());
    };
    let dir = ensure_child_dir(&sieve, email, uid, uid, 0o700)?;
    write_account_file(&dir, "coco.sieve", uid, text)?;
    let target = format!("{email}/coco.sieve");
    if fs::read_link(&link).is_ok_and(|t| t == Path::new(&target)) {
        return Ok(());
    }
    // The link is replaced, never followed: a new link renamed over it.
    let tmp_link = at(
        &sieve,
        &format!(".{email}.sieve.tmp.{}", std::process::id()),
    )?;
    let _ = fs::remove_file(&tmp_link);
    std::os::unix::fs::symlink(&target, &tmp_link)?;
    std::os::unix::fs::lchown(&tmp_link, Some(uid), Some(uid))?;
    fs::rename(&tmp_link, &link)?;
    sieve.sync_all()?;
    Ok(())
}

/// Writes the account's file `name` in the open directory `dir`: a temporary
/// file, created with `O_EXCL`, is renamed over it, so a symlink the account
/// placed there is replaced, never followed.
///
/// A home at its limit has no room for a second file where root is held to
/// the quota as well (XFS). The old file is then written over: whoever must
/// lose their SSH key could fill the disk to keep it. If even that fails, the
/// file is empty.
fn write_account_file(dir: &File, name: &str, uid: u32, content: &str) -> Result<()> {
    let tmp = at(dir, &format!(".{name}.tmp.{}", std::process::id()))?;
    let _ = fs::remove_file(&tmp);
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(Into::into)
        .and_then(|f| fill_account_file(&f, uid, content))
        .and_then(|()| Ok(fs::rename(&tmp, at(dir, name)?)?));
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        let old = is_full(e.as_ref())
            .then(|| open_account_file(dir, name, uid))
            .flatten();
        let Some(f) = old else {
            return Err(e);
        };
        if let Err(e) = fill_account_file(&f, uid, content) {
            f.set_len(0)?;
            return Err(e);
        }
    }
    dir.sync_all()?;
    Ok(())
}

fn fill_account_file(mut f: &File, uid: u32, content: &str) -> Result<()> {
    f.set_len(0)?;
    std::os::unix::fs::fchown(f, Some(uid), Some(uid))?;
    f.set_permissions(Permissions::from_mode(0o600))?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

/// Opens the account's own file for writing, if it is a plain file with this
/// one name: a second name could be a file the account wants to keep.
fn open_account_file(dir: &File, name: &str, uid: u32) -> Option<File> {
    let f = OpenOptions::new()
        .write(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(at(dir, name).ok()?)
        .ok()?;
    let meta = f.metadata().ok()?;
    (meta.is_file() && meta.uid() == uid && meta.nlink() == 1).then_some(f)
}

/// Writes `authorized_keys` through an open handle on `.ssh`.
fn write_keys_in_home(home: &File, uid: u32, content: &str) -> Result<()> {
    let ssh = ensure_child_dir(home, ".ssh", uid, uid, 0o700)?;
    let keys = at(&ssh, "authorized_keys")?;
    if content.is_empty() {
        match fs::remove_file(&keys) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    write_account_file(&ssh, "authorized_keys", uid, content)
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

/// Give tenants search access to the parent. Each child directory controls access independently.
pub fn ensure_run_base(run_base: &str) -> Result<()> {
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
    dir.set_permissions(Permissions::from_mode(0o711))?;
    Ok(())
}

/// Atomically writes the project access marker file used by `coco-web-access` and customer nginx.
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
    std::os::unix::fs::fchown(&f, Some(meta.uid()), Some(meta.gid()))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("coco-fsops-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Runs as root (the agent check on Debian); skipped otherwise.
    #[test]
    fn sieve_script_is_written_as_the_account_without_following_links() {
        if !nix::unistd::Uid::effective().is_root() {
            return;
        }
        let root = scratch("sieve");
        let base = root.join("home");
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        let home = base.join("alice");
        fs::create_dir(&home).unwrap();
        std::os::unix::fs::chown(&home, Some(4242), Some(4242)).unwrap();
        let home_dir = home.to_str().unwrap();
        let (email, sieve) = ("info@example.com", home.join(".sieve"));
        let (script, link) = (
            sieve.join(email).join("coco.sieve"),
            sieve.join("info@example.com.sieve"),
        );

        write_sieve_script(home_dir, 4242, email, Some("keep;\n")).unwrap();
        assert_eq!(fs::read_to_string(&script).unwrap(), "keep;\n");
        let m = fs::metadata(&script).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o777), (4242, 0o600));
        assert_eq!(
            fs::read_link(&link).unwrap().to_str(),
            Some("info@example.com/coco.sieve")
        );
        assert_eq!(fs::symlink_metadata(&link).unwrap().uid(), 4242);

        // A link the account points at a root file is replaced, not followed.
        let outside = root.join("outside.txt");
        fs::write(&outside, "root data").unwrap();
        fs::remove_file(&link).unwrap();
        symlink(&outside, &link).unwrap();
        write_sieve_script(home_dir, 4242, email, Some("discard;\n")).unwrap();
        assert_eq!(fs::read_to_string(&outside).unwrap(), "root data");
        assert_eq!(
            fs::read_link(&link).unwrap().to_str(),
            Some("info@example.com/coco.sieve")
        );

        // A script folder swapped for a link to another folder is refused.
        let elsewhere = root.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::remove_dir_all(sieve.join(email)).unwrap();
        symlink(&elsewhere, sieve.join(email)).unwrap();
        assert!(write_sieve_script(home_dir, 4242, email, Some("keep;\n")).is_err());
        assert!(!elsewhere.join("coco.sieve").exists());
        fs::remove_file(sieve.join(email)).unwrap();

        // No filters: script and link go away.
        write_sieve_script(home_dir, 4242, email, Some("keep;\n")).unwrap();
        write_sieve_script(home_dir, 4242, email, None).unwrap();
        assert!(!script.exists() && fs::symlink_metadata(&link).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn child_dir_walk_never_follows_an_account_symlink() {
        let root = scratch("walk");
        let home = root.join("home");
        let outside = root.join("etc-systemd");
        fs::create_dir_all(outside.join("system")).unwrap();
        fs::create_dir(&home).unwrap();
        let meta = fs::metadata(&home).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());
        let home_fd = open_dir_nofollow(&home).unwrap();

        // A symlink in place of a docroot segment is refused, not followed.
        symlink(&outside, home.join("a")).unwrap();
        assert!(ensure_child_dir(&home_fd, "a", uid, gid, 0o750).is_err());
        fs::remove_file(home.join("a")).unwrap();

        // The race: `a` is a real directory when the agent opens it, then the
        // account swaps it for a symlink to `/etc/systemd`. The next step must
        // land inside the directory that was opened, not in the link target.
        let a = ensure_child_dir(&home_fd, "a", uid, gid, 0o750).unwrap();
        fs::rename(home.join("a"), home.join("a-real")).unwrap();
        symlink(&outside, home.join("a")).unwrap();
        ensure_child_dir(&a, "system", uid, gid, 0o750).unwrap();
        assert!(home.join("a-real/system").is_dir());
        // The outside directory kept its original mode: nothing touched it.
        assert_ne!(
            fs::metadata(outside.join("system")).unwrap().mode() & 0o777,
            0o750
        );

        // Unsafe names never reach the filesystem.
        for bad in ["..", ".", "", "x/y"] {
            assert!(ensure_child_dir(&home_fd, bad, uid, gid, 0o750).is_err());
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn keys_are_written_without_following_links() {
        let root = scratch("keys");
        let home = root.join("home");
        fs::create_dir(&home).unwrap();
        let meta = fs::metadata(&home).unwrap();
        let uid = meta.uid();
        let target = root.join("victim");
        fs::write(&target, b"untouched").unwrap();
        fs::create_dir(home.join(".ssh")).unwrap();
        // A symlink planted as authorized_keys is replaced, never written through.
        symlink(&target, home.join(".ssh/authorized_keys")).unwrap();
        let home_fd = open_dir_nofollow(&home).unwrap();
        write_keys_in_home(&home_fd, uid, "ssh-ed25519 AAAA test\n").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
        let keys = home.join(".ssh/authorized_keys");
        assert!(!fs::symlink_metadata(&keys)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            fs::read_to_string(&keys).unwrap(),
            "ssh-ed25519 AAAA test\n"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_full_home_keeps_the_old_file_only_as_a_place_to_write() {
        let full = |c| is_full(&std::io::Error::from_raw_os_error(c));
        assert!(full(nix::libc::EDQUOT) && full(nix::libc::ENOSPC));
        assert!(!full(nix::libc::EACCES));
        let told = explain_full(std::io::Error::from_raw_os_error(nix::libc::ENOSPC).into());
        assert!(told.to_string().contains("no room"), "{told}");
        assert_eq!(explain_full("other".into()).to_string(), "other");

        let root = scratch("full");
        let uid = fs::metadata(&root).unwrap().uid();
        let dir = open_dir_nofollow(&root).unwrap();
        let keys = root.join("keys");
        fs::write(&keys, "one\ntwo\n").unwrap();
        let old = open_account_file(&dir, "keys", uid).unwrap();
        fill_account_file(&old, uid, "two\n").unwrap();
        assert_eq!(fs::read_to_string(&keys).unwrap(), "two\n");
        assert_eq!(fs::metadata(&keys).unwrap().mode() & 0o777, 0o600);

        // Nothing but the account's own plain file with one name is opened.
        assert!(open_account_file(&dir, "keys", uid + 1).is_none());
        assert!(open_account_file(&dir, "missing", uid).is_none());
        symlink(&keys, root.join("link")).unwrap();
        assert!(open_account_file(&dir, "link", uid).is_none());
        fs::create_dir(root.join("folder")).unwrap();
        assert!(open_account_file(&dir, "folder", uid).is_none());
        fs::hard_link(&keys, root.join("second")).unwrap();
        assert!(open_account_file(&dir, "keys", uid).is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn owned_dir_refuses_parents_others_can_write() {
        // The system temp directory is world-writable (sticky): an account
        // could swap names there, so the path-based helper must refuse it.
        let root = scratch("owned");
        let target = root.join("acct");
        let meta = fs::metadata(&root).unwrap();
        let tmp_is_shared = fs::metadata(std::env::temp_dir()).unwrap().mode() & 0o002 != 0;
        let res = ensure_owned_dir(&target, meta.uid(), meta.gid(), 0o710);
        if tmp_is_shared || meta.uid() != 0 {
            assert!(res.is_err());
        }
        fs::remove_dir_all(&root).unwrap();
    }
}
