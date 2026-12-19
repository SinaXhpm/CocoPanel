//! The file manager: one operation of `adios-files` in the account's home,
//! run as the account's user in its own slice, with the rest of the system
//! read-only and other homes hidden. It can only do what the customer could
//! over SFTP, and heavy work (archives) counts against the account's limits.

use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::{AccountRecord, AccountStatus};
use adios_agent_core::Result;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::process::{Command, Stdio};

const OPS: [&str; 11] = [
    "list", "read", "write", "mkdir", "rename", "delete", "chmod", "extract", "compress", "import",
    "usage",
];

/// The largest upload the file manager takes (`adios-files upload`).
const MAX_UPLOAD: u64 = 1 << 30;

/// A finished upload in the incoming folder: `up-<32 hex>.file`.
fn valid_upload_name(name: &str) -> bool {
    name.len() == 40
        && name.starts_with("up-")
        && name.ends_with(".file")
        && name[3..35]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Opens an upload the panel finished, never following a link: a plain
/// file of the panel user with a single link, checked on the open file.
fn open_upload(policy: &AgentPolicy, name: &str) -> Result<File> {
    if !valid_upload_name(name) {
        return Err("invalid upload name".into());
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_PATH | nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(&policy.backup_incoming_dir)?;
    if dir.metadata()?.uid() != policy.panel_uid {
        return Err("the incoming folder must belong to the panel user".into());
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))?;
    let m = f.metadata()?;
    if !(m.is_file() && m.uid() == policy.panel_uid && m.nlink() == 1) {
        return Err("the upload must be a plain file of the panel user".into());
    }
    if m.len() > MAX_UPLOAD {
        return Err("files over 1 GiB go over SFTP".into());
    }
    Ok(f)
}

/// What a command run in the slice reads.
pub enum Input<'a> {
    Bytes(&'a [u8]),
    File(File),
}

fn valid_path(p: &str) -> bool {
    p.len() <= 4096 && !p.contains('\0') && !p.starts_with('-')
}

/// The helper's first arguments: the operation, the home, and for an FTP
/// account's own login the folder everything stays in.
fn base_args(bin: &str, home: &str, op: &str, root: Option<&str>, path: &str) -> Vec<String> {
    let mut args: Vec<String> = vec![bin.into(), op.into(), "--home".into(), home.into()];
    if let Some(r) = root.filter(|r| *r != ".") {
        args.extend(["--root".into(), r.into()]);
    }
    args.extend(["--path".into(), path.into()]);
    args
}

/// `ftp_root` is the folder of an FTP account using the file manager with
/// its own login: every path is then inside it.
#[allow(clippy::too_many_arguments)]
pub fn file_op(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    ftp_root: Option<&str>,
    op: &str,
    path: &str,
    to: Option<&str>,
    mode: Option<&str>,
    offset: u64,
    append: bool,
    content_b64: Option<&str>,
) -> Result<Value> {
    if rec.status != AccountStatus::Active {
        return Err("the account is suspended".into());
    }
    if !OPS.contains(&op) || !valid_path(path) || to.is_some_and(|t| !valid_path(t)) {
        return Err("invalid file operation".into());
    }
    if let Some(r) = ftp_root {
        if r != "." && adios_agent_core::validate::validate_rel_clean_path(r).is_err() {
            return Err("invalid FTP folder".into());
        }
    }
    if op == "import" {
        // A whole file the panel received (`to` names it), copied in as
        // the account's user so it counts against the account's quota.
        let upload = open_upload(policy, to.ok_or("which upload?")?)?;
        let paths = AccountPaths::for_account(policy, rec);
        let mut args = base_args(&policy.files_bin, &paths.home_dir, "upload", ftp_root, path);
        if let Some(m) = mode {
            args.extend(["--mode".into(), m.into()]);
        }
        let out = run_in_slice_with(rec, &paths, false, &[], &args, Input::File(upload))?;
        return Ok(serde_json::from_slice(&out)?);
    }
    if mode.is_some_and(|m| {
        m.is_empty() || m.len() > 4 || !m.bytes().all(|b| (b'0'..=b'7').contains(&b))
    }) {
        return Err("mode must be octal permissions such as 0644".into());
    }
    // The helper decodes the data; here only its size and alphabet count.
    // (Uploads were handled above.)
    let data = content_b64.unwrap_or("").as_bytes();
    if data.len() > 350_000
        || !data
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b))
    {
        return Err("send at most 256 KiB of base64 data at a time".into());
    }
    let paths = AccountPaths::for_account(policy, rec);
    let mut args = base_args(&policy.files_bin, &paths.home_dir, op, ftp_root, path);
    if let Some(t) = to {
        args.extend(["--to".into(), t.into()]);
    }
    if let Some(m) = mode {
        args.extend(["--mode".into(), m.into()]);
    }
    if offset > 0 {
        args.extend(["--offset".into(), offset.to_string()]);
    }
    if append {
        args.push("--append".into());
    }
    if content_b64.is_some() {
        args.push("--b64".into());
    }
    let out = run_in_slice(rec, &paths, false, &[], &args, data)?;
    Ok(serde_json::from_slice(&out)?)
}

/// Runs a command as the account's user in its slice, with the system
/// read-only, other homes hidden and only the home writable, for at most 50
/// seconds. `network` allows outside connections (git). A failure carries
/// the command's last error line.
pub fn run_in_slice(
    rec: &AccountRecord,
    paths: &AccountPaths,
    network: bool,
    env: &[(&str, &str)],
    cmd: &[String],
    stdin_data: &[u8],
) -> Result<Vec<u8>> {
    run_in_slice_with(rec, paths, network, env, cmd, Input::Bytes(stdin_data))
}

/// [`run_in_slice`] with stdin from bytes or straight from a file.
pub fn run_in_slice_with(
    rec: &AccountRecord,
    paths: &AccountPaths,
    network: bool,
    env: &[(&str, &str)],
    cmd: &[String],
    input: Input,
) -> Result<Vec<u8>> {
    let mut args: Vec<String> = vec![
        "--quiet".into(),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        format!("--uid={}", rec.uid),
        format!("--gid={}", rec.uid),
        format!("--slice={}", paths.slice_name),
        format!("--working-directory={}", paths.home_dir),
        format!("--setenv=HOME={}", paths.home_dir),
        "--property=NoNewPrivileges=yes".into(),
        format!(
            "--property=PrivateNetwork={}",
            if network { "no" } else { "yes" }
        ),
        "--property=PrivateTmp=yes".into(),
        "--property=ProtectSystem=strict".into(),
        "--property=ProtectHome=tmpfs".into(),
        format!("--property=BindPaths={}", paths.home_dir),
        "--property=RuntimeMaxSec=50".into(),
    ];
    for (k, v) in env {
        args.push(format!("--setenv={k}={v}"));
    }
    args.push("--".into());
    args.extend(cmd.iter().cloned());
    let (stdin, data) = match input {
        Input::Bytes(b) => (Stdio::piped(), b),
        Input::File(f) => (Stdio::from(f), &b""[..]),
    };
    let mut child = Command::new("/usr/bin/systemd-run")
        .args(&args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data)?;
    }
    let mut out = Vec::new();
    if let Some(o) = child.stdout.take() {
        o.take(2 << 20).read_to_end(&mut out)?;
    }
    let mut err = String::new();
    if let Some(e) = child.stderr.take() {
        let _ = e.take(16 << 10).read_to_string(&mut err);
    }
    if !child.wait()?.success() {
        let line = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("the operation failed")
            .trim();
        return Err(line.to_string().into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ftp_login_works_inside_its_folder() {
        assert_eq!(
            base_args(
                "/bin/f",
                "/home/alice",
                "list",
                Some("public_html/shop"),
                "x"
            ),
            [
                "/bin/f",
                "list",
                "--home",
                "/home/alice",
                "--root",
                "public_html/shop",
                "--path",
                "x"
            ]
        );
        for root in [None, Some(".")] {
            assert_eq!(
                base_args("/bin/f", "/home/alice", "list", root, "x"),
                ["/bin/f", "list", "--home", "/home/alice", "--path", "x"]
            );
        }
    }

    #[test]
    fn opens_only_plain_uploads_of_the_panel() {
        let dir = std::env::temp_dir().join(format!("adios-upload-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let me = nix::unistd::Uid::effective().as_raw();
        let policy: AgentPolicy = serde_json::from_value(serde_json::json!({
            "PanelUID": me, "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999}, "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"], "Plans": {}, "BackupIncomingDir": dir.to_str().unwrap()
        }))
        .unwrap();
        let name = |c: char| format!("up-{}.file", c.to_string().repeat(32));
        std::fs::write(dir.join(name('a')), b"data").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.join(name('b'))).unwrap();
        std::fs::write(dir.join(name('c')), b"x").unwrap();
        std::fs::hard_link(dir.join(name('c')), dir.join("other")).unwrap();
        nix::unistd::mkfifo(&dir.join(name('d')), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let mut got = String::new();
        open_upload(&policy, &name('a'))
            .unwrap()
            .read_to_string(&mut got)
            .unwrap();
        assert_eq!(got, "data");
        assert!(open_upload(&policy, &name('b')).is_err(), "a link");
        assert!(
            open_upload(&policy, &name('c')).is_err(),
            "a second hard link"
        );
        assert!(open_upload(&policy, &name('d')).is_err(), "a FIFO");
        assert!(open_upload(&policy, "../etc/passwd").is_err());
        assert!(open_upload(&policy, &format!("up-{}.file", "A".repeat(32))).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
