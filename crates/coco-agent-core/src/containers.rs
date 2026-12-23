//! Containers for accounts' apps: rootless Podman, run as the account's own
//! user inside its slice.
//!
//! A container app runs an image of a registry, or one built from the
//! Dockerfile in its folder. Node.js and Python apps that ask for a version
//! the server does not have run in the official image of that version, with
//! their folder mounted. There is no root daemon: whoever escapes from a
//! container is still only the account, in its slice.
//!
//! **One namespace per account.** Rootless Podman keeps all containers of a
//! user in one user and mount namespace. Making it takes `newuidmap`, a
//! setuid program that gives the account its own range of extra user IDs, so
//! that programs in a container can switch users. One small service per
//! account ([`render_holder_service`]) runs that one command and holds the
//! namespace. Every other unit joins it, with `NoNewPrivileges` as all of an
//! account's programs have.
//!
//! **Network.** Each app has a network of its own, connected by pasta, which
//! opens ordinary sockets as the account's user. So the firewall's rules for
//! accounts (no port 25, only their own app ports) hold for containers too.
//! An image's port is published on 127.0.0.1 only, as one of the app ports
//! (see `apps`).

use crate::apps::UNIT_LIFE;
use crate::policy::{AgentPolicy, PlanPolicy};
use crate::render::AccountPaths;
use crate::state::AccountRecord;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Podman's settings on this server, in [`AgentPolicy::containers_dir`]. They
/// replace what an account has in its own `~/.config/containers`, which
/// could name programs to run outside of the container.
pub const CONTAINERS_CONF: &str = "containers.conf";
pub const STORAGE_CONF: &str = "storage.conf";
pub const REGISTRIES_CONF: &str = "registries.conf";

/// Where a container reaches what the server has on 127.0.0.1, such as the
/// account's databases; its name there is `host.docker.internal`.
pub const HOST_ADDRESS: &str = "169.254.1.3";

/// The account's logins to image registries, in its home.
pub const REGISTRY_AUTH: &str = ".config/coco/registries.json";

/// What ends a part that has nothing to run yet; systemd does not start it
/// again and again then.
pub const NOT_INSTALLED: u8 = 78;

/// What one app, or one container of it, may use at most. Zero leaves it to
/// the account's plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct AppLimits {
    #[serde(default, rename = "MemoryMiB")]
    pub memory_mib: u32,
    /// Of one CPU: 150 is one and a half.
    #[serde(default, rename = "CPUPercent")]
    pub cpu_percent: u32,
    /// Processes and threads.
    #[serde(default)]
    pub processes: u32,
}

impl AppLimits {
    pub fn validate(&self, plan: &PlanPolicy) -> Result<()> {
        for (value, least, most, what) in [
            (self.memory_mib, 32, plan.memory_max_mib, "MiB of memory"),
            (self.cpu_percent, 5, plan.cpu_quota_percent, "% of a CPU"),
            (self.processes, 16, plan.tasks_max, "processes"),
        ] {
            if value != 0 && !(least..=most.max(least)).contains(&value) {
                return Err(format!("a limit is {least} to {most} {what} in this plan").into());
            }
        }
        Ok(())
    }

    /// The limits that hold: its own, within `most`.
    pub fn within(&self, most: AppLimits) -> AppLimits {
        let pick = |own: u32, most: u32| if own == 0 { most } else { own.min(most) };
        AppLimits {
            memory_mib: pick(self.memory_mib, most.memory_mib),
            cpu_percent: pick(self.cpu_percent, most.cpu_percent),
            processes: pick(self.processes, most.processes),
        }
    }
}

/// A folder of the account that a container sees.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct VolumeSpec {
    /// In the app's folder (`data`, or `.` for all of it), or in the home
    /// (`~/uploads`). Made when it is missing.
    pub from: String,
    /// The path in the container, such as `/var/lib/ghost/content`.
    pub to: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

/// What a volume cannot cover: the container's own system folders.
const RUNTIME_PATHS: &[&str] = &["/proc", "/sys", "/dev", "/run/secrets"];

fn is_plain_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 300
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/@+".contains(&b))
}

impl VolumeSpec {
    pub fn validate(&self) -> Result<()> {
        let from = self.from.strip_prefix("~/").unwrap_or(&self.from);
        if self.from != "." && !is_plain_path(from) {
            return Err(format!(
                "{:?} is not a folder of the app (data) or of the home (~/uploads)",
                self.from
            )
            .into());
        }
        // Podman's own storage, and the keys of the account's logins.
        if [".local", ".config", ".ssh"].contains(&from.split('/').next().unwrap_or(""))
            && self.from.starts_with("~/")
        {
            return Err(format!("{} cannot be given to a container", self.from).into());
        }
        let to = self.to.strip_prefix('/').unwrap_or_default();
        let covers = |p: &&str| self.to == **p || self.to.starts_with(&format!("{p}/"));
        if !is_plain_path(to) || RUNTIME_PATHS.iter().any(covers) {
            return Err(format!("{:?} is not a path a volume can have", self.to).into());
        }
        Ok(())
    }

    /// The folder on the server, for an app in `dir`.
    fn source(&self, home: &str, dir: &str) -> String {
        match self.from.strip_prefix("~/") {
            Some(rest) => format!("{home}/{rest}"),
            None if self.from == "." => dir.to_string(),
            None => format!("{dir}/{}", self.from),
        }
    }
}

/// Another container beside an app's own, such as its database. All of them
/// share one network: they reach each other by name, and nobody else does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct ServiceSpec {
    /// Lowercase letters, digits, dashes and underscores; also its host name.
    pub name: String,
    pub image: String,
    /// What runs instead of the image's own command.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workdir: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<AppLimits>,
}

/// A user of a container: a name or number, with a group if wanted.
pub fn validate_container_user(user: &str) -> Result<()> {
    let part = |p: &str| {
        (1..=32).contains(&p.len())
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            && !p.starts_with('-')
            && p.parse::<u64>().map_or(true, |n| n <= 65_535)
    };
    let mut parts = user.splitn(2, ':');
    if !parts.all(part) {
        return Err("a container's user is a name or a number, such as node or 1000:1000".into());
    }
    Ok(())
}

pub fn validate_workdir(dir: &str) -> Result<()> {
    if dir != "/" && !dir.strip_prefix('/').is_some_and(is_plain_path) {
        return Err(format!("{dir:?} is not a folder in a container").into());
    }
    Ok(())
}

/// The variables of a container. Images use other names than programs of the
/// server do: `url`, `discovery.type`.
pub fn validate_container_env(env: &BTreeMap<String, String>) -> Result<()> {
    if env.len() > 100 {
        return Err("at most 100 environment variables".into());
    }
    for (k, v) in env {
        let name = (1..=128).contains(&k.len())
            && !k.starts_with(|c: char| c.is_ascii_digit() || c == '-')
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
        if !name {
            return Err(format!("{k:?} cannot be an environment variable name here").into());
        }
        if v.len() > 8192 || v.chars().any(|c| c.is_control()) {
            return Err(format!("the value of {k} is too long or has control characters").into());
        }
    }
    Ok(())
}

/// Podman's form of an environment file: values as they are, to the end of
/// the line.
pub fn render_container_env(env: &BTreeMap<String, String>) -> String {
    env.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}

fn is_image_path(p: &str) -> bool {
    p.split('/').all(|s| {
        s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
            && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && s.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
    })
}

/// A registry: a host name, with a port if it has one of its own.
pub fn is_registry_host(h: &str) -> bool {
    let (host, port) = h.split_once(':').unwrap_or((h, "443"));
    (1..=253).contains(&host.len())
        && host
            .split('.')
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// The full name of an image, as Docker reads what people type: `redis:8` is
/// `docker.io/library/redis:8`, and no tag means `latest`.
pub fn full_image_name(image: &str) -> Result<String> {
    let bad = || -> Box<dyn std::error::Error + Send + Sync> {
        format!("{image:?} is not the name of an image, such as ghost:5 or ghcr.io/owner/app:1.2")
            .into()
    };
    if image.len() > 400 {
        return Err(bad());
    }
    let (rest, digest) = match image.split_once('@') {
        Some((r, d)) => (r, Some(d)),
        None => (image, None),
    };
    let is_hex = |h: &str| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if digest.is_some_and(|d| !d.strip_prefix("sha256:").is_some_and(is_hex)) {
        return Err(bad());
    }
    // A tag follows the last slash; a colon before that belongs to a port.
    let (name, tag) = match rest.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') => (n, Some(t)),
        _ => (rest, None),
    };
    if tag.is_some_and(|t| {
        !(1..=128).contains(&t.len())
            || t.starts_with(['.', '-'])
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }) {
        return Err(bad());
    }
    let (registry, path) =
        match name.split_once('/') {
            Some((r, p)) if r.contains(['.', ':']) => (r, p.to_string()),
            Some(("localhost", _)) => return Err(
                "an image comes from a registry; leave it out to build one from the app's folder"
                    .into(),
            ),
            Some(_) => ("docker.io", name.to_string()),
            None => ("docker.io", format!("library/{name}")),
        };
    if !is_registry_host(registry) || !is_image_path(&path) {
        return Err(bad());
    }
    // Podman takes a tag or a digest, not both; the digest is the exact one.
    Ok(match (digest, tag) {
        (Some(d), _) => format!("{registry}/{path}@{d}"),
        (None, t) => format!("{registry}/{path}:{}", t.unwrap_or("latest")),
    })
}

/// The image "install" builds from the Dockerfile in an app's folder.
pub fn built_image_name(app: &str) -> String {
    format!("localhost/coco/{app}:latest")
}

/// An image with nothing in it, for the container that holds an app's
/// network. On the app's own image, that container would keep the old one
/// from being deleted after an update.
pub const NETWORK_IMAGE: &str = "localhost/coco-network:latest";

/// Podman's main settings. Locks are files, because every unit has a
/// `/dev/shm` of its own; cgroups are written directly, because an account
/// has no systemd of its own. Programs write into a pipe, which Podman's
/// monitor copies to the server's log: many images (nginx, Apache) open
/// `/dev/stderr`, and the log's own socket cannot be opened. A container has
/// an address of its own instead of the server's, so that it reaches the
/// sites of this server by name.
pub fn render_containers_conf() -> String {
    format!(
        r#"# CocoPanel: managed by coco-agent.
[containers]
base_hosts_file = "none"
host_containers_internal_ip = "{HOST_ADDRESS}"
log_driver = "journald"
pids_limit = 0

[engine]
cgroup_manager = "cgroupfs"
events_logger = "none"
healthcheck_events = false
lock_type = "file"
runtime = "crun"

[network]
default_rootless_network_cmd = "pasta"
pasta_options = ["--address", "10.0.2.100", "--netmask", "24", "--gateway", "10.0.2.2", "--address", "fd00:ad10::100", "--gateway", "fd00:ad10::2", "--map-host-loopback", "{HOST_ADDRESS}"]
"#
    )
}

/// Images and containers are in the home, so they count against the
/// account's disk quota.
pub fn render_storage_conf() -> String {
    r#"# CocoPanel: managed by coco-agent.
[storage]
driver = "overlay"
runroot = "$XDG_RUNTIME_DIR/containers"
graphroot = "$HOME/.local/share/containers/storage"
rootless_storage_path = "$HOME/.local/share/containers/storage"
"#
    .to_string()
}

/// Where images come from. The mirrors of a registry are asked before the
/// registry itself.
pub fn render_registries_conf(mirrors: &BTreeMap<String, Vec<String>>) -> String {
    let mut out = String::from(
        "# CocoPanel: managed by coco-agent.\n\
unqualified-search-registries = [\"docker.io\"]\n\
short-name-mode = \"disabled\"\n",
    );
    for (registry, hosts) in mirrors {
        out.push_str(&format!(
            "\n[[registry]]\nprefix = \"{registry}\"\nlocation = \"{registry}\"\n"
        ));
        for h in hosts {
            out.push_str(&format!("\n[[registry.mirror]]\nlocation = \"{h}\"\n"));
        }
    }
    out
}

pub(crate) fn base64(data: &[u8]) -> String {
    const CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for part in data.chunks(3) {
        let n = part
            .iter()
            .chain(&[0, 0])
            .take(3)
            .fold(0u32, |n, b| n << 8 | u32::from(*b));
        for i in 0..4 {
            let six = (n >> (18 - 6 * i)) as usize & 63;
            out.push(if i <= part.len() {
                char::from(CHARS[six])
            } else {
                '='
            });
        }
    }
    out
}

/// Changes one login in an account's file of registry logins, Docker's
/// `{"auths": {"ghcr.io": {"auth": "<base64 of user:password>"}}}`, or
/// removes it when `login` is `None`. Without `registry` nothing changes.
/// Returns the file and who is logged in where, without passwords.
pub fn change_registry_auth(
    have: &[u8],
    registry: Option<&str>,
    login: Option<(&str, &str)>,
) -> Result<(String, BTreeMap<String, String>)> {
    let mut file: serde_json::Value = serde_json::from_slice(have)
        .ok()
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({}));
    if !file["auths"].is_object() {
        file["auths"] = serde_json::json!({});
    }
    if let Some(name) = registry {
        if !is_registry_host(name) {
            return Err(format!("{name:?} is not a registry, such as ghcr.io").into());
        }
        let auths = file["auths"].as_object_mut().ok_or("no logins")?;
        match login {
            Some((user, password)) => {
                let plain = |s: &str| {
                    !s.is_empty() && s.len() <= 4096 && !s.chars().any(|c| c.is_control())
                };
                if !plain(user) || user.contains(':') || !plain(password) {
                    return Err("a registry login needs a user name and a password or token".into());
                }
                let auth = base64(format!("{user}:{password}").as_bytes());
                auths.insert(
                    name.to_string(),
                    serde_json::json!({ "auth": auth, "coco_user": user }),
                );
            }
            None => {
                auths.remove(name);
            }
        }
        if auths.len() > 50 {
            return Err("at most 50 registries".into());
        }
    }
    let logins = file["auths"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, v)| {
            let user = v["coco_user"].as_str().unwrap_or("");
            (name.clone(), user.to_string())
        })
        .collect();
    Ok((serde_json::to_string(&file)?, logins))
}

/// Checks the mirrors in the policy: hosts, with a path if they need one.
pub fn validate_mirrors(mirrors: &BTreeMap<String, Vec<String>>) -> Result<()> {
    for (registry, hosts) in mirrors {
        let ok = |h: &String| match h.split_once('/') {
            Some((host, path)) => is_registry_host(host) && is_image_path(path),
            None => is_registry_host(h),
        };
        if !is_registry_host(registry) || hosts.is_empty() || !hosts.iter().all(ok) {
            return Err(format!("invalid mirrors of the registry {registry:?}").into());
        }
    }
    Ok(())
}

/// What every unit that calls Podman has in common, as systemd properties:
/// its settings and the account's runtime folder. Podman's network helper
/// may only use files in `/run/user/<uid>` (its AppArmor profile says so),
/// so the folder appears there.
pub fn podman_properties(
    policy: &AgentPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
) -> Vec<(&'static str, String)> {
    let (home, uid, conf) = (&paths.home_dir, rec.uid, &policy.containers_dir);
    vec![
        ("TemporaryFileSystem", "/run/user:mode=0755".into()),
        (
            "BindPaths",
            format!("{}/podman:/run/user/{uid}", paths.run_dir),
        ),
        ("Environment", format!("HOME={home}")),
        ("Environment", format!("XDG_RUNTIME_DIR=/run/user/{uid}")),
        ("Environment", format!("TMPDIR={}", paths.tmp_dir)),
        (
            "Environment",
            format!("CONTAINERS_CONF={conf}/{CONTAINERS_CONF}"),
        ),
        (
            "Environment",
            format!("CONTAINERS_STORAGE_CONF={conf}/{STORAGE_CONF}"),
        ),
        (
            "Environment",
            format!("CONTAINERS_REGISTRIES_CONF={conf}/{REGISTRIES_CONF}"),
        ),
        (
            "Environment",
            format!("REGISTRY_AUTH_FILE={home}/{REGISTRY_AUTH}"),
        ),
    ]
}

fn unit_lines(properties: &[(&str, String)]) -> String {
    properties
        .iter()
        .map(|(k, v)| format!("{k}={v}\n"))
        .collect()
}

/// The service that makes and holds an account's container namespace.
pub fn holder_unit(account: &str) -> String {
    format!("coco-containers-{account}.service")
}

/// The one that removes everything Podman has of an account.
pub fn clean_unit(account: &str) -> String {
    format!("coco-containers-clean-{account}.service")
}

/// What `newuidmap` needs, and nothing else a setuid program could use.
pub const HOLDER_CAPABILITIES: &str = "CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_SYS_ADMIN";

/// Extra IDs start here (Debian's `SUB_UID_MIN`); hosting accounts and the
/// server's own users are below.
pub const FIRST_SUBID: u64 = 100_000;

/// Extra IDs an account has yet to get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subids {
    pub first: u64,
    pub last: u64,
    /// Whether it lacks user IDs, and group IDs.
    pub uids: bool,
    pub gids: bool,
}

/// What an account lacks in `/etc/subuid` and `/etc/subgid` (lines of
/// `name:first:count`): 65,536 IDs after everybody else's.
pub fn missing_subids(subuid: &str, subgid: &str, account: &str) -> Option<Subids> {
    let parse = |text: &str| -> Vec<(String, u64, u64)> {
        text.lines()
            .filter_map(|l| {
                let mut f = l.trim().split(':');
                let name = f.next()?.to_string();
                Some((name, f.next()?.parse().ok()?, f.next()?.parse().ok()?))
            })
            .collect()
    };
    let (uids, gids) = (parse(subuid), parse(subgid));
    let has = |all: &[(String, u64, u64)]| {
        all.iter()
            .any(|(n, _, count)| n == account && *count >= 65_536)
    };
    let (has_uids, has_gids) = (has(&uids), has(&gids));
    if has_uids && has_gids {
        return None;
    }
    let end = uids
        .iter()
        .chain(&gids)
        .map(|(_, first, count)| first + count)
        .max()
        .unwrap_or(0);
    let first = end.max(FIRST_SUBID);
    Some(Subids {
        first,
        last: first + 65_535,
        uids: !has_uids,
        gids: !has_gids,
    })
}

/// It runs one fixed command, with the few capabilities `newuidmap` needs,
/// and leaves a process that does nothing but hold the namespace. Containers
/// go on running without it; the next command of Podman needs it.
///
/// Podman mounts a new `/proc` in each container, which the kernel allows
/// only while this unit sees the whole of its own. So everything that covers
/// a part of it is missing here: `ProtectProc=`, `ProcSubset=`,
/// `ProtectKernelTunables=`, `ProtectKernelLogs=` and `ProtectHostname=`. A
/// systemd-nspawn container hides that mistake, a real machine does not.
pub fn render_holder_service(
    policy: &AgentPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel container namespace of {account}\n\
After={slice} {clean}\n\
Requires={slice}\n\
RequiresMountsFor={home_dir}\n\
{UNIT_LIFE}\
\n\
[Service]\n\
Type=forking\n\
PIDFile={run_dir}/podman/libpod/tmp/pause.pid\n\
Slice={slice}\n\
User={account}\n\
Group={account}\n\
{runtime_dirs}\
{private_tmp}\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={home_dir}\n\
PrivateDevices=yes\n\
DeviceAllow=/dev/net/tun rw\n\
BindPaths=/dev/net/tun\n\
ProtectKernelModules=yes\n\
CapabilityBoundingSet={HOLDER_CAPABILITIES}\n\
UMask=0077\n\
{podman}\
ExecStartPre=/bin/rm -f /run/user/{uid}/libpod/tmp/pause.pid\n\
ExecStart=/usr/bin/podman unshare /bin/true\n\
OOMScoreAdjust=-200\n\
Restart=always\n\
RestartSec=5s\n",
        account = rec.account,
        clean = clean_unit(&rec.account),
        uid = rec.uid,
        slice = paths.slice_name,
        home_dir = paths.home_dir,
        run_dir = paths.run_dir,
        runtime_dirs = runtime_dirs(&rec.account),
        private_tmp = paths.tenant_tmp.unit_lines(),
        podman = unit_lines(&podman_properties(policy, paths, rec)),
    )
}

/// The account's run folder, and Podman's in it.
fn runtime_dirs(account: &str) -> String {
    format!(
        "RuntimeDirectory=coco-accounts/{account} coco-accounts/{account}/podman\n\
RuntimeDirectoryPreserve=yes\n\
RuntimeDirectoryMode=0710\n"
    )
}

/// The sandbox of a unit that starts a container. Podman leaves it for the
/// holder's as soon as it runs; what stays are the cgroup, no new privileges
/// and the system calls that are gone.
pub fn container_sandbox(
    policy: &AgentPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
) -> String {
    format!(
        "{runtime_dirs}\
{private_tmp}\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={home_dir}\n\
NoNewPrivileges=yes\n\
CapabilityBoundingSet=\n\
LockPersonality=yes\n\
ProtectClock=yes\n\
RestrictRealtime=yes\n\
UMask=0077\n\
{podman}",
        home_dir = paths.home_dir,
        runtime_dirs = runtime_dirs(&rec.account),
        private_tmp = paths.tenant_tmp.unit_lines(),
        podman = unit_lines(&podman_properties(policy, paths, rec)),
    )
}

/// How a container is connected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    /// A network of its own. `publish` is the port on the server's 127.0.0.1
    /// and the one in the container.
    Own {
        publish: Option<(u16, u16)>,
        /// Names that mean this very network: the app's other containers.
        names: Vec<String>,
    },
    /// The network of another container.
    Of(String),
}

/// One container, as `podman run` starts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    pub name: String,
    pub image: String,
    pub hostname: String,
    pub network: Network,
    pub limits: AppLimits,
    pub env_file: Option<String>,
    /// Fixed variables, which show on the command line.
    pub env: Vec<(String, String)>,
    pub entrypoint: Vec<String>,
    pub user: String,
    pub workdir: String,
    /// Folders as (on the server, in the container, read only).
    pub volumes: Vec<(String, String, bool)>,
    /// Programs of the server that the container sees too.
    pub programs: Vec<(&'static str, &'static str)>,
    pub command: Vec<String>,
}

/// Starts a container. `$1`: its image, `$2`: the user it is set to run as,
/// `$3`: the program it is set to start with, `$4`: how many volumes follow,
/// three arguments each; then the arguments of `podman run`.
///
/// A volume that is not there yet starts with what the image has in its
/// place, as Docker's volumes do; the path is looked up inside the image, so
/// that a link in it leads nowhere else.
///
/// A folder given to a container that does not run as root becomes its
/// user's (`U`); one that does run as root is the account's own user to the
/// server. A small first process ends the program when the container stops,
/// which many would not notice as a container's first process themselves,
/// and tidies up after others. An image may have its own.
const RUN: &str = r#"image=$1 user=$2 first=$3 n=$4; shift 4
if [ "$image" = localhost/coco-network:latest ] && ! /usr/bin/podman image exists "$image"; then
  # It is made here, of an archive without files.
  head -c 10240 /dev/zero | /usr/bin/podman import --quiet - "$image" > /dev/null
fi
if ! says=$(/usr/bin/podman image inspect --format '{{.Config.User}}|{{range .Config.Entrypoint}}{{.}} {{end}}{{range .Config.Cmd}}{{.}} {{end}}' "$image" 2> /dev/null); then
  echo "The image $image is not on this server yet: run install."
  exit 78
fi
[ -n "$user" ] || user=${says%%|*}
[ -n "$first" ] || { first=${says#*|}; first=${first%% *}; }
init=--init own= volumes=
case "${first##*/}" in init | my_init | *tini* | dumb-init | docker-init | catatonit | coco-network | s6-* | systemd) init= ;; esac
case "$user" in "" | 0 | 0:* | root | root:*) ;; *) own=,U ;; esac
fill='root=$(podman image mount "$1") || exit 0
at=$(realpath -m "$root$3")
case "$at" in "$root"/*) if [ -d "$at" ] || [ -f "$at" ]; then
  rm -rf "$2.new"; cp -a "$at" "$2.new" && mv -T "$2.new" "$2" || rm -rf "$2.new"
fi ;; esac
podman image unmount "$1" > /dev/null'
while [ "$n" -gt 0 ]; do
  if [ ! -e "$1" ]; then
    mkdir -p "$(dirname "$1")"
    /usr/bin/podman unshare /bin/sh -c "$fill" coco-fill "$image" "$1" "$2"
    [ -e "$1" ] || mkdir "$1"
  fi
  if [ "$3" = ro ]; then volumes="$volumes --volume=$1:$2:ro"; else volumes="$volumes --volume=$1:$2:rw$own"; fi
  n=$((n - 1)); shift 3
done
exec /usr/bin/podman run $init $volumes "$@""#;

impl Container {
    /// The command that starts it: as a service, or (`detach` off) as a job
    /// that ends with it.
    pub fn command_line(&self, detach: bool) -> Vec<String> {
        let mut c: Vec<String> = ["/bin/sh", "-c", RUN, "coco-container"]
            .map(String::from)
            .to_vec();
        c.extend([
            self.image.clone(),
            self.user.clone(),
            self.entrypoint.first().cloned().unwrap_or_default(),
            self.volumes.len().to_string(),
        ]);
        for (from, to, read_only) in &self.volumes {
            let mode = if *read_only { "ro" } else { "rw" };
            c.extend([from.clone(), to.clone(), mode.to_string()]);
        }
        c.extend([
            format!("--name={}", self.name),
            "--replace".into(),
            "--rm".into(),
            "--cgroups=split".into(),
            "--no-healthcheck".into(),
            "--pull=never".into(),
            "--stop-timeout=10".into(),
            format!("--memory={}m", self.limits.memory_mib),
            format!("--memory-swap={}m", self.limits.memory_mib),
            format!("--cpus={:.2}", f64::from(self.limits.cpu_percent) / 100.0),
            format!("--pids-limit={}", self.limits.processes),
            // Docker's 64 MiB are too few for databases and browsers. What is
            // in there counts as the container's memory.
            format!("--shm-size={}m", (self.limits.memory_mib / 2).max(64)),
        ]);
        if detach {
            // In the log, a part has its own name without the app's.
            let part = self.name.split_once('_').map_or(&*self.name, |p| p.1);
            c.extend([
                "--detach".into(),
                "--sdnotify=conmon".into(),
                format!("--log-opt=tag={part}"),
            ]);
        } else {
            // A job has a log of its own.
            c.push("--log-driver=none".into());
        }
        match &self.network {
            Network::Own { publish, names } => {
                c.push(format!("--hostname={}", self.hostname));
                c.extend(names.iter().map(|n| format!("--add-host={n}:127.0.0.1")));
                // As with Docker, a program needs no root to listen on port 80
                // of its container.
                c.push("--sysctl=net.ipv4.ip_unprivileged_port_start=0".into());
                if let Some((host, inner)) = publish {
                    c.push(format!("--publish=127.0.0.1:{host}:{inner}/tcp"));
                }
            }
            Network::Of(other) => c.push(format!("--network=container:{other}")),
        }
        if let Some(f) = &self.env_file {
            c.push(format!("--env-file={f}"));
        }
        c.extend(self.env.iter().map(|(k, v)| format!("--env={k}={v}")));
        for (from, to) in &self.programs {
            c.push(format!("--volume={from}:{to}:ro"));
        }
        if !self.user.is_empty() {
            c.push(format!("--user={}", self.user));
        }
        if !self.workdir.is_empty() {
            c.push(format!("--workdir={}", self.workdir));
        }
        if !self.entrypoint.is_empty() {
            // As JSON, Podman takes a whole command.
            let json = serde_json::to_string(&self.entrypoint).unwrap_or_default();
            c.push(format!("--entrypoint={json}"));
        }
        c.push(self.image.clone());
        c.extend(self.command.iter().cloned());
        c
    }
}

/// The volumes of an app in `dir`, for [`Container::volumes`].
pub fn volume_paths(volumes: &[VolumeSpec], home: &str, dir: &str) -> Vec<(String, String, bool)> {
    volumes
        .iter()
        .map(|v| (v.source(home, dir), v.to.clone(), v.read_only))
        .collect()
}

/// Whether one folder is the other one, or is in it.
pub fn folders_overlap(a: &str, b: &str) -> bool {
    let within = |a: &str, b: &str| {
        a.strip_prefix(b)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    within(a, b) || within(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;

    #[test]
    fn folders_that_two_apps_share_overlap() {
        for (a, b, want) in [
            ("/home/a/shared", "/home/a/shared", true),
            ("/home/a/shared", "/home/a/shared/db", true),
            ("/home/a/apps/x/data", "/home/a/apps/x", true),
            ("/home/a/shared", "/home/a/shared2", false),
            ("/home/a/apps/x", "/home/a/apps/y", false),
        ] {
            assert_eq!(folders_overlap(a, b), want, "{a} {b}");
            assert_eq!(folders_overlap(b, a), want, "{b} {a}");
        }
    }

    #[test]
    fn reads_image_names_as_docker_does() {
        let digest = format!("sha256:{}", "a1".repeat(32));
        for (typed, full) in [
            ("redis", "docker.io/library/redis:latest".to_string()),
            ("redis:8-alpine", "docker.io/library/redis:8-alpine".into()),
            ("n8nio/n8n", "docker.io/n8nio/n8n:latest".into()),
            ("ghcr.io/owner/app:1.2", "ghcr.io/owner/app:1.2".into()),
            (
                "registry.example:5000/team/app",
                "registry.example:5000/team/app:latest".into(),
            ),
            (
                &format!("ghcr.io/owner/app:1.2@{digest}"),
                format!("ghcr.io/owner/app@{digest}"),
            ),
        ] {
            assert_eq!(full_image_name(typed).unwrap(), full);
        }
        for bad in [
            "",
            "Redis",
            "-v",
            "redis:",
            "redis:a b",
            "redis@sha256:12",
            "../x",
            "a//b",
            "ghcr.io/",
            "ghcr.io:99999/x/y",
            "localhost/coco/shop",
            "oci-archive:/etc/passwd",
            "docker://redis",
            "redis --privileged",
        ] {
            assert!(full_image_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn volumes_stay_in_the_home() {
        let v = |from: &str, to: &str| VolumeSpec {
            from: from.into(),
            to: to.into(),
            read_only: false,
        };
        for ok in [
            v("data", "/data"),
            v(".", "/app"),
            v("~/uploads", "/srv/uploads"),
            v("conf/nginx.conf", "/etc/nginx/nginx.conf"),
        ] {
            assert!(ok.validate().is_ok(), "{ok:?}");
        }
        for bad in [
            v("/etc", "/data"),
            v("../x", "/data"),
            v("~", "/data"),
            v("~/", "/data"),
            v("~/.", "/data"),
            v("~/.ssh", "/data"),
            v("~/.local/share/containers", "/data"),
            v("a:b", "/data"),
            v("a b", "/data"),
            v("data", "data"),
            v("data", "/"),
            v("data", "/proc/sys"),
            v("data", "/a:ro"),
            v("data", "/a/../b"),
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        let paths = volume_paths(
            &[v(".", "/app"), v("data", "/data"), v("~/up", "/up")],
            "/home/alice",
            "/home/alice/apps/shop",
        );
        let from: Vec<&str> = paths.iter().map(|p| p.0.as_str()).collect();
        assert_eq!(
            from,
            [
                "/home/alice/apps/shop",
                "/home/alice/apps/shop/data",
                "/home/alice/up"
            ]
        );
    }

    #[test]
    fn checks_users_folders_and_variables() {
        for ok in ["node", "1000", "1000:1000", "www-data:www-data"] {
            assert!(validate_container_user(ok).is_ok(), "{ok}");
        }
        for bad in ["", ":", "a b", "-u", "99999", "1:2:3", "x;y"] {
            assert!(validate_container_user(bad).is_err(), "{bad}");
        }
        assert!(validate_workdir("/app").is_ok() && validate_workdir("/").is_ok());
        assert!(validate_workdir("app").is_err() && validate_workdir("/a/../b").is_err());
        let env = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
        for ok in ["url", "database__client", "discovery.type", "A-B"] {
            assert!(validate_container_env(&env(ok, "x \"y\" $z")).is_ok());
        }
        for bad in ["", "1A", "A B", "A=B", "#A"] {
            assert!(validate_container_env(&env(bad, "x")).is_err(), "{bad}");
        }
        assert!(validate_container_env(&env("A", "x\ny")).is_err());
        assert_eq!(
            render_container_env(&env("url", "a \"b\" $c #d")),
            "url=a \"b\" $c #d\n"
        );
    }

    #[test]
    fn accounts_get_ids_of_their_own() {
        let (uids, gids) = (
            "alice:100000:65536\nbob:165536:65536\n",
            "alice:100000:65536\n",
        );
        assert_eq!(missing_subids(uids, gids, "alice"), None);
        // Only what is missing, and after the last one in either file.
        let bob = missing_subids(uids, gids, "bob").unwrap();
        assert_eq!((bob.uids, bob.gids), (false, true));
        assert_eq!((bob.first, bob.last), (231_072, 296_607));
        let first = missing_subids("", "", "carol").unwrap();
        assert_eq!((first.first, first.uids, first.gids), (100_000, true, true));
        // A few IDs, or another name that starts the same, are not enough.
        assert!(missing_subids("al:1:65536\nalice:5:10\n", gids, "alice").is_some());
    }

    #[test]
    fn limits_stay_within_the_plan() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let plan = &policy.plans["starter"]; // 512 MiB, 100 %, 128 tasks
        let l = |memory_mib, cpu_percent, processes| AppLimits {
            memory_mib,
            cpu_percent,
            processes,
        };
        assert!(l(0, 0, 0).validate(plan).is_ok());
        assert!(l(512, 100, 128).validate(plan).is_ok());
        for bad in [l(513, 0, 0), l(8, 0, 0), l(0, 101, 0), l(0, 0, 129)] {
            let e = bad.validate(plan).unwrap_err().to_string();
            assert!(e.contains("in this plan"), "{e}");
        }
        // After a change to a smaller plan the old numbers are cut.
        assert_eq!(l(900, 0, 40).within(l(384, 100, 96)), l(384, 100, 40));
    }

    #[test]
    fn mirrors_come_before_their_registry() {
        let mirrors = BTreeMap::from([(
            "docker.io".to_string(),
            vec!["mirror.example".to_string(), "cache.example/hub".into()],
        )]);
        assert!(validate_mirrors(&mirrors).is_ok());
        let conf = render_registries_conf(&mirrors);
        assert!(conf.contains("prefix = \"docker.io\"\nlocation = \"docker.io\"\n"));
        assert_eq!(conf.matches("[[registry.mirror]]").count(), 2);
        for bad in ["", "https://x", "a b", "x\"\n[[registry"] {
            let m = BTreeMap::from([("docker.io".to_string(), vec![bad.to_string()])]);
            assert!(validate_mirrors(&m).is_err(), "{bad}");
        }
        assert!(!render_registries_conf(&BTreeMap::new()).contains("[[registry]]"));
    }

    #[test]
    fn keeps_registry_logins() {
        assert_eq!(base64(b"octocat:ghp_1"), "b2N0b2NhdDpnaHBfMQ==");
        assert_eq!(base64(b"ab:"), "YWI6");
        assert_eq!(base64(b"a:bc"), "YTpiYw==");
        let (file, logins) =
            change_registry_auth(b"", Some("ghcr.io"), Some(("octocat", "ghp_1"))).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&file).unwrap();
        assert_eq!(
            saved["auths"]["ghcr.io"],
            serde_json::json!({"coco_user": "octocat", "auth": "b2N0b2NhdDpnaHBfMQ=="}),
            "{file}"
        );
        assert_eq!(logins["ghcr.io"], "octocat");
        // What is there stays, also when it is not from here.
        let other = br#"{"auths":{"quay.io":{"auth":"eDp5"}},"credHelpers":{}}"#;
        let (file, logins) =
            change_registry_auth(other, Some("r.example:5000"), Some(("u", "p:w"))).unwrap();
        assert!(file.contains("eDp5") && file.contains("credHelpers"));
        assert_eq!(logins.len(), 2);
        let (file, logins) = change_registry_auth(file.as_bytes(), Some("quay.io"), None).unwrap();
        assert!(!file.contains("eDp5") && logins.len() == 1);
        // Reading changes nothing, and a broken file is as good as none.
        assert_eq!(
            change_registry_auth(b"{broken", None, None)
                .unwrap()
                .1
                .len(),
            0
        );
        for (registry, user, password) in [
            ("https://ghcr.io", "u", "p"),
            ("ghcr.io/x", "u", "p"),
            ("ghcr.io", "u:x", "p"),
            ("ghcr.io", "u", ""),
            ("ghcr.io", "u", "a\nb"),
        ] {
            assert!(change_registry_auth(b"", Some(registry), Some((user, password))).is_err());
        }
    }

    #[test]
    fn starts_a_container_with_every_limit() {
        let c = Container {
            name: "coco-blog".into(),
            image: "docker.io/library/ghost:5".into(),
            hostname: "blog".into(),
            network: Network::Own {
                publish: Some((12000, 2368)),
                names: vec!["db".into()],
            },
            limits: AppLimits {
                memory_mib: 384,
                cpu_percent: 50,
                processes: 96,
            },
            env_file: Some("/etc/coco/apps/alice-blog.env".into()),
            env: vec![("PORT".into(), "2368".into())],
            entrypoint: vec!["/bin/sh".into(), "-c".into()],
            user: String::new(),
            workdir: String::new(),
            volumes: vec![
                (
                    "/home/alice/apps/blog/content".into(),
                    "/data".into(),
                    false,
                ),
                ("/home/alice/shared".into(), "/shared".into(), true),
            ],
            programs: vec![],
            command: vec!["node index.js".into()],
        };
        let line = c.command_line(true);
        assert_eq!(
            line[4..14],
            [
                "docker.io/library/ghost:5",
                "",
                "/bin/sh",
                "2",
                "/home/alice/apps/blog/content",
                "/data",
                "rw",
                "/home/alice/shared",
                "/shared",
                "ro"
            ]
        );
        let args = line[14..].join(" ");
        for want in [
            "--cgroups=split",
            "--memory=384m --memory-swap=384m --cpus=0.50 --pids-limit=96 --shm-size=192m",
            "--detach --sdnotify=conmon --log-opt=tag=coco-blog",
            "--publish=127.0.0.1:12000:2368/tcp",
            "--add-host=db:127.0.0.1",
            "--env-file=/etc/coco/apps/alice-blog.env --env=PORT=2368",
            "--entrypoint=[\"/bin/sh\",\"-c\"] docker.io/library/ghost:5 node index.js",
        ] {
            assert!(args.contains(want), "{want}\n{args}");
        }
        for never in ["--privileged", "--network=host", "--user"] {
            assert!(!args.contains(never), "{never}");
        }
        let job = Container {
            network: Network::Of("coco-blog".into()),
            user: "node".into(),
            ..c
        }
        .command_line(false)
        .join(" ");
        assert!(job.contains("--network=container:coco-blog") && !job.contains("--publish"));
        assert!(RUN.contains(NETWORK_IMAGE));
        // Whoever joins a network takes it as it is.
        assert!(args.contains("--sysctl=net.ipv4.") && !job.contains("--sysctl"));
        assert!(job.contains("--user=node") && !job.contains("--detach"));
        assert!(job.contains("--log-driver=none") && !job.contains("--log-opt"));
    }

    #[test]
    fn only_the_holder_may_gain_privileges() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let rec: AccountRecord = serde_json::from_value(serde_json::json!({
            "account": "alice", "owner": "root", "uid": 40000, "project": 100000,
            "domain": "alice.example.test", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": null, "htaccess": null, "status": "active",
            "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap();
        let paths = AccountPaths::for_account(&policy, &rec);
        let holder = render_holder_service(&policy, &paths, &rec);
        for line in [
            "Slice=coco-acct-alice.slice\n",
            "User=alice\n",
            "PIDFile=/run/coco-accounts/alice/podman/libpod/tmp/pause.pid\n",
            "ExecStart=/usr/bin/podman unshare /bin/true\n",
            "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_SYS_ADMIN\n",
            "BindPaths=/run/coco-accounts/alice/podman:/run/user/40000\n",
            "Environment=CONTAINERS_CONF=/etc/coco/containers/containers.conf\n",
            UNIT_LIFE,
        ] {
            assert!(holder.contains(line), "{line}\n{holder}");
        }
        assert!(!holder.contains("NoNewPrivileges"));
        for hides_proc in [
            "Proc",
            "ProtectKernelT",
            "ProtectKernelL",
            "ProtectHostname",
        ] {
            assert!(!holder.contains(hides_proc), "{hides_proc}");
        }
        let other = container_sandbox(&policy, &paths, &rec);
        assert!(other.contains("NoNewPrivileges=yes\nCapabilityBoundingSet=\n"));
        assert!(other.contains("ProtectHome=tmpfs\nBindPaths=/home/alice\n"));
    }
}
