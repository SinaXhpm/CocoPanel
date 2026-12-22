//! What accounts' containers need on the server: Podman's settings, the
//! extra user IDs of an account, and tidying up after apps that are gone
//! (see `coco_agent_core::containers`).

use crate::exec::{run_timeout, shown};
use crate::tx::ConfigTransaction;
use coco_agent_core::apps::{job_command, AppKind, AppSpec};
use coco_agent_core::containers::{
    change_registry_auth, clean_unit, folders_overlap, full_image_name, holder_unit,
    missing_subids, podman_properties, render_containers_conf, render_registries_conf,
    render_storage_conf, volume_paths, CONTAINERS_CONF, HOLDER_CAPABILITIES, REGISTRIES_CONF,
    REGISTRY_AUTH, STORAGE_CONF,
};
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::render::AccountPaths;
use coco_agent_core::state::{AccountRecord, AccountStatus};
use coco_agent_core::Result;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// The programs containers need, and the Debian packages that have them.
const PROGRAMS: &[(&str, &str)] = &[
    ("/usr/bin/podman", "podman"),
    ("/usr/bin/newuidmap", "uidmap"),
    ("/usr/bin/pasta", "passt"),
    ("/usr/bin/catatonit", "catatonit"),
];

/// Writes Podman's settings, and gives the account its extra user IDs. True
/// when the settings changed: a running namespace has the old ones.
pub fn prepare(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    tx: &mut ConfigTransaction,
) -> Result<bool> {
    let missing: Vec<&str> = PROGRAMS
        .iter()
        .filter(|(program, _)| !Path::new(program).exists())
        .map(|(_, package)| *package)
        .collect();
    if policy.manage_services && !missing.is_empty() {
        return Err(shown(
            format!(
                "containers are not set up on this server; it lacks the packages {}",
                missing.join(" ")
            )
            .into(),
        ));
    }
    // Podman reads them as the account's user.
    crate::backupjob::traverse_dir(Path::new(&policy.containers_dir))?;
    let mut changed = false;
    for (file, text) in [
        (CONTAINERS_CONF, render_containers_conf()),
        (STORAGE_CONF, render_storage_conf()),
        (
            REGISTRIES_CONF,
            render_registries_conf(&policy.registry_mirrors),
        ),
    ] {
        let path = format!("{}/{file}", policy.containers_dir);
        if fs::read_to_string(&path).is_ok_and(|have| have == text) {
            continue;
        }
        tx.write_atomic(&path, text.as_bytes(), 0o644)?;
        changed = true;
    }
    if policy.manage_services {
        ensure_subids(deadline, &rec.account)?;
    }
    Ok(changed)
}

/// Extra user and group IDs for the programs in the account's containers.
/// `useradd` gives them to every new account; one from before gets them
/// here. They end with the account (`userdel`).
fn ensure_subids(deadline: Instant, account: &str) -> Result<()> {
    let read = |path: &str| -> Result<String> {
        // Without the file, the programs that keep it do nothing.
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(path)?;
        Ok(fs::read_to_string(path)?)
    };
    let (uids, gids) = (read("/etc/subuid")?, read("/etc/subgid")?);
    let Some(wanted) = missing_subids(&uids, &gids, account) else {
        return Ok(());
    };
    let range = format!("{}-{}", wanted.first, wanted.last);
    let mut args = Vec::new();
    if wanted.uids {
        args.extend(["--add-subuids", &range]);
    }
    if wanted.gids {
        args.extend(["--add-subgids", &range]);
    }
    args.push(account);
    run_timeout(deadline, "/usr/sbin/usermod", &args, None)?;
    Ok(())
}

/// The start of a command that works on an account's files as root of its
/// container namespace: still the account's own user to the server, but also
/// able to read, replace and delete what the users in its containers wrote.
/// Empty when the account has no containers.
pub fn in_namespace(paths: &AccountPaths) -> Vec<String> {
    let Some((unit, _)) = &paths.containers_unit else {
        return Vec::new();
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let systemctl = |args: &[&str]| run_timeout(deadline, "/usr/bin/systemctl", args, None);
    let pid = systemctl(&["start", "--", unit])
        .and_then(|_| systemctl(&["show", "-p", "MainPID", "--value", "--", unit]))
        .ok()
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|p| *p > 1);
    match pid {
        Some(p) => vec![
            "/usr/bin/nsenter".into(),
            format!("--user=/proc/{p}/ns/user"),
            "--preserve-credentials".into(),
            "--".into(),
        ],
        None => Vec::new(),
    }
}

/// Ends the namespace [`in_namespace`] started for an account that is
/// suspended: nothing of it runs.
pub fn leave_namespace(rec: &AccountRecord, paths: &AccountPaths) {
    if let (Some((unit, _)), true) = (&paths.containers_unit, rec.status != AccountStatus::Active) {
        let deadline = Instant::now() + Duration::from_secs(20);
        let _ = run_timeout(deadline, "/usr/bin/systemctl", &["stop", "--", unit], None);
    }
}

/// Container apps of the account that keep files in its home. Their
/// programs may be writing while a backup copies those files.
pub fn apps_with_files(rec: &AccountRecord) -> Vec<&str> {
    rec.apps
        .iter()
        .filter(|a| a.enabled && a.kind == AppKind::Container)
        .filter(|a| {
            let services = a.services.iter().flat_map(|s| &s.volumes);
            a.volumes.iter().chain(services).any(|v| !v.read_only)
        })
        .map(|a| a.name.as_str())
        .collect()
}

/// The units of the account's containers that its owner has turned on.
pub fn units_turned_on(paths: &AccountPaths, rec: &AccountRecord) -> Vec<String> {
    let on = |app: &str| {
        rec.apps
            .iter()
            .any(|a| a.name == app && a.enabled && a.uses_podman())
    };
    paths
        .app_units
        .iter()
        .filter(|u| on(&u.app))
        .map(|u| u.service_name.clone())
        .collect()
}

/// Stops the account's running containers while a restore replaces their
/// files: a database would write its old ones back when it ends. Returns
/// what to start again.
pub fn stop_for_restore(paths: &AccountPaths, rec: &AccountRecord) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    let systemctl = |args: &[&str]| run_timeout(deadline, "/usr/bin/systemctl", args, None);
    let mut running = units_turned_on(paths, rec);
    running.retain(|u| systemctl(&["is-active", "--quiet", "--", u]).is_ok());
    if !running.is_empty() {
        let mut args = vec!["stop", "--"];
        args.extend(running.iter().map(String::as_str));
        let _ = systemctl(&args);
    }
    running
}

/// Every image an app uses.
fn images(app: &AppSpec) -> BTreeSet<String> {
    let mut all: BTreeSet<String> = app.image_name().ok().flatten().into_iter().collect();
    all.extend(
        app.services
            .iter()
            .filter_map(|s| full_image_name(&s.image).ok()),
    );
    all
}

/// The folders an app's containers may have given to users of their own.
fn writable_folders(paths: &AccountPaths, app: &AppSpec) -> Vec<String> {
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let volumes = app
        .services
        .iter()
        .map(|s| &s.volumes)
        .chain([&app.volumes])
        .flat_map(|v| volume_paths(v, &paths.home_dir, &dir));
    let mut folders: Vec<String> = volumes
        .filter(|(_, _, read_only)| !read_only)
        .map(|(from, _, _)| from)
        .collect();
    folders.dedup();
    folders
}

/// `$1`: `all` when the account has no containers any more, `$2`: how many
/// folders follow, which become the account's own again; then images that
/// nothing uses any more. It waits while others are fetched (see
/// `CONTAINER_STEPS` in `appjobs`).
const CLEAN_UP: &str = r#"left=$1 n=$2; shift 2
while [ "$n" -gt 0 ]; do
  if [ -e "$1" ] && [ ! -L "$1" ]; then /usr/bin/podman unshare chown -hR 0:0 "$1"; fi
  shift; n=$((n - 1))
done
exec 9> "$XDG_RUNTIME_DIR/images.lock"; flock 9
if [ "$left" = all ]; then exec /usr/bin/podman system reset --force; fi
for image in "$@"; do /usr/bin/podman image rm --force "$image"; done
exec /usr/bin/podman image prune --force"#;

/// Arguments of `systemd-run` for a unit that calls Podman as the account.
/// With `own_namespace` it makes one for itself, as the holder does;
/// otherwise it joins the holder's.
pub fn podman_unit_args(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
    own_namespace: bool,
) -> Vec<String> {
    let mut args = vec!["--property=Delegate=yes".to_string()];
    if own_namespace {
        args.push(format!(
            "--property=CapabilityBoundingSet={HOLDER_CAPABILITIES}"
        ));
    } else {
        let holder = holder_unit(&rec.account);
        args.push("--property=NoNewPrivileges=yes".into());
        args.push(format!("--property=Wants={holder}"));
        args.push(format!("--property=After={holder}"));
    }
    args.extend(
        podman_properties(policy, paths, rec)
            .into_iter()
            .map(|(k, v)| format!("--property={k}={v}")),
    );
    args
}

/// After apps were deleted or changed: drops the images nothing uses any
/// more, or all of Podman's files when no container is left, and gives the
/// folders that containers wrote to back to the account. In the background,
/// once the units in `stopping` are gone.
pub fn clean_up(
    policy: &AgentPolicy,
    old: &AccountRecord,
    new: &AccountRecord,
    stopping: &[&str],
) -> Result<()> {
    if !old.apps.iter().any(AppSpec::uses_podman) {
        return Ok(());
    }
    let paths = AccountPaths::for_account(policy, new);
    let all = !new.apps.iter().any(AppSpec::uses_podman);
    let used: BTreeSet<String> = new.apps.iter().flat_map(images).collect();
    let unused: Vec<String> = old
        .apps
        .iter()
        .flat_map(images)
        .collect::<BTreeSet<_>>()
        .difference(&used)
        .cloned()
        .collect();
    let kept: Vec<String> = new
        .apps
        .iter()
        .filter(|a| a.kind == AppKind::Container)
        .flat_map(|a| writable_folders(&paths, a))
        .collect();
    let folders: Vec<String> = old
        .apps
        .iter()
        .filter(|a| a.kind == AppKind::Container && !new.apps.iter().any(|b| b.name == a.name))
        .flat_map(|a| writable_folders(&paths, a))
        // Another app's containers have files of their users there.
        .filter(|f| !kept.iter().any(|k| folders_overlap(f, k)))
        .collect();
    if !all && unused.is_empty() && folders.is_empty() {
        return Ok(());
    }
    let unit = if all {
        clean_unit(&new.account)
    } else {
        let stamp = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
        format!("coco-containers-tidy-{}-{stamp}.service", new.account)
    };
    let mut args: Vec<String> = [
        "--no-block",
        "--collect",
        "--quiet",
        "--service-type=oneshot",
        paths.tenant_tmp.run_property(),
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=tmpfs",
        "--property=PrivateNetwork=yes",
        // It may wait for an install, which has 30 minutes.
        "--property=TimeoutStartSec=45min",
        "--property=CPUWeight=20",
        "--property=IOWeight=20",
    ]
    .map(String::from)
    .to_vec();
    args.extend([
        format!("--unit={unit}"),
        format!("--uid={}", new.uid),
        format!("--gid={}", new.uid),
        format!("--slice={}", paths.slice_name),
        format!("--property=BindPaths={}", paths.home_dir),
    ]);
    // A start waits for units that are being stopped, if it knows of them.
    args.extend(stopping.iter().map(|u| format!("--property=After={u}")));
    if all {
        args.push(format!("--property=After={}", holder_unit(&new.account)));
    }
    args.extend(podman_unit_args(policy, new, &paths, all));
    let mut cmd = ["/bin/sh", "-c", CLEAN_UP, "coco-clean"]
        .map(String::from)
        .to_vec();
    cmd.push(if all { "all" } else { "some" }.into());
    cmd.push(folders.len().to_string());
    cmd.extend(folders);
    cmd.extend(unused);
    args.extend(job_command(policy, &cmd));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run_timeout(
        Instant::now() + Duration::from_secs(20),
        "/usr/bin/systemd-run",
        &args,
        None,
    )?;
    Ok(())
}

/// Lists, keeps or forgets the account's logins to image registries. They
/// are in its home, as Podman wants them, so they are read and written as
/// its user; the password goes through a pipe, never a command line.
pub fn registry_login(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    registry: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Value> {
    let paths = AccountPaths::for_account(policy, rec);
    let file = format!("{}/{REGISTRY_AUTH}", paths.home_dir);
    let as_account = |script: &str, input: &[u8]| {
        let cmd = ["/bin/sh", "-c", script, "coco-registries", &file].map(String::from);
        crate::files::run_in_slice(rec, &paths, false, &[], &cmd, input)
    };
    let have = as_account("if [ -f \"$1\" ]; then head -c 65536 -- \"$1\"; fi", b"")?;
    let login = username.zip(password);
    let (text, registries) = change_registry_auth(&have, registry, login)?;
    if registry.is_some() {
        as_account(
            "umask 077; mkdir -p -- \"$(dirname -- \"$1\")\" && cat > \"$1.new\" && mv -f \"$1.new\" \"$1\"",
            text.as_bytes(),
        )?;
    }
    Ok(json!({ "registries": registries }))
}
