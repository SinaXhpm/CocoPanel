//! Running accounts' apps (see `coco_agent_core::apps`). Their units are
//! written with the account's other configuration; here are the runtime
//! actions, the background jobs and the rules around app ports.

use crate::agent::read_cgroup_slice_usage;
use crate::exec::run_timeout;
use crate::files::run_in_slice;
use crate::tx::ConfigTransaction;
use crate::units;
use coco_agent_core::appjobs::{
    images_job, install_job, ownership_job, run_job, AppJob, JobContext, INSTALL_LOG, RUN_LOG,
};
use coco_agent_core::apps::{
    job_command, render_port_rules, render_ports_unit, run_command, AppKind, AppRole, AppSpec,
    RenderedApp, PORTS_TABLE, PORTS_UNIT, PRIVATE_PORTS,
};
use coco_agent_core::containers::NOT_INSTALLED;
use coco_agent_core::octane::{CADDYFILE, FRANKENPHP};
use coco_agent_core::policy::{AgentPolicy, PlanPolicy};
use coco_agent_core::render::{AccountPaths, AppUnitPaths};
use coco_agent_core::state::{AccountRecord, AccountStatus, StoreSnapshot};
use coco_agent_core::Result;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn systemctl(args: &[&str]) -> Result<String> {
    run_timeout(soon(), "/usr/bin/systemctl", args, None)
}

/// One `systemctl` call for several units; nothing when there are none.
/// `--no-block`, because a worker may take minutes to finish its job.
fn queue(verb: &[&str], units: &[&str]) -> Result<()> {
    if !units.is_empty() {
        systemctl(&[&["--no-block"], verb, units].concat())?;
    }
    Ok(())
}

/// Whether FrankenPHP is on this server, and nobody but root can have changed
/// it or the settings it starts with.
fn has_octane() -> bool {
    [FRANKENPHP, CADDYFILE].iter().all(|file| {
        fs::symlink_metadata(file)
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}

/// Laravel Octane can only be turned on where FrankenPHP is. An app that has
/// it already does not hold up a change to another one.
pub fn check_octane(rec: Option<&AccountRecord>, apps: &[AppSpec]) -> Result<()> {
    let had =
        |a: &AppSpec| rec.is_some_and(|r| r.apps.iter().any(|b| b.name == a.name && b.octane));
    if apps.iter().any(|a| a.octane && !had(a)) && !has_octane() {
        return Err("this server has no FrankenPHP, which Laravel Octane needs; its administrator can install it with deploy/frankenphp/frankenphp.sh".into());
    }
    Ok(())
}

/// Starts, restarts and stops the units of an account's apps after their
/// files were written. An app that fails to start does not stop the change:
/// its status and log tell the owner why. With `new_namespace`, the unit
/// that holds the account's container namespace makes a new one, and every
/// container starts again in it. True when systemd has to reload to know
/// which of them start with the server.
pub fn switch_units(apps: &[RenderedApp], changed: &[String], new_namespace: Option<&str>) -> bool {
    let (mut on, mut start, mut restart, mut off) = (vec![], vec![], vec![], vec![]);
    restart.extend(new_namespace);
    for app in apps {
        for unit in &app.units {
            let name = unit.paths.control_name();
            if !app.enabled {
                off.push(unit.paths.control());
                continue;
            }
            on.push(name);
            let moved = app.podman && new_namespace.is_some();
            if moved || changed.iter().any(|c| c == name) {
                restart.push(name);
            } else {
                start.push(name);
            }
        }
    }
    // How earlier versions ended, and how often, no longer matters.
    let _ = queue(&["reset-failed"], &restart);
    let linked = units::enable(soon(), &on).unwrap_or(false);
    let _ = queue(&["start"], &start);
    let _ = queue(&["restart"], &restart);
    let unlinked = stop_units(&off);
    linked || unlinked
}

/// Starts units again that something had to stop for a while.
pub fn start_units(units: &[String]) {
    let units: Vec<&str> = units.iter().map(String::as_str).collect();
    let _ = queue(&["start"], &units);
}

/// Stops units, given with their files, and keeps them from starting at the
/// next boot. True when systemd has to reload to know the latter.
pub fn stop_units(units: &[(&str, &str)]) -> bool {
    units::switch_off(soon(), units).unwrap_or(false)
}

/// Ends every app of a suspended or terminated account: ten seconds to
/// finish, then whatever is left is killed. A worker may otherwise take
/// longer to end its job than the request has. True when systemd has to
/// reload to know that they no longer start with the server.
pub fn halt_apps(paths: &AccountPaths) -> Result<bool> {
    let units = &paths.app_units;
    if units.is_empty() {
        return Ok(false);
    }
    let limit = || Instant::now() + Duration::from_secs(10);
    let control: Vec<(&str, &str)> = units.iter().map(|u| u.control()).collect();
    let unlinked = units::switch_off(limit(), &control);
    let names: Vec<&str> = control.iter().map(|(name, _)| *name).collect();
    units::wait_stopped(limit(), &names);
    let services: Vec<&str> = units.iter().map(|u| u.service_name.as_str()).collect();
    let _ = units::call(limit(), &["kill", "--signal=KILL"], &services);
    let _ = units::call(limit(), &["reset-failed"], &services);
    unlinked
}

/// Gives the running parts of an account's apps the files a restore just put
/// back. What is stopped stays so, and the scheduler starts a new program
/// every minute by itself.
pub fn restart_running(paths: &AccountPaths) {
    let units: Vec<&str> = paths
        .app_units
        .iter()
        .filter(|u| u.timer.is_none())
        .map(|u| u.service_name.as_str())
        .collect();
    let _ = queue(&["try-restart"], &units);
}

/// The state of each unit, in the given order.
fn states(units: &[String]) -> Vec<Value> {
    if units.is_empty() {
        return Vec::new();
    }
    let mut args = vec![
        "show",
        "-p",
        "ActiveState,SubState,Result,ExecMainStatus,NRestarts,ActiveEnterTimestamp",
        "--",
    ];
    args.extend(units.iter().map(String::as_str));
    let out = systemctl(&args).unwrap_or_default();
    // One block of `Key=Value` lines per unit, with an empty line between.
    let mut blocks = out.split("\n\n");
    units
        .iter()
        .map(|_| {
            let mut v = json!({});
            for line in blocks.next().unwrap_or("").lines() {
                if let Some((k, val)) = line.split_once('=') {
                    v[k] = json!(val);
                }
            }
            v
        })
        .collect()
}

/// The app's own state and, under `Units`, that of each of its parts; under
/// `Usage`, what all of them use and may use, and under `Reason`, why it does
/// not run. A Laravel project's pages run in the account's PHP-FPM, unless it
/// has Octane, and plain files come from its web server, so the state of
/// those apps is the one of that service.
fn status(
    plan: &PlanPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
    app: &AppSpec,
    units: &[&AppUnitPaths],
) -> Value {
    let main = match app.kind {
        AppKind::Laravel if !app.octane => app.php_version(rec).and_then(|v| {
            paths
                .php_pools
                .iter()
                .find(|p| app.enabled && p.version == v)
                .map(|p| p.service_name.clone())
        }),
        AppKind::Static => app.enabled.then(|| paths.web_service_name.clone()),
        _ => Some(app.unit_name(&rec.account)),
    };
    let mut names: Vec<String> = main.iter().cloned().collect();
    names.extend(units.iter().map(|u| u.control_name().to_string()));
    let mut states = states(&names);
    let parts = states.split_off(usize::from(main.is_some()));
    let mut v = states.pop().unwrap_or(json!({ "ActiveState": "inactive" }));
    let limits = app.limits_in(plan);
    let usage = read_cgroup_slice_usage(&app.slice_name(&rec.account)).unwrap_or_default();
    if !units.is_empty() {
        v["Usage"] = json!({
            "memory_bytes": usage.memory_current_bytes,
            "memory_peak_bytes": usage.memory_peak_bytes,
            "memory_limit_mib": limits.memory_mib,
            "out_of_memory": usage.oom_kill_count,
            "cpu_seconds": usage.cpu_usage_usec / 1_000_000,
            "cpu_limit_percent": limits.cpu_percent,
            "cpu_throttled": usage.cpu_nr_throttled,
            "processes": usage.pids_current,
            "process_limit": limits.processes,
        });
    }
    if let Some(port) = rec.app_ports.get(&app.name) {
        v["Address"] = json!(format!("127.0.0.1:{port}"));
    }
    let is = |k: &str, wanted: &str| v[k].as_str() == Some(wanted);
    let reason = if is("ActiveState", "active") || !app.enabled {
        None
    } else if is("ExecMainStatus", &NOT_INSTALLED.to_string()) {
        Some("there is nothing to start yet: run install".to_string())
    } else if usage.oom_kill_count > 0 && (is("Result", "oom-kill") || is("ExecMainStatus", "137"))
    {
        Some(format!(
            "it needs more than its {} MiB of memory",
            limits.memory_mib
        ))
    } else if is("SubState", "auto-restart") || is("ActiveState", "failed") {
        Some("it ended by itself; its log says why".to_string())
    } else {
        None
    };
    v["Reason"] = json!(reason);
    v["Units"] = units
        .iter()
        .zip(parts)
        .map(|(u, mut s)| {
            s["Name"] = json!(u.label);
            s
        })
        .collect();
    v
}

/// Whether a unit runs, or waits for its turn: a job that needs the
/// account's container namespace waits until that is there.
pub fn is_running(unit: &str) -> bool {
    let shown = systemctl(&["show", "-p", "ActiveState,Job", "--", unit]).unwrap_or_default();
    shown.lines().any(|l| match l.split_once('=') {
        Some(("ActiveState", state)) => matches!(state, "active" | "activating" | "deactivating"),
        Some(("Job", id)) => !id.is_empty() && id != "0",
        _ => false,
    })
}

/// The units of an app's background jobs: its install, and its last command.
fn job_units(account: &str, app: &str) -> [String; 2] {
    ["install", "run"].map(|job| format!("coco-{job}-{account}-{app}.service"))
}

/// Ends the jobs of the apps that `now` has no more. Returns their units.
pub fn stop_jobs(old: &AccountRecord, now: &AccountRecord) -> Vec<String> {
    let gone = |a: &&AppSpec| !now.apps.iter().any(|b| b.name == a.name);
    let units: Vec<String> = old
        .apps
        .iter()
        .filter(gone)
        .flat_map(|a| job_units(&old.account, &a.name))
        .collect();
    let _ = queue(
        &["stop"],
        &units.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    units
}

/// Starts a background job of an app as the account's user, with the
/// network and the app's own settings. When it ends well, the units in
/// `then_start` are started if they do not run yet, and those in
/// `then_restart` restarted, so the app runs what was just installed. A job
/// that was told to stop starts nothing: the account may be suspended.
fn start_job(
    ctx: JobContext,
    app: &AppSpec,
    unit: &str,
    job: &AppJob,
    then_start: &[&str],
    then_restart: &[&str],
) -> Result<()> {
    // Podman has a file of its own for them.
    let settings = (app.kind != AppKind::Laravel && !job.podman).then(|| {
        format!(
            "{}/{}-{}.env",
            ctx.policy.apps_env_dir, ctx.rec.account, app.name
        )
    });
    start_account_job(
        ctx,
        settings.as_deref(),
        unit,
        job,
        then_start,
        then_restart,
    )
}

/// The same for a job that need not be an app's. `settings` is a file with
/// variables for it.
pub fn start_account_job(
    ctx: JobContext,
    settings: Option<&str>,
    unit: &str,
    job: &AppJob,
    then_start: &[&str],
    then_restart: &[&str],
) -> Result<()> {
    let JobContext {
        policy,
        plan,
        paths,
        rec,
    } = ctx;
    if rec.status != AccountStatus::Active {
        return Err("the account is suspended".into());
    }
    if is_running(unit) {
        return Err("it is already running".into());
    }
    let mut args: Vec<String> = [
        "--no-block",
        "--collect",
        "--quiet",
        paths.tenant_tmp.run_property(),
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=tmpfs",
        // Under memory pressure a build ends before the running sites do,
        // and its log says so.
        "--property=OOMScoreAdjust=500",
        "--property=OOMPolicy=continue",
        // Visitors come first, inside the account as well.
        "--property=CPUWeight=20",
        "--property=IOWeight=20",
        "--property=TimeoutStartSec=5min",
        "--nice=10",
    ]
    .map(String::from)
    .to_vec();
    args.extend([
        format!("--unit={unit}"),
        format!("--uid={}", rec.uid),
        format!("--gid={}", rec.uid),
        format!("--slice={}", paths.slice_name),
        format!("--working-directory={}", paths.home_dir),
        format!("--property=BindPaths={}", paths.home_dir),
        format!("--property=RuntimeMaxSec={}", job.max_secs),
        // The plan's own limit, where Node.js looks for it.
        format!("--property=MemoryMax={}M", plan.memory_max_mib),
    ]);
    for (when, cmd) in [("ExecStartPre", &job.before), ("ExecStopPost", &job.after)] {
        if let Some(cmd) = cmd {
            args.push(format!("--property={when}={}", run_command("-", cmd)));
        }
    }
    if job.podman {
        args.extend(crate::containers::podman_unit_args(
            policy, rec, paths, false,
        ));
    } else {
        args.push("--property=NoNewPrivileges=yes".into());
        args.push(paths.tenant_users.run_property().into());
    }
    if let Some(file) = settings {
        args.push(format!("--property=EnvironmentFile=-{file}"));
    }
    for (verb, units) in [("start", then_start), ("restart", then_restart)] {
        if !units.is_empty() {
            let script = format!(
                "if [ \"$SERVICE_RESULT$EXIT_STATUS\" = success0 ]; then exec /usr/bin/systemctl --no-block {verb} {}; fi",
                units.join(" ")
            );
            let cmd = ["/bin/sh".to_string(), "-c".to_string(), script];
            args.push(format!(
                "--property=ExecStopPost={}",
                run_command("+", &cmd)
            ));
        }
    }
    args.extend(job.env.iter().map(|(k, v)| format!("--setenv={k}={v}")));
    // The owner's arguments reach the command as they are.
    args.extend(job_command(policy, &job.command));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run_timeout(
        Instant::now() + Duration::from_secs(20),
        "/usr/bin/systemd-run",
        &args,
        None,
    )?;
    Ok(())
}

/// Whether a job runs, how it ended and the end of its log. `exit` is null
/// when it was stopped before it could end (time or memory ran out). `log`
/// is its place in the home.
pub fn job_status(rec: &AccountRecord, paths: &AccountPaths, unit: &str, log: &str) -> Value {
    let running = is_running(unit);
    // The log is the account's file: read it as the account.
    let text = run_in_slice(
        rec,
        paths,
        false,
        &[],
        &[
            "/usr/bin/tail".into(),
            "-c".into(),
            "65536".into(),
            "--".into(),
            format!("{}/{log}", paths.home_dir),
        ],
        b"",
    )
    .map(|b| String::from_utf8_lossy(&b).into_owned())
    .unwrap_or_default();
    let exit = text
        .lines()
        .next_back()
        .filter(|_| !running)
        .and_then(|l| l.strip_prefix("== exit "))
        .and_then(|c| c.trim().parse::<i32>().ok());
    json!({ "running": running, "exit": exit, "log": text })
}

/// The end of a Laravel project's newest log, read as the account.
fn laravel_log(rec: &AccountRecord, paths: &AccountPaths, app: &AppSpec) -> String {
    let script = "cd -- \"$1/storage/logs\" 2> /dev/null || exit 0; \
                  f=$(ls -t -- laravel*.log 2> /dev/null | head -n 1); \
                  if [ -n \"$f\" ]; then tail -c 65536 -- \"$f\"; fi";
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let cmd = ["/bin/sh", "-c", script, "coco-log", &dir].map(String::from);
    run_in_slice(rec, paths, false, &[], &cmd, b"")
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn logs(
    rec: &AccountRecord,
    paths: &AccountPaths,
    app: &AppSpec,
    units: &[&AppUnitPaths],
) -> Result<Value> {
    let mut lines: Vec<String> = Vec::new();
    if !units.is_empty() {
        let mut args = vec!["-n", "200", "--no-pager", "-o", "short-iso"];
        for u in units {
            args.extend(["-u", &u.service_name]);
        }
        let out = run_timeout(
            Instant::now() + Duration::from_secs(20),
            "/usr/bin/journalctl",
            &args,
            None,
        )?;
        lines = out.lines().map(String::from).collect();
        lines.drain(..lines.len().saturating_sub(200));
    }
    let mut v = json!({ "lines": lines });
    if app.kind == AppKind::Laravel {
        v["laravel"] = json!(laravel_log(rec, paths, app));
    }
    Ok(v)
}

/// Starts what answers the app's path and says why when it does not.
fn start_web(verb: &str, unit: &str) -> Result<()> {
    if systemctl(&[verb, unit]).is_ok() {
        return Ok(());
    }
    let status = systemctl(&["show", "-p", "ExecMainStatus", "--value", "--", unit]);
    if status.is_ok_and(|s| s == NOT_INSTALLED.to_string()) {
        return Err("there is nothing to start yet: run install".into());
    }
    Err("it did not start; its log says why".into())
}

pub fn app_action(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    name: &str,
    verb: &str,
    run: &[String],
) -> Result<Value> {
    let app = rec
        .apps
        .iter()
        .find(|a| a.name == name)
        .ok_or("no such app")?;
    let paths = AccountPaths::for_account(policy, rec);
    let plan = policy.plans.get(&rec.plan).ok_or("unknown plan")?;
    let ctx = JobContext {
        policy,
        plan,
        paths: &paths,
        rec,
    };
    let units: Vec<&AppUnitPaths> = paths.app_units.iter().filter(|u| u.app == name).collect();
    let (web, rest): (Vec<_>, Vec<_>) = units.iter().partition(|u| u.role == AppRole::Web);
    let names = |list: &[&&AppUnitPaths]| -> Vec<String> {
        list.iter().map(|u| u.control_name().to_string()).collect()
    };
    let (web, rest) = (names(&web), names(&rest));
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let [install_unit, run_unit] = job_units(&rec.account, name);
    let last_job =
        |unit: &str, log: &str| job_status(rec, &paths, unit, &format!("{}/{log}", app.root));
    match verb {
        "start" | "restart" => {
            if rec.status != AccountStatus::Active {
                return Err("the account is suspended".into());
            }
            if !app.enabled {
                return Err("turn the app on first".into());
            }
            // Workers and services first: a container app waits for its
            // services.
            queue(&[verb], &rest)?;
            for unit in &web {
                start_web(verb, unit)?;
            }
            Ok(status(plan, rec, &paths, app, &units))
        }
        "stop" => {
            for unit in &web {
                systemctl(&["stop", unit])?;
                // How a container ended when it was told to is no failure.
                let _ = systemctl(&["reset-failed", unit]);
            }
            queue(&["stop"], &rest)?;
            Ok(status(plan, rec, &paths, app, &units))
        }
        "status" => Ok(status(plan, rec, &paths, app, &units)),
        "logs" => logs(rec, &paths, app, &units),
        "install" => {
            let job = install_job(ctx, app)?;
            // The scheduler starts a new program every minute by itself, and
            // the job sees to services whose image is new.
            let beside = |r: &AppRole| matches!(r, AppRole::Network | AppRole::Service { .. });
            let on = units.iter().filter(|u| app.enabled && u.timer.is_none());
            let (start, restart): (Vec<_>, Vec<_>) = on.partition(|u| beside(&u.role));
            let names = |list: Vec<&&'_ AppUnitPaths>| -> Vec<String> {
                list.iter().map(|u| u.service_name.clone()).collect()
            };
            let (start, restart) = (names(start), names(restart));
            let start: Vec<&str> = start.iter().map(String::as_str).collect();
            let restart: Vec<&str> = restart.iter().map(String::as_str).collect();
            start_job(ctx, app, &install_unit, &job, &start, &restart)?;
            Ok(json!({ "started": install_unit, "log": format!("{}/{INSTALL_LOG}", app.root) }))
        }
        "images" => {
            let job = images_job(ctx, app)?;
            // With the images here, every part of it can run.
            let all: Vec<String> = units
                .iter()
                .filter(|u| app.enabled && u.timer.is_none())
                .map(|u| u.service_name.clone())
                .collect();
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            start_job(ctx, app, &install_unit, &job, &all, &[])?;
            Ok(json!({ "started": install_unit, "log": format!("{}/{INSTALL_LOG}", app.root) }))
        }
        "install-status" => Ok(last_job(&install_unit, INSTALL_LOG)),
        "run" => {
            let job = run_job(ctx, app, run)?;
            start_job(ctx, app, &run_unit, &job, &[], &[])?;
            Ok(json!({ "started": run_unit, "log": format!("{}/{RUN_LOG}", app.root) }))
        }
        "run-status" => Ok(last_job(&run_unit, RUN_LOG)),
        "fix-ownership" => {
            let job = ownership_job(ctx, app)?;
            start_job(ctx, app, &run_unit, &job, &[], &[])?;
            Ok(json!({ "started": run_unit, "log": format!("{}/{RUN_LOG}", app.root) }))
        }
        _ => Err("the action is start, stop, restart, status, logs, install, images, install-status, run, run-status or fix-ownership".into()),
    }
}

/// Writes and loads the rules that keep app ports to their accounts and
/// accounts off the server's own services, when they changed or are not
/// loaded. `changed` is the record that replaces its account's stored one.
pub fn refresh_port_rules(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    changed: Option<&AccountRecord>,
) -> Result<()> {
    let mut owners = snapshot.app_port_owners();
    if let Some(rec) = changed {
        owners.retain(|(_, uid)| *uid != rec.uid);
        if rec.status != AccountStatus::Terminated {
            owners.extend(rec.app_ports.values().map(|port| (*port, rec.uid)));
        }
    }
    let rules_path = Path::new(&policy.app_ports_file);
    let deadline = Instant::now() + Duration::from_secs(20);
    let nft = |args: &[&str]| run_timeout(deadline, "/usr/sbin/nft", args, None);
    let mut private = PRIVATE_PORTS.to_vec();
    private.push(policy.webmail_http_port);
    let rules = render_port_rules(policy.app_port_range, policy.uid_range, &private, &owners);
    let unit = render_ports_unit(&policy.app_ports_file);
    let unit_path = format!("{}/{PORTS_UNIT}", policy.systemd_unit_dir);
    let same = |p: &Path, want: &str| fs::read_to_string(p).is_ok_and(|have| have == want);
    let unit_same = same(Path::new(&unit_path), &unit);
    if same(rules_path, &rules)
        && unit_same
        && (!policy.manage_services || nft(&["-t", "list", "table", "inet", PORTS_TABLE]).is_ok())
    {
        return Ok(());
    }
    let mut tx = ConfigTransaction::default();
    let result = (|| -> Result<()> {
        tx.write_atomic(rules_path, rules.as_bytes(), 0o600)?;
        if !unit_same {
            tx.write_atomic(&unit_path, unit.as_bytes(), 0o644)?;
        }
        if policy.manage_services {
            nft(&["-c", "-f", &policy.app_ports_file])?;
            if units::enable(deadline, &[PORTS_UNIT])? || !unit_same {
                units::reload(deadline)?;
            }
            // Loaded here rather than by a reload of the unit, which systemd
            // makes wait for every app that is stopping at the moment.
            if systemctl(&["is-active", "--quiet", PORTS_UNIT]).is_ok() {
                nft(&["-f", &policy.app_ports_file])?;
            } else {
                systemctl(&["start", PORTS_UNIT])?;
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = tx.rollback();
        return Err(format!("app port rules: {e}").into());
    }
    Ok(())
}
