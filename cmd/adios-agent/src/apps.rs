//! Running accounts' apps (see `adios_agent_core::apps`). Their units are
//! written with the account's other configuration; here are the runtime
//! actions, the background jobs and the rules around app ports.

use crate::exec::run_timeout;
use crate::files::run_in_slice;
use crate::tx::ConfigTransaction;
use adios_agent_core::apps::{
    install_job, render_port_rules, render_ports_unit, run_job, AppJob, AppKind, AppRole, AppSpec,
    RenderedApp, INSTALL_LOG, PORTS_TABLE, PORTS_UNIT, RUN_LOG,
};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::render::{AccountPaths, AppUnitPaths};
use adios_agent_core::state::{AccountRecord, AccountStatus, StoreSnapshot};
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

fn systemctl(args: &[&str]) -> Result<String> {
    run_timeout(
        Instant::now() + Duration::from_secs(30),
        "/usr/bin/systemctl",
        args,
        None,
    )
}

/// One `systemctl` call for several units; nothing when there are none.
/// `--no-block`, because a worker may take minutes to finish its job.
fn queue(verb: &[&str], units: &[&str]) -> Result<()> {
    if !units.is_empty() {
        systemctl(&[&["--no-block"], verb, units].concat())?;
    }
    Ok(())
}

/// Starts, restarts and stops the units of an account's apps after their
/// files were written. An app that fails to start does not stop the change:
/// its status and log tell the owner why.
pub fn switch_units(apps: &[RenderedApp], changed: &[String]) {
    let (mut on, mut start, mut restart, mut off) = (vec![], vec![], vec![], vec![]);
    for app in apps {
        for unit in &app.units {
            let name = unit.paths.control_name();
            if !app.enabled {
                off.push(name);
                continue;
            }
            on.push(name);
            if changed.iter().any(|c| c == name) {
                restart.push(name);
            } else {
                start.push(name);
            }
        }
    }
    let _ = queue(&["enable"], &on);
    let _ = queue(&["start"], &start);
    let _ = queue(&["restart"], &restart);
    stop_units(&off);
}

/// Stops units and keeps them from starting at the next boot.
pub fn stop_units(units: &[&str]) {
    let _ = queue(&["disable", "--now"], units);
}

/// Ends every app of a suspended or terminated account: ten seconds to
/// finish, then whatever is left is killed. A worker may otherwise take
/// longer to end its job than the request has.
pub fn halt_apps(paths: &AccountPaths) {
    let units = &paths.app_units;
    if units.is_empty() {
        return;
    }
    let limit = || Instant::now() + Duration::from_secs(10);
    let run = |verb: &[&str], names: Vec<&str>| {
        let args = [verb, &names].concat();
        let _ = run_timeout(limit(), "/usr/bin/systemctl", &args, None);
    };
    run(
        &["disable", "--now"],
        units.iter().map(|u| u.control_name()).collect(),
    );
    run(
        &["kill", "--signal=KILL"],
        units.iter().map(|u| u.service_name.as_str()).collect(),
    );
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
        "ActiveState,SubState,NRestarts,ActiveEnterTimestamp",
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

/// The app's own state and, under `Units`, that of each of its parts. A
/// Laravel project's pages run in the account's PHP-FPM, so its own state
/// is the one of that service.
fn status(
    rec: &AccountRecord,
    paths: &AccountPaths,
    app: &AppSpec,
    units: &[&AppUnitPaths],
) -> Value {
    let main = match app.kind {
        AppKind::Laravel => app.php_version(rec).and_then(|v| {
            paths
                .php_pools
                .iter()
                .find(|p| app.enabled && p.version == v)
                .map(|p| p.service_name.clone())
        }),
        _ => Some(app.unit_name(&rec.account)),
    };
    let mut names: Vec<String> = main.iter().cloned().collect();
    names.extend(units.iter().map(|u| u.control_name().to_string()));
    let mut states = states(&names);
    let parts = states.split_off(usize::from(main.is_some()));
    let mut v = states.pop().unwrap_or(json!({ "ActiveState": "inactive" }));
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

pub fn is_running(unit: &str) -> bool {
    matches!(
        systemctl(&["show", "-p", "ActiveState", "--value", "--", unit]).as_deref(),
        Ok("active" | "activating" | "deactivating")
    )
}

/// Starts a background job of an app as the account's user, with the
/// network and the app's own settings. When it succeeds, `then_restart`
/// are restarted, so the app runs what was just installed or built.
fn start_job(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
    app: &AppSpec,
    unit: &str,
    job: &AppJob,
    then_restart: &[&str],
) -> Result<()> {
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
        // The owner's arguments reach the command as they are.
        "--expand-environment=no",
        "--property=NoNewPrivileges=yes",
        // `PrivateTmp=disconnected` of a unit file, as systemd-run takes it.
        "--property=PrivateTmpEx=disconnected",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=tmpfs",
        // Under memory pressure a build ends before the running sites do,
        // and its log says so.
        "--property=OOMScoreAdjust=500",
        "--property=OOMPolicy=continue",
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
    ]);
    if app.kind != AppKind::Laravel {
        args.push(format!(
            "--property=EnvironmentFile=-{}/{}-{}.env",
            policy.apps_env_dir, rec.account, app.name
        ));
    }
    if !then_restart.is_empty() {
        args.push(format!(
            "--property=ExecStopPost=+/bin/sh -c 'if [ \"$$SERVICE_RESULT\" = success ]; then exec /usr/bin/systemctl --no-block restart {}; fi'",
            then_restart.join(" ")
        ));
    }
    args.extend(job.env.iter().map(|(k, v)| format!("--setenv={k}={v}")));
    args.push("--".into());
    args.extend(job.command.iter().cloned());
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
/// when it was stopped before it could end (time or memory ran out).
fn job_status(
    rec: &AccountRecord,
    paths: &AccountPaths,
    app: &AppSpec,
    unit: &str,
    log: &str,
) -> Value {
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
            format!("{}/{}/{log}", paths.home_dir, app.root),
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
    let cmd = ["/bin/sh", "-c", script, "adios-log", &dir].map(String::from);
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
    let units: Vec<&AppUnitPaths> = paths.app_units.iter().filter(|u| u.app == name).collect();
    let (web, rest): (Vec<_>, Vec<_>) = units.iter().partition(|u| u.role == AppRole::Web);
    let names = |list: &[&&AppUnitPaths]| -> Vec<String> {
        list.iter().map(|u| u.control_name().to_string()).collect()
    };
    let (web, rest) = (names(&web), names(&rest));
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let install_unit = format!("adios-install-{}-{name}.service", rec.account);
    let run_unit = format!("adios-run-{}-{name}.service", rec.account);
    match verb {
        "start" | "restart" => {
            if rec.status != AccountStatus::Active {
                return Err("the account is suspended".into());
            }
            if !app.enabled {
                return Err("turn the app on first".into());
            }
            for unit in &web {
                systemctl(&[verb, unit])?;
            }
            queue(&[verb], &rest)?;
            Ok(status(rec, &paths, app, &units))
        }
        "stop" => {
            for unit in &web {
                systemctl(&["stop", unit])?;
            }
            queue(&["stop"], &rest)?;
            Ok(status(rec, &paths, app, &units))
        }
        "status" => Ok(status(rec, &paths, app, &units)),
        "logs" => logs(rec, &paths, app, &units),
        "install" => {
            let plan = policy.plans.get(&rec.plan).ok_or("unknown plan")?;
            let job = install_job(&paths, rec, plan, app);
            // The scheduler starts a new program every minute by itself.
            let restart: Vec<&str> = units
                .iter()
                .filter(|u| app.enabled && u.timer.is_none())
                .map(|u| u.service_name.as_str())
                .collect();
            start_job(policy, rec, &paths, app, &install_unit, &job, &restart)?;
            Ok(json!({ "started": install_unit, "log": format!("{}/{INSTALL_LOG}", app.root) }))
        }
        "install-status" => Ok(job_status(rec, &paths, app, &install_unit, INSTALL_LOG)),
        "run" => {
            let job = run_job(&paths, rec, app, run)?;
            start_job(policy, rec, &paths, app, &run_unit, &job, &[])?;
            Ok(json!({ "started": run_unit, "log": format!("{}/{RUN_LOG}", app.root) }))
        }
        "run-status" => Ok(job_status(rec, &paths, app, &run_unit, RUN_LOG)),
        _ => Err(
            "the action is start, stop, restart, status, logs, install, install-status, run or run-status"
                .into(),
        ),
    }
}

/// Writes and loads the rules that keep app ports to their accounts, when
/// they changed or are not loaded. `changed` is the record that replaces
/// its account's stored one. Before the first app takes a port there is
/// nothing to do.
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
    if owners.is_empty() && !rules_path.exists() {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let nft = |args: &[&str]| run_timeout(deadline, "/usr/sbin/nft", args, None);
    let rules = render_port_rules(policy.app_port_range, policy.uid_range, &owners);
    let unit = render_ports_unit(&policy.app_ports_file);
    let unit_path = format!("{}/{PORTS_UNIT}", policy.systemd_unit_dir);
    let same = |p: &Path, want: &str| fs::read_to_string(p).is_ok_and(|have| have == want);
    if same(rules_path, &rules)
        && same(Path::new(&unit_path), &unit)
        && (!policy.manage_services || nft(&["-t", "list", "table", "inet", PORTS_TABLE]).is_ok())
    {
        return Ok(());
    }
    let mut tx = ConfigTransaction::default();
    let result = (|| -> Result<()> {
        tx.write_atomic(rules_path, rules.as_bytes(), 0o600)?;
        tx.write_atomic(&unit_path, unit.as_bytes(), 0o644)?;
        if policy.manage_services {
            nft(&["-c", "-f", &policy.app_ports_file])?;
            systemctl(&["daemon-reload"])?;
            systemctl(&["enable", PORTS_UNIT])?;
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
