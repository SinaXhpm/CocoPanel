//! Running accounts' Node.js and Python apps (see `adios_agent_core::apps`):
//! their units are written with the account's other configuration; these
//! are the runtime actions.

use crate::exec::run_timeout;
use crate::files::run_in_slice;
use adios_agent_core::apps::install_script;
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::{AccountRecord, AccountStatus};
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn systemctl(args: &[&str]) -> Result<String> {
    run_timeout(
        Instant::now() + Duration::from_secs(30),
        "/usr/bin/systemctl",
        args,
        None,
    )
}

fn install_unit(account: &str, name: &str) -> String {
    format!("adios-install-{account}-{name}.service")
}

/// `systemctl show` output (`Key=Value` lines) as JSON.
fn show(unit: &str) -> Value {
    let out = systemctl(&[
        "show",
        unit,
        "-p",
        "ActiveState",
        "-p",
        "SubState",
        "-p",
        "NRestarts",
        "-p",
        "ActiveEnterTimestamp",
    ])
    .unwrap_or_default();
    let mut v = json!({});
    for line in out.lines() {
        if let Some((k, val)) = line.split_once('=') {
            v[k] = json!(val);
        }
    }
    v
}

pub fn app_action(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    name: &str,
    verb: &str,
) -> Result<Value> {
    let app = rec
        .apps
        .iter()
        .find(|a| a.name == name)
        .ok_or("no such app")?;
    let unit = app.unit_name(&rec.account);
    let paths = AccountPaths::for_account(policy, rec);
    let active = rec.status == AccountStatus::Active;
    match verb {
        "start" | "restart" => {
            if !active {
                return Err("the account is suspended".into());
            }
            if !app.enabled {
                return Err("turn the app on first".into());
            }
            systemctl(&[verb, &unit])?;
            Ok(show(&unit))
        }
        "stop" => {
            systemctl(&["stop", &unit])?;
            Ok(show(&unit))
        }
        "status" => Ok(show(&unit)),
        "logs" => {
            let out = run_timeout(
                Instant::now() + Duration::from_secs(20),
                "/usr/bin/journalctl",
                &["-u", &unit, "-n", "200", "--no-pager", "-o", "short-iso"],
                None,
            )?;
            Ok(
                json!({ "lines": out.lines().rev().take(200).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>() }),
            )
        }
        "install" => {
            if !active {
                return Err("the account is suspended".into());
            }
            let iu = install_unit(&rec.account, &app.name);
            if matches!(
                systemctl(&["is-active", &iu]).as_deref().map(str::trim),
                Ok("active") | Ok("activating")
            ) {
                return Err("an install is already running".into());
            }
            let dir = format!("{}/{}", paths.home_dir, app.root);
            // As the account's user, with the network, for at most 15 minutes.
            run_timeout(
                Instant::now() + Duration::from_secs(20),
                "/usr/bin/systemd-run",
                &[
                    "--no-block",
                    "--collect",
                    "--quiet",
                    &format!("--unit={iu}"),
                    &format!("--uid={}", rec.uid),
                    &format!("--gid={}", rec.uid),
                    &format!("--slice={}", paths.slice_name),
                    &format!("--working-directory={dir}"),
                    &format!("--setenv=HOME={}", paths.home_dir),
                    "--property=NoNewPrivileges=yes",
                    "--property=PrivateTmp=yes",
                    "--property=ProtectSystem=strict",
                    "--property=ProtectHome=tmpfs",
                    &format!("--property=BindPaths={}", paths.home_dir),
                    "--property=RuntimeMaxSec=900",
                    "--",
                    "/bin/sh",
                    "-c",
                    &install_script(app.kind),
                ],
                None,
            )?;
            Ok(json!({ "started": iu, "log": format!("{}/.adios-install.log", app.root) }))
        }
        "install-status" => {
            let iu = install_unit(&rec.account, &app.name);
            let running = matches!(
                systemctl(&["is-active", &iu]).as_deref().map(str::trim),
                Ok("active") | Ok("activating")
            );
            // The log is the account's file: read it as the account.
            let log = run_in_slice(
                rec,
                &paths,
                false,
                &[],
                &[
                    "/usr/bin/tail".into(),
                    "-c".into(),
                    "65536".into(),
                    "--".into(),
                    format!("{}/{}/.adios-install.log", paths.home_dir, app.root),
                ],
                b"",
            )
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
            let exit = log
                .lines()
                .rev()
                .find_map(|l| l.strip_prefix("== exit "))
                .and_then(|c| c.trim().parse::<i32>().ok());
            Ok(json!({ "running": running, "exit": exit, "log": log }))
        }
        _ => Err(
            "the action is start, stop, restart, status, logs, install or install-status".into(),
        ),
    }
}
