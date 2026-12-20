//! The account's cron jobs on the running system (see
//! `adios_agent_core::cron` for what a job is).

use crate::exec::run_timeout;
use crate::offsite::run_with_error;
use adios_agent_core::cron::{parse_cron_state, CRON_SHOW};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::{AccountRecord, AccountStatus};
use adios_agent_core::Result;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(15);

pub fn cron_action(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    verb: &str,
    name: Option<&str>,
) -> Result<Value> {
    let units = AccountPaths::for_account(policy, rec).cron_units;
    if verb == "status" {
        if units.is_empty() {
            return Ok(json!({ "jobs": [] }));
        }
        let mut show = vec!["show", "--timestamp=unix", "-p", CRON_SHOW];
        show.extend(units.iter().map(|u| u.service_name.as_str()));
        let shown = run_timeout(Instant::now() + LIMIT, "/usr/bin/systemctl", &show, None)?;
        let mut list = vec!["list-timers", "--all", "--output=json"];
        list.extend(units.iter().map(|u| u.timer_name.as_str()));
        let timers = run_timeout(Instant::now() + LIMIT, "/usr/bin/systemctl", &list, None)?;
        let names: Vec<(&str, &str, &str)> = units
            .iter()
            .map(|u| {
                (
                    u.name.as_str(),
                    u.timer_name.as_str(),
                    u.service_name.as_str(),
                )
            })
            .collect();
        return Ok(json!({ "jobs": parse_cron_state(&shown, &timers, &names) }));
    }
    let unit = units
        .iter()
        .find(|u| Some(u.name.as_str()) == name)
        .ok_or("there is no cron job with this name")?;
    match verb {
        "run" => {
            if rec.status != AccountStatus::Active {
                return Err("the account is suspended".into());
            }
            run_with_error(
                "/usr/bin/systemctl",
                &["start", "--no-block", &unit.service_name],
                LIMIT,
            )?;
            Ok(json!({ "started": unit.name }))
        }
        "log" => {
            let out = run_timeout(
                Instant::now() + LIMIT,
                "/usr/bin/journalctl",
                &[
                    "-u",
                    &unit.service_name,
                    "-n",
                    "300",
                    "--no-pager",
                    "-o",
                    "short-iso",
                ],
                None,
            )?;
            // At most 128 KiB, whole lines, the newest.
            let mut size = 0;
            let mut lines: Vec<&str> = out
                .lines()
                .rev()
                .take_while(|l| {
                    size += l.len() + 1;
                    size <= 128 << 10
                })
                .collect();
            lines.reverse();
            Ok(json!({ "lines": lines }))
        }
        _ => Err("unknown cron action".into()),
    }
}
