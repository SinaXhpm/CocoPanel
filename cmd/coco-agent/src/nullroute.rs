//! Runs the administrator's null-route script (`coco_agent_core::nullroute`),
//! each address in a transient unit of its own.

use crate::exec::{last_words, run_unchecked};
use coco_agent_core::nullroute as nr;
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::Result;
use serde_json::{json, Map, Value};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

/// Why the script cannot run, or `None`.
fn script_problem(policy: &AgentPolicy) -> Option<String> {
    if !policy.manage_services {
        return Some("this agent runs no services".into());
    }
    for path in nr::PARTS {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Some(format!("{path} does not exist"))
            }
            Err(e) => return Some(format!("{path}: {e}")),
        };
        if let Some(why) = nr::part_problem(path, meta.uid(), meta.mode()) {
            return Some(why);
        }
    }
    None
}

/// `script` tells whether the script can run and `reason` why not. `done`
/// lists the addresses it took, `failed` those it did not, with its last
/// words. An address in neither was not begun: there was no time left.
pub fn run(policy: &AgentPolicy, add: &[String], remove: &[String]) -> Result<Value> {
    let work = nr::plan(add, remove)?;
    let problem = script_problem(policy);
    let mut done = Vec::new();
    let mut failed = Map::new();
    if problem.is_none() {
        let end = Instant::now() + Duration::from_secs(nr::BEGIN_SECS);
        for (verb, key) in work {
            if Instant::now() >= end {
                break;
            }
            let args = nr::unit_args(verb, key);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let limit = Instant::now() + Duration::from_secs(nr::RUN_SECS + 5);
            match run_unchecked(limit, "/usr/bin/systemd-run", &args, None) {
                Ok(out) if out.status.success() => done.push(key.to_string()),
                Ok(out) => {
                    let said = last_words(&out.stderr);
                    let why = format!("{} ({}){said}", verb.as_str(), out.status);
                    failed.insert(key.to_string(), json!(why));
                }
                Err(e) => {
                    failed.insert(key.to_string(), json!(e.to_string()));
                }
            }
        }
    }
    Ok(json!({
        "script": problem.is_none(),
        "reason": problem.unwrap_or_default(),
        "done": done,
        "failed": failed,
    }))
}
