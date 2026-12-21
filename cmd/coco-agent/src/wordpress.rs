//! Accounts' WordPress sites (see `coco_agent_core::wordpress`): looks for
//! them, reads one, and runs WP-CLI for them, always as the account's user
//! in its slice. An account has one task at a time.

use crate::apps::{is_running, job_status, start_account_job};
use crate::files::run_in_slice;
use coco_agent_core::appjobs::JobContext;
use coco_agent_core::policy::AgentPolicy;
use coco_agent_core::render::AccountPaths;
use coco_agent_core::state::{AccountRecord, AccountStatus};
use coco_agent_core::wordpress::{
    environment, find_command, parse_found, parse_info, parse_password, WpSite, WpTask, INPUT, LOG,
    WP_CLI,
};
use coco_agent_core::Result;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::MetadataExt;

/// Whether WP-CLI is here, and nobody but root can have changed it.
fn available() -> bool {
    fs::symlink_metadata(WP_CLI).is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
}

pub fn action(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    verb: &str,
    (domain, path): (&str, &str),
    task: Option<&WpTask>,
    user: Option<u64>,
) -> Result<Value> {
    let paths = AccountPaths::for_account(policy, rec);
    let unit = format!("coco-wordpress-{}.service", rec.account);
    if verb == "task-status" {
        return Ok(job_status(rec, &paths, &unit, LOG));
    }
    if rec.status != AccountStatus::Active {
        return Err("the account is suspended".into());
    }
    let run = |network: bool, command: &[String], input: &[u8]| -> Result<String> {
        let env = environment(&paths);
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        run_in_slice(rec, &paths, network, &env, command, input)
            .map(|out| String::from_utf8_lossy(&out).into_owned())
    };
    if verb == "find" {
        let out = run(false, &find_command(&paths, rec), b"")?;
        return Ok(json!({
            "available": available(),
            "sites": parse_found(&paths, rec, &out),
            "running": is_running(&unit),
        }));
    }
    if !available() {
        return Err("WP-CLI is not on this server; deploy/wordpress/wp-cli.sh installs it".into());
    }
    let site = WpSite::of(&paths, rec, domain, path)?;
    match verb {
        // The network, to ask wordpress.org for newer versions.
        "info" => Ok(parse_info(&run(true, &site.info_command(), b"")?)),
        "password" => {
            let user = user.ok_or("say whose password")?;
            let out = run(false, &site.password_command(user), b"")?;
            Ok(json!({ "password": parse_password(&out)? }))
        }
        "task" => {
            let task = task.ok_or("say what to do")?;
            let plan = policy.plans.get(&rec.plan).ok_or("unknown plan")?;
            let (job, input) = site.task(&paths, rec, task)?;
            if is_running(&unit) {
                return Err("another WordPress task of this account is still running".into());
            }
            let file = format!("{}/{INPUT}", paths.home_dir);
            let shell =
                |script: &str| ["/bin/sh", "-c", script, "coco-input", &file].map(String::from);
            if let Some(input) = &input {
                let write = "umask 077; rm -f -- \"$1\"; cat > \"$1\"";
                run(false, &shell(write), input.as_bytes())?;
            }
            let ctx = JobContext {
                policy,
                plan,
                paths: &paths,
                rec,
            };
            if let Err(e) = start_account_job(ctx, None, &unit, &job, &[], &[]) {
                if input.is_some() {
                    let _ = run(false, &shell("rm -f -- \"$1\""), b"");
                }
                return Err(e);
            }
            Ok(json!({ "started": true }))
        }
        _ => Err("the action is find, info, password, task or task-status".into()),
    }
}
