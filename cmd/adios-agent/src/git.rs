//! Git deployment, run as the account's user in its slice (see
//! `adios_agent_core::gitdeploy`): only clone and pull reach the network.

use crate::files::run_in_slice;
use adios_agent_core::gitdeploy::{
    parse_status, validate_branch, validate_home_path, validate_remote, SAFE_CONFIG,
};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::render::AccountPaths;
use adios_agent_core::state::{AccountRecord, AccountStatus};
use adios_agent_core::Result;
use serde_json::{json, Value};

/// The account's deploy key for private repositories, under its home.
const KEY: &str = ".ssh/adios_deploy_ed25519";

fn git(extra: &[&str]) -> Vec<String> {
    let mut v = vec!["/usr/bin/git".to_string()];
    v.extend(SAFE_CONFIG.iter().map(|s| s.to_string()));
    v.extend(extra.iter().map(|s| s.to_string()));
    v
}

#[allow(clippy::too_many_arguments)]
pub fn git_op(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    op: &str,
    path: &str,
    url: Option<&str>,
    branch: Option<&str>,
    target: Option<&str>,
) -> Result<Value> {
    if rec.status != AccountStatus::Active {
        return Err("the account is suspended".into());
    }
    let paths = AccountPaths::for_account(policy, rec);
    let home = paths.home_dir.as_str();
    let ssh = format!(
        "ssh -i {home}/{KEY} -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=accept-new"
    );
    let net_env = [
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_ASKPASS", "/bin/false"),
        ("GIT_SSH_COMMAND", ssh.as_str()),
    ];
    match op {
        "key" => {
            // Made once; its public half goes to the repository's host.
            let script = format!(
                "set -e; k=\"$HOME/{KEY}\"; if [ ! -f \"$k\" ]; then \
                 mkdir -p -m 700 \"$HOME/.ssh\"; \
                 ssh-keygen -q -t ed25519 -N '' -C adios-deploy -f \"$k\"; fi; \
                 cat \"$k.pub\""
            );
            let cmd = ["/bin/sh".to_string(), "-c".to_string(), script];
            let out = run_in_slice(rec, &paths, false, &[], &cmd, b"")?;
            Ok(json!({ "public_key": String::from_utf8_lossy(&out).trim() }))
        }
        "clone" => {
            validate_home_path(path)?;
            let url = url.ok_or("a repository address is needed")?;
            validate_remote(url)?;
            let mut args = vec!["clone", "-q"];
            if let Some(b) = branch {
                validate_branch(b)?;
                args.extend(["--branch", b]);
            }
            args.extend(["--", url, path]);
            run_in_slice(rec, &paths, true, &net_env, &git(&args), b"")?;
            status(rec, &paths, path)
        }
        "pull" => {
            validate_home_path(path)?;
            let args = git(&["-C", path, "pull", "-q", "--ff-only"]);
            run_in_slice(rec, &paths, true, &net_env, &args, b"")?;
            status(rec, &paths, path)
        }
        "deploy" => {
            // A branch's files into a folder, through an index of its own so
            // the repository's folder and branch stay as they are. Files
            // gone from the branch stay in the folder.
            validate_home_path(path)?;
            let target = target.ok_or("a folder to deploy to is needed")?;
            validate_home_path(target)?;
            if target == path || target.starts_with(&format!("{path}/")) {
                return Err("deploy to a folder outside the repository".into());
            }
            let branch = branch.unwrap_or("HEAD");
            if branch != "HEAD" {
                validate_branch(branch)?;
            }
            let git_dir = format!("{home}/{path}/.git");
            let work = format!("{home}/{target}");
            let index = format!("{git_dir}/adios-deploy-index");
            // The commit first, so the one named is the one put in place.
            let spec = format!("{branch}^{{commit}}");
            let args = git(&["--git-dir", &git_dir, "rev-parse", "--verify", "-q", &spec]);
            let commit = run_in_slice(rec, &paths, false, &[], &args, b"")
                .map_err(|_| format!("{branch} is not a branch or commit of this repository"))?;
            let commit = String::from_utf8_lossy(&commit).trim().to_string();
            let mkdir = ["/usr/bin/mkdir", "-p", "--", work.as_str()].map(String::from);
            run_in_slice(rec, &paths, false, &[], &mkdir, b"")?;
            let args = git(&[
                "--git-dir",
                &git_dir,
                "--work-tree",
                &work,
                "checkout",
                "-f",
                &commit,
                "--",
                ".",
            ]);
            let env = [("GIT_INDEX_FILE", index.as_str())];
            run_in_slice(rec, &paths, false, &env, &args, b"")?;
            Ok(json!({ "deployed": branch, "commit": commit, "target": target }))
        }
        "status" => {
            validate_home_path(path)?;
            status(rec, &paths, path)
        }
        _ => Err("op must be key, clone, pull, deploy or status".into()),
    }
}

fn status(rec: &AccountRecord, paths: &AccountPaths, path: &str) -> Result<Value> {
    let args = git(&[
        "-C",
        path,
        "status",
        "--porcelain=v2",
        "--branch",
        "--untracked-files=no",
    ]);
    let out = run_in_slice(rec, paths, false, &[], &args, b"")?;
    let st = parse_status(&String::from_utf8_lossy(&out));
    let (mut date, mut subject) = (String::new(), String::new());
    if !st.commit.is_empty() {
        let args = git(&["-C", path, "log", "-1", "--format=%cI%n%s"]);
        let out = run_in_slice(rec, paths, false, &[], &args, b"")?;
        let text = String::from_utf8_lossy(&out);
        let mut lines = text.lines();
        date = lines.next().unwrap_or("").to_string();
        subject = lines.next().unwrap_or("").chars().take(200).collect();
    }
    let mut v = serde_json::to_value(&st)?;
    v["path"] = json!(path);
    v["date"] = json!(date);
    v["subject"] = json!(subject);
    Ok(v)
}
