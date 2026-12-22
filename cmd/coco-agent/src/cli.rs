use coco_agent_core::validate::{validate_abs_clean_path, validate_snapshot_id};
use coco_agent_core::Result;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliMode {
    Serve,
    Reconcile,
    Usage,
    /// Stops database statements that ran past their plan's time limit.
    DbWatchdog,
    Scan {
        root: String,
    },
    Snapshot {
        id: String,
        reason: String,
    },
    /// A backup or restore job started by systemd-run: `-job=kind:account:id[:format]`.
    Job {
        spec: String,
    },
    /// The nightly off-server backup of every account (from its timer).
    OffsiteRun,
    /// Re-applies a changed plan to its accounts, one at a time:
    /// `-apply-plan=<name>`, started by the agent after a plan change.
    ApplyPlan {
        plan: String,
    },
    /// Rotates every account's web logs, as each account's user (daily).
    RotateLogs,
    /// Puts the SSH login PAM is opening into its account's slice, run by
    /// pam_exec (`/etc/pam.d/coco-account`).
    PamSession,
    /// Copies a mailbox from another provider, started by the agent itself:
    /// `-mail-import=<account>:<job>`. The old server's login is in a
    /// root-only file named by the job, never on this command line.
    MailImport {
        account: String,
        job: String,
    },
    /// Brings every hosted zone under the zone transfer settings, started
    /// by the agent after they change.
    ApplyDnsTransfers,
    /// Undoes the firewall change on trial `id`: `-firewall-undo=<id>`,
    /// from the trial's timer.
    FirewallUndo {
        id: String,
    },
    /// Puts the confirmed firewall rules back, at boot; a trial is undone.
    RestoreFirewall,
    /// Downloads the firewall's country data: `-update-countries`, or
    /// `-update-countries=if-used` (the weekly timer) only while a country
    /// is blocked.
    UpdateCountries {
        forced: bool,
    },
    /// Calendar and contact files of mailboxes, as Radicale's user: one
    /// request on stdin, from the agent (`-dav-store`). It refuses root.
    DavStore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliConfig {
    pub policy_path: PathBuf,
    pub state_dir: PathBuf,
    pub mode: CliMode,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            policy_path: PathBuf::from("/etc/coco/agent.json"),
            state_dir: PathBuf::from("/var/lib/coco-agent"),
            mode: CliMode::Serve,
        }
    }
}

pub fn parse_args<I, S>(args: I) -> Result<CliConfig>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut cfg = CliConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if let Some((key, value)) = s.split_once('=') {
            match key {
                "-policy" | "--policy" => cfg.policy_path = PathBuf::from(value),
                "-state" | "--state" => cfg.state_dir = PathBuf::from(value),
                "-reconcile" | "--reconcile" => {
                    if value.parse::<bool>()? {
                        cfg.mode = CliMode::Reconcile;
                    }
                }
                "-scan" | "--scan" => {
                    cfg.mode = CliMode::Scan {
                        root: value.to_string(),
                    }
                }
                "-snapshot" | "--snapshot" => {
                    cfg.mode = CliMode::Snapshot {
                        id: value.to_string(),
                        reason: "pre-migration CLI snapshot".to_string(),
                    }
                }
                "-usage" | "--usage" => {
                    if value.parse::<bool>()? {
                        cfg.mode = CliMode::Usage;
                    }
                }
                "-apply-dns-transfers" | "--apply-dns-transfers" => {
                    if value.parse::<bool>()? {
                        cfg.mode = CliMode::ApplyDnsTransfers;
                    }
                }
                "-apply-plan" | "--apply-plan" => {
                    if !coco_agent_core::validate::is_valid_name(value) {
                        return Err("invalid plan name".into());
                    }
                    cfg.mode = CliMode::ApplyPlan {
                        plan: value.to_string(),
                    }
                }
                "-mail-import" | "--mail-import" => {
                    let (account, job) = value
                        .split_once(':')
                        .ok_or("invalid mail import job specification")?;
                    coco_agent_core::validate::validate_account_name(account)?;
                    coco_agent_core::mailimport::validate_job_id(job)?;
                    cfg.mode = CliMode::MailImport {
                        account: account.to_string(),
                        job: job.to_string(),
                    }
                }
                "-job" | "--job" => {
                    if value.is_empty() || value.len() > 200 {
                        return Err("invalid job specification".into());
                    }
                    cfg.mode = CliMode::Job {
                        spec: value.to_string(),
                    }
                }
                "-firewall-undo" | "--firewall-undo" => {
                    if !coco_agent_core::firewall::valid_trial_id(value) {
                        return Err("invalid firewall trial id".into());
                    }
                    cfg.mode = CliMode::FirewallUndo {
                        id: value.to_string(),
                    }
                }
                "-update-countries" | "--update-countries" => {
                    if value != "if-used" {
                        return Err("-update-countries takes only =if-used".into());
                    }
                    cfg.mode = CliMode::UpdateCountries { forced: false }
                }
                _ => return Err("unknown argument".into()),
            }
            continue;
        }
        match s {
            "-policy" | "--policy" => {
                let val = iter.next().ok_or("missing policy path")?;
                cfg.policy_path = PathBuf::from(val.as_ref());
            }
            "-state" | "--state" => {
                let val = iter.next().ok_or("missing state path")?;
                cfg.state_dir = PathBuf::from(val.as_ref());
            }
            "-reconcile" | "--reconcile" => cfg.mode = CliMode::Reconcile,
            "-usage" | "--usage" | "usage" => cfg.mode = CliMode::Usage,
            "-db-watchdog" | "--db-watchdog" => cfg.mode = CliMode::DbWatchdog,
            "-offsite-run" | "--offsite-run" => cfg.mode = CliMode::OffsiteRun,
            "-rotate-logs" | "--rotate-logs" => cfg.mode = CliMode::RotateLogs,
            "-pam-session" | "--pam-session" => cfg.mode = CliMode::PamSession,
            "-restore-firewall" | "--restore-firewall" => cfg.mode = CliMode::RestoreFirewall,
            "-dav-store" | "--dav-store" => cfg.mode = CliMode::DavStore,
            "-update-countries" | "--update-countries" => {
                cfg.mode = CliMode::UpdateCountries { forced: true }
            }
            "-scan" | "--scan" | "scan" => {
                let val = iter.next().ok_or("missing scan document root path")?;
                cfg.mode = CliMode::Scan {
                    root: val.as_ref().to_string(),
                };
            }
            "-snapshot" | "--snapshot" | "snapshot" => {
                let val = iter.next().ok_or("missing snapshot identifier")?;
                cfg.mode = CliMode::Snapshot {
                    id: val.as_ref().to_string(),
                    reason: "pre-migration CLI snapshot".to_string(),
                };
            }
            _ => return Err("unknown argument".into()),
        }
    }
    let policy_str = cfg
        .policy_path
        .to_str()
        .ok_or("policy path must be valid UTF-8")?;
    let state_str = cfg
        .state_dir
        .to_str()
        .ok_or("state path must be valid UTF-8")?;
    validate_abs_clean_path(policy_str)?;
    validate_abs_clean_path(state_str)?;
    if let CliMode::Scan { ref root } = cfg.mode {
        validate_abs_clean_path(root)?;
    }
    if let CliMode::Snapshot { ref id, .. } = cfg.mode {
        validate_snapshot_id(id)?;
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_flags_and_modes_and_rejects_relative() {
        let cfg = parse_args([
            "-policy",
            "/etc/coco/custom.json",
            "--state=/var/lib/coco-custom",
            "-reconcile",
        ])
        .unwrap();
        assert_eq!(cfg.policy_path, PathBuf::from("/etc/coco/custom.json"));
        assert_eq!(cfg.state_dir, PathBuf::from("/var/lib/coco-custom"));
        assert_eq!(cfg.mode, CliMode::Reconcile);

        let scan = parse_args(["scan", "/home/alice/public_html"]).unwrap();
        assert_eq!(
            scan.mode,
            CliMode::Scan {
                root: "/home/alice/public_html".to_string()
            }
        );

        assert_eq!(
            parse_args(["-offsite-run"]).unwrap().mode,
            CliMode::OffsiteRun
        );
        assert_eq!(parse_args(["-dav-store"]).unwrap().mode, CliMode::DavStore);
        assert!(parse_args(["-dav-store=1"]).is_err());

        assert_eq!(
            parse_args(["-apply-plan=gold"]).unwrap().mode,
            CliMode::ApplyPlan {
                plan: "gold".to_string()
            }
        );
        assert!(parse_args(["-apply-plan=bad name"]).is_err());
        assert_eq!(
            parse_args(["-apply-dns-transfers=true"]).unwrap().mode,
            CliMode::ApplyDnsTransfers
        );
        assert_eq!(
            parse_args(["-rotate-logs"]).unwrap().mode,
            CliMode::RotateLogs
        );
        assert_eq!(
            parse_args(["-pam-session"]).unwrap().mode,
            CliMode::PamSession
        );
        // The account comes from PAM, never from the command line.
        assert!(parse_args(["-pam-session=alice"]).is_err());
        assert!(parse_args(["-pam-session", "alice"]).is_err());
        assert_eq!(
            parse_args([format!("-mail-import=alice:{}", "ab12cd34".repeat(4))])
                .unwrap()
                .mode,
            CliMode::MailImport {
                account: "alice".to_string(),
                job: "ab12cd34".repeat(4),
            }
        );
        // A job name is one random token and nothing else, so it can only
        // ever name a file in the import folder.
        for bad in ["alice:../../etc/passwd", "alice:short", "alice", ":abc"] {
            assert!(
                parse_args([format!("-mail-import={bad}")]).is_err(),
                "{bad}"
            );
        }
        assert!(parse_args(["-apply-plan="]).is_err());

        let usage = parse_args(["-usage"]).unwrap();
        assert_eq!(usage.mode, CliMode::Usage);
        let watchdog = parse_args(["-db-watchdog"]).unwrap();
        assert_eq!(watchdog.mode, CliMode::DbWatchdog);

        assert!(parse_args(["-unknown"]).is_err());
        assert!(parse_args(["-policy", "relative.json"]).is_err());
        assert!(parse_args(["-state", "relative"]).is_err());
        assert!(parse_args(["scan", "../etc"]).is_err());

        let snap = parse_args(["-snapshot", "pre-mig-2026"]).unwrap();
        assert!(matches!(snap.mode, CliMode::Snapshot { ref id, .. } if id == "pre-mig-2026"));
        assert!(parse_args(["-snapshot", "../escape"]).is_err());
    }

    #[test]
    fn parses_firewall_modes() {
        assert_eq!(
            parse_args(["-firewall-undo=00112233445566aa"])
                .unwrap()
                .mode,
            CliMode::FirewallUndo {
                id: "00112233445566aa".to_string()
            }
        );
        for bad in [
            "-firewall-undo=",
            "-firewall-undo=../../etc",
            "-firewall-undo=00112233445566AA",
            "-firewall-undo=00112233445566aa.timer",
        ] {
            assert!(parse_args([bad]).is_err(), "{bad}");
        }
        assert_eq!(
            parse_args(["-restore-firewall"]).unwrap().mode,
            CliMode::RestoreFirewall
        );
        assert_eq!(
            parse_args(["-update-countries"]).unwrap().mode,
            CliMode::UpdateCountries { forced: true }
        );
        assert_eq!(
            parse_args(["-update-countries=if-used"]).unwrap().mode,
            CliMode::UpdateCountries { forced: false }
        );
        assert!(parse_args(["-update-countries=always"]).is_err());
    }
}
