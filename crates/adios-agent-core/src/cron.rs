use crate::validate::{validate_abs_clean_path, validate_account_name};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct CronJobSpec {
    pub name: String,
    pub schedule: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

fn validate_job_name(name: &str) -> Result<()> {
    if !(1..=32).contains(&name.len())
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("cron job name must be 1..=32 ASCII [A-Za-z0-9_-]".into());
    }
    Ok(())
}

fn validate_calendar(schedule: &str) -> Result<()> {
    if !(1..=64).contains(&schedule.len()) {
        return Err("cron OnCalendar schedule length out of bounds".into());
    }
    if !schedule
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"*:,./- ".contains(&b))
    {
        return Err("cron schedule contains unsafe characters".into());
    }
    Ok(())
}

fn validate_arg(arg: &str) -> Result<()> {
    if arg.is_empty() || arg.len() > 256 {
        return Err("cron argument length out of bounds".into());
    }
    if arg
        .bytes()
        .any(|b| !(0x20..0x7f).contains(&b) || b";\n\r\"'\\$`".contains(&b))
    {
        return Err("cron argument contains unsafe characters".into());
    }
    Ok(())
}

pub fn validate_cron_jobs(jobs: &[CronJobSpec], max_jobs: u32) -> Result<()> {
    if jobs.len() > max_jobs as usize {
        return Err("cron job count exceeds plan MaxCronJobs".into());
    }
    let mut seen = HashSet::new();
    for job in jobs {
        validate_job_name(&job.name)?;
        if !seen.insert(job.name.as_str()) {
            return Err("duplicate cron job name".into());
        }
        validate_calendar(&job.schedule)?;
        validate_abs_clean_path(&job.command)?;
        if job.args.len() > 16 {
            return Err("too many cron arguments".into());
        }
        for arg in &job.args {
            validate_arg(arg)?;
        }
    }
    Ok(())
}

/// `private_tmp` is the account's `/tmp` sandbox block
/// ([`crate::render::TenantTmp::unit_lines`]).
pub fn render_cron_units(
    account: &str,
    home_dir: &str,
    slice_name: &str,
    private_tmp: &str,
    job: &CronJobSpec,
) -> Result<(String, String)> {
    validate_account_name(account)?;
    validate_job_name(&job.name)?;
    validate_calendar(&job.schedule)?;
    validate_abs_clean_path(&job.command)?;

    let mut exec_parts = vec![job.command.clone()];
    for arg in &job.args {
        validate_arg(arg)?;
        if arg.contains(' ') {
            exec_parts.push(format!("\"{arg}\""));
        } else {
            exec_parts.push(arg.clone());
        }
    }
    let exec_line = exec_parts.join(" ");

    let service = format!(
        "[Unit]\n\
Description=AdiosPanel cron job {name} for {account}\n\
After={slice_name}\n\
Requires={slice_name}\n\
RequiresMountsFor={home_dir}\n\
\n\
[Service]\n\
Type=oneshot\n\
Slice={slice_name}\n\
User={account}\n\
Group={account}\n\
WorkingDirectory={home_dir}\n\
{private_tmp}\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={home_dir}\n\
ReadWritePaths={home_dir}\n\
ProtectProc=invisible\n\
ProcSubset=pid\n\
PrivateDevices=yes\n\
NoNewPrivileges=yes\n\
CapabilityBoundingSet=\n\
LockPersonality=yes\n\
ProtectKernelTunables=yes\n\
ProtectControlGroups=yes\n\
ProtectKernelModules=yes\n\
RestrictSUIDSGID=yes\n\
ExecStart={exec_line}\n",
        name = job.name,
    );

    let timer = format!(
        "[Unit]\n\
Description=AdiosPanel cron timer {name} for {account}\n\
\n\
[Timer]\n\
OnCalendar={schedule}\n\
Persistent=false\n\
Unit=adios-cron-{account}-{name}.service\n\
\n\
[Install]\n\
WantedBy=timers.target\n",
        name = job.name,
        schedule = job.schedule,
    );

    Ok((service, timer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_hardened_cron_service_and_timer() {
        let job = CronJobSpec {
            name: "wp_cron".to_string(),
            schedule: "*:0/15".to_string(),
            command: "/usr/bin/php8.4".to_string(),
            args: vec!["/home/alice/public_html/wp-cron.php".to_string()],
        };
        validate_cron_jobs(std::slice::from_ref(&job), 5).unwrap();
        let (svc, tmr) = render_cron_units(
            "alice",
            "/home/alice",
            "adios-acct-alice.slice",
            crate::render::TENANT_PRIVATE_TMP,
            &job,
        )
        .unwrap();
        assert!(svc.contains("Slice=adios-acct-alice.slice"));
        assert!(svc.contains("ProtectHome=tmpfs"));
        assert!(svc.contains("PrivateTmp=disconnected\n"));
        assert!(svc.contains("PrivateIPC=yes\n"));
        assert!(svc.contains("RequiresMountsFor=/home/alice\n"));
        assert!(tmr.contains("OnCalendar=*:0/15"));
    }
}
