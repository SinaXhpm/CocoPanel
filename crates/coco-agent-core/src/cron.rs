use crate::validate::{validate_abs_clean_path, validate_account_name};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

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
        .all(|b| b.is_ascii_alphanumeric() || b"*:,./-@~ ".contains(&b))
    {
        return Err("cron schedule contains unsafe characters".into());
    }
    on_calendar(schedule).map(|_| ())
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// One crontab field as the values it stands for; `None` is every value.
fn cron_field(raw: &str, min: u32, max: u32, names: &[&str]) -> Result<Option<BTreeSet<u32>>> {
    if raw == "*" {
        return Ok(None);
    }
    let bad = || format!("{raw:?} is not a usable part of a schedule");
    let value = |s: &str| -> Result<u32> {
        let n = match names.iter().position(|n| n.eq_ignore_ascii_case(s)) {
            Some(i) => i as u32 + min,
            None => s.parse::<u32>().map_err(|_| bad())?,
        };
        if (min..=max).contains(&n) {
            Ok(n)
        } else {
            Err(bad().into())
        }
    };
    let mut out = BTreeSet::new();
    for item in raw.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().map_err(|_| bad())?),
            None => (item, 1),
        };
        if step == 0 {
            return Err(bad().into());
        }
        let (from, to) = match range.split_once('-') {
            _ if range == "*" => (min, max),
            Some((a, b)) => (value(a)?, value(b)?),
            // "5/15" counts on from 5, as Vixie cron does.
            None if item.contains('/') => (value(range)?, max),
            None => (value(range)?, value(range)?),
        };
        if from > to {
            return Err(bad().into());
        }
        out.extend((from..=to).step_by(step as usize));
    }
    Ok(Some(out))
}

/// A schedule as systemd's calendar expressions; it runs whenever one of
/// them matches. It may be written as in crontab (`*/5 * * * *`, `@daily`)
/// or in systemd's own form (`Mon *-*-* 03:00`).
pub fn on_calendar(schedule: &str) -> Result<Vec<String>> {
    let s = schedule.trim();
    if let Some(name) = s.strip_prefix('@') {
        let fields = match name.to_ascii_lowercase().as_str() {
            "hourly" => "0 * * * *",
            "daily" | "midnight" => "0 0 * * *",
            "weekly" => "0 0 * * 0",
            "monthly" => "0 0 1 * *",
            "yearly" | "annually" => "0 0 1 1 *",
            _ => return Err(format!("{s} cannot be used as a schedule here").into()),
        };
        return on_calendar(fields);
    }
    let fields: Vec<&str> = s.split_whitespace().collect();
    let [minute, hour, day, month, weekday] = fields[..] else {
        return Ok(vec![s.to_string()]);
    };
    let list = |v: &Option<BTreeSet<u32>>| match v {
        None => "*".to_string(),
        Some(v) => v.iter().map(u32::to_string).collect::<Vec<_>>().join(","),
    };
    let time = format!(
        "{}:{}:00",
        list(&cron_field(hour, 0, 23, &[])?),
        list(&cron_field(minute, 0, 59, &[])?)
    );
    let months = list(&cron_field(month, 1, 12, &MONTHS)?);
    let days = list(&cron_field(day, 1, 31, &[])?);
    // Sunday is 0 and 7.
    let weekdays = cron_field(weekday, 0, 7, &WEEKDAYS)?.map(|v| {
        let names: BTreeSet<u32> = v.into_iter().map(|d| d % 7).collect();
        let names: Vec<&str> = names.into_iter().map(|d| WEEKDAYS[d as usize]).collect();
        names.join(",") + " "
    });
    Ok(match weekdays {
        None => vec![format!("*-{months}-{days} {time}")],
        // With both given, cron runs when either fits; systemd wants both.
        Some(w) if !day.starts_with('*') && !weekday.starts_with('*') => vec![
            format!("{w}*-{months}-* {time}"),
            format!("*-{months}-{days} {time}"),
        ],
        Some(w) => vec![format!("{w}*-{months}-{days} {time}")],
    })
}

fn validate_arg(arg: &str) -> Result<()> {
    if arg.len() > 4096 {
        return Err("a cron command may be at most 4096 characters long".into());
    }
    if arg.chars().any(char::is_control) {
        return Err("a cron command is one line, without control characters".into());
    }
    Ok(())
}

/// An argument as it has to stand in a unit file: systemd takes quotes and
/// backslashes apart, and reads % as the start of a name to fill in. Dollar
/// signs need nothing, because the program is marked to get them as they are.
fn unit_arg(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-=:,@+?&~".contains(&b));
    if plain {
        return arg.to_string();
    }
    format!(
        "\"{}\"",
        arg.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
    )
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
        if job.args.len() > 64 {
            return Err("too many cron arguments".into());
        }
        for arg in &job.args {
            validate_arg(arg)?;
        }
    }
    Ok(())
}

/// `sandbox` is what a unit of the account needs for its own `/tmp`
/// ([`crate::render::TenantTmp::unit_lines`]) and user namespace
/// ([`crate::render::TenantUsers::unit_line`]).
pub fn render_cron_units(
    account: &str,
    home_dir: &str,
    slice_name: &str,
    sandbox: &str,
    job: &CronJobSpec,
) -> Result<(String, String)> {
    validate_account_name(account)?;
    validate_job_name(&job.name)?;
    validate_calendar(&job.schedule)?;
    validate_abs_clean_path(&job.command)?;

    // The colon keeps systemd from filling in $NAMES itself.
    let mut exec_line = format!(":{}", job.command.replace('%', "%%"));
    for arg in &job.args {
        validate_arg(arg)?;
        exec_line.push(' ');
        exec_line.push_str(&unit_arg(arg));
    }

    let service = format!(
        "[Unit]\n\
Description=CocoPanel cron job {name} for {account}\n\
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
{sandbox}\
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
Description=CocoPanel cron timer {name} for {account}\n\
\n\
[Timer]\n\
{calendar}\
Persistent=false\n\
Unit=coco-cron-{account}-{name}.service\n\
\n\
[Install]\n\
WantedBy=timers.target\n",
        name = job.name,
        calendar = on_calendar(&job.schedule)?
            .iter()
            .map(|c| format!("OnCalendar={c}\n"))
            .collect::<String>(),
    );

    Ok((service, timer))
}

/// What the running system knows about one job. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct CronState {
    pub name: String,
    pub running: bool,
    pub last_run: Option<i64>,
    pub last_ok: Option<bool>,
    pub exit_code: Option<i32>,
    pub next_run: Option<i64>,
}

/// The properties [`parse_cron_state`] wants, for `systemctl show
/// --timestamp=unix`.
pub const CRON_SHOW: &str = "Id,ActiveState,Result,ExecMainStatus,ExecMainStartTimestamp";

#[derive(Deserialize)]
struct TimerRow {
    unit: String,
    /// Microseconds; 0 or nothing for a timer that is off.
    #[serde(default)]
    next: Option<u64>,
}

/// Reads `systemctl show` of some jobs' services and `systemctl list-timers
/// --output=json` of their timers. `units` holds each job's name, timer and
/// service.
pub fn parse_cron_state(text: &str, timers: &str, units: &[(&str, &str, &str)]) -> Vec<CronState> {
    let timers: Vec<TimerRow> = serde_json::from_str(timers).unwrap_or_default();
    let mut blocks: BTreeMap<&str, BTreeMap<&str, &str>> = BTreeMap::new();
    for block in text.split("\n\n") {
        let props: BTreeMap<&str, &str> = block
            .lines()
            .filter_map(|l| l.split_once('='))
            .filter(|(_, v)| !v.is_empty())
            .collect();
        if let Some(id) = props.get("Id") {
            blocks.insert(id, props.clone());
        }
    }
    let none = BTreeMap::new();
    let time = |v: Option<&&str>| v.and_then(|v| v.trim_start_matches('@').parse::<i64>().ok());
    units
        .iter()
        .map(|(name, timer, service)| {
            let s = blocks.get(service).unwrap_or(&none);
            let last_run = time(s.get("ExecMainStartTimestamp")).filter(|t| *t > 0);
            let running = matches!(s.get("ActiveState"), Some(&"activating" | &"active"));
            let ended = last_run.is_some() && !running;
            CronState {
                name: name.to_string(),
                running,
                last_run,
                last_ok: ended.then(|| s.get("Result") == Some(&"success")),
                exit_code: s
                    .get("ExecMainStatus")
                    .filter(|_| ended)
                    .and_then(|v| v.parse().ok()),
                next_run: timers
                    .iter()
                    .find(|t| t.unit == *timer)
                    .and_then(|t| t.next)
                    .filter(|us| *us > 0)
                    .map(|us| (us / 1_000_000) as i64),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_systemd_knows_about_jobs() {
        let text = "ExecMainStartTimestamp=@1797552000\nExecMainStatus=3\nId=coco-cron-alice-a.service\n\
ActiveState=failed\nResult=exit-code\n\n\
ExecMainStartTimestamp=\nExecMainStatus=0\nId=coco-cron-alice-b.service\nActiveState=inactive\nResult=success\n";
        let timers = r#"[{"next":1797552300000000,"left":1,"last":0,"passed":0,"unit":"coco-cron-alice-a.timer","activates":"coco-cron-alice-a.service"},
{"next":null,"left":0,"last":0,"passed":0,"unit":"coco-cron-alice-b.timer","activates":"coco-cron-alice-b.service"}]"#;
        let units = |n: &str| {
            (
                format!("coco-cron-alice-{n}.timer"),
                format!("coco-cron-alice-{n}.service"),
            )
        };
        let (a, b) = (units("a"), units("b"));
        let units = [
            ("a", a.0.as_str(), a.1.as_str()),
            ("b", b.0.as_str(), b.1.as_str()),
        ];
        let got = parse_cron_state(text, timers, &units);
        assert_eq!(
            got[0],
            CronState {
                name: "a".into(),
                running: false,
                last_run: Some(1_797_552_000),
                last_ok: Some(false),
                exit_code: Some(3),
                next_run: Some(1_797_552_300),
            }
        );
        // Never run, and the timer is off.
        assert_eq!(
            got[1],
            CronState {
                name: "b".into(),
                ..CronState::default()
            }
        );
        assert_eq!(parse_cron_state("", "", &units).len(), 2);
    }

    #[test]
    fn any_command_line_stays_one_argument() {
        for (arg, written) in [
            ("plain-1.php", "plain-1.php"),
            ("", "\"\""),
            (
                r#"cd "my app" && php x.php > out\1; echo $HOME 100%"#,
                r#""cd \"my app\" && php x.php > out\\1; echo $HOME 100%%""#,
            ),
            ("it's", "\"it's\""),
        ] {
            assert_eq!(unit_arg(arg), written);
        }
        for bad in ["a\nExecStartPre=/bin/sh", "a\r", "a\u{85}b", "a\0"] {
            assert!(validate_arg(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_percent_sign_reaches_the_program() {
        let job = CronJobSpec {
            name: "ping".into(),
            schedule: "@hourly".into(),
            command: "/usr/bin/curl".into(),
            args: vec!["https://example.com/cron?key=a%20b".into()],
        };
        let (svc, _) = render_cron_units(
            "alice",
            "/home/alice",
            "a.slice",
            crate::render::TENANT_PRIVATE_TMP,
            &job,
        )
        .unwrap();
        assert!(
            svc.contains("ExecStart=:/usr/bin/curl \"https://example.com/cron?key=a%%20b\"\n"),
            "{svc}"
        );
    }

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
            "coco-acct-alice.slice",
            crate::render::TENANT_PRIVATE_TMP,
            &job,
        )
        .unwrap();
        assert!(svc.contains("Slice=coco-acct-alice.slice"));
        assert!(svc.contains("ProtectHome=tmpfs"));
        assert!(svc.contains("PrivateTmp=disconnected\n"));
        assert!(svc.contains("PrivateIPC=yes\n"));
        assert!(svc.contains("RequiresMountsFor=/home/alice\n"));
        assert!(tmr.contains("OnCalendar=*:0/15"));
    }

    #[test]
    fn takes_schedules_as_crontab_writes_them() {
        let one = |s: &str| {
            let v = on_calendar(s).unwrap();
            assert_eq!(v.len(), 1, "{s}: {v:?}");
            v[0].clone()
        };
        assert_eq!(one("*/15 * * * *"), "*-*-* *:0,15,30,45:00");
        assert_eq!(one("0 */6 * * *"), "*-*-* 0,6,12,18:0:00");
        assert_eq!(one("30 3 * * *"), "*-*-* 3:30:00");
        assert_eq!(
            one("5/20 9-11 1,15 */3 *"),
            "*-1,4,7,10-1,15 9,10,11:5,25,45:00"
        );
        assert_eq!(one("0 8 * * 1-5"), "Mon,Tue,Wed,Thu,Fri *-*-* 8:0:00");
        assert_eq!(one("0 0 * JAN sun,7"), "Sun *-1-* 0:0:00");
        assert_eq!(
            one("0 0 */2 * 1"),
            "Mon *-*-1,3,5,7,9,11,13,15,17,19,21,23,25,27,29,31 0:0:00"
        );
        assert_eq!(one("@weekly"), "Sun *-*-* 0:0:00");
        // Systemd's own form stays as it is.
        assert_eq!(one("Mon..Fri *-*-* 03:00"), "Mon..Fri *-*-* 03:00");
        assert_eq!(one("daily"), "daily");
        // A day of the month or a weekday: either one will do.
        assert_eq!(
            on_calendar("0 4 13 * 5").unwrap(),
            ["Fri *-*-* 4:0:00", "*-*-13 4:0:00"]
        );
        for bad in [
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-1 * * * *",
            "a * * * *",
            "@reboot",
            "1,,2 * * * *",
        ] {
            assert!(on_calendar(bad).is_err(), "{bad}");
        }
        let job = CronJobSpec {
            name: "j".to_string(),
            schedule: "0 4 13 * 5".to_string(),
            command: "/usr/bin/true".to_string(),
            args: vec![],
        };
        let (_, timer) = render_cron_units(
            "alice",
            "/home/alice",
            "coco-acct-alice.slice",
            crate::render::TENANT_PRIVATE_TMP,
            &job,
        )
        .unwrap();
        assert!(timer.contains(
            "[Timer]\nOnCalendar=Fri *-*-* 4:0:00\nOnCalendar=*-*-13 4:0:00\nPersistent"
        ));
        // For a live check: COCO_PRINT_CALENDARS lists some for systemd.
        if std::env::var_os("COCO_PRINT_CALENDARS").is_some() {
            for s in [
                "*/15 * * * *",
                "0 */6 * * *",
                "5/20 9-11 1,15 */3 *",
                "0 8 * * 1-5",
                "0 4 13 * 5",
                "@weekly",
                "* * * * *",
            ] {
                for c in on_calendar(s).unwrap() {
                    println!("CALENDAR {c}");
                }
            }
        }
    }
}
