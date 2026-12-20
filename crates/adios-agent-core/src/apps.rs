//! Web apps beside the account's PHP sites: Node.js and Python (cPanel's
//! "Setup Node.js App" and "Setup Python App"), Rust programs (Axum, Actix
//! Web, Rocket, Leptos and others) and Laravel projects.
//!
//! Node.js, Python and Rust apps are systemd services run as the account's
//! user in its slice, with the same sandbox as its PHP. Each listens on a
//! Unix socket in the account's run folder, or on a TCP port of its own on
//! 127.0.0.1, given in `PORT`; the account's own web server passes one path
//! of a domain to it.
//!
//! A Laravel project's pages come from its `public` folder through the
//! account's PHP-FPM. Its queue workers, scheduler and WebSocket server are
//! services like the others.
//!
//! Every account shares the server's loopback address, so an app's TCP port
//! would be open to all of them. nftables keeps it private: only the owning
//! account can connect to it or answer on it ([`render_port_rules`]). Linux
//! cannot keep another account from occupying a free port, though, so an app
//! ends such a process before it starts ([`PORT_GUARD`]). (systemd's
//! `SocketBindDeny=` would, but systemd 257 drops it from running units at
//! every `daemon-reload`.) An app that can listen on a socket has none of
//! this to worry about.

use crate::policy::{AgentPolicy, IdRange, PlanPolicy};
use crate::protocol::DomainKind;
use crate::render::{AccountPaths, AppUnitPaths, TENANT_PRIVATE_TMP};
use crate::state::AccountRecord;
use crate::validate::validate_php_version;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Apps one account may have.
pub const MAX_APPS: usize = 10;
/// Kinds of background worker one app may have, and how many processes all
/// workers of an account may add up to.
pub const MAX_WORKERS: usize = 5;
pub const MAX_WORKER_PROCESSES: usize = 20;

/// The systemd service that loads the rules around app ports, and their
/// nftables table.
pub const PORTS_UNIT: &str = "adios-app-ports.service";
pub const PORTS_TABLE: &str = "adios_apps";

/// Logs of an app's background jobs, in its folder.
pub const INSTALL_LOG: &str = ".adios-install.log";
pub const RUN_LOG: &str = ".adios-run.log";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Node,
    Python,
    /// A program Cargo builds, or one uploaded ready to run.
    Rust,
    /// A Laravel project: its pages run in the account's PHP-FPM.
    Laravel,
}

/// Where an app listens for the account's web server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Listen {
    /// A Unix socket; `PORT` is its path.
    Socket,
    /// A TCP port of the app's own on 127.0.0.1; `PORT` is its number.
    Port,
}

/// A program of the app that runs in the background and is kept running.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct WorkerSpec {
    /// Lowercase letters, digits and dashes.
    pub name: String,
    /// What runs in the app's folder, then its arguments (see
    /// [`AppSpec::command`]): `queue:work --tries=3` for Laravel.
    pub run: Vec<String>,
    /// How many of it run side by side.
    #[serde(default = "default_processes")]
    pub processes: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct AppSpec {
    /// Lowercase letters, digits and dashes.
    pub name: String,
    pub kind: AppKind,
    /// The app's folder in the home, such as `apps/shop`.
    pub root: String,
    /// Node: the file to run, under `root` (`app.js`). Python: the WSGI
    /// callable as `module:name` (`app:app`, `passenger_wsgi:application`).
    /// Rust: the program Cargo builds (`shop`), or the path of an uploaded
    /// one (`bin/shop`). Laravel: nothing.
    #[serde(default)]
    pub startup: String,
    /// One of the account's domains, and the path of it the app answers.
    pub domain: String,
    #[serde(default = "default_url_path")]
    pub path: String,
    /// Extra environment variables. `PORT` is where the app listens.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Left out: a TCP port for Rust, a socket for the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<Listen>,
    /// Arguments of a Rust or Node.js program.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workers: Vec<WorkerSpec>,
    /// Laravel: the PHP version. Left out, the domain's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub php: Option<String>,
    /// Laravel: run the project's scheduled tasks (`schedule:run`, every
    /// minute).
    #[serde(default, skip_serializing_if = "is_false")]
    pub scheduler: bool,
    /// Laravel: run Reverb, its WebSocket server, at `/app/` and `/apps/`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub websockets: bool,
    /// Laravel: run database migrations on every install. Off by default,
    /// because they change the customer's data.
    #[serde(default, skip_serializing_if = "is_false")]
    pub migrate: bool,
}

fn default_url_path() -> String {
    "/".into()
}
fn default_true() -> bool {
    true
}
fn default_processes() -> u8 {
    1
}
fn is_false(b: &bool) -> bool {
    !b
}

fn is_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A relative path: no `..`, no empty or dot segments, plain characters.
fn is_rel_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 300
        && !p.starts_with('-')
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
}

/// A plain program or script name: `celery`, `shop_server`, `build:css`.
fn is_word(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-:.".contains(&b))
}

fn is_node_file(s: &str) -> bool {
    is_rel_path(s) && [".js", ".mjs", ".cjs"].iter().any(|e| s.ends_with(e))
}

/// A Rust program: a name Cargo builds, or a path under the app's folder.
fn is_rust_program(s: &str) -> bool {
    if s.contains('/') {
        is_rel_path(s)
    } else {
        is_word(s) && !s.contains([':', '.'])
    }
}

/// Where a Rust program is, under the app's folder.
fn rust_program_path(s: &str) -> String {
    if s.contains('/') {
        s.to_string()
    } else {
        format!("target/release/{s}")
    }
}

fn check_args(args: &[String]) -> Result<()> {
    if args.len() > 30 {
        return Err("at most 30 arguments".into());
    }
    for a in args {
        if a.is_empty() || a.len() > 500 || a.chars().any(|c| c.is_control()) {
            return Err("an argument is empty, too long or has control characters".into());
        }
    }
    Ok(())
}

impl AppSpec {
    /// Where the app listens: as chosen, or what its kind usually can.
    /// Most Rust frameworks take only a TCP address.
    pub fn listens_on(&self) -> Listen {
        self.listen.unwrap_or(match self.kind {
            AppKind::Rust => Listen::Port,
            _ => Listen::Socket,
        })
    }

    /// Whether the app needs a TCP port of its own.
    pub fn needs_port(&self) -> bool {
        match self.kind {
            AppKind::Laravel => self.websockets,
            _ => self.listens_on() == Listen::Port,
        }
    }

    /// The PHP version of a Laravel project: its own, or its domain's.
    pub fn php_version(&self, rec: &AccountRecord) -> Option<String> {
        if self.kind != AppKind::Laravel {
            return None;
        }
        self.php.clone().or_else(|| {
            rec.all_domains()
                .into_iter()
                .find(|d| d.domain == self.domain)
                .and_then(|d| d.php_version)
        })
    }

    /// Checks what a worker, or the "run" action, starts.
    pub fn check_run(&self, run: &[String]) -> Result<()> {
        let (program, args) = run.split_first().ok_or("say what to run")?;
        let (ok, what) = match self.kind {
            AppKind::Laravel => (
                is_word(program) && !program.contains('.'),
                "an artisan command, such as queue:work",
            ),
            AppKind::Node => (
                is_node_file(program) || is_word(program),
                "a .js file of the app or an npm script's name",
            ),
            AppKind::Python => (
                is_word(program) || (is_rel_path(program) && program.ends_with(".py")),
                "a .py file of the app or a program of its virtual environment, such as celery",
            ),
            AppKind::Rust => (
                is_rust_program(program),
                "a program Cargo builds, or the path of an uploaded one",
            ),
        };
        if !ok {
            return Err(format!("what runs must be {what}").into());
        }
        check_args(args)
    }

    /// The command line of a worker or of the "run" action, for the app's
    /// folder `dir`.
    pub fn command(&self, dir: &str, php: &str, run: &[String]) -> Vec<String> {
        let (program, args) = run
            .split_first()
            .map_or(("", run), |(p, a)| (p.as_str(), a));
        let mut cmd: Vec<String> = match self.kind {
            AppKind::Laravel => vec![
                format!("/usr/bin/php{php}"),
                format!("{dir}/artisan"),
                program.into(),
            ],
            AppKind::Node if is_node_file(program) => {
                vec!["/usr/bin/node".into(), format!("{dir}/{program}")]
            }
            AppKind::Node => vec![
                "/usr/bin/npm".into(),
                "run".into(),
                program.into(),
                "--".into(),
            ],
            // From the virtual environment when the app has one.
            AppKind::Python => {
                let mut c = vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "p=$1; shift; [ -x \".venv/bin/$p\" ] && exec \".venv/bin/$p\" \"$@\"; exec \"$p\" \"$@\"".into(),
                    "adios-python".into(),
                ];
                if program.ends_with(".py") {
                    c.push("python3".into());
                }
                c.push(program.into());
                c
            }
            AppKind::Rust => vec![format!("{dir}/{}", rust_program_path(program))],
        };
        cmd.extend(args.iter().cloned());
        cmd
    }

    pub fn validate(&self) -> Result<()> {
        if !is_name(&self.name) {
            return Err("an app name is 1 to 32 lowercase letters, digits and dashes".into());
        }
        if !is_rel_path(&self.root) {
            return Err("the app folder must be a folder in the home, such as apps/shop".into());
        }
        match self.kind {
            AppKind::Node => {
                if !is_node_file(&self.startup) {
                    return Err("the startup file is a .js file in the app folder".into());
                }
            }
            AppKind::Python => {
                let ok = self.startup.split_once(':').is_some_and(|(m, c)| {
                    m.len() <= 200 && m.split('.').all(is_identifier) && is_identifier(c)
                });
                if !ok {
                    return Err(
                        "the startup is the WSGI app as module:name, such as app:app".into(),
                    );
                }
            }
            AppKind::Rust => {
                if !is_rust_program(&self.startup) {
                    return Err("the startup is the program Cargo builds, such as shop, or the path of an uploaded one, such as bin/shop".into());
                }
            }
            AppKind::Laravel => self.validate_laravel()?,
        }
        if self.kind != AppKind::Laravel
            && (self.php.is_some() || self.scheduler || self.websockets || self.migrate)
        {
            return Err(
                "the PHP version, scheduler, WebSockets and migrations are Laravel settings".into(),
            );
        }
        if !self.args.is_empty() && !matches!(self.kind, AppKind::Rust | AppKind::Node) {
            return Err("only Rust and Node.js programs take arguments".into());
        }
        check_args(&self.args)?;
        let p = &self.path;
        if !p.starts_with('/')
            || p.len() > 200
            || (p.len() > 1 && p.ends_with('/'))
            || p.contains("//")
            || p.split('/').any(|s| s == "." || s == "..")
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~/-".contains(&b))
        {
            return Err("the path is / or a path such as /api".into());
        }
        if self.env.len() > 50 {
            return Err("at most 50 environment variables".into());
        }
        for (k, v) in &self.env {
            let key_ok = (1..=64).contains(&k.len())
                && !k.as_bytes()[0].is_ascii_digit()
                && k.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !key_ok || ["PORT", "HOME", "USER", "PATH"].contains(&k.as_str()) {
                return Err(format!("{k:?} cannot be an environment variable name here").into());
            }
            if v.len() > 4096 || v.chars().any(|c| c.is_control()) {
                return Err(
                    format!("the value of {k} is too long or has control characters").into(),
                );
            }
        }
        if self.workers.len() > MAX_WORKERS {
            return Err(format!("an app may have at most {MAX_WORKERS} kinds of worker").into());
        }
        for (i, w) in self.workers.iter().enumerate() {
            if !is_name(&w.name) {
                return Err(
                    "a worker's name is 1 to 32 lowercase letters, digits and dashes".into(),
                );
            }
            if self.workers[..i].iter().any(|b| b.name == w.name) {
                return Err(format!("two workers are named {}", w.name).into());
            }
            if !(1..=8).contains(&w.processes) {
                return Err("a worker runs as 1 to 8 processes".into());
            }
            self.check_run(&w.run)
                .map_err(|e| format!("worker {}: {e}", w.name))?;
        }
        Ok(())
    }

    fn validate_laravel(&self) -> Result<()> {
        if !self.startup.is_empty() || self.listen.is_some() {
            return Err(
                "a Laravel project has no startup file or port: its pages run in PHP".into(),
            );
        }
        if self.path != "/" {
            return Err(
                "a Laravel project answers a whole domain or subdomain: the path is /".into(),
            );
        }
        if !self.env.is_empty() {
            return Err(
                "a Laravel project keeps its settings in the .env file of its folder".into(),
            );
        }
        if let Some(v) = &self.php {
            validate_php_version(v)?;
        }
        Ok(())
    }

    /// The systemd service of an account's app that answers its path.
    pub fn unit_name(&self, account: &str) -> String {
        format!("{}.service", self.unit_base(account))
    }

    /// App names hold no underscore, so what follows one names the part.
    fn unit_base(&self, account: &str) -> String {
        format!("adios-app-{account}-{}", self.name)
    }

    pub fn socket(&self, paths: &AccountPaths) -> String {
        format!("{}/app-{}.sock", paths.run_dir, self.name)
    }

    /// What runs for the app, each part with a systemd service of its own.
    pub fn roles(&self) -> Vec<AppRole> {
        let mut roles = Vec::new();
        if self.kind != AppKind::Laravel {
            roles.push(AppRole::Web);
        }
        for (index, w) in self.workers.iter().enumerate() {
            roles.extend((1..=w.processes).map(|process| AppRole::Worker { index, process }));
        }
        if self.websockets {
            roles.push(AppRole::WebSockets);
        }
        if self.scheduler {
            roles.push(AppRole::Scheduler);
        }
        roles
    }

    /// The part's name in the API and, after an underscore, in its unit.
    pub fn role_label(&self, role: &AppRole) -> String {
        match role {
            AppRole::Web => "web".into(),
            AppRole::Worker { index, process } => {
                let name = self.workers.get(*index).map_or("worker", |w| &w.name);
                format!("{name}-{process}")
            }
            AppRole::WebSockets => "websockets".into(),
            AppRole::Scheduler => "schedule".into(),
        }
    }

    /// The unit files of every part, in [`Self::roles`]' order.
    pub fn unit_paths(&self, policy: &AgentPolicy, account: &str) -> Vec<AppUnitPaths> {
        let base = self.unit_base(account);
        self.roles()
            .into_iter()
            .map(|role| {
                let label = self.role_label(&role);
                let unit = match role {
                    AppRole::Web => base.clone(),
                    _ => format!("{base}_{label}"),
                };
                let path = |suffix: &str| format!("{}/{unit}.{suffix}", policy.systemd_unit_dir);
                AppUnitPaths {
                    app: self.name.clone(),
                    label,
                    service_name: format!("{unit}.service"),
                    service_path: path("service"),
                    timer: (role == AppRole::Scheduler)
                        .then(|| (format!("{unit}.timer"), path("timer"))),
                    env_path: format!("{}/{account}-{}.env", policy.apps_env_dir, self.name),
                    role,
                }
            })
            .collect()
    }
}

/// One part of an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppRole {
    /// Answers the app's path.
    Web,
    /// One process of the worker at `index` in the app's list.
    Worker { index: usize, process: u8 },
    /// Laravel Reverb.
    WebSockets,
    /// Laravel's scheduler, started by a timer every minute.
    Scheduler,
}

/// Checks an account's whole list: each app, unique names, one app per
/// domain path, and domains and PHP versions the account may use.
pub fn validate_apps(policy: &AgentPolicy, rec: &AccountRecord, apps: &[AppSpec]) -> Result<()> {
    if apps.len() > MAX_APPS {
        return Err(format!("an account may have at most {MAX_APPS} apps").into());
    }
    let domains = rec.all_domains();
    for (i, a) in apps.iter().enumerate() {
        a.validate()?;
        if apps[..i].iter().any(|b| b.name == a.name) {
            return Err(format!("two apps are named {}", a.name).into());
        }
        if apps[..i]
            .iter()
            .any(|b| b.domain == a.domain && b.path == a.path)
        {
            return Err(format!("two apps answer {}{}", a.domain, a.path).into());
        }
        if !domains
            .iter()
            .any(|d| d.domain == a.domain && d.kind != DomainKind::Redirect)
        {
            return Err(format!("{} is not a website of this account", a.domain).into());
        }
        if a.websockets
            && apps
                .iter()
                .any(|b| b.domain == a.domain && ["/app", "/apps"].contains(&b.path.as_str()))
        {
            return Err(format!(
                "the WebSockets of {} use /app and /apps of {}",
                a.name, a.domain
            )
            .into());
        }
        if a.kind == AppKind::Laravel {
            let v = a
                .php_version(rec)
                .ok_or_else(|| format!("choose a PHP version for {}", a.name))?;
            if !policy.php_versions.contains(&v) {
                return Err(format!("PHP {v} is not installed on this server").into());
            }
        }
    }
    let processes: usize = apps
        .iter()
        .flat_map(|a| &a.workers)
        .map(|w| usize::from(w.processes))
        .sum();
    if processes > MAX_WORKER_PROCESSES {
        return Err(format!(
            "an account's workers may run at most {MAX_WORKER_PROCESSES} processes together"
        )
        .into());
    }
    Ok(())
}

/// Gives each app that needs one a TCP port nobody else has. An app keeps
/// the port it had, so saving an app does not move it.
pub fn assign_ports(
    range: IdRange,
    current: &BTreeMap<String, u16>,
    taken: &BTreeSet<u16>,
    apps: &[AppSpec],
) -> Result<BTreeMap<String, u16>> {
    let mut used = taken.clone();
    let mut ports = BTreeMap::new();
    for a in apps.iter().filter(|a| a.needs_port()) {
        if let Some(p) = current.get(&a.name) {
            if range.contains(u32::from(*p)) && used.insert(*p) {
                ports.insert(a.name.clone(), *p);
            }
        }
    }
    for a in apps.iter().filter(|a| a.needs_port()) {
        if !ports.contains_key(&a.name) {
            let free = (range.first..=range.last)
                .filter_map(|p| u16::try_from(p).ok())
                .find(|p| !used.contains(p))
                .ok_or("every app port of this server is in use")?;
            used.insert(free);
            ports.insert(a.name.clone(), free);
        }
    }
    Ok(ports)
}

/// nftables rules that keep app ports private: from the network nobody
/// reaches them, and on loopback a hosting account can open or answer a
/// connection only on the ports of its own apps. Only the packets that open
/// a connection are checked.
pub fn render_port_rules(range: IdRange, accounts: IdRange, owners: &[(u16, u32)]) -> String {
    let ports = format!("{}-{}", range.first, range.last);
    let uids = format!("{}-{}", accounts.first, accounts.last);
    let mut elements: Vec<String> = owners
        .iter()
        .map(|(port, uid)| format!("{port} . {uid}"))
        .collect();
    elements.sort();
    let elements = if elements.is_empty() {
        String::new()
    } else {
        format!("\n        elements = {{ {} }}", elements.join(", "))
    };
    format!(
        r#"# AdiosPanel: managed by adios-agent. App ports and the accounts that own them.
table inet {PORTS_TABLE}
delete table inet {PORTS_TABLE}
table inet {PORTS_TABLE} {{
    set owners {{
        type inet_service . uid{elements}
    }}
    chain input {{
        type filter hook input priority -5; policy accept;
        iifname != "lo" tcp dport {ports} tcp flags & (syn | ack) == syn counter drop
    }}
    chain output {{
        type filter hook output priority -5; policy accept;
        oifname != "lo" accept
        meta skuid {uids} tcp dport {ports} tcp flags & (syn | ack) == syn tcp dport . meta skuid != @owners counter reject with tcp reset
        meta skuid {uids} tcp sport {ports} tcp flags & (syn | ack) == (syn | ack) tcp sport . meta skuid != @owners counter drop
    }}
}}
"#
    )
}

/// Loads those rules at boot, and again after `nftables.service`, which
/// flushes every table when it restarts.
pub fn render_ports_unit(rules_path: &str) -> String {
    format!(
        "[Unit]\n\
Description=AdiosPanel: app ports open to their own account only\n\
After=nftables.service\n\
PartOf=nftables.service\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart=/usr/sbin/nft -f {rules_path}\n\
ExecReload=/usr/sbin/nft -f {rules_path}\n\
Slice=adios-system.slice\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

/// Runs as root before an app opens its port (`$1`, of UID `$2`; hosting
/// accounts are UIDs `$3` to `$4`). Without its rules the port would be open
/// to every account, so the app does not start then. A process of another
/// account that occupies the port is ended and logged.
const PORT_GUARD: &str = r#"nft -t list table inet adios_apps > /dev/null || exit 1
{ ss -Hntlp "sport = :$1"; ss -Hntp --bound-inactive "sport = :$1"; } 2> /dev/null |
grep -o 'pid=[0-9]*' | sort -u | while IFS== read -r _ pid; do
  uid=$(stat -c %u "/proc/$pid" 2> /dev/null) || continue
  if [ "$uid" -ge "$3" ] && [ "$uid" -le "$4" ] && [ "$uid" != "$2" ]; then
    logger -t adios-app-ports "uid $uid occupied port $1 of uid $2: ended process $pid"
    echo "Another account's process occupied this app's port and was ended."
    kill -9 "$pid"
  fi
done
exit 0"#;

/// Environment file for the app's extra variables: read by systemd as
/// root (it may hold secrets), never by the account.
pub fn render_env_file(app: &AppSpec) -> String {
    let mut out = String::new();
    for (k, v) in &app.env {
        // systemd's quoting: double quotes, with \ and " escaped.
        let v = v.replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!("{k}=\"{v}\"\n"));
    }
    out
}

/// One argument on a systemd command line: quoted when it must be, and with
/// systemd's own `%` and `$` expansion turned off.
fn unit_arg(a: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_./:=,@+-".contains(&b);
    if !a.is_empty() && a.bytes().all(plain) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    for c in a.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unit_command(cmd: &[String]) -> String {
    let args: Vec<String> = cmd.iter().map(|a| unit_arg(a)).collect();
    args.join(" ")
}

/// What an app runs: its settings file and a unit for each part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedApp {
    /// Path and text of the settings file; Laravel projects have their own.
    pub env: Option<(String, String)>,
    pub enabled: bool,
    pub units: Vec<RenderedAppUnit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedAppUnit {
    pub paths: AppUnitPaths,
    pub service: String,
    /// The scheduler's timer.
    pub timer: Option<String>,
}

pub fn render_app(
    policy: &AgentPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
) -> Result<RenderedApp> {
    let mut units = Vec::new();
    for unit in app.unit_paths(policy, &rec.account) {
        units.push(RenderedAppUnit {
            service: render_app_service(policy, paths, rec, app, &unit)?,
            timer: unit
                .timer
                .is_some()
                .then(|| render_schedule_timer(rec, app, &unit)),
            paths: unit,
        });
    }
    Ok(RenderedApp {
        env: (app.kind != AppKind::Laravel).then(|| {
            let path = format!("{}/{}-{}.env", policy.apps_env_dir, rec.account, app.name);
            (path, render_env_file(app))
        }),
        enabled: app.enabled,
        units,
    })
}

fn app_port(rec: &AccountRecord, app: &AppSpec) -> Result<u16> {
    rec.app_ports
        .get(&app.name)
        .copied()
        .ok_or_else(|| format!("app {} has no port yet; save it again", app.name).into())
}

/// Where an app is told to listen. The names frameworks read by themselves
/// come along, so most Rust apps need no code for it: Rocket takes
/// `ROCKET_ADDRESS` and `ROCKET_PORT`, Leptos `LEPTOS_SITE_ADDR`, Dioxus
/// `IP` and `PORT`.
fn listen_env(paths: &AccountPaths, rec: &AccountRecord, app: &AppSpec) -> Result<String> {
    if app.listens_on() == Listen::Socket {
        return Ok(format!("Environment=PORT={}\n", app.socket(paths)));
    }
    let port = app_port(rec, app)?;
    let mut env = format!("Environment=PORT={port}\nEnvironment=HOST=127.0.0.1\n");
    if app.kind == AppKind::Rust {
        env.push_str(&format!(
            "Environment=IP=127.0.0.1\n\
Environment=ROCKET_ADDRESS=127.0.0.1\n\
Environment=ROCKET_PORT={port}\n\
Environment=LEPTOS_SITE_ADDR=127.0.0.1:{port}\n"
        ));
    }
    Ok(env)
}

/// The systemd service of one part of an app, sandboxed like the account's
/// PHP.
fn render_app_service(
    policy: &AgentPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
    unit: &AppUnitPaths,
) -> Result<String> {
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let php = app.php_version(rec).unwrap_or_default();
    let label = match app.kind {
        AppKind::Node => "Node.js",
        AppKind::Python => "Python",
        AppKind::Rust => "Rust",
        AppKind::Laravel => "Laravel",
    };
    let mut env = String::new();
    let mut start = String::new();
    let mut service_type = "simple";
    // Open connections (WebSockets) must not hold a restart up for long.
    let mut restart = "Restart=on-failure\nRestartSec=5s\nTimeoutStopSec=20s\n".to_string();
    let mut what = format!("{label} app {}", app.name);
    let mut uses_port = false;
    match &unit.role {
        AppRole::Web => {
            env = listen_env(paths, rec, app)?;
            let bind = if app.listens_on() == Listen::Port {
                uses_port = true;
                format!("127.0.0.1:{}", app_port(rec, app)?)
            } else {
                let sock = app.socket(paths);
                start = format!("ExecStartPre=/bin/rm -f {sock}\n");
                format!("unix:{sock}")
            };
            match app.kind {
                AppKind::Python => start.push_str(&format!(
                    // A virtual environment made by "install" sees the
                    // system's gunicorn too (--system-site-packages).
                    "ExecStart=/bin/sh -c 'if [ -x .venv/bin/python ]; then exec .venv/bin/python -m gunicorn \"$$@\"; else exec /usr/bin/gunicorn \"$$@\"; fi' gunicorn --bind {bind} --umask 0077 --workers 2 --threads 4 --access-logfile - {}\n",
                    app.startup
                )),
                _ => {
                    if app.kind == AppKind::Node {
                        env.push_str("Environment=NODE_ENV=production\n");
                    }
                    let mut run = vec![app.startup.clone()];
                    run.extend(app.args.iter().cloned());
                    start.push_str(&format!(
                        "ExecStart={}\n",
                        unit_command(&app.command(&dir, &php, &run))
                    ));
                }
            }
        }
        AppRole::Worker { index, .. } => {
            let w = app.workers.get(*index).ok_or("no such worker")?;
            what = format!("worker {} of {what}", unit.label);
            if app.kind == AppKind::Node {
                env.push_str("Environment=NODE_ENV=production\n");
            }
            start = format!(
                "ExecStart={}\n",
                unit_command(&app.command(&dir, &php, &w.run))
            );
            // Workers end on purpose too (`queue:work --max-time`). On a
            // stop, a job gets the time the worker's own --timeout allows.
            let job: u32 = w
                .run
                .iter()
                .find_map(|a| a.strip_prefix("--timeout=")?.parse().ok())
                .unwrap_or(60);
            restart = format!(
                "Restart=always\nRestartSec=5s\nTimeoutStopSec={}s\n",
                job.clamp(30, 3600) + 30
            );
        }
        AppRole::WebSockets => {
            uses_port = true;
            what = format!("WebSockets of {what}");
            let run = [
                "reverb:start".to_string(),
                "--host=127.0.0.1".to_string(),
                format!("--port={}", app_port(rec, app)?),
            ];
            start = format!(
                "ExecStart={}\n",
                unit_command(&app.command(&dir, &php, &run))
            );
            restart = "Restart=always\nRestartSec=5s\nTimeoutStopSec=20s\n".to_string();
        }
        AppRole::Scheduler => {
            // As with cron, each minute gets a run of its own, also while
            // the last one is still busy: the run goes to the background,
            // where KillMode=process leaves it and what it started.
            what = format!("scheduler of {what}");
            service_type = "oneshot";
            restart = "KillMode=process\n".to_string();
            let mut cmd = vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "\"$@\" &".to_string(),
                "adios-schedule".to_string(),
            ];
            cmd.extend(app.command(&dir, &php, &["schedule:run".to_string()]));
            start = format!("ExecStart={}\n", unit_command(&cmd));
        }
    }
    let (mut after, mut guard) = (String::new(), String::new());
    if uses_port {
        after = format!("Wants={PORTS_UNIT}\nAfter={PORTS_UNIT}\n");
        let cmd = [
            "/bin/sh".to_string(),
            "-c".to_string(),
            PORT_GUARD.to_string(),
            "adios-port-guard".to_string(),
            app_port(rec, app)?.to_string(),
            rec.uid.to_string(),
            policy.uid_range.first.to_string(),
            policy.uid_range.last.to_string(),
        ];
        guard = format!("ExecStartPre=+{}\n", unit_command(&cmd));
    }
    if app.kind != AppKind::Laravel {
        env.push_str(&format!("EnvironmentFile=-{}\n", unit.env_path));
    }
    let install = if unit.timer.is_some() {
        ""
    } else {
        "\n[Install]\nWantedBy=multi-user.target\n"
    };
    Ok(format!(
        "[Unit]\n\
Description=AdiosPanel {what} of {account}\n\
After={slice}\n\
Requires={slice}\n\
{after}\
RequiresMountsFor={home_dir}\n\
\n\
[Service]\n\
Type={service_type}\n\
Slice={slice}\n\
User={account}\n\
Group={account}\n\
RuntimeDirectory=adios-accounts/{account}\n\
RuntimeDirectoryPreserve=yes\n\
RuntimeDirectoryMode=0710\n\
{private_tmp}\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={home_dir}\n\
ReadWritePaths={home_dir} {run_dir}\n\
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
UMask=0077\n\
WorkingDirectory={dir}\n\
Environment=HOME={home_dir}\n\
{env}\
{guard}\
{start}\
{restart}\
{install}",
        account = rec.account,
        slice = paths.slice_name,
        home_dir = paths.home_dir,
        run_dir = paths.run_dir,
        private_tmp = TENANT_PRIVATE_TMP,
    ))
}

fn render_schedule_timer(rec: &AccountRecord, app: &AppSpec, unit: &AppUnitPaths) -> String {
    format!(
        "[Unit]\n\
Description=AdiosPanel scheduler of Laravel app {name} of {account}, every minute\n\
\n\
[Timer]\n\
OnCalendar=*-*-* *:*:00\n\
AccuracySec=1s\n\
Unit={service}\n\
\n\
[Install]\n\
WantedBy=timers.target\n",
        name = app.name,
        account = rec.account,
        service = unit.service_name,
    )
}

fn proxy_location(location: &str, upstream: &str) -> String {
    format!(
        r#"        location {location} {{
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $adios_scheme;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $adios_connection;
            proxy_read_timeout 300s;
            proxy_pass http://{upstream};
        }}
"#
    )
}

/// The account web server's locations for one domain's apps. An app at
/// `/api` gets `/api` and what is below `/api/`, not `/apix`.
pub fn render_app_locations(
    paths: &AccountPaths,
    rec: &AccountRecord,
    domain: &str,
) -> Result<String> {
    let mut out = String::new();
    for a in rec.apps.iter().filter(|a| a.enabled && a.domain == domain) {
        if a.kind == AppKind::Laravel {
            if a.websockets {
                let upstream = format!("127.0.0.1:{}", app_port(rec, a)?);
                out.push_str(&proxy_location("^~ /app/", &upstream));
                out.push_str(&proxy_location("^~ /apps/", &upstream));
            }
            continue;
        }
        let upstream = match a.listens_on() {
            Listen::Socket => format!("unix:{}", a.socket(paths)),
            Listen::Port => format!("127.0.0.1:{}", app_port(rec, a)?),
        };
        if a.path == "/" {
            out.push_str(&proxy_location("^~ /", &upstream));
        } else {
            let p = &a.path;
            out.push_str(&proxy_location(&format!("= {p}"), &upstream));
            out.push_str(&proxy_location(&format!("^~ {p}/"), &upstream));
        }
    }
    Ok(out)
}

/// The Laravel project that answers a domain, if one does.
pub fn laravel_site<'a>(rec: &'a AccountRecord, domain: &str) -> Option<&'a AppSpec> {
    rec.apps
        .iter()
        .find(|a| a.enabled && a.kind == AppKind::Laravel && a.domain == domain)
}

/// How a Laravel project's `public` folder is served: files as they are,
/// everything else through `index.php`, as Laravel's own nginx
/// configuration does. No other PHP file runs, so an uploaded script in
/// `public/storage` is never executed. `fastcgi` passes a request to PHP.
pub fn render_laravel_site(fastcgi: &str) -> String {
    format!(
        r#"        index index.php;
        charset utf-8;
        location / {{ try_files $uri $uri/ /index.php?$query_string; }}
        location = /index.php {{
{fastcgi}            fastcgi_hide_header X-Powered-By;
        }}
        location ~ \.php(/|$) {{ return 404; }}
"#
    )
}

/// A background job in an app's folder, run as the account's user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppJob {
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
    /// How long it may take.
    pub max_secs: u32,
}

/// Runs the command after `$2` in folder `$1`. What it prints goes to the
/// log `$2` there, ending with `== exit <status>`.
const JOB: &str = r#"mkdir -p -- "$1" && cd -- "$1" || exit 1
log=$2; shift 2
"$@" > "$log" 2>&1 < /dev/null
s=$?; echo "== exit $s" >> "$log"; exit $s"#;

/// A project's own build steps replace the usual ones.
const OWN_STEPS: &str = r#"if [ -f adios-build.sh ]; then exec /bin/sh ./adios-build.sh; fi
"#;

const NODE_STEPS: &str = r#"if [ -f package-lock.json ]; then exec npm ci --omit=dev; fi
exec npm install --omit=dev"#;

const PYTHON_STEPS: &str = r#"set -e
[ -d .venv ] || python3 -m venv --system-site-packages .venv
if [ -f requirements.txt ]; then .venv/bin/pip install -r requirements.txt; fi"#;

/// The arguments are the app's programs, its workers' included. A rustup
/// toolchain in the account's home wins over the server's (see `PATH` in
/// [`job`]).
const RUST_STEPS: &str = r#"if [ ! -f Cargo.toml ]; then
  for p in "$@"; do
    case "$p" in
      */*) chmod u+x -- "$p" && echo "No Cargo.toml here: $p runs as uploaded." || exit 1 ;;
      *) echo "There is no Cargo.toml in this folder to build $p. Upload the project, or name the path of a program built elsewhere, such as bin/$p."; exit 1 ;;
    esac
  done
  exit 0
fi
if ! command -v cargo > /dev/null; then
  echo "Rust is not installed on this server. Upload a program built elsewhere and use its path."
  exit 127
fi
cargo --version
locked=
if [ -f Cargo.lock ]; then locked=--locked; fi
bins=
for p in "$@"; do
  case "$p" in
    */*) bins=; break ;; # somewhere under target: build everything
    *) bins="$bins --bin $p" ;;
  esac
done
exec cargo build --release $locked $bins"#;

/// `$1`: the PHP version, `$2`: the site's address, `$3`: `migrate` to run
/// migrations. An existing `.env` keeps its settings; one made here is set
/// up for production, because debug pages show secrets to visitors.
const LARAVEL_STEPS: &str = r#"set -e
php=/usr/bin/php$1
composer() { "$php" /usr/bin/composer --no-interaction --no-progress "$@"; }
artisan() { "$php" artisan --no-interaction "$@"; }
if [ ! -x /usr/bin/composer ]; then echo "Composer is not installed on this server."; exit 127; fi
fresh=
if [ ! -f .env ]; then fresh=1; fi
if [ ! -f artisan ]; then
  if ls -A | grep -qv '^\.adios-'; then
    echo "This folder has files but no Laravel project: there is no artisan file."
    exit 1
  fi
  echo "The folder is empty: making a new Laravel project."
  composer create-project --no-dev --prefer-dist laravel/laravel .adios-new
  find .adios-new -mindepth 1 -maxdepth 1 -exec mv -t . -- {} +
  rmdir .adios-new
else
  composer install --no-dev --prefer-dist --optimize-autoloader
fi
if [ -n "$fresh" ]; then
  if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env; fi
  if [ -f .env ]; then
    sed -i -e 's/^APP_ENV=.*/APP_ENV=production/' -e 's/^APP_DEBUG=.*/APP_DEBUG=false/' -e "s|^APP_URL=.*|APP_URL=$2|" .env
    chmod 600 .env
  fi
fi
if [ -f .env ] && ! grep -q '^APP_KEY=.' .env; then artisan key:generate --force; fi
if [ -d public ] && [ ! -e public/storage ] && [ ! -L public/storage ]; then artisan storage:link || true; fi
if [ -f package.json ] && command -v npm > /dev/null &&
  node -e 'process.exit((require("./package.json").scripts || {}).build ? 0 : 1)'; then
  if [ -f package-lock.json ]; then npm ci; else npm install; fi
  npm run build
fi
if [ "$3" = migrate ]; then artisan migrate --force; fi
if ! artisan optimize; then
  echo "Settings or routes could not be cached, so the site runs without those caches."
  artisan optimize:clear || true
fi"#;

/// Compiler processes side by side: one for each GiB and CPU the plan
/// gives, or a build would run out of the account's memory.
fn build_jobs(plan: &PlanPolicy) -> u32 {
    (plan.memory_max_mib / 1024)
        .min(plan.cpu_quota_percent.div_ceil(100))
        .max(1)
}

fn job(paths: &AccountPaths, app: &AppSpec, log: &str, cmd: Vec<String>, max_secs: u32) -> AppJob {
    let home = &paths.home_dir;
    let dir = format!("{home}/{}", app.root);
    let mut command: Vec<String> = ["/bin/sh", "-c", JOB, "adios-job", &dir, log]
        .map(String::from)
        .to_vec();
    command.extend(cmd);
    let env = [
        ("HOME", home.clone()),
        ("LANG", "C.UTF-8".into()),
        (
            "PATH",
            format!("{home}/.cargo/bin:{home}/.local/bin:/usr/local/bin:/usr/bin:/bin"),
        ),
        // Temporary files count against the account's disk quota.
        ("TMPDIR", paths.tmp_dir.clone()),
    ];
    AppJob {
        command,
        env: env.map(|(k, v)| (k.to_string(), v)).to_vec(),
        max_secs,
    }
}

/// What "install" runs: the app's dependencies and, for Rust and Laravel,
/// its build.
pub fn install_job(
    paths: &AccountPaths,
    rec: &AccountRecord,
    plan: &PlanPolicy,
    app: &AppSpec,
) -> AppJob {
    let (steps, args, max_secs): (&str, Vec<String>, u32) = match app.kind {
        AppKind::Node => (NODE_STEPS, vec![], 900),
        AppKind::Python => (PYTHON_STEPS, vec![], 900),
        AppKind::Rust => {
            let mut programs = vec![app.startup.clone()];
            for p in app.workers.iter().filter_map(|w| w.run.first()) {
                if !programs.contains(p) {
                    programs.push(p.clone());
                }
            }
            (RUST_STEPS, programs, 3600)
        }
        AppKind::Laravel => {
            let https = rec
                .all_domains()
                .iter()
                .any(|d| d.domain == app.domain && d.has_tls);
            let args = vec![
                app.php_version(rec).unwrap_or_default(),
                format!("{}://{}", if https { "https" } else { "http" }, app.domain),
                if app.migrate { "migrate" } else { "" }.to_string(),
            ];
            (LARAVEL_STEPS, args, 1800)
        }
    };
    let mut cmd: Vec<String> = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("{OWN_STEPS}{steps}"),
        "adios-install".into(),
    ];
    cmd.extend(args);
    let mut j = job(paths, app, INSTALL_LOG, cmd, max_secs);
    if let Some(v) = app.php_version(rec) {
        j.env.push(("PHP".into(), format!("/usr/bin/php{v}")));
    }
    if app.kind == AppKind::Rust {
        j.env
            .push(("CARGO_BUILD_JOBS".into(), build_jobs(plan).to_string()));
    }
    j
}

/// One command of the app (see [`AppSpec::command`]), for at most an hour.
pub fn run_job(
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
    run: &[String],
) -> Result<AppJob> {
    app.check_run(run)?;
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let php = app.php_version(rec).unwrap_or_default();
    Ok(job(paths, app, RUN_LOG, app.command(&dir, &php, run), 3600))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;

    fn policy() -> AgentPolicy {
        AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap()
    }

    fn app() -> AppSpec {
        AppSpec {
            name: "shop".into(),
            kind: AppKind::Node,
            root: "apps/shop".into(),
            startup: "server.js".into(),
            domain: "alice.example.test".into(),
            path: "/".into(),
            env: BTreeMap::from([(
                "DB_URL".to_string(),
                "mysql://u:p\"w@localhost/db".to_string(),
            )]),
            enabled: true,
            listen: None,
            args: vec![],
            workers: vec![],
            php: None,
            scheduler: false,
            websockets: false,
            migrate: false,
        }
    }

    fn rust_app() -> AppSpec {
        AppSpec {
            name: "api".into(),
            kind: AppKind::Rust,
            root: "apps/api".into(),
            startup: "shop-api".into(),
            path: "/api".into(),
            ..app()
        }
    }

    fn laravel_app() -> AppSpec {
        AppSpec {
            name: "site".into(),
            kind: AppKind::Laravel,
            root: "apps/site".into(),
            startup: String::new(),
            env: BTreeMap::new(),
            workers: vec![worker("queue", &["queue:work", "--tries=3"], 2)],
            scheduler: true,
            websockets: true,
            ..app()
        }
    }

    fn worker(name: &str, run: &[&str], processes: u8) -> WorkerSpec {
        WorkerSpec {
            name: name.into(),
            run: run.iter().map(|s| s.to_string()).collect(),
            processes,
        }
    }

    fn record(php: Option<&str>, apps: Vec<AppSpec>) -> AccountRecord {
        let mut rec: AccountRecord = serde_json::from_value(serde_json::json!({
            "account": "alice", "owner": "root", "uid": 40000, "project": 100000,
            "domain": "alice.example.test", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": php, "htaccess": null, "force_https": false,
            "has_tls": false, "status": "active", "suspend_reason": "", "keep_dns": false,
            "generation": 1
        }))
        .unwrap();
        rec.app_ports = assign_ports(
            policy().app_port_range,
            &BTreeMap::new(),
            &BTreeSet::new(),
            &apps,
        )
        .unwrap();
        rec.apps = apps;
        rec
    }

    #[test]
    fn checks_apps() {
        assert!(app().validate().is_ok());
        let py = AppSpec {
            kind: AppKind::Python,
            startup: "passenger_wsgi:application".into(),
            path: "/api".into(),
            ..app()
        };
        assert!(py.validate().is_ok());
        for ok in ["shop", "shop_server", "bin/shop", "target/release/shop"] {
            let a = AppSpec {
                startup: ok.into(),
                ..rust_app()
            };
            assert!(a.validate().is_ok(), "{ok}");
        }
        assert!(laravel_app().validate().is_ok());
        let bad: Vec<AppSpec> = vec![
            AppSpec {
                name: "Shop".into(),
                ..app()
            },
            AppSpec {
                name: "shop_x".into(),
                ..app()
            },
            AppSpec {
                root: "../x".into(),
                ..app()
            },
            AppSpec {
                root: "/etc".into(),
                ..app()
            },
            AppSpec {
                startup: "server.sh".into(),
                ..app()
            },
            AppSpec {
                startup: "../server.js".into(),
                ..app()
            },
            AppSpec {
                kind: AppKind::Python,
                startup: "app".into(),
                ..app()
            },
            AppSpec {
                kind: AppKind::Python,
                startup: "app:x; rm".into(),
                ..app()
            },
            AppSpec {
                path: "api".into(),
                ..app()
            },
            AppSpec {
                path: "/api/".into(),
                ..app()
            },
            AppSpec {
                path: "/a b".into(),
                ..app()
            },
            AppSpec {
                path: "/a/../b".into(),
                ..app()
            },
            AppSpec {
                env: BTreeMap::from([("PORT".to_string(), "80".to_string())]),
                ..app()
            },
            AppSpec {
                env: BTreeMap::from([("lower".to_string(), "x".to_string())]),
                ..app()
            },
            AppSpec {
                env: BTreeMap::from([("X".to_string(), "a\nb".to_string())]),
                ..app()
            },
            AppSpec {
                startup: "../bin/shop".into(),
                ..rust_app()
            },
            AppSpec {
                startup: "shop; rm".into(),
                ..rust_app()
            },
            AppSpec {
                startup: String::new(),
                ..rust_app()
            },
            AppSpec {
                args: vec!["a\nb".into()],
                ..rust_app()
            },
            // Settings of another kind of app are refused, not ignored.
            AppSpec {
                scheduler: true,
                ..rust_app()
            },
            AppSpec {
                args: vec!["x".into()],
                ..py.clone()
            },
            AppSpec {
                path: "/blog".into(),
                ..laravel_app()
            },
            AppSpec {
                startup: "index.php".into(),
                ..laravel_app()
            },
            AppSpec {
                env: BTreeMap::from([("APP_KEY".to_string(), "x".to_string())]),
                ..laravel_app()
            },
            AppSpec {
                php: Some("8.4; rm".into()),
                ..laravel_app()
            },
            AppSpec {
                workers: vec![worker("queue", &["queue:work"], 9)],
                ..laravel_app()
            },
            AppSpec {
                workers: vec![
                    worker("queue", &["queue:work"], 1),
                    worker("queue", &["horizon"], 1),
                ],
                ..laravel_app()
            },
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
    }

    #[test]
    fn checks_what_runs_by_kind() {
        let run = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let py = AppSpec {
            kind: AppKind::Python,
            startup: "app:app".into(),
            ..app()
        };
        for (a, ok) in [
            (laravel_app(), vec!["migrate:status"]),
            (laravel_app(), vec!["down", "--secret=a b"]),
            (app(), vec!["worker.js", "--once"]),
            (app(), vec!["build:css"]),
            (py.clone(), vec!["manage.py", "migrate"]),
            (py.clone(), vec!["celery", "-A", "shop", "worker"]),
            (rust_app(), vec!["shop-cli", "db", "migrate"]),
            (rust_app(), vec!["bin/worker"]),
        ] {
            assert!(a.check_run(&run(&ok)).is_ok(), "{ok:?}");
        }
        for (a, bad) in [
            (laravel_app(), vec![]),
            (laravel_app(), vec!["--version"]),
            (laravel_app(), vec!["../x"]),
            (app(), vec!["../worker.js"]),
            (py, vec!["/usr/bin/id"]),
            (rust_app(), vec!["../../bin/sh"]),
            (rust_app(), vec!["shop", ""]),
        ] {
            assert!(a.check_run(&run(&bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn checks_the_whole_list() {
        let p = policy();
        let rec = record(Some("8.4"), vec![]);
        let check = |apps: Vec<AppSpec>| {
            validate_apps(&p, &rec, &apps)
                .map_err(|e| e.to_string())
                .err()
                .unwrap_or_default()
        };
        assert_eq!(check(vec![laravel_app(), rust_app()]), "");
        // Laravel's pages are the whole domain.
        assert!(check(vec![laravel_app(), app()]).contains("two apps answer"));
        let at_app = AppSpec {
            path: "/app".into(),
            ..rust_app()
        };
        assert!(check(vec![laravel_app(), at_app]).contains("WebSockets of site"));
        let old = AppSpec {
            php: Some("7.4".into()),
            ..laravel_app()
        };
        assert!(check(vec![old]).contains("PHP 7.4 is not installed"));
        let no_php = record(None, vec![]);
        assert!(validate_apps(&p, &no_php, &[laravel_app()])
            .unwrap_err()
            .to_string()
            .contains("choose a PHP version"));
        let many = AppSpec {
            workers: (0..3)
                .map(|i| worker(&format!("w{i}"), &["queue:work"], 8))
                .collect(),
            ..laravel_app()
        };
        assert!(check(vec![many]).contains("at most 20 processes"));
    }

    #[test]
    fn apps_keep_their_port_and_never_share_one() {
        let range = IdRange {
            first: 12000,
            last: 12003,
        };
        let named = |n: &str| AppSpec {
            name: n.into(),
            ..rust_app()
        };
        let taken = BTreeSet::from([12000]);
        let none = BTreeMap::new();
        let first = assign_ports(range, &none, &taken, &[named("a"), app(), named("b")]).unwrap();
        // The Node.js app listens on a socket and takes no port.
        assert_eq!(
            first,
            BTreeMap::from([("a".to_string(), 12001), ("b".to_string(), 12002)])
        );
        // Another order, and a new app first: the old ones stay put.
        let next =
            assign_ports(range, &first, &taken, &[named("c"), named("b"), named("a")]).unwrap();
        assert_eq!((next["a"], next["b"], next["c"]), (12001, 12002, 12003));
        // A port someone else has meanwhile is not kept.
        let moved = assign_ports(range, &first, &BTreeSet::from([12001]), &[named("a")]).unwrap();
        assert_eq!(moved["a"], 12000);
        assert!(assign_ports(range, &next, &taken, &["a", "b", "c", "d"].map(named)).is_err());
    }

    #[test]
    fn rust_apps_get_a_port_of_their_own() {
        let a = AppSpec {
            args: vec!["start".into(), "--name=50% $HOME \"x\"".into()],
            workers: vec![worker("jobs", &["shop-worker", "--timeout=600"], 1)],
            ..rust_app()
        };
        let rec = record(None, vec![a]);
        let p = policy();
        let paths = AccountPaths::for_account(&p, &rec);
        let out = render_app(&p, &paths, &rec, &rec.apps[0]).unwrap();
        assert_eq!(out.env.unwrap().0, "/etc/adios/apps/alice-api.env");
        let web = &out.units[0];
        assert_eq!(web.paths.service_name, "adios-app-alice-api.service");
        for line in [
            "Description=AdiosPanel Rust app api of alice\n",
            "User=alice\n",
            "Slice=adios-acct-alice.slice\n",
            "PrivateTmp=disconnected\n",
            "ProtectSystem=strict\n",
            "NoNewPrivileges=yes\n",
            "WorkingDirectory=/home/alice/apps/api\n",
            "Environment=PORT=12000\n",
            "Environment=ROCKET_ADDRESS=127.0.0.1\n",
            "Environment=ROCKET_PORT=12000\n",
            "Environment=LEPTOS_SITE_ADDR=127.0.0.1:12000\n",
            "EnvironmentFile=-/etc/adios/apps/alice-api.env\n",
            // It waits for the rules around its port.
            "After=adios-app-ports.service\n",
            // systemd expands nothing in the owner's arguments.
            "ExecStart=/home/alice/apps/api/target/release/shop-api start \"--name=50%% $$HOME \\\"x\\\"\"\n",
            "Restart=on-failure\n",
        ] {
            assert!(web.service.contains(line), "{line}\n{}", web.service);
        }
        let jobs = &out.units[1];
        assert_eq!(
            jobs.paths.service_name,
            "adios-app-alice-api_jobs-1.service"
        );
        assert!(jobs
            .service
            .contains("ExecStart=/home/alice/apps/api/target/release/shop-worker --timeout=600\n"));
        assert!(jobs
            .service
            .contains("Restart=always\nRestartSec=5s\nTimeoutStopSec=630s\n"));
        // As root, checks the rules and frees the port from other accounts;
        // one line of the unit, with nothing left for systemd to expand.
        let guard = web
            .service
            .lines()
            .find(|l| {
                l.starts_with("ExecStartPre=+/bin/sh -c \"nft -t list table inet adios_apps ")
            })
            .unwrap();
        assert!(guard.contains("stat -c %%u \\\"/proc/$$pid\\\""), "{guard}");
        assert!(guard.ends_with("\\nexit 0\" adios-port-guard 12000 40000 40000 49999"));
        // A worker answers no path and gets no port.
        assert!(!jobs.service.contains("PORT=") && !jobs.service.contains("ExecStartPre"));
        let conf = render_app_locations(&paths, &rec, "alice.example.test").unwrap();
        assert!(conf.contains("location = /api {\n"), "{conf}");
        assert_eq!(
            conf.matches("proxy_pass http://127.0.0.1:12000;").count(),
            2
        );

        // On a socket, it needs neither port nor rules.
        let sock = AppSpec {
            listen: Some(Listen::Socket),
            startup: "bin/shop".into(),
            ..rust_app()
        };
        let rec = record(None, vec![sock]);
        assert!(rec.app_ports.is_empty());
        let out = render_app(&p, &paths, &rec, &rec.apps[0]).unwrap();
        let unit = &out.units[0].service;
        assert!(unit.contains("Environment=PORT=/run/adios-accounts/alice/app-api.sock\n"));
        assert!(unit.contains("ExecStart=/home/alice/apps/api/bin/shop\n"));
        assert!(!unit.contains("adios-app-ports") && !unit.contains("ROCKET"));
    }

    #[test]
    fn node_and_python_can_use_a_port_too() {
        let next = AppSpec {
            listen: Some(Listen::Port),
            ..app()
        };
        let py = AppSpec {
            name: "py".into(),
            kind: AppKind::Python,
            startup: "app:app".into(),
            path: "/py".into(),
            listen: Some(Listen::Port),
            ..app()
        };
        let rec = record(None, vec![next, py]);
        let p = policy();
        let paths = AccountPaths::for_account(&p, &rec);
        let unit = |i: usize| {
            render_app(&p, &paths, &rec, &rec.apps[i])
                .unwrap()
                .units
                .remove(0)
                .service
        };
        assert!(unit(0).contains("Environment=PORT=12000\nEnvironment=HOST=127.0.0.1\n"));
        assert!(!unit(0).contains("app-shop.sock"));
        assert!(unit(1).contains("gunicorn --bind 127.0.0.1:12001 "));
    }

    #[test]
    fn laravel_gets_workers_scheduler_and_websockets() {
        let rec = record(Some("8.4"), vec![laravel_app()]);
        let p = policy();
        let paths = AccountPaths::for_account(&p, &rec);
        let out = render_app(&p, &paths, &rec, &rec.apps[0]).unwrap();
        let names: Vec<&str> = out
            .units
            .iter()
            .map(|u| u.paths.service_name.as_str())
            .collect();
        // No web service: its pages run in PHP-FPM. No settings file: it
        // has its own .env.
        assert!(out.env.is_none());
        assert_eq!(
            names,
            [
                "adios-app-alice-site_queue-1.service",
                "adios-app-alice-site_queue-2.service",
                "adios-app-alice-site_websockets.service",
                "adios-app-alice-site_schedule.service",
            ]
        );
        let queue = &out.units[0];
        assert!(queue.service.contains(
            "ExecStart=/usr/bin/php8.4 /home/alice/apps/site/artisan queue:work --tries=3\n"
        ));
        assert!(queue.service.contains("TimeoutStopSec=90s\n"));
        assert!(!queue.service.contains("EnvironmentFile"));
        assert!(out.units[2]
            .service
            .contains("artisan reverb:start --host=127.0.0.1 --port=12000\n"));
        let schedule = &out.units[3];
        assert!(schedule.service.contains("Type=oneshot\n"));
        assert!(schedule.service.contains("KillMode=process\n"));
        assert!(schedule.service.contains(
            "ExecStart=/bin/sh -c \"\\\"$$@\\\" &\" adios-schedule /usr/bin/php8.4 /home/alice/apps/site/artisan schedule:run\n"
        ), "{}", schedule.service);
        assert!(!schedule.service.contains("[Install]"));
        let timer = schedule.timer.as_ref().unwrap();
        assert!(timer.contains("OnCalendar=*-*-* *:*:00\n"));
        assert!(timer.contains("Unit=adios-app-alice-site_schedule.service\n"));
        assert_eq!(
            schedule.paths.control_name(),
            "adios-app-alice-site_schedule.timer"
        );
        let conf = render_app_locations(&paths, &rec, "alice.example.test").unwrap();
        assert!(conf.contains("location ^~ /app/ {\n") && conf.contains("location ^~ /apps/ {\n"));
        assert!(!conf.contains("location ^~ / {"));

        let off = AppSpec {
            enabled: false,
            ..laravel_app()
        };
        assert!(laravel_site(&record(Some("8.4"), vec![off]), "alice.example.test").is_none());
        assert!(laravel_site(&rec, "alice.example.test").is_some());
        assert!(laravel_site(&rec, "other.example.test").is_none());
    }

    #[test]
    fn port_rules_name_every_owner() {
        let range = IdRange {
            first: 12000,
            last: 14999,
        };
        let uids = IdRange {
            first: 40000,
            last: 49999,
        };
        let rules = render_port_rules(range, uids, &[(12001, 40001), (12000, 40000)]);
        assert!(rules.contains("elements = { 12000 . 40000, 12001 . 40001 }\n"));
        assert!(rules.contains("iifname != \"lo\" tcp dport 12000-14999"));
        assert!(rules.contains("meta skuid 40000-49999 tcp dport 12000-14999"));
        // An empty set still refuses every account.
        assert!(!render_port_rules(range, uids, &[]).contains("elements"));
        assert!(render_ports_unit("/etc/adios/app-ports.nft")
            .contains("ExecStart=/usr/sbin/nft -f /etc/adios/app-ports.nft\n"));
    }

    #[test]
    fn jobs_run_in_the_app_folder_within_the_plan() {
        let p = policy();
        let plan = &p.plans["starter"];
        let rec = record(Some("8.4"), vec![rust_app(), laravel_app(), app()]);
        let paths = AccountPaths::for_account(&p, &rec);
        let rust = install_job(&paths, &rec, plan, &rec.apps[0]);
        assert_eq!(
            rust.command[3..6],
            ["adios-job", "/home/alice/apps/api", ".adios-install.log"]
        );
        assert_eq!(rust.command.last().unwrap(), "shop-api");
        // A worker's own program is built too, each one once.
        let with_workers = AppSpec {
            workers: vec![
                worker("jobs", &["shop-jobs", "--all"], 1),
                worker("more", &["shop-api", "work"], 1),
            ],
            ..rust_app()
        };
        let cmd = install_job(&paths, &rec, plan, &with_workers).command;
        assert_eq!(
            cmd[cmd.len() - 3..],
            ["adios-install", "shop-api", "shop-jobs"]
        );
        assert!(rust.env.contains(&("CARGO_BUILD_JOBS".into(), "1".into())));
        assert!(rust
            .env
            .contains(&("TMPDIR".into(), "/home/alice/tmp".into())));
        assert!(rust
            .env
            .iter()
            .any(|(k, v)| k == "PATH" && v.starts_with("/home/alice/.cargo/bin:")));
        let mut big = plan.clone();
        (big.memory_max_mib, big.cpu_quota_percent) = (8192, 350);
        assert_eq!(build_jobs(&big), 4);

        let laravel = install_job(&paths, &rec, plan, &rec.apps[1]);
        // Migrations change data: only when the app asks for them.
        assert_eq!(
            laravel.command[laravel.command.len() - 3..],
            ["8.4", "http://alice.example.test", ""]
        );
        assert!(laravel
            .env
            .contains(&("PHP".into(), "/usr/bin/php8.4".into())));
        let migrating = AppSpec {
            migrate: true,
            ..laravel_app()
        };
        assert_eq!(
            install_job(&paths, &rec, plan, &migrating)
                .command
                .last()
                .unwrap(),
            "migrate"
        );
        for j in [
            &rust,
            &laravel,
            &install_job(&paths, &rec, plan, &rec.apps[2]),
        ] {
            assert!(j.command.iter().any(|c| c.contains("./adios-build.sh")));
        }

        let run = |a: &AppSpec, r: &[&str]| {
            let r: Vec<String> = r.iter().map(|s| s.to_string()).collect();
            run_job(&paths, &rec, a, &r).map(|j| j.command[6..].to_vec())
        };
        assert_eq!(
            run(&rec.apps[1], &["down", "--retry=60"]).unwrap(),
            [
                "/usr/bin/php8.4",
                "/home/alice/apps/site/artisan",
                "down",
                "--retry=60"
            ]
        );
        assert_eq!(
            run(&rec.apps[2], &["build:css", "-w"]).unwrap(),
            ["/usr/bin/npm", "run", "build:css", "--", "-w"]
        );
        let py = AppSpec {
            kind: AppKind::Python,
            startup: "app:app".into(),
            ..app()
        };
        assert_eq!(
            run(&py, &["manage.py", "migrate"]).unwrap()[3..],
            ["adios-python", "python3", "manage.py", "migrate"]
        );
        assert!(run(&rec.apps[0], &["../../bin/sh"]).is_err());
    }

    /// The exact JSON the Go panel sends (internal/panelapi/apps_test.go),
    /// and a list saved before these settings existed.
    #[test]
    fn reads_old_and_new_lists() {
        let old = r#"{"Name":"shop","Kind":"node","Root":"apps/shop","Startup":"server.js","Domain":"alice.example.test","Path":"/","Env":{},"Enabled":true}"#;
        let a: AppSpec = serde_json::from_str(old).unwrap();
        assert_eq!(a.listens_on(), Listen::Socket);
        // Unset settings stay out, so a repeated request still matches.
        assert_eq!(serde_json::to_string(&a).unwrap(), old);
        let new = r#"{"Name":"site","Kind":"laravel","Root":"apps/site","Startup":"","Domain":"alice.example.test","Path":"/","Env":{},"Enabled":true,"Workers":[{"Name":"queue","Run":["queue:work","--tries=3"],"Processes":2}],"Php":"8.4","Scheduler":true,"Websockets":true,"Migrate":true}"#;
        let a: AppSpec = serde_json::from_str(new).unwrap();
        assert!(a.validate().is_ok() && a.needs_port());
        assert_eq!(serde_json::to_string(&a).unwrap(), new);
        let rust = r#"{"Name":"api","Kind":"rust","Root":"apps/api","Startup":"shop-api","Domain":"alice.example.test","Path":"/api","Env":{},"Enabled":true,"Listen":"socket","Args":["start"]}"#;
        let a: AppSpec = serde_json::from_str(rust).unwrap();
        assert_eq!((a.listens_on(), a.needs_port()), (Listen::Socket, false));
        assert_eq!(serde_json::to_string(&a).unwrap(), rust);
    }

    #[test]
    fn app_paths_stop_at_their_segment() {
        let api = AppSpec {
            path: "/api".into(),
            ..app()
        };
        let rec = record(None, vec![api]);
        let paths = AccountPaths::for_account(&policy(), &rec);
        let out = render_app_locations(&paths, &rec, "alice.example.test").unwrap();
        assert!(out.contains("location = /api {\n"), "{out}");
        assert!(out.contains("location ^~ /api/ {\n"));
        assert!(!out.contains("location ^~ /api {"));
        assert_eq!(
            out.matches("proxy_pass http://unix:/run/adios-accounts/alice/app-shop.sock;")
                .count(),
            2
        );
        assert_eq!(
            render_app_locations(&paths, &rec, "other.example.test").unwrap(),
            ""
        );
    }

    #[test]
    fn renders_env_file_with_quotes() {
        assert_eq!(
            render_env_file(&app()),
            "DB_URL=\"mysql://u:p\\\"w@localhost/db\"\n"
        );
        assert_eq!(
            render_env_file(&AppSpec {
                env: BTreeMap::from([("X".to_string(), "a\\b".to_string())]),
                ..app()
            }),
            "X=\"a\\\\b\"\n"
        );
    }
}
