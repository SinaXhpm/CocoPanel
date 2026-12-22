//! Web apps beside the account's PHP sites: Node.js projects (Next.js, Nuxt,
//! Astro, SvelteKit, NestJS and others), Python, Rust programs (Axum, Actix
//! Web, Rocket, Leptos and others), Laravel projects, sites of plain files
//! that a build makes (Vite, Docusaurus and others), and containers.
//!
//! Apps are systemd services run as the account's user, with the same
//! sandbox as its PHP. Each listens on a Unix socket in the account's run
//! folder, or on a TCP port of its own on 127.0.0.1, given in `PORT`; the
//! account's own web server passes one path of a domain to it.
//!
//! **Limits.** Each app has a slice of its own inside the account's, so one
//! that leaks memory or starts processes without end is stopped and started
//! again by itself, while the account's other apps and sites go on. An
//! owner can set an app's limits; what is not set follows the plan
//! ([`AppSpec::limits_in`]).
//!
//! **Containers** (see `containers`) run an image, or a Node.js or Python
//! project in a version that the server does not have.
//!
//! A Laravel project's pages come from its `public` folder through the
//! account's PHP-FPM, or from a service of its own with Laravel Octane (see
//! `octane`). Its queue workers, scheduler and WebSocket server are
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

use crate::appjobs::NODE_START;
use crate::containers::{
    built_image_name, container_sandbox, full_image_name, holder_unit, render_container_env,
    validate_container_env, validate_container_user, validate_workdir, volume_paths, AppLimits,
    Container, Network, ServiceSpec, VolumeSpec, FIRST_SUBID, NETWORK_IMAGE, NOT_INSTALLED,
};
use crate::policy::{AgentPolicy, IdRange, PlanPolicy};
use crate::protocol::DomainKind;
use crate::render::{AccountPaths, AppSlicePaths, AppUnitPaths};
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
/// Containers beside the app's own.
pub const MAX_SERVICES: usize = 5;

/// The systemd service that loads the rules around app ports, and their
/// nftables table.
pub const PORTS_UNIT: &str = "coco-app-ports.service";
pub const PORTS_TABLE: &str = "coco_apps";

/// The folder a site of plain files is served from: a link in the app's
/// folder to what the last good build made.
pub const STATIC_SITE: &str = ".coco-site";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Node,
    Python,
    /// A program Cargo builds, or one uploaded ready to run.
    Rust,
    /// A Laravel project: its pages run in the account's PHP-FPM, or in
    /// Laravel Octane.
    Laravel,
    /// Plain files, usually made by a Node.js build: nothing runs for them.
    Static,
    /// A container image, or one built from the Dockerfile in the folder.
    Container,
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
    /// What starts. Node: a file under `root` (`server.js`), a script of its
    /// `package.json` (`start:prod`), or nothing for what its framework
    /// built. Python: the WSGI callable as `module:name` (`app:app`,
    /// `passenger_wsgi:application`). Rust: the program Cargo builds
    /// (`shop`), or the path of an uploaded one (`bin/shop`). Static: the
    /// folder the build makes (`dist`), or nothing to find it. Laravel and
    /// containers: nothing.
    #[serde(default)]
    pub startup: String,
    /// One of the account's domains, and the path of it the app answers.
    /// Without a domain only the account's own programs reach the app: a
    /// bot, or a database in a container.
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_url_path")]
    pub path: String,
    /// Extra environment variables. `PORT` is where the app listens.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Left out: what its kind usually can (see [`AppSpec::listens_on`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<Listen>,
    /// Arguments of a Rust or Node.js program, further options of gunicorn,
    /// or what a container runs instead of its image's own command.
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
    /// Laravel: keep the project in memory between requests, with Laravel
    /// Octane.
    #[serde(default, skip_serializing_if = "is_false")]
    pub octane: bool,
    /// Node.js, Python and the build of plain files: the version, such as
    /// `24` or `3.14`. The project then runs in the official image of that
    /// version. Left out, the server's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Container: its image. Left out, "install" builds one from the
    /// Dockerfile in the app's folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Container: the port its program listens on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Container: what runs instead of its image's entry point.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    /// Container: the user and the folder it runs as and in.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workdir: String,
    /// Folders of the account that the app's containers see. A project that
    /// runs in an image of its version sees its own folder anyway.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeSpec>,
    /// Container: others beside it, such as its database.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceSpec>,
    /// What all parts of the app may use together, at most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<AppLimits>,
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

/// Compose files also have names such as `plausible_db`.
fn is_service_name(s: &str) -> bool {
    is_name(&s.replace('_', "-"))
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

/// A version as images are tagged with: `24`, `3.14`, `22.12.0`.
fn is_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    (1..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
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
    /// Where the app listens: as chosen, or what its kind usually can. Most
    /// frameworks take only a port number; a server of the project's own
    /// may take a path as well.
    pub fn listens_on(&self) -> Listen {
        self.listen.unwrap_or(match self.kind {
            AppKind::Rust | AppKind::Container => Listen::Port,
            AppKind::Node if !is_node_file(&self.startup) => Listen::Port,
            _ if self.version.is_some() => Listen::Port,
            _ => Listen::Socket,
        })
    }

    /// Whether the app needs a TCP port of its own.
    pub fn needs_port(&self) -> bool {
        match self.kind {
            AppKind::Laravel => self.websockets,
            AppKind::Static => false,
            AppKind::Container => self.port.is_some(),
            _ => self.listens_on() == Listen::Port,
        }
    }

    /// The image its programs run in; without one they run on the server
    /// itself. The small images of Node.js and Python have no compilers.
    pub fn image_name(&self) -> Result<Option<String>> {
        Ok(match (self.kind, &self.version, &self.image) {
            (AppKind::Container, _, Some(i)) => Some(full_image_name(i)?),
            (AppKind::Container, _, None) => Some(built_image_name(&self.name)),
            (AppKind::Node | AppKind::Static, Some(v), _) => {
                Some(format!("docker.io/library/node:{v}-slim"))
            }
            (AppKind::Python, Some(v), _) => Some(format!("docker.io/library/python:{v}-slim")),
            _ => None,
        })
    }

    /// Whether Podman runs its programs or its build.
    pub fn uses_podman(&self) -> bool {
        self.kind == AppKind::Container || self.version.is_some()
    }

    /// How many containers of an owner's choice it has, which a plan counts.
    pub fn container_count(&self) -> usize {
        if self.kind != AppKind::Container {
            return 0;
        }
        let workers: usize = self.workers.iter().map(|w| usize::from(w.processes)).sum();
        1 + self.services.len() + workers
    }

    /// What all parts of the app get together, at most. Without limits of
    /// its own an app stays below the memory at which the kernel slows down
    /// the whole account, and leaves a quarter of its processes, so there is
    /// always something left for the account's sites and other apps.
    pub fn limits_in(&self, plan: &PlanPolicy) -> AppLimits {
        let own = self.limits.unwrap_or_default();
        let pick = |own: u32, usual: u32, most: u32| if own == 0 { usual } else { own.min(most) };
        AppLimits {
            memory_mib: pick(own.memory_mib, plan.memory_high_mib, plan.memory_max_mib),
            cpu_percent: pick(
                own.cpu_percent,
                plan.cpu_quota_percent,
                plan.cpu_quota_percent,
            ),
            processes: pick(
                own.processes,
                (plan.tasks_max / 4 * 3).max(16),
                plan.tasks_max,
            ),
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
            AppKind::Node | AppKind::Static => (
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
            // Whatever the image has.
            AppKind::Container => (check_args(run).is_ok(), "a command of the image"),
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
        // An image has its programs elsewhere.
        let bin = |name: &str| match self.version {
            Some(_) => name.to_string(),
            None => format!("/usr/bin/{name}"),
        };
        let mut cmd: Vec<String> = match self.kind {
            AppKind::Laravel => vec![
                format!("/usr/bin/php{php}"),
                format!("{dir}/artisan"),
                program.into(),
            ],
            AppKind::Node | AppKind::Static if is_node_file(program) => {
                vec![bin("node"), format!("{dir}/{program}")]
            }
            AppKind::Node | AppKind::Static => {
                vec![bin("npm"), "run".into(), program.into(), "--".into()]
            }
            // From the virtual environment when the app has one.
            AppKind::Python => {
                let mut c = vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "p=$1; shift; [ -x \".venv/bin/$p\" ] && exec \".venv/bin/$p\" \"$@\"; exec \"$p\" \"$@\"".into(),
                    "coco-python".into(),
                ];
                if program.ends_with(".py") {
                    c.push("python3".into());
                }
                c.push(program.into());
                c
            }
            AppKind::Rust => vec![format!("{dir}/{}", rust_program_path(program))],
            AppKind::Container => vec![program.into()],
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
                let script = is_word(&self.startup) && !self.startup.contains('.');
                if !(self.startup.is_empty() || script || is_node_file(&self.startup)) {
                    return Err("the startup is a .js file in the app folder, a script of package.json, or nothing to start what the framework built".into());
                }
                if !self.args.is_empty() && !is_node_file(&self.startup) {
                    return Err("only a startup file takes arguments; a script has its own".into());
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
            AppKind::Static => {
                if !self.startup.is_empty() && !is_rel_path(&self.startup) {
                    return Err("the startup is the folder the build makes, such as dist, or nothing to find it".into());
                }
                if self.listen.is_some() || !self.workers.is_empty() {
                    return Err("nothing runs for a site of plain files, so it has no port and no workers; that takes the kind node".into());
                }
            }
            AppKind::Laravel => self.validate_laravel()?,
            AppKind::Container => self.validate_container()?,
        }
        self.refuse_foreign_settings()?;
        check_args(&self.args)?;
        self.check_address()?;
        if self.kind == AppKind::Container {
            validate_container_env(&self.env)?;
        } else {
            self.check_env()?;
        }
        if self.workers.len() > MAX_WORKERS {
            return Err(format!("an app may have at most {MAX_WORKERS} kinds of worker").into());
        }
        for w in &self.workers {
            if !is_name(&w.name) {
                return Err(
                    "a worker's name is 1 to 32 lowercase letters, digits and dashes".into(),
                );
            }
            if !(1..=8).contains(&w.processes) {
                return Err("a worker runs as 1 to 8 processes".into());
            }
            self.check_run(&w.run)
                .map_err(|e| format!("worker {}: {e}", w.name))?;
        }
        if self.volumes.len() > 16 {
            return Err("at most 16 volumes".into());
        }
        for v in &self.volumes {
            v.validate()?;
        }
        // Each part has a unit of its own, named after it.
        let mut labels = BTreeSet::new();
        for role in self.roles() {
            let label = self.role_label(&role);
            if !labels.insert(label.clone()) {
                return Err(format!("two parts of the app are named {label}").into());
            }
        }
        Ok(())
    }

    /// Settings of another kind of app are refused, not ignored.
    fn refuse_foreign_settings(&self) -> Result<()> {
        if self.kind != AppKind::Laravel
            && (self.php.is_some()
                || self.scheduler
                || self.websockets
                || self.migrate
                || self.octane)
        {
            return Err(
                "the PHP version, scheduler, WebSockets, migrations and Octane are Laravel settings"
                    .into(),
            );
        }
        if !self.args.is_empty() && matches!(self.kind, AppKind::Laravel | AppKind::Static) {
            return Err("this kind of app takes no arguments".into());
        }
        if self.kind != AppKind::Container
            && (self.image.is_some()
                || self.port.is_some()
                || !self.entrypoint.is_empty()
                || !self.user.is_empty()
                || !self.workdir.is_empty()
                || !self.services.is_empty())
        {
            return Err("the image, port, entry point, user, folder and services are settings of a container".into());
        }
        if let Some(v) = &self.version {
            if !matches!(self.kind, AppKind::Node | AppKind::Python | AppKind::Static) {
                return Err("only Node.js and Python projects have a version".into());
            }
            if !is_version(v) {
                return Err(format!("{v:?} is not a version, such as 24 or 3.14").into());
            }
            if self.listen == Some(Listen::Socket) {
                return Err("an app with a version of its own listens on a port".into());
            }
        }
        if !self.volumes.is_empty() && (!self.uses_podman() || self.kind == AppKind::Static) {
            return Err("only an app in a container has volumes; this one sees the home".into());
        }
        Ok(())
    }

    fn check_address(&self) -> Result<()> {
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
        if self.domain.is_empty() {
            if matches!(self.kind, AppKind::Laravel | AppKind::Static) {
                return Err("choose the domain of this site".into());
            }
            if p != "/" {
                return Err("a path needs a domain".into());
            }
        }
        Ok(())
    }

    fn check_env(&self) -> Result<()> {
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

    fn validate_container(&self) -> Result<()> {
        if !self.startup.is_empty() || self.listen.is_some() {
            return Err("a container has no startup file: its image says what runs, args and entrypoint change that, and port says where it listens".into());
        }
        if let Some(i) = &self.image {
            full_image_name(i)?;
        }
        if self.port == Some(0) {
            return Err("a port is 1 to 65535".into());
        }
        if !self.domain.is_empty() && self.port.is_none() {
            return Err("say on which port the image listens, such as 3000".into());
        }
        check_args(&self.entrypoint)?;
        if !self.user.is_empty() {
            validate_container_user(&self.user)?;
        }
        if !self.workdir.is_empty() {
            validate_workdir(&self.workdir)?;
        }
        if self.services.len() > MAX_SERVICES {
            return Err(format!("an app may have at most {MAX_SERVICES} services").into());
        }
        for s in &self.services {
            let check = || -> Result<()> {
                if !is_service_name(&s.name) || s.name == self.name || s.name == "localhost" {
                    return Err("its name is 1 to 32 lowercase letters, digits, dashes and underscores, and not the app's".into());
                }
                full_image_name(&s.image)?;
                check_args(&s.args)?;
                check_args(&s.entrypoint)?;
                validate_container_env(&s.env)?;
                if !s.user.is_empty() {
                    validate_container_user(&s.user)?;
                }
                if !s.workdir.is_empty() {
                    validate_workdir(&s.workdir)?;
                }
                if s.volumes.len() > 16 {
                    return Err("at most 16 volumes".into());
                }
                s.volumes.iter().try_for_each(VolumeSpec::validate)
            };
            check().map_err(|e| format!("service {}: {e}", s.name))?;
        }
        Ok(())
    }

    /// The systemd service of an account's app that answers its path.
    pub fn unit_name(&self, account: &str) -> String {
        format!("{}.service", self.unit_base(account))
    }

    /// App names hold no underscore, so what follows one names the part.
    fn unit_base(&self, account: &str) -> String {
        format!("coco-app-{account}-{}", self.name)
    }

    /// The slice around all parts of the app, inside the account's. systemd
    /// nests slices at each dash, so the app's own are underscores here.
    pub fn slice_name(&self, account: &str) -> String {
        format!("coco-acct-{account}-{}.slice", self.name.replace('-', "_"))
    }

    /// Podman's name for the container of a part.
    pub fn container_name(&self, role: &AppRole) -> String {
        match role {
            AppRole::Web => self.name.clone(),
            _ => format!("{}_{}", self.name, self.role_label(role)),
        }
    }

    pub fn socket(&self, paths: &AccountPaths) -> String {
        format!("{}/app-{}.sock", paths.run_dir, self.name)
    }

    /// What runs for the app, each part with a systemd service of its own.
    pub fn roles(&self) -> Vec<AppRole> {
        let mut roles = Vec::new();
        if !self.services.is_empty() {
            roles.push(AppRole::Network);
            roles.extend((0..self.services.len()).map(|index| AppRole::Service { index }));
        }
        if self.octane || !matches!(self.kind, AppKind::Laravel | AppKind::Static) {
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
            AppRole::Network => "network".into(),
            AppRole::Service { index } => self
                .services
                .get(*index)
                .map_or_else(|| "service".into(), |s| s.name.clone()),
        }
    }

    /// The file with the variables of the app, or of one of its services.
    pub fn env_path(&self, policy: &AgentPolicy, account: &str, role: &AppRole) -> String {
        let part = match role {
            AppRole::Service { .. } => format!("_{}", self.role_label(role)),
            _ => String::new(),
        };
        format!("{}/{account}-{}{part}.env", policy.apps_env_dir, self.name)
    }

    /// All files with variables of the app. Laravel projects have none.
    pub fn env_paths(&self, policy: &AgentPolicy, account: &str) -> Vec<String> {
        if self.kind == AppKind::Laravel {
            return Vec::new();
        }
        let services = (0..self.services.len()).map(|index| AppRole::Service { index });
        std::iter::once(AppRole::Web)
            .chain(services)
            .map(|role| self.env_path(policy, account, &role))
            .collect()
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
                    env_path: self.env_path(policy, account, &role),
                    role,
                }
            })
            .collect()
    }

    /// The app's slice, when anything runs for it.
    pub fn slice_paths(&self, policy: &AgentPolicy, account: &str) -> Option<AppSlicePaths> {
        let name = self.slice_name(account);
        (!self.roles().is_empty()).then(|| AppSlicePaths {
            app: self.name.clone(),
            path: format!("{}/{name}", policy.systemd_unit_dir),
            name,
        })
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
    /// The network that the containers of an app share. It has a container
    /// of its own, so that each of the others can start again alone.
    Network,
    /// The service at `index` in the app's list.
    Service { index: usize },
}

/// Checks an account's whole list: each app, unique names, one app per
/// domain path, and domains, versions and limits the account may use.
pub fn validate_apps(
    policy: &AgentPolicy,
    plan: &PlanPolicy,
    rec: &AccountRecord,
    apps: &[AppSpec],
) -> Result<()> {
    if apps.len() > MAX_APPS {
        return Err(format!("an account may have at most {MAX_APPS} apps").into());
    }
    let domains = rec.all_domains();
    for (i, a) in apps.iter().enumerate() {
        a.validate()?;
        if apps[..i].iter().any(|b| b.name == a.name) {
            return Err(format!("two apps are named {}", a.name).into());
        }
        if a.uses_podman() && !policy.manage_containers {
            return Err(format!(
                "this server runs no containers, so {} cannot have an image or a version of its own",
                a.name
            )
            .into());
        }
        for l in a.services.iter().filter_map(|s| s.limits).chain(a.limits) {
            l.validate(plan).map_err(|e| format!("{}: {e}", a.name))?;
        }
        if a.kind == AppKind::Laravel {
            let v = a
                .php_version(rec)
                .ok_or_else(|| format!("choose a PHP version for {}", a.name))?;
            if !policy.php_versions.contains(&v) {
                return Err(format!("PHP {v} is not installed on this server").into());
            }
        }
        if a.domain.is_empty() {
            continue;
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
    let (most, wanted) = (
        plan.max_containers as usize,
        apps.iter().map(AppSpec::container_count).sum::<usize>(),
    );
    if wanted > 0 && most == 0 {
        return Err("this plan has no containers".into());
    }
    if wanted > most {
        return Err(format!("these are {wanted} containers, and this plan allows {most}").into());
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

/// Services of the server itself that trust whoever comes from 127.0.0.1:
/// Radicale (behind the management web server, where the guard counts failed
/// logins), Redis (no password) and Rspamd (its history names the senders,
/// recipients and subjects of everybody's mail, and it takes new settings).
/// Webmail's own port is in the policy.
pub const PRIVATE_PORTS: &[u16] = &[5232, 6379, 11332, 11333, 11334, 11335];

/// nftables rules for what listens on the server's loopback address, which
/// all accounts share. From the network nobody reaches an app's port. On
/// loopback a hosting account can open or answer a connection only on the
/// ports of its own apps, and reaches no private service of the server. Only
/// the packets that open a connection are checked.
///
/// An account's programs can also be one of the users of its containers
/// (see `containers`), whose IDs start at [`FIRST_SUBID`]: none of those has
/// any business on the server's own network.
pub fn render_port_rules(
    range: IdRange,
    accounts: IdRange,
    private: &[u16],
    owners: &[(u16, u32)],
) -> String {
    let ports = format!("{}-{}", range.first, range.last);
    let private: BTreeSet<String> = private.iter().map(u16::to_string).collect();
    let private = private.into_iter().collect::<Vec<_>>().join(", ");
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
        r#"# CocoPanel: managed by coco-agent. What accounts reach on 127.0.0.1.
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
        meta skuid {first}-{last} jump hosting
        meta skuid {FIRST_SUBID}-4294967294 jump hosting
    }}
    chain hosting {{
        tcp dport {{ {private} }} tcp flags & (syn | ack) == syn counter reject with tcp reset
        tcp dport {ports} tcp flags & (syn | ack) == syn tcp dport . meta skuid != @owners counter reject with tcp reset
        tcp sport {ports} tcp flags & (syn | ack) == (syn | ack) tcp sport . meta skuid != @owners counter drop
    }}
}}
"#,
        first = accounts.first,
        last = accounts.last,
    )
}

/// Loads those rules at boot, and again after `nftables.service`, which
/// flushes every table when it restarts.
pub fn render_ports_unit(rules_path: &str) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel: app ports open to their own account only\n\
After=nftables.service\n\
PartOf=nftables.service\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart=/usr/sbin/nft -f {rules_path}\n\
ExecReload=/usr/sbin/nft -f {rules_path}\n\
Slice=coco-system.slice\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

/// Runs as root before an app opens its port (`$1`, of UID `$2`; hosting
/// accounts are UIDs `$3` to `$4`, and users of their containers `$5` and
/// up). Without its rules the port would be open to every account, so the
/// app does not start then. A process of another account that occupies the
/// port is ended and logged.
const PORT_GUARD: &str = r#"nft -t list table inet coco_apps > /dev/null || exit 1
{ ss -Hntlp "sport = :$1"; ss -Hntp --bound-inactive "sport = :$1"; } 2> /dev/null |
grep -o 'pid=[0-9]*' | sort -u | while IFS== read -r _ pid; do
  uid=$(stat -c %u "/proc/$pid" 2> /dev/null) || continue
  if [ "$uid" != "$2" ] && { [ "$uid" -ge "$5" ] || { [ "$uid" -ge "$3" ] && [ "$uid" -le "$4" ]; }; }; then
    logger -t coco-app-ports "uid $uid occupied port $1 of uid $2: ended process $pid"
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
/// the characters in `twice` doubled.
pub(crate) fn quoted_arg(a: &str, twice: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_./:=,@+-".contains(&b);
    if !a.is_empty() && a.bytes().all(plain) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    for c in a.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            c if twice.contains(c) => out.extend([c, c]),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A command in a unit file, where systemd expands `%` and `$` by itself.
pub fn unit_command(cmd: &[String]) -> String {
    let args: Vec<String> = cmd.iter().map(|a| quoted_arg(a, "%$")).collect();
    args.join(" ")
}

/// A command in a property for `systemd-run`, such as `ExecStopPost=`. The
/// `:` tells systemd to expand nothing. Doubling each `$` instead would hold
/// only until the next `daemon-reload`, which every change to any account
/// brings: systemd doubles them once more when it writes the unit's file, so
/// that `$1` becomes `$$1` in the middle of a job.
pub fn run_command(prefix: &str, cmd: &[String]) -> String {
    let args: Vec<String> = cmd.iter().map(|a| quoted_arg(a, "")).collect();
    format!("{prefix}:{}", args.join(" "))
}

/// The last arguments of `systemd-run`: a command that its service gets as
/// it is. Before systemd 254, which has an option for that, the service
/// fills in `${NAMES}`, and only `$$` is a dollar sign.
pub fn job_command(policy: &AgentPolicy, cmd: &[String]) -> Vec<String> {
    if policy.systemd_run_expands_on_request() {
        let mut args = vec!["--expand-environment=no".to_string(), "--".into()];
        args.extend_from_slice(cmd);
        return args;
    }
    let mut args = vec!["--".to_string()];
    args.extend(cmd.iter().map(|a| a.replace('$', "$$")));
    args
}

/// The server has one log for all its services. An app that writes without
/// end must not push everybody else's entries out of it. systemd allows
/// up to six times this where the disk has much room.
const LOG_LIMIT: &str = "LogRateLimitIntervalSec=30s\nLogRateLimitBurst=1000\n";

/// When the whole account runs out of memory, an app ends before the web
/// server and PHP of its sites do, and a build before that.
const BEFORE_SITES: &str = "OOMScoreAdjust=200\n";

/// Once its file is gone, systemd forgets a part that ended badly. Until
/// then it never gives up on one: many starts within seconds are the owner's
/// (a new setting, a new version, a restart), and a part that ends by itself
/// waits before the next.
pub const UNIT_LIFE: &str = "CollectMode=inactive-or-failed\nStartLimitIntervalSec=0\n";

/// What an app runs: its files with variables, its slice and a unit for
/// each part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedApp {
    pub envs: Vec<AppEnvFile>,
    /// Path and text of the slice; a site of plain files has none.
    pub slice: Option<(String, String)>,
    pub enabled: bool,
    /// Its parts run in containers.
    pub podman: bool,
    pub units: Vec<RenderedAppUnit>,
}

/// A file with variables. Laravel projects have their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEnvFile {
    pub path: String,
    pub text: String,
    /// Podman reads it as the account's user. Otherwise only root does.
    pub for_podman: bool,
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
    plan: &PlanPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
) -> Result<RenderedApp> {
    let image = app.image_name()?;
    let mut units = Vec::new();
    for unit in app.unit_paths(policy, &rec.account) {
        units.push(RenderedAppUnit {
            service: match &image {
                Some(i) => render_container_unit(policy, plan, paths, rec, app, &unit, i)?,
                None => render_app_service(policy, plan, paths, rec, app, &unit)?,
            },
            timer: unit
                .timer
                .is_some()
                .then(|| render_schedule_timer(rec, app, &unit)),
            paths: unit,
        });
    }
    let mut envs = Vec::new();
    if app.kind != AppKind::Laravel {
        envs.push(AppEnvFile {
            path: app.env_path(policy, &rec.account, &AppRole::Web),
            text: if image.is_some() {
                render_container_env(&app.env)
            } else {
                render_env_file(app)
            },
            for_podman: image.is_some(),
        });
    }
    for (index, s) in app.services.iter().enumerate() {
        envs.push(AppEnvFile {
            path: app.env_path(policy, &rec.account, &AppRole::Service { index }),
            text: render_container_env(&s.env),
            for_podman: true,
        });
    }
    Ok(RenderedApp {
        envs,
        slice: app
            .slice_paths(policy, &rec.account)
            .map(|s| (s.path, render_app_slice(rec, app, app.limits_in(plan)))),
        enabled: app.enabled,
        podman: app.uses_podman(),
        units,
    })
}

/// The slice around all parts of an app. Reaching the memory limit ends the
/// program that uses the most, which then starts again; the account's other
/// apps and its sites do not notice.
fn render_app_slice(rec: &AccountRecord, app: &AppSpec, limits: AppLimits) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel limits of app {name} of {account}\n\
\n\
[Slice]\n\
MemoryMax={memory}M\n\
CPUQuota={cpu}%\n\
TasksMax={tasks}\n",
        name = app.name,
        account = rec.account,
        memory = limits.memory_mib,
        cpu = limits.cpu_percent,
        tasks = limits.processes,
    )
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

/// What a Node.js program is told besides its address, unless the app's own
/// variables say otherwise: that it is for visitors, and for Angular, which
/// answers no names it does not know, the ones they come with.
fn node_env(app: &AppSpec) -> Vec<(&'static str, String)> {
    let hosts = match app.domain.as_str() {
        "" => "127.0.0.1,localhost".to_string(),
        d => format!("{d},www.{d}"),
    };
    [
        ("NODE_ENV", "production".to_string()),
        ("NG_ALLOWED_HOSTS", hosts),
    ]
    .into_iter()
    .filter(|(k, _)| !app.env.contains_key(*k))
    .collect()
}

/// Starts a Python project's web server; its options follow. A virtual
/// environment made by "install" sees the system's gunicorn too
/// (--system-site-packages).
const PYTHON_START: &str = r#"if [ -x .venv/bin/python ]; then exec .venv/bin/python -m gunicorn "$@"; fi
if command -v gunicorn > /dev/null; then exec gunicorn "$@"; fi
echo "Nothing to start yet: run install."
exit 78"#;

/// What answers the path of an app that runs no image of its own, and where
/// it listens: an address for frameworks, a socket or address for gunicorn.
fn web_command(app: &AppSpec, dir: &str, host: &str, bind: &str) -> Vec<String> {
    let shell = |script: &str, name: &str| -> Vec<String> {
        ["/bin/sh", "-c", script, name].map(String::from).to_vec()
    };
    match app.kind {
        AppKind::Python => {
            let mut cmd = shell(PYTHON_START, "gunicorn");
            cmd.extend(
                [
                    "--bind",
                    bind,
                    "--umask",
                    "0077",
                    "--workers",
                    "2",
                    "--threads",
                    "4",
                    "--access-logfile",
                    "-",
                ]
                .map(String::from),
            );
            cmd.extend(app.args.iter().cloned());
            cmd.push(app.startup.clone());
            cmd
        }
        AppKind::Node if !is_node_file(&app.startup) => {
            let mut cmd = shell(NODE_START, "coco-node");
            cmd.extend([host.to_string(), app.startup.clone()]);
            cmd
        }
        _ => {
            let mut run = vec![app.startup.clone()];
            run.extend(app.args.iter().cloned());
            app.command(dir, "", &run)
        }
    }
}

/// Makes a unit wait for the rules around app ports, and run
/// [`PORT_GUARD`] before it opens its own: lines for `[Unit]` and
/// `[Service]`.
fn port_lines(policy: &AgentPolicy, rec: &AccountRecord, port: u16) -> (String, String) {
    let cmd = [
        "/bin/sh".to_string(),
        "-c".to_string(),
        PORT_GUARD.to_string(),
        "coco-port-guard".to_string(),
        port.to_string(),
        rec.uid.to_string(),
        policy.uid_range.first.to_string(),
        policy.uid_range.last.to_string(),
        FIRST_SUBID.to_string(),
    ];
    (
        format!("Wants={PORTS_UNIT}\nAfter={PORTS_UNIT}\n"),
        format!("ExecStartPre=+{}\n", unit_command(&cmd)),
    )
}

fn kind_label(kind: AppKind) -> &'static str {
    match kind {
        AppKind::Node => "Node.js",
        AppKind::Python => "Python",
        AppKind::Rust => "Rust",
        AppKind::Laravel => "Laravel",
        AppKind::Static => "static",
        AppKind::Container => "container",
    }
}

/// The systemd service of one part of an app, sandboxed like the account's
/// PHP.
fn render_app_service(
    policy: &AgentPolicy,
    plan: &PlanPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
    unit: &AppUnitPaths,
) -> Result<String> {
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let php = app.php_version(rec).unwrap_or_default();
    let mut env = String::new();
    let mut start = String::new();
    let mut service_type = "simple";
    // Open connections (WebSockets) must not hold a restart up for long.
    // Many end with 143 when they are told to end.
    let mut restart =
        "Restart=on-failure\nRestartSec=5s\nTimeoutStopSec=20s\nSuccessExitStatus=143\n"
            .to_string();
    let mut what = format!("{} app {}", kind_label(app.kind), app.name);
    let mut uses_port = false;
    match &unit.role {
        AppRole::Web if app.kind == AppKind::Laravel => {
            (env, start) = crate::octane::service_lines(plan, paths, rec, app)?;
            restart.push_str(&format!("RestartPreventExitStatus={NOT_INSTALLED}\n"));
        }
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
            if app.kind == AppKind::Node {
                for (k, v) in node_env(app) {
                    env.push_str(&format!("Environment={k}={v}\n"));
                }
            }
            start.push_str(&format!(
                "ExecStart={}\n",
                unit_command(&web_command(app, &dir, "127.0.0.1", &bind))
            ));
            // Before the first install there is nothing to try again.
            restart.push_str(&format!("RestartPreventExitStatus={NOT_INSTALLED}\n"));
        }
        AppRole::Worker { index, .. } => {
            let w = app.workers.get(*index).ok_or("no such worker")?;
            what = format!("worker {} of {what}", unit.label);
            if app.kind == AppKind::Node {
                for (k, v) in node_env(app) {
                    env.push_str(&format!("Environment={k}={v}\n"));
                }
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
                "coco-schedule".to_string(),
            ];
            cmd.extend(app.command(&dir, &php, &["schedule:run".to_string()]));
            start = format!("ExecStart={}\n", unit_command(&cmd));
        }
        AppRole::Network | AppRole::Service { .. } => {
            return Err("only a container has services beside it".into())
        }
    }
    let (after, guard) = if uses_port {
        port_lines(policy, rec, app_port(rec, app)?)
    } else {
        Default::default()
    };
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
Description=CocoPanel {what} of {account}\n\
After={slice}\n\
Requires={slice}\n\
{after}\
RequiresMountsFor={home_dir}\n\
{UNIT_LIFE}\
\n\
[Service]\n\
Type={service_type}\n\
Slice={app_slice}\n\
MemoryMax={memory}M\n\
User={account}\n\
Group={account}\n\
RuntimeDirectory=coco-accounts/{account}\n\
RuntimeDirectoryPreserve=yes\n\
RuntimeDirectoryMode=0710\n\
{private_tmp}\
{private_users}\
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
{LOG_LIMIT}\
{BEFORE_SITES}\
WorkingDirectory={dir}\n\
Environment=HOME={home_dir}\n\
{env}\
{guard}\
{start}\
{restart}\
{install}",
        account = rec.account,
        slice = paths.slice_name,
        app_slice = app.slice_name(&rec.account),
        // The slice has this limit too. Runtimes such as Node.js look only
        // at their own service to size themselves.
        memory = app.limits_in(plan).memory_mib,
        home_dir = paths.home_dir,
        run_dir = paths.run_dir,
        private_tmp = paths.tenant_tmp.unit_lines(),
        private_users = paths.tenant_users.unit_line(),
    ))
}

/// The port a project listens on in its own container, when its image does
/// not say: what most frameworks use without being told.
fn inner_port(app: &AppSpec) -> u16 {
    match app.kind {
        AppKind::Container => app.port.unwrap_or(0),
        AppKind::Python => 8000,
        _ => 3000,
    }
}

/// The program that holds the network of an app's containers: Debian's
/// `catatonit`, which needs nothing else in its image ([`NETWORK_IMAGE`]).
const NETWORK_HOLDER: (&str, &str) = ("/usr/bin/catatonit", "/coco-network");

/// What one part of an app runs in a container.
pub fn part_container(
    policy: &AgentPolicy,
    plan: &PlanPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
    role: &AppRole,
    image: &str,
) -> Result<Container> {
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let limits = app.limits_in(plan);
    let shared = !app.services.is_empty();
    let publish = match app.needs_port() {
        true => Some((app_port(rec, app)?, inner_port(app))),
        false => None,
    };
    let own = |publish| Network::Own {
        publish,
        names: vec![],
    };
    let mut c = Container {
        name: app.container_name(role),
        image: image.to_string(),
        hostname: app.name.clone(),
        network: match role {
            _ if shared => Network::Of(app.container_name(&AppRole::Network)),
            AppRole::Web => own(publish),
            _ => own(None),
        },
        limits,
        env_file: Some(app.env_path(policy, &rec.account, role)),
        env: vec![],
        entrypoint: app.entrypoint.clone(),
        user: app.user.clone(),
        workdir: app.workdir.clone(),
        volumes: volume_paths(&app.volumes, &paths.home_dir, &dir),
        programs: vec![],
        command: app.args.clone(),
    };
    let project = app.kind != AppKind::Container;
    if project {
        // The same folder under the same name, so that what a build wrote
        // into files still fits.
        c.volumes.insert(0, (dir.clone(), dir.clone(), false));
        c.workdir = dir.clone();
        c.env.push(("HOME".into(), paths.home_dir.clone()));
        if app.kind == AppKind::Node {
            let own = node_env(app).into_iter();
            c.env.extend(own.map(|(k, v)| (k.to_string(), v)));
        }
    }
    match role {
        AppRole::Web => {
            let port = inner_port(app);
            if port != 0 && !app.env.contains_key("PORT") {
                c.env.push(("PORT".into(), port.to_string()));
            }
            if project {
                for k in ["HOST", "HOSTNAME"] {
                    c.env.push((k.into(), "0.0.0.0".into()));
                }
                c.command = web_command(app, &dir, "0.0.0.0", &format!("0.0.0.0:{port}"));
            }
        }
        AppRole::Worker { index, .. } => {
            let w = app.workers.get(*index).ok_or("no such worker")?;
            c.command = app.command(&dir, "", &w.run);
        }
        AppRole::Service { index } => {
            let s = app.services.get(*index).ok_or("no such service")?;
            c.image = full_image_name(&s.image)?;
            c.limits = s.limits.unwrap_or_default().within(limits);
            c.entrypoint = s.entrypoint.clone();
            c.user = s.user.clone();
            c.workdir = s.workdir.clone();
            c.volumes = volume_paths(&s.volumes, &paths.home_dir, &dir);
            c.command = s.args.clone();
        }
        AppRole::Network => {
            c.network = Network::Own {
                publish,
                names: app.services.iter().map(|s| s.name.clone()).collect(),
            };
            c.limits = AppLimits {
                memory_mib: 32,
                cpu_percent: limits.cpu_percent,
                processes: 16,
            };
            c.image = NETWORK_IMAGE.into();
            c.env_file = None;
            c.entrypoint = vec![NETWORK_HOLDER.1.into(), "-P".into()];
            c.user = String::new();
            c.workdir = String::new();
            c.volumes = vec![];
            c.programs = vec![NETWORK_HOLDER];
            c.command = vec![];
        }
        AppRole::WebSockets | AppRole::Scheduler => {
            return Err("only a Laravel project has these parts".into())
        }
    }
    Ok(c)
}

/// The systemd service of one part of an app that runs in a container.
/// Podman starts it and leaves; `conmon` stays with it and tells systemd how
/// it ended. All of it is in the unit's own cgroup, in the app's slice.
fn render_container_unit(
    policy: &AgentPolicy,
    plan: &PlanPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
    unit: &AppUnitPaths,
    image: &str,
) -> Result<String> {
    let container = part_container(policy, plan, paths, rec, app, &unit.role, image)?;
    let holder = holder_unit(&rec.account);
    let mut after = format!("Wants={holder}\nAfter={holder}\n");
    let mut guard = String::new();
    if matches!(
        container.network,
        Network::Own {
            publish: Some(_),
            ..
        }
    ) {
        let (wait, check) = port_lines(policy, rec, app_port(rec, app)?);
        after.push_str(&wait);
        guard = check;
    }
    let sibling = |role: &AppRole| {
        format!(
            "coco-app-{}-{}_{}.service",
            rec.account,
            app.name,
            app.role_label(role)
        )
    };
    if matches!(container.network, Network::Of(_)) {
        let n = sibling(&AppRole::Network);
        // They start again with it. Not `Requires=`: when the network needs a
        // second try, systemd would not try them again.
        after.push_str(&format!("Wants={n}\nAfter={n}\nPartOf={n}\n"));
    }
    if matches!(unit.role, AppRole::Web | AppRole::Worker { .. }) {
        for index in 0..app.services.len() {
            after.push_str(&format!("After={}\n", sibling(&AppRole::Service { index })));
        }
    }
    let app_label = format!("{} app {}", kind_label(app.kind), app.name);
    let what = match &unit.role {
        AppRole::Web => app_label,
        AppRole::Network => format!("network of {app_label}"),
        AppRole::Service { .. } => format!("service {} of {app_label}", unit.label),
        _ => format!("worker {} of {app_label}", unit.label),
    };
    let log_name = match unit.role {
        AppRole::Web => &app.name,
        _ => &unit.label,
    };
    // The network cannot go while others use it.
    let others = match unit.role {
        AppRole::Network => "--depend ",
        _ => "",
    };
    let remove = |secs: u32| {
        format!(
            "/usr/bin/podman rm --force --ignore {others}--time={secs} {}",
            container.name
        )
    };
    Ok(format!(
        "[Unit]\n\
Description=CocoPanel {what} of {account}\n\
After={slice}\n\
Requires={slice}\n\
{after}\
RequiresMountsFor={home_dir}\n\
{UNIT_LIFE}\
\n\
[Service]\n\
Type=notify\n\
NotifyAccess=all\n\
Delegate=yes\n\
KillMode=mixed\n\
Slice={app_slice}\n\
User={account}\n\
Group={account}\n\
{sandbox}\
SyslogIdentifier={log_name}\n\
{LOG_LIMIT}\
{BEFORE_SITES}\
{guard}\
ExecStart={start}\n\
ExecStop={stop}\n\
ExecStopPost=-{clean}\n\
Restart=always\n\
RestartSec=5s\n\
RestartPreventExitStatus={NOT_INSTALLED}\n\
SuccessExitStatus=143\n\
TimeoutStartSec=10min\n\
TimeoutStopSec=30s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        account = rec.account,
        slice = paths.slice_name,
        app_slice = app.slice_name(&rec.account),
        home_dir = paths.home_dir,
        sandbox = container_sandbox(policy, paths, rec),
        start = unit_command(&container.command_line(true)),
        stop = remove(10),
        clean = remove(5),
    ))
}

fn render_schedule_timer(rec: &AccountRecord, app: &AppSpec, unit: &AppUnitPaths) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel scheduler of Laravel app {name} of {account}, every minute\n\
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
            proxy_set_header X-Forwarded-Proto $coco_scheme;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $coco_connection;
            proxy_read_timeout 300s;
            proxy_pass http://{upstream};
        }}
"#
    )
}

/// Serves the files a build made. A page is a file, a `.html` file or a
/// folder with an index. What is none of them gets the site's own 404 page;
/// a site without one is a single page that reads the address by itself.
fn static_locations(app: &AppSpec, site: &str) -> String {
    let fallback = format!("@coco_files_{}", app.name.replace('-', "_"));
    let (at, strip) = match app.path.as_str() {
        "/" => ("", String::new()),
        p => (
            p,
            format!(
                "            rewrite ^{}(/.*)$ $1 break;\n",
                p.replace('.', "\\.")
            ),
        ),
    };
    let first = match at {
        "" => String::new(),
        p => format!("        location = {p} {{ return 301 {p}/; }}\n"),
    };
    format!(
        r#"{first}        location ^~ {at}/ {{
            root {site};
            location ~ /\.(?!well-known(?:/|$)) {{ return 404; }}
            location ~* \.(?:php\d?|phtml|phps|phar)(?:/|$) {{ return 403; }}
{strip}            try_files $uri/index.html $uri.html $uri {fallback};
        }}
        location {fallback} {{
            root {site};
            error_page 404 {at}/404.html;
            if (-f $document_root/404.html) {{ return 404; }}
            try_files /index.html =404;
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
        if a.kind == AppKind::Static {
            let site = format!("{}/{}/{STATIC_SITE}", paths.home_dir, a.root);
            out.push_str(&static_locations(a, &site));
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;

    pub(crate) fn policy() -> AgentPolicy {
        let mut p = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        p.manage_containers = true;
        p.plans.get_mut("starter").unwrap().max_containers = 4;
        p
    }

    fn starter(p: &AgentPolicy) -> &PlanPolicy {
        &p.plans["starter"]
    }

    pub(crate) fn app() -> AppSpec {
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
            octane: false,
            version: None,
            image: None,
            port: None,
            entrypoint: vec![],
            user: String::new(),
            workdir: String::new(),
            volumes: vec![],
            services: vec![],
            limits: None,
        }
    }

    /// A blog with a database beside it.
    fn blog() -> AppSpec {
        AppSpec {
            name: "my-blog".into(),
            kind: AppKind::Container,
            root: "apps/blog".into(),
            startup: String::new(),
            image: Some("ghost:5".into()),
            port: Some(2368),
            env: BTreeMap::from([("url".to_string(), "https://a.example/ $x".to_string())]),
            volumes: serde_json::from_str(r#"[{"From":"content","To":"/var/lib/ghost/content"}]"#)
                .unwrap(),
            services: serde_json::from_str(
                r#"[{"Name":"db","Image":"mysql:8.4","Env":{"MYSQL_ROOT_PASSWORD":"s3cret"},
                     "Volumes":[{"From":"db","To":"/var/lib/mysql"}],"Limits":{"MemoryMiB":256}}]"#,
            )
            .unwrap(),
            ..app()
        }
    }

    pub(crate) fn rust_app() -> AppSpec {
        AppSpec {
            name: "api".into(),
            kind: AppKind::Rust,
            root: "apps/api".into(),
            startup: "shop-api".into(),
            path: "/api".into(),
            ..app()
        }
    }

    pub(crate) fn laravel_app() -> AppSpec {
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

    pub(crate) fn worker(name: &str, run: &[&str], processes: u8) -> WorkerSpec {
        WorkerSpec {
            name: name.into(),
            run: run.iter().map(|s| s.to_string()).collect(),
            processes,
        }
    }

    pub(crate) fn record(php: Option<&str>, apps: Vec<AppSpec>) -> AccountRecord {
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
                octane: true,
                ..app()
            },
            AppSpec {
                args: vec!["x".into()],
                ..laravel_app()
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
    fn checks_frameworks_versions_and_static_sites() {
        let next = AppSpec {
            startup: String::new(),
            ..app()
        };
        for ok in [
            next.clone(),
            AppSpec {
                startup: "start:prod".into(),
                ..app()
            },
            AppSpec {
                version: Some("24".into()),
                volumes: serde_json::from_str(r#"[{"From":"~/uploads","To":"/uploads"}]"#).unwrap(),
                ..next.clone()
            },
            AppSpec {
                kind: AppKind::Static,
                startup: "dist/shop/browser".into(),
                version: Some("22.22.3".into()),
                ..app()
            },
            // Nobody's visitors: a bot.
            AppSpec {
                domain: String::new(),
                ..next.clone()
            },
        ] {
            ok.validate().unwrap();
        }
        // A framework wants a port number, a server file can take a path.
        assert!(next.needs_port() && !app().needs_port());
        for (bad, why) in [
            (
                AppSpec {
                    args: vec!["x".into()],
                    ..next.clone()
                },
                "only a startup file takes arguments",
            ),
            (
                AppSpec {
                    version: Some("24-alpine; x".into()),
                    ..next.clone()
                },
                "is not a version",
            ),
            (
                AppSpec {
                    version: Some("24".into()),
                    listen: Some(Listen::Socket),
                    ..next.clone()
                },
                "listens on a port",
            ),
            (
                AppSpec {
                    version: Some("1.90".into()),
                    ..rust_app()
                },
                "only Node.js and Python",
            ),
            (
                AppSpec {
                    volumes: blog().volumes,
                    ..next.clone()
                },
                "only an app in a container has volumes",
            ),
            (
                AppSpec {
                    image: Some("ghost".into()),
                    ..next.clone()
                },
                "settings of a container",
            ),
            (
                AppSpec {
                    domain: String::new(),
                    path: "/api".into(),
                    ..next.clone()
                },
                "a path needs a domain",
            ),
            (
                AppSpec {
                    kind: AppKind::Static,
                    startup: "../x".into(),
                    ..app()
                },
                "the folder the build makes",
            ),
            (
                AppSpec {
                    kind: AppKind::Static,
                    startup: String::new(),
                    workers: vec![worker("w", &["x.js"], 1)],
                    ..app()
                },
                "nothing runs",
            ),
        ] {
            let e = bad.validate().unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn checks_containers() {
        blog().validate().unwrap();
        let with = |change: fn(&mut AppSpec)| {
            let mut a = blog();
            change(&mut a);
            a.validate()
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        // Its own image, a private database, no visitors.
        assert_eq!(with(|a| a.image = None), "");
        assert_eq!(
            with(|a| {
                a.domain = String::new();
                a.port = None;
            }),
            ""
        );
        assert_eq!(with(|a| a.services[0].name = "blog_db".into()), "");
        for (change, why) in [
            (
                (|a| a.port = None) as fn(&mut AppSpec),
                "on which port the image listens",
            ),
            (
                |a| a.image = Some("-x".into()),
                "is not the name of an image",
            ),
            (|a| a.startup = "server.js".into(), "has no startup file"),
            (|a| a.user = "a b".into(), "container's user"),
            (|a| a.services[0].name = "my-blog".into(), "not the app's"),
            (|a| a.services[0].name = "DB".into(), "service DB"),
            (|a| a.services[0].name = "_run".into(), "service _run"),
            (|a| a.services[0].image = String::new(), "service db"),
            (
                |a| a.services[0].volumes[0].to = "/proc".into(),
                "service db",
            ),
            (
                |a| a.services.push(a.services[0].clone()),
                "two parts of the app are named db",
            ),
            (
                |a| a.services[0].name = "network".into(),
                "two parts of the app are named network",
            ),
            (
                |a| {
                    a.services[0].name = "jobs-1".into();
                    a.workers = vec![worker("jobs", &["node", "jobs.js"], 1)];
                },
                "two parts of the app are named jobs-1",
            ),
            (|a| a.php = Some("8.4".into()), "Laravel settings"),
        ] {
            let e = with(change);
            assert!(e.contains(why), "{why}: {e}");
        }
    }

    #[test]
    fn plans_say_how_many_containers_and_how_much() {
        let p = policy();
        let rec = record(Some("8.4"), vec![]);
        let check = |p: &AgentPolicy, apps: Vec<AppSpec>| {
            validate_apps(p, starter(p), &rec, &apps)
                .map_err(|e| e.to_string())
                .err()
                .unwrap_or_default()
        };
        assert_eq!(check(&p, vec![blog()]), "");
        let many = AppSpec {
            workers: vec![worker("jobs", &["node", "jobs.js"], 3)],
            ..blog()
        };
        assert_eq!(
            check(&p, vec![many]),
            "these are 5 containers, and this plan allows 4"
        );
        let heavy = AppSpec {
            limits: Some(AppLimits {
                memory_mib: 4096,
                ..Default::default()
            }),
            ..app()
        };
        assert!(check(&p, vec![heavy]).starts_with("shop: a limit is 32 to 512 MiB of memory"));
        // A plan without containers still has other versions of Node.js; a
        // server without Podman has neither.
        let next = AppSpec {
            startup: String::new(),
            version: Some("24".into()),
            ..app()
        };
        let mut none = policy();
        none.plans.get_mut("starter").unwrap().max_containers = 0;
        assert_eq!(check(&none, vec![blog()]), "this plan has no containers");
        assert_eq!(check(&none, vec![next.clone()]), "");
        none.manage_containers = false;
        assert!(check(&none, vec![next]).starts_with("this server runs no containers"));
    }

    #[test]
    fn every_app_has_limits_of_its_own() {
        let p = policy();
        let own = AppSpec {
            limits: Some(AppLimits {
                memory_mib: 128,
                cpu_percent: 50,
                processes: 40,
            }),
            ..app()
        };
        let rec = record(
            None,
            vec![
                AppSpec {
                    path: "/api".into(),
                    name: "shop-api".into(),
                    ..app()
                },
                own,
            ],
        );
        let paths = AccountPaths::for_account(&p, &rec);
        let out = |i: usize| render_app(&p, starter(&p), &paths, &rec, &rec.apps[i]).unwrap();
        // Dashes nest slices, so the app's own are underscores.
        let usual = out(0);
        let (path, slice) = usual.slice.unwrap();
        assert_eq!(path, "/etc/systemd/system/coco-acct-alice-shop_api.slice");
        // Less than makes the kernel slow down the whole account (384 of
        // 512 MiB), and three quarters of its 128 processes.
        assert!(
            slice.contains("MemoryMax=384M\nCPUQuota=100%\nTasksMax=96\n"),
            "{slice}"
        );
        assert!(usual.units[0]
            .service
            .contains("Slice=coco-acct-alice-shop_api.slice\n"));
        let own = out(1);
        assert!(own
            .slice
            .unwrap()
            .1
            .contains("MemoryMax=128M\nCPUQuota=50%\nTasksMax=40\n"));
        assert!(own.units[0].service.contains("MemoryMax=128M\n"));
        assert_eq!(paths.app_slices.len(), 2);
        assert!(paths.containers_unit.is_none());
    }

    #[test]
    fn frameworks_start_the_way_they_were_built() {
        let p = policy();
        let next = AppSpec {
            startup: String::new(),
            ..app()
        };
        let newer = AppSpec {
            name: "new".into(),
            path: "/new".into(),
            version: Some("24".into()),
            workers: vec![worker("jobs", &["jobs.js"], 1)],
            ..next.clone()
        };
        let rec = record(None, vec![next, newer]);
        let paths = AccountPaths::for_account(&p, &rec);
        let out = |i: usize| render_app(&p, starter(&p), &paths, &rec, &rec.apps[i]).unwrap();
        let here = out(0).units.remove(0).service;
        assert!(here.contains("Environment=PORT=12000\nEnvironment=HOST=127.0.0.1\n"));
        assert!(here.contains("coco-node 127.0.0.1 \"\"\n"), "{here}");
        assert!(here.contains(
            "Environment=NODE_ENV=production\nEnvironment=NG_ALLOWED_HOSTS=alice.example.test,www.alice.example.test\n"
        ));
        assert!(here.contains("RestartPreventExitStatus=78\n"));
        // Several starts within seconds do not leave an app off for good.
        for unit in out(0).units.iter().chain(&out(1).units) {
            assert!(unit.service.contains(UNIT_LIFE), "{}", unit.service);
        }
        // On one line, whatever the script has in it.
        assert_eq!(here.matches("ExecStart=").count(), 1);

        let there = out(1);
        assert!(there.envs[0].for_podman);
        let web = &there.units[0].service;
        for want in [
            "Type=notify\nNotifyAccess=all\nDelegate=yes\n",
            "Wants=coco-containers-alice.service\nAfter=coco-containers-alice.service\n",
            "Wants=coco-app-ports.service\n",
            "docker.io/library/node:24-slim \"\" \"\" 1 /home/alice/apps/shop /home/alice/apps/shop rw ",
            " --name=new --replace --rm --cgroups=split ",
            " --memory=384m ",
            " --publish=127.0.0.1:12001:3000/tcp ",
            " --env=PORT=3000 ",
            " --env=HOSTNAME=0.0.0.0 ",
            " coco-node 0.0.0.0 \"\"\n",
            "ExecStop=/usr/bin/podman rm --force --ignore --time=10 new\n",
            "NoNewPrivileges=yes\n",
            "Slice=coco-acct-alice-new.slice\n",
        ] {
            assert!(web.contains(want), "{want}\n{web}");
        }
        let jobs = &there.units[1].service;
        assert!(jobs.contains(" --name=new_jobs-1 ") && !jobs.contains("--publish"));
        assert!(jobs.contains("node:24-slim node /home/alice/apps/shop/jobs.js\n"));
        assert_eq!(
            paths.containers_unit.unwrap().0,
            "coco-containers-alice.service"
        );
    }

    #[test]
    fn containers_of_an_app_share_one_network() {
        let p = policy();
        let rec = record(None, vec![blog()]);
        let paths = AccountPaths::for_account(&p, &rec);
        let out = render_app(&p, starter(&p), &paths, &rec, &rec.apps[0]).unwrap();
        let names: Vec<&str> = out
            .units
            .iter()
            .map(|u| u.paths.service_name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "coco-app-alice-my-blog_network.service",
                "coco-app-alice-my-blog_db.service",
                "coco-app-alice-my-blog.service",
            ]
        );
        let (network, db, web) = (
            &out.units[0].service,
            &out.units[1].service,
            &out.units[2].service,
        );
        // Only the network has the port, and only there do the names mean
        // the app's own address.
        assert!(network.contains(" --publish=127.0.0.1:12000:2368/tcp "));
        assert!(network.contains(" --add-host=db:127.0.0.1 "));
        assert!(network.contains("ExecStopPost=-/usr/bin/podman rm --force --ignore --depend "));
        assert!(network.contains("--volume=/usr/bin/catatonit:/coco-network:ro"));
        assert!(network.contains(" localhost/coco-network:latest\n") && !network.contains("ghost"));
        for (unit, env) in [
            (db, "/etc/coco/apps/alice-my-blog_db.env"),
            (web, "/etc/coco/apps/alice-my-blog.env"),
        ] {
            assert!(unit.contains(" --network=container:my-blog_network "));
            assert!(!unit.contains("--publish") && !unit.contains("coco-app-ports"));
            assert!(unit.contains(&format!(" --env-file={env} ")), "{unit}");
            assert!(unit.contains("PartOf=coco-app-alice-my-blog_network.service\n"));
            assert!(!unit.contains("Requires=coco-app") && !unit.contains("--depend"));
        }
        assert!(db.contains(" --memory=256m ") && web.contains(" --memory=384m "));
        assert!(db.contains("/home/alice/apps/blog/db /var/lib/mysql rw "));
        assert!(web.contains("After=coco-app-alice-my-blog_db.service\n"));
        assert!(web.contains(" --env=PORT=2368 docker.io/library/ghost:5\n"));
        // Values are as the owner typed them, and only in the files.
        assert_eq!(out.envs[0].text, "url=https://a.example/ $x\n");
        assert_eq!(out.envs[1].text, "MYSQL_ROOT_PASSWORD=s3cret\n");
        for u in &out.units {
            assert!(!u.service.contains("s3cret") && !u.service.contains("a.example/"));
        }
        let conf = render_app_locations(&paths, &rec, "alice.example.test").unwrap();
        assert!(conf.contains("proxy_pass http://127.0.0.1:12000;"));
    }

    #[test]
    fn static_sites_are_files_and_nothing_runs() {
        let p = policy();
        let site = AppSpec {
            kind: AppKind::Static,
            startup: String::new(),
            ..app()
        };
        let docs = AppSpec {
            name: "the-docs".into(),
            root: "apps/docs".into(),
            path: "/v1.0".into(),
            ..site.clone()
        };
        let rec = record(None, vec![site, docs]);
        let paths = AccountPaths::for_account(&p, &rec);
        let out = render_app(&p, starter(&p), &paths, &rec, &rec.apps[0]).unwrap();
        assert!(out.units.is_empty() && out.slice.is_none());
        assert!(rec.app_ports.is_empty() && paths.app_slices.is_empty());
        let conf = render_app_locations(&paths, &rec, "alice.example.test").unwrap();
        for want in [
            "        location ^~ / {\n            root /home/alice/apps/shop/.coco-site;\n",
            "location ~ /\\.(?!well-known(?:/|$)) { return 404; }",
            "        location = /v1.0 { return 301 /v1.0/; }\n        location ^~ /v1.0/ {\n",
            "            rewrite ^/v1\\.0(/.*)$ $1 break;\n",
            "try_files $uri/index.html $uri.html $uri @coco_files_the_docs;",
            "            error_page 404 /v1.0/404.html;\n",
        ] {
            assert!(conf.contains(want), "{want}\n{conf}");
        }
        assert!(!conf.contains("proxy_pass"));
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
            validate_apps(&p, starter(&p), &rec, &apps)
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
        assert!(validate_apps(&p, starter(&p), &no_php, &[laravel_app()])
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
        let out = render_app(&p, starter(&p), &paths, &rec, &rec.apps[0]).unwrap();
        assert_eq!(out.envs[0].path, "/etc/coco/apps/alice-api.env");
        assert!(!out.envs[0].for_podman);
        let web = &out.units[0];
        assert_eq!(web.paths.service_name, "coco-app-alice-api.service");
        for line in [
            "Description=CocoPanel Rust app api of alice\n",
            "User=alice\n",
            "Slice=coco-acct-alice-api.slice\nMemoryMax=384M\n",
            "Requires=coco-acct-alice.slice\n",
            "PrivateTmp=disconnected\n",
            "ProtectSystem=strict\n",
            "NoNewPrivileges=yes\n",
            "WorkingDirectory=/home/alice/apps/api\n",
            "Environment=PORT=12000\n",
            "Environment=ROCKET_ADDRESS=127.0.0.1\n",
            "Environment=ROCKET_PORT=12000\n",
            "Environment=LEPTOS_SITE_ADDR=127.0.0.1:12000\n",
            "EnvironmentFile=-/etc/coco/apps/alice-api.env\n",
            // It waits for the rules around its port.
            "After=coco-app-ports.service\n",
            // systemd expands nothing in the owner's arguments.
            "ExecStart=/home/alice/apps/api/target/release/shop-api start \"--name=50%% $$HOME \\\"x\\\"\"\n",
            "Restart=on-failure\n",
        ] {
            assert!(web.service.contains(line), "{line}\n{}", web.service);
        }
        let jobs = &out.units[1];
        assert_eq!(jobs.paths.service_name, "coco-app-alice-api_jobs-1.service");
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
            .find(|l| l.starts_with("ExecStartPre=+/bin/sh -c \"nft -t list table inet coco_apps "))
            .unwrap();
        assert!(guard.contains("stat -c %%u \\\"/proc/$$pid\\\""), "{guard}");
        assert!(guard.ends_with("\\nexit 0\" coco-port-guard 12000 40000 40000 49999 100000"));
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
        let out = render_app(&p, starter(&p), &paths, &rec, &rec.apps[0]).unwrap();
        let unit = &out.units[0].service;
        assert!(unit.contains("Environment=PORT=/run/coco-accounts/alice/app-api.sock\n"));
        assert!(unit.contains("ExecStart=/home/alice/apps/api/bin/shop\n"));
        assert!(!unit.contains("coco-app-ports") && !unit.contains("ROCKET"));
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
            render_app(&p, starter(&p), &paths, &rec, &rec.apps[i])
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
        let out = render_app(&p, starter(&p), &paths, &rec, &rec.apps[0]).unwrap();
        let names: Vec<&str> = out
            .units
            .iter()
            .map(|u| u.paths.service_name.as_str())
            .collect();
        // No web service: its pages run in PHP-FPM. No settings file: it
        // has its own .env.
        assert!(out.envs.is_empty());
        assert_eq!(
            names,
            [
                "coco-app-alice-site_queue-1.service",
                "coco-app-alice-site_queue-2.service",
                "coco-app-alice-site_websockets.service",
                "coco-app-alice-site_schedule.service",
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
            "ExecStart=/bin/sh -c \"\\\"$$@\\\" &\" coco-schedule /usr/bin/php8.4 /home/alice/apps/site/artisan schedule:run\n"
        ), "{}", schedule.service);
        assert!(!schedule.service.contains("[Install]"));
        let timer = schedule.timer.as_ref().unwrap();
        assert!(timer.contains("OnCalendar=*-*-* *:*:00\n"));
        assert!(timer.contains("Unit=coco-app-alice-site_schedule.service\n"));
        assert_eq!(
            schedule.paths.control_name(),
            "coco-app-alice-site_schedule.timer"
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
        let owners = [(12001, 40001), (12000, 40000)];
        let rules = render_port_rules(range, uids, &[2095, 6379, 2095], &owners);
        assert!(rules.contains("elements = { 12000 . 40000, 12001 . 40001 }\n"));
        assert!(rules.contains("iifname != \"lo\" tcp dport 12000-14999"));
        // Accounts, and the users of their containers.
        assert!(rules.contains("meta skuid 40000-49999 jump hosting\n"));
        assert!(rules.contains("meta skuid 100000-4294967294 jump hosting\n"));
        assert!(rules.contains("tcp dport { 2095, 6379 } tcp flags"));
        // An empty set still refuses every account.
        assert!(!render_port_rules(range, uids, PRIVATE_PORTS, &[]).contains("elements"));
        assert!(render_ports_unit("/etc/coco/app-ports.nft")
            .contains("ExecStart=/usr/sbin/nft -f /etc/coco/app-ports.nft\n"));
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
        let blog = r#"{"Name":"blog","Kind":"container","Root":"apps/blog","Startup":"","Domain":"alice.example.test","Path":"/","Env":{"url":"https://alice.example.test"},"Enabled":true,"Args":["node","index.js"],"Image":"ghost:5","Port":2368,"Entrypoint":["/bin/sh"],"User":"node","Workdir":"/app","Volumes":[{"From":"content","To":"/content"},{"From":"~/shared","To":"/shared","ReadOnly":true}],"Services":[{"Name":"db","Image":"mysql:8.4","Args":["--verbose"],"Env":{"A":"b"},"Volumes":[{"From":"db","To":"/var/lib/mysql"}],"Limits":{"MemoryMiB":256,"CPUPercent":0,"Processes":0}}],"Limits":{"MemoryMiB":512,"CPUPercent":50,"Processes":100}}"#;
        let a: AppSpec = serde_json::from_str(blog).unwrap();
        a.validate().unwrap();
        assert_eq!(serde_json::to_string(&a).unwrap(), blog);
        let next = r#"{"Name":"next","Kind":"node","Root":"apps/next","Startup":"","Domain":"alice.example.test","Path":"/","Env":{},"Enabled":true,"Version":"24"}"#;
        let a: AppSpec = serde_json::from_str(next).unwrap();
        assert!(a.validate().is_ok() && a.needs_port() && a.uses_podman());
        assert_eq!(serde_json::to_string(&a).unwrap(), next);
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
            out.matches("proxy_pass http://unix:/run/coco-accounts/alice/app-shop.sock;")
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
