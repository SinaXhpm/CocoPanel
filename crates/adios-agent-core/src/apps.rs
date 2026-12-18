//! Node.js and Python web apps (cPanel's "Setup Node.js App" and "Setup
//! Python App"). Each app is a systemd service run as the account's user in
//! its slice, with the same sandbox as the account's PHP. It listens on a
//! Unix socket in the account's run folder, given in `PORT` (Node's
//! `listen()` takes a path; gunicorn binds to `unix:`), and the account's
//! own web server passes one path of a domain to it.

use crate::render::{AccountPaths, TENANT_PRIVATE_TMP};
use crate::state::AccountRecord;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Apps one account may have.
pub const MAX_APPS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Node,
    Python,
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
    pub startup: String,
    /// One of the account's domains, and the path of it the app answers.
    pub domain: String,
    #[serde(default = "default_url_path")]
    pub path: String,
    /// Extra environment variables. `PORT` is the app's socket.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_url_path() -> String {
    "/".into()
}
fn default_true() -> bool {
    true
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

impl AppSpec {
    pub fn validate(&self) -> Result<()> {
        if !is_name(&self.name) {
            return Err("an app name is 1 to 32 lowercase letters, digits and dashes".into());
        }
        if !is_rel_path(&self.root) {
            return Err("the app folder must be a folder in the home, such as apps/shop".into());
        }
        match self.kind {
            AppKind::Node => {
                if !is_rel_path(&self.startup)
                    || ![".js", ".mjs", ".cjs"]
                        .iter()
                        .any(|e| self.startup.ends_with(e))
                {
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
        }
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
        Ok(())
    }

    /// The systemd unit of an account's app.
    pub fn unit_name(&self, account: &str) -> String {
        format!("adios-app-{account}-{}.service", self.name)
    }

    pub fn socket(&self, paths: &AccountPaths) -> String {
        format!("{}/app-{}.sock", paths.run_dir, self.name)
    }
}

/// Checks an account's whole list: each app, unique names, one app per
/// domain path, and domains the account has.
pub fn validate_apps(rec: &AccountRecord, apps: &[AppSpec]) -> Result<()> {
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
            .any(|d| d.domain == a.domain && d.kind != crate::protocol::DomainKind::Redirect)
        {
            return Err(format!("{} is not a website of this account", a.domain).into());
        }
    }
    Ok(())
}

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

/// The app's systemd service, sandboxed like the account's PHP.
pub fn render_app_service(
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
    env_file: &str,
) -> String {
    let sock = app.socket(paths);
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let (what, start) = match app.kind {
        AppKind::Node => (
            "Node.js",
            format!("Environment=NODE_ENV=production\nExecStart=/usr/bin/node {dir}/{}\n", app.startup),
        ),
        // A virtual environment made by "install" sees the system's
        // gunicorn too (--system-site-packages).
        AppKind::Python => (
            "Python",
            format!(
                "ExecStart=/bin/sh -c 'if [ -x .venv/bin/python ]; then exec .venv/bin/python -m gunicorn \"$$@\"; else exec /usr/bin/gunicorn \"$$@\"; fi' gunicorn --bind unix:{sock} --umask 0077 --workers 2 --threads 4 --access-logfile - {}\n",
                app.startup
            ),
        ),
    };
    format!(
        "[Unit]\n\
Description=AdiosPanel {what} app {name} of {account}\n\
After={slice}\n\
Requires={slice}\n\
RequiresMountsFor={home_dir}\n\
\n\
[Service]\n\
Type=simple\n\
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
Environment=PORT={sock}\n\
EnvironmentFile=-{env_file}\n\
ExecStartPre=/bin/rm -f {sock}\n\
{start}\
Restart=on-failure\n\
RestartSec=5s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        name = app.name,
        account = rec.account,
        slice = paths.slice_name,
        home_dir = paths.home_dir,
        run_dir = paths.run_dir,
        private_tmp = TENANT_PRIVATE_TMP,
    )
}

/// The account web server's locations for one domain's apps. An app at
/// `/api` gets `/api` and what is below `/api/`, not `/apix`.
pub fn render_app_locations(paths: &AccountPaths, apps: &[AppSpec], domain: &str) -> String {
    let mut out = String::new();
    for a in apps.iter().filter(|a| a.enabled && a.domain == domain) {
        let body = format!(
            "            proxy_http_version 1.1;\n\
            proxy_set_header Host $host;\n\
            proxy_set_header X-Real-IP $remote_addr;\n\
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
            proxy_set_header X-Forwarded-Proto $adios_scheme;\n\
            proxy_set_header Upgrade $http_upgrade;\n\
            proxy_set_header Connection $adios_connection;\n\
            proxy_read_timeout 300s;\n\
            proxy_pass http://unix:{sock};\n",
            sock = a.socket(paths),
        );
        if a.path == "/" {
            out.push_str(&format!("        location ^~ / {{\n{body}        }}\n"));
        } else {
            let p = &a.path;
            out.push_str(&format!(
                "        location = {p} {{\n{body}        }}\n        location ^~ {p}/ {{\n{body}        }}\n"
            ));
        }
    }
    out
}

/// What "install" runs in the app's folder as the account's user: `npm ci`
/// (or `npm install` without a lock file), or a virtual environment with
/// `requirements.txt`. Everything it prints goes to `.adios-install.log`
/// there, ending with `== exit <status>`.
pub fn install_script(kind: AppKind) -> String {
    let steps = match kind {
        AppKind::Node => {
            "if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi"
        }
        AppKind::Python => {
            "{ [ -d .venv ] || python3 -m venv --system-site-packages .venv; } && \
             if [ -f requirements.txt ]; then .venv/bin/pip install -r requirements.txt; fi"
        }
    };
    format!("{{ {steps}; }} > .adios-install.log 2>&1; echo \"== exit $?\" >> .adios-install.log")
}

#[cfg(test)]
mod tests {
    use super::*;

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
        }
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
        let bad: Vec<AppSpec> = vec![
            AppSpec {
                name: "Shop".into(),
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
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
    }

    /// Writes the units and web server configuration of a sample account
    /// for the live lab (ADIOS_APP_LAB=<dir>, account `adioslab`).
    #[test]
    #[ignore]
    fn writes_app_lab_files() {
        let Ok(dir) = std::env::var("ADIOS_APP_LAB") else {
            return;
        };
        let policy = crate::policy::AgentPolicy::from_json_bytes(
            &crate::policy::tests::sample_policy_json(),
        )
        .unwrap();
        let uid: u32 = std::env::var("ADIOS_APP_LAB_UID").unwrap().parse().unwrap();
        let mut rec: AccountRecord = serde_json::from_value(serde_json::json!({
            "account": "adioslab", "owner": "root", "uid": uid, "project": 100000,
            "domain": "lab.example.test", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": null, "htaccess": null, "force_https": false,
            "has_tls": false, "status": "active", "suspend_reason": "", "keep_dns": false,
            "generation": 1
        }))
        .unwrap();
        rec.apps = vec![
            AppSpec {
                env: BTreeMap::from([("GREETING".to_string(), "hello \"lab\"".to_string())]),
                domain: "lab.example.test".into(),
                ..app()
            },
            AppSpec {
                name: "api".into(),
                kind: AppKind::Python,
                root: "apps/api".into(),
                startup: "app:app".into(),
                domain: "lab.example.test".into(),
                path: "/api".into(),
                env: BTreeMap::new(),
                enabled: true,
            },
        ];
        validate_apps(&rec, &rec.apps).unwrap();
        let paths = AccountPaths::for_account(&policy, &rec);
        for (app, unit) in rec.apps.iter().zip(&paths.app_units) {
            std::fs::write(
                format!("{dir}/{}", unit.service_name),
                render_app_service(&paths, &rec, app, &unit.env_path),
            )
            .unwrap();
            std::fs::write(format!("{dir}/{}.env", app.name), render_env_file(app)).unwrap();
        }
        std::fs::write(
            format!("{dir}/nginx.conf"),
            crate::render::render_account_nginx_conf_with_cap(&paths, &rec, 8).unwrap(),
        )
        .unwrap();
        std::fs::write(
            format!("{dir}/install-node.sh"),
            install_script(AppKind::Node),
        )
        .unwrap();
        std::fs::write(
            format!("{dir}/install-python.sh"),
            install_script(AppKind::Python),
        )
        .unwrap();
    }

    #[test]
    fn app_paths_stop_at_their_segment() {
        let policy = crate::policy::AgentPolicy::from_json_bytes(
            &crate::policy::tests::sample_policy_json(),
        )
        .unwrap();
        let rec: AccountRecord = serde_json::from_value(serde_json::json!({
            "account": "alice", "owner": "root", "uid": 40000, "project": 100000,
            "domain": "alice.example.test", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": null, "htaccess": null, "force_https": false,
            "has_tls": false, "status": "active", "suspend_reason": "", "keep_dns": false,
            "generation": 1
        }))
        .unwrap();
        let paths = AccountPaths::for_account(&policy, &rec);
        let api = AppSpec {
            path: "/api".into(),
            ..app()
        };
        let out = render_app_locations(&paths, &[api], "alice.example.test");
        assert!(out.contains("location = /api {\n"), "{out}");
        assert!(out.contains("location ^~ /api/ {\n"));
        assert!(!out.contains("location ^~ /api {"));
        assert_eq!(
            out.matches("proxy_pass http://unix:/run/adios-accounts/alice/app-shop.sock;")
                .count(),
            2
        );
        assert_eq!(
            render_app_locations(&paths, &[app()], "other.example.test"),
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
