//! Laravel Octane: a Laravel project that stays in memory between requests
//! instead of being started for each one.
//!
//! FrankenPHP serves it: PHP and a web server in one program, started for
//! each such project as the account's user, in the app's slice and sandbox.
//! It listens on a socket in the account's run folder. The account's own
//! nginx still sends the files in `public` and passes it everything else, as
//! it does with PHP-FPM ([`render_locations`]).
//!
//! It runs without `artisan octane:start`. That would put a second PHP
//! process around it, and its admin interface on a TCP port without a
//! password, on a loopback address that all accounts share.
//!
//! The program brings a PHP of its own, whose version is that of the
//! release, not one of the server's. `artisan`, the queue and the scheduler
//! stay with the server's PHP. `deploy/frankenphp/frankenphp.sh` puts the
//! program on a server whose administrator wants it.

use crate::apps::{quoted_arg, unit_command, AppSpec};
use crate::containers::NOT_INSTALLED;
use crate::policy::PlanPolicy;
use crate::render::AccountPaths;
use crate::sitesettings::php_value;
use crate::state::AccountRecord;
use crate::Result;

/// Where `deploy/frankenphp/frankenphp.sh` puts the program and what it
/// reads, `deploy/frankenphp/Caddyfile`.
pub const FRANKENPHP: &str = "/usr/local/lib/coco/frankenphp";
pub const CADDYFILE: &str = "/usr/local/lib/coco/frankenphp.caddyfile";

/// After so many requests a worker starts again, so that what a project
/// leaks does not add up. The others answer in the meantime.
const MAX_REQUESTS: u32 = 500;

/// Before the first install there is nothing to start. The file that takes
/// the requests is Octane's own, which `octane:start` copies in the same way.
const START: &str = r#"for f in "$1" "$2" vendor/laravel/octane/bin/frankenphp-worker.php; do
  if [ ! -f "$f" ]; then echo "There is no $f yet: run install."; exit "$3"; fi
done
worker=frankenphp-worker.php
if [ ! -f public/$worker ]; then cp vendor/laravel/octane/src/Commands/stubs/$worker public/ || exit "$3"; fi
exec "$1" run --config "$2" --adapter caddyfile"#;

/// How many requests a project answers at once: as many as the plan gives
/// PHP, if the app's own memory limit has room for them.
pub fn workers(plan: &PlanPolicy, app: &AppSpec) -> Result<u32> {
    let room = app
        .limits_in(plan)
        .memory_mib
        .saturating_sub(plan.php_reserve_mib);
    let by_memory = room / plan.php_worker_mib.max(1);
    Ok(plan.php_max_children()?.min(by_memory).max(1))
}

/// The domain's PHP settings, as lines for the Caddyfile. Uploads, temporary
/// files and sessions stay in the home, as with PHP-FPM.
fn php_ini(paths: &AccountPaths, rec: &AccountRecord, app: &AppSpec) -> Result<String> {
    let dom = rec
        .all_domains()
        .into_iter()
        .find(|d| d.domain == app.domain)
        .ok_or_else(|| format!("{} is not a website of this account", app.domain))?;
    let tmp = &paths.tmp_dir;
    let own = php_value(rec, &dom)?;
    Ok(
        format!(
            "{own}\nupload_tmp_dir={tmp}\nsys_temp_dir={tmp}\nsession.save_path={tmp}/sessions"
        )
        .replace('=', " "),
    )
}

/// The variables and the start of the service that answers the project's
/// pages: lines for `[Service]`.
pub fn service_lines(
    plan: &PlanPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    app: &AppSpec,
) -> Result<(String, String)> {
    let dir = format!("{}/{}", paths.home_dir, app.root);
    let socket = app.socket(paths);
    let env: String = [
        ("APP_BASE_PATH", dir.clone()),
        ("APP_PUBLIC_PATH", format!("{dir}/public")),
        ("LARAVEL_OCTANE", "1".into()),
        ("MAX_REQUESTS", MAX_REQUESTS.to_string()),
        ("COCO_OCTANE_SOCKET", socket.clone()),
        ("COCO_OCTANE_WORKERS", workers(plan, app)?.to_string()),
        ("COCO_PHP_INI", php_ini(paths, rec, app)?),
    ]
    .iter()
    .map(|(k, v)| format!("Environment={}\n", quoted_arg(&format!("{k}={v}"), "%")))
    .collect();
    let start = [
        "/bin/sh",
        "-c",
        START,
        "coco-octane",
        FRANKENPHP,
        CADDYFILE,
        &NOT_INSTALLED.to_string(),
    ]
    .map(String::from);
    Ok((
        env,
        format!(
            "ExecStartPre=/bin/rm -f {socket}\nExecStart={}\n",
            unit_command(&start)
        ),
    ))
}

/// What the account's nginx passes to the project: every address that is no
/// file in `public`, which `@coco_front` gets.
///
/// `/` is a folder that is there, but the start page is the project's.
/// `/index.php/x` is another name of `/x`, as it is with PHP-FPM. The
/// headers with the visitor's address and scheme are set here, so a visitor
/// cannot choose them.
pub fn render_locations(socket: &str, seconds: u32) -> String {
    format!(
        r#"        location = / {{ try_files /.coco-none @coco_front; }}
        location ~ ^/index\.php(?:/|$) {{ rewrite ^/index\.php/*(.*)$ /$1 last; }}
        location @coco_front {{
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-Proto $coco_scheme;
            proxy_hide_header X-Powered-By;
            proxy_read_timeout {seconds}s;
            proxy_send_timeout {seconds}s;
            proxy_pass http://unix:{socket};
        }}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::tests::{laravel_app, policy, record};
    use crate::apps::{render_app, validate_apps};
    use crate::containers::AppLimits;
    use crate::render::render_account_nginx_conf_with_cap;
    use crate::sitesettings::SiteSettings;

    fn octane() -> AppSpec {
        AppSpec {
            octane: true,
            ..laravel_app()
        }
    }

    #[test]
    fn a_project_with_octane_has_a_service_for_its_pages() {
        let p = policy();
        let mut rec = record(Some("8.4"), vec![octane()]);
        rec.app_ports.insert("site".into(), 12000);
        rec.site_settings.insert(
            "alice.example.test".into(),
            SiteSettings {
                max_upload_mib: 100,
                max_seconds: 60,
                php: [("memory_limit".to_string(), "256M".to_string())].into(),
                ..Default::default()
            },
        );
        validate_apps(&p, &p.plans["starter"], &rec, &rec.apps).unwrap();
        let paths = AccountPaths::for_account(&p, &rec);
        let r = render_app(&p, &p.plans["starter"], &paths, &rec, &rec.apps[0]).unwrap();
        let labels: Vec<&str> = r.units.iter().map(|u| u.paths.label.as_str()).collect();
        assert_eq!(
            labels,
            ["web", "queue-1", "queue-2", "websockets", "schedule"]
        );
        let web = &r.units[0];
        assert_eq!(web.paths.service_name, "coco-app-alice-site.service");
        for line in [
            "User=alice\n",
            "Slice=coco-acct-alice-site.slice\n",
            "NoNewPrivileges=yes\n",
            "WorkingDirectory=/home/alice/apps/site\n",
            "Environment=APP_BASE_PATH=/home/alice/apps/site\n",
            "Environment=APP_PUBLIC_PATH=/home/alice/apps/site/public\n",
            "Environment=LARAVEL_OCTANE=1\n",
            "Environment=COCO_OCTANE_SOCKET=/run/coco-accounts/alice/app-site.sock\n",
            "Environment=COCO_OCTANE_WORKERS=3\n",
            "Environment=\"COCO_PHP_INI=upload_max_filesize 100M\\npost_max_size 101M\\nmax_execution_time 60\\nmax_input_time 60\\nmemory_limit 256M\\nupload_tmp_dir /home/alice/tmp\\nsys_temp_dir /home/alice/tmp\\nsession.save_path /home/alice/tmp/sessions\"\n",
            "ExecStartPre=/bin/rm -f /run/coco-accounts/alice/app-site.sock\n",
            " coco-octane /usr/local/lib/coco/frankenphp /usr/local/lib/coco/frankenphp.caddyfile 78\n",
            "RestartPreventExitStatus=78\n",
            "Restart=on-failure\n",
        ] {
            assert!(web.service.contains(line), "{line}\n{}", web.service);
        }
        // No port, no login-free admin interface, no second PHP around it.
        assert!(!web.service.contains("127.0.0.1") && !web.service.contains("artisan"));
        // The queue and the scheduler stay with the server's PHP.
        assert!(r.units[1].service.contains("ExecStart=/usr/bin/php8.4 "));
        // Its settings are the project's own .env, not a file of the panel.
        assert!(r.envs.is_empty());
    }

    #[test]
    fn as_many_requests_at_once_as_the_plan_gives_php() {
        let p = policy();
        let plan = &p.plans["starter"];
        let with = |memory_mib| AppSpec {
            limits: Some(AppLimits {
                memory_mib,
                ..Default::default()
            }),
            ..octane()
        };
        assert_eq!(workers(plan, &octane()).unwrap(), 3);
        // 64 MiB for the server itself and 64 for each worker.
        assert_eq!(workers(plan, &with(192)).unwrap(), 2);
        assert_eq!(workers(plan, &with(32)).unwrap(), 1);
    }

    #[test]
    fn nginx_sends_the_files_and_octane_the_pages() {
        let p = policy();
        let mut rec = record(Some("8.4"), vec![octane()]);
        rec.app_ports.insert("site".into(), 12000);
        let paths = AccountPaths::for_account(&p, &rec);
        let conf = render_account_nginx_conf_with_cap(&paths, &rec, 8).unwrap();
        let guard = "location ~ ^/(?!index\\.php(?:/|$)).*\\.php(?:/|$) { return 404; }\n";
        for line in [
            "root /home/alice/apps/site/public;\n",
            "location / { try_files $uri $uri/ @coco_front; }\n",
            "location = / { try_files /.coco-none @coco_front; }\n",
            "location ~ ^/index\\.php(?:/|$) { rewrite ^/index\\.php/*(.*)$ /$1 last; }\n",
            "proxy_pass http://unix:/run/coco-accounts/alice/app-site.sock;\n",
            "proxy_set_header X-Real-IP $remote_addr;\n",
            "proxy_set_header X-Forwarded-Proto $coco_scheme;\n",
            "location ~ /\\.(?!well-known(?:/|$)) { return 404; }\n",
            "location ^~ /app/ {\n",
            guard,
        ] {
            assert!(conf.contains(line), "{line}\n{conf}");
        }
        assert_eq!(conf.matches("location @coco_front {").count(), 1, "{conf}");
        assert!(!conf.contains("fastcgi_pass"), "{conf}");
        // Turned off, the pages are PHP-FPM's again.
        rec.apps[0].octane = false;
        let conf = render_account_nginx_conf_with_cap(&paths, &rec, 8).unwrap();
        assert!(conf.contains("fastcgi_pass") && !conf.contains("app-site.sock"));
    }

    #[test]
    fn its_pages_need_no_php_fpm() {
        let p = policy();
        let with = |octane| {
            let app = AppSpec {
                php: Some("8.3".into()),
                octane,
                ..laravel_app()
            };
            let paths = AccountPaths::for_account(&p, &record(Some("8.4"), vec![app]));
            let versions: Vec<String> = paths.php_pools.into_iter().map(|p| p.version).collect();
            versions
        };
        assert_eq!(with(false), ["8.3", "8.4"]);
        assert_eq!(with(true), ["8.4"]);
    }
}
