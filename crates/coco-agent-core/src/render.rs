use crate::cron::render_cron_units;
use crate::htaccess::plan_htaccess;
use crate::policy::{AgentPolicy, PlanPolicy};
use crate::protocol::DomainKind;
use crate::sitesettings::{php_value, site_names, Rewrite, SiteSettings};
use crate::ssh::render_sshd_account_dropin;
use crate::state::{AccountRecord, DomainEntry};
use crate::Result;
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhpPoolPaths {
    pub version: String,
    pub tag: String,
    pub socket: String,
    pub service_name: String,
    pub service_path: String,
    pub conf_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronUnitPaths {
    pub name: String,
    pub service_name: String,
    pub service_path: String,
    pub timer_name: String,
    pub timer_path: String,
}

/// The systemd unit of one part of an app, and the app's environment file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUnitPaths {
    pub app: String,
    pub role: crate::apps::AppRole,
    /// The part's name in the API: `web`, `queue-1`, `schedule`.
    pub label: String,
    pub service_name: String,
    pub service_path: String,
    /// Name and path of the timer that starts a scheduler.
    pub timer: Option<(String, String)>,
    pub env_path: String,
}

impl AppUnitPaths {
    /// The unit to start, stop and enable: the timer when there is one.
    pub fn control_name(&self) -> &str {
        self.timer
            .as_ref()
            .map_or(&self.service_name, |(name, _)| name)
    }
}

/// The slice around the parts of one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSlicePaths {
    pub app: String,
    pub name: String,
    pub path: String,
}

/// Derived, policy-rooted paths for one managed account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountPaths {
    pub home_dir: String,
    pub docroot_dir: String,
    pub logs_dir: String,
    pub tmp_dir: String,
    pub mail_dir: String,
    pub ssh_dir: String,
    pub authorized_keys_file: String,
    pub run_dir: String,
    pub web_socket: String,
    pub customer_nginx_group: String,
    pub php_pools: Vec<PhpPoolPaths>,
    pub cron_units: Vec<CronUnitPaths>,
    pub slice_name: String,
    pub slice_unit_path: String,
    pub web_service_name: String,
    pub web_service_path: String,
    pub account_nginx_conf_path: String,
    pub customer_vhost_path: String,
    pub web_access_file: String,
    pub sandbox_manifest_path: String,
    pub sshd_dropin_path: String,
    pub user_slice_dropin_path: String,
    /// The units of the account's apps, in the record's order, and the
    /// slices around them.
    pub app_units: Vec<AppUnitPaths>,
    pub app_slices: Vec<AppSlicePaths>,
    /// The files with the apps' variables.
    pub app_envs: Vec<String>,
    /// Name and path of the service that holds the account's container
    /// namespace (see `containers`), when an app needs it.
    pub containers_unit: Option<(String, String)>,
    /// The file manager's socket and its two units (see `filesvc`).
    pub files_socket: String,
    pub files_socket_name: String,
    pub files_socket_path: String,
    pub files_service_name: String,
    pub files_service_path: String,
    pub tls_dir: String,
    pub acme_webroot: String,
    pub customer_http_port: u16,
    pub customer_https_port: u16,
    /// Webmail's loopback port, for `webmail.<domain>`.
    pub webmail_http_port: u16,
    pub customer_ipv6: bool,
    /// The account's traffic-limit snippet (see [`traffic_snippet`]).
    pub traffic_snippet_path: String,
    /// The account's protected-folder password files.
    pub htpasswd_dir: String,
    /// Snuffleupagus rules for this account.
    pub php_guard_rules_path: String,
    /// Brute-force gate socket, when the guard is enabled in policy.
    pub guard_gate_socket: Option<String>,
    /// A path on the tenant volume; systemd applies `IO*Max=` to its disk.
    pub io_limit_path: String,
}

impl AccountPaths {
    pub fn for_account(policy: &AgentPolicy, rec: &AccountRecord) -> Self {
        let a = &rec.account;
        let home_dir = format!("{}/{a}", policy.home_base);
        let run_dir = format!("{}/{a}", policy.run_base);

        let mut versions = BTreeSet::new();
        for dom in rec.all_domains() {
            if dom.kind != DomainKind::Redirect {
                if let Some(ver) = dom.php_version {
                    versions.insert(ver);
                }
            }
        }
        // A Laravel project may use another version than its domain.
        versions.extend(
            rec.apps
                .iter()
                .filter(|app| app.enabled)
                .filter_map(|app| app.php_version(rec)),
        );
        let php_pools = versions
            .into_iter()
            .map(|version| {
                let tag = version.replace('.', "");
                PhpPoolPaths {
                    socket: format!("{run_dir}/php{tag}.sock"),
                    service_name: format!("coco-fpm-{a}-{tag}.service"),
                    service_path: format!("{}/coco-fpm-{a}-{tag}.service", policy.systemd_unit_dir),
                    conf_path: format!("{}/{a}-php{tag}.conf", policy.php_fpm_dir),
                    version,
                    tag,
                }
            })
            .collect();

        let cron_units = rec
            .cron_jobs
            .iter()
            .map(|job| CronUnitPaths {
                name: job.name.clone(),
                service_name: format!("coco-cron-{a}-{}.service", job.name),
                service_path: format!(
                    "{}/coco-cron-{a}-{}.service",
                    policy.systemd_unit_dir, job.name
                ),
                timer_name: format!("coco-cron-{a}-{}.timer", job.name),
                timer_path: format!(
                    "{}/coco-cron-{a}-{}.timer",
                    policy.systemd_unit_dir, job.name
                ),
            })
            .collect();

        let app_units = rec
            .apps
            .iter()
            .flat_map(|app| app.unit_paths(policy, a))
            .collect();

        let app_slices = rec
            .apps
            .iter()
            .filter_map(|app| app.slice_paths(policy, a))
            .collect();

        let app_envs = rec
            .apps
            .iter()
            .flat_map(|app| app.env_paths(policy, a))
            .collect();

        let containers_unit = rec.apps.iter().any(|app| app.uses_podman()).then(|| {
            let name = crate::containers::holder_unit(a);
            let path = format!("{}/{name}", policy.systemd_unit_dir);
            (name, path)
        });

        Self {
            docroot_dir: format!("{home_dir}/{}", rec.docroot_rel),
            logs_dir: format!("{home_dir}/logs"),
            tmp_dir: format!("{home_dir}/tmp"),
            mail_dir: format!("{home_dir}/mail"),
            ssh_dir: format!("{home_dir}/.ssh"),
            authorized_keys_file: format!("{home_dir}/.ssh/authorized_keys"),
            web_socket: format!("{run_dir}/web.sock"),
            php_pools,
            cron_units,
            slice_name: format!("coco-acct-{a}.slice"),
            slice_unit_path: format!("{}/coco-acct-{a}.slice", policy.systemd_unit_dir),
            web_service_name: format!("coco-web-{a}.service"),
            web_service_path: format!("{}/coco-web-{a}.service", policy.systemd_unit_dir),
            account_nginx_conf_path: format!("{}/{a}.conf", policy.account_nginx_dir),
            customer_vhost_path: format!("{}/{a}.conf", policy.customer_nginx_dir),
            web_access_file: format!("{}/{}", policy.web_access_dir, rec.project),
            sandbox_manifest_path: format!("{}/{a}.sandbox.json", policy.account_nginx_dir),
            sshd_dropin_path: format!("{}/50-coco-{a}.conf", policy.sshd_dropin_dir),
            user_slice_dropin_path: format!(
                "{}/user-{}.slice.d/50-coco.conf",
                policy.systemd_unit_dir, rec.uid
            ),
            app_units,
            app_slices,
            app_envs,
            containers_unit,
            files_socket: format!("{}/{a}.sock", policy.files_run_dir),
            files_socket_name: format!("coco-files-{a}.socket"),
            files_socket_path: format!("{}/coco-files-{a}.socket", policy.systemd_unit_dir),
            files_service_name: format!("coco-files-{a}.service"),
            files_service_path: format!("{}/coco-files-{a}.service", policy.systemd_unit_dir),
            tls_dir: policy.tls_dir.clone(),
            acme_webroot: policy.acme_webroot.clone(),
            customer_http_port: policy.customer_http_port,
            customer_nginx_group: policy.customer_nginx_group.clone(),
            customer_https_port: policy.customer_https_port,
            webmail_http_port: policy.webmail_http_port,
            customer_ipv6: policy.customer_ipv6,
            traffic_snippet_path: format!("{}/{a}.conf", policy.traffic_dir),
            htpasswd_dir: format!("{}/{a}", policy.htpasswd_dir),
            php_guard_rules_path: format!("{}/{a}.rules", policy.php_guard_dir),
            guard_gate_socket: policy.guard_gate_socket.clone(),
            io_limit_path: policy.home_base.clone(),
            home_dir,
            run_dir,
        }
    }

    pub fn tls_cert_and_key(&self, domain: &str) -> (String, String) {
        (
            format!("{}/{domain}/fullchain.pem", self.tls_dir),
            format!("{}/{domain}/privkey.pem", self.tls_dir),
        )
    }

    pub fn php_socket_for(&self, ver: &str) -> Option<&str> {
        self.php_pools
            .iter()
            .find(|p| p.version == ver)
            .map(|p| p.socket.as_str())
    }
}

/// Hard disk bandwidth and IOPS caps (cgroup `io.max`) on the tenant volume.
/// `IOWeight` alone only works with the BFQ scheduler or `io.cost`; these
/// limits work with every scheduler. systemd resolves the path to its disk.
fn render_io_limits(plan: &PlanPolicy, io_limit_path: &str) -> String {
    let mut out = String::new();
    if plan.io_read_mib_per_sec > 0 {
        out.push_str(&format!(
            "IOReadBandwidthMax={io_limit_path} {}M\n",
            plan.io_read_mib_per_sec
        ));
    }
    if plan.io_write_mib_per_sec > 0 {
        out.push_str(&format!(
            "IOWriteBandwidthMax={io_limit_path} {}M\n",
            plan.io_write_mib_per_sec
        ));
    }
    if plan.io_read_iops > 0 {
        out.push_str(&format!(
            "IOReadIOPSMax={io_limit_path} {}\n",
            plan.io_read_iops
        ));
    }
    if plan.io_write_iops > 0 {
        out.push_str(&format!(
            "IOWriteIOPSMax={io_limit_path} {}\n",
            plan.io_write_iops
        ));
    }
    out
}

/// Renders systemd slice limits for interactive SSH/SFTP user sessions (`user-<uid>.slice.d/50-coco.conf`).
/// logind places sessions in `user-<uid>.slice`, outside the account slice, so
/// they get the same plan limits there as a separate budget.
pub fn render_user_slice_dropin(
    paths: &AccountPaths,
    rec: &AccountRecord,
    plan: &PlanPolicy,
) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel session slice limits for {account} (uid={uid})\n\
\n\
[Slice]\n\
MemoryAccounting=yes\n\
MemoryHigh={mem_high}M\n\
MemoryMax={mem_max}M\n\
MemorySwapMax={swap_max}M\n\
CPUAccounting=yes\n\
CPUQuota={cpu_quota}%\n\
CPUWeight={cpu_weight}\n\
IOAccounting=yes\n\
IOWeight={io_weight}\n\
{io_limits}\
TasksAccounting=yes\n\
TasksMax={tasks_max}\n",
        account = rec.account,
        uid = rec.uid,
        mem_high = plan.memory_high_mib,
        mem_max = plan.memory_max_mib,
        swap_max = plan.swap_max_mib,
        cpu_quota = plan.cpu_quota_percent,
        cpu_weight = plan.cpu_weight,
        io_weight = plan.io_weight,
        io_limits = render_io_limits(plan, &paths.io_limit_path),
        tasks_max = plan.tasks_max,
    )
}

/// Renders reserved memory/CPU protection (`MemoryMin`, `CPUWeight`) for core host & panel services.
pub fn render_host_system_slice_dropin(mem_min_mib: u32, cpu_weight: u32) -> String {
    format!(
        "[Slice]\n\
MemoryAccounting=yes\n\
MemoryMin={mem_min}M\n\
CPUAccounting=yes\n\
CPUWeight={weight}\n",
        mem_min = mem_min_mib.max(64),
        weight = cpu_weight.clamp(100, 10000),
    )
}

pub fn render_systemd_slice(
    paths: &AccountPaths,
    rec: &AccountRecord,
    plan: &PlanPolicy,
) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel tenant slice for {account}\n\
Before=slices.target\n\
\n\
[Slice]\n\
MemoryAccounting=yes\n\
MemoryHigh={mem_high}M\n\
MemoryMax={mem_max}M\n\
MemorySwapMax={swap_max}M\n\
CPUAccounting=yes\n\
CPUQuota={cpu_quota}%\n\
CPUWeight={cpu_weight}\n\
IOAccounting=yes\n\
IOWeight={io_weight}\n\
{io_limits}\
TasksAccounting=yes\n\
TasksMax={tasks_max}\n",
        account = rec.account,
        mem_high = plan.memory_high_mib,
        mem_max = plan.memory_max_mib,
        swap_max = plan.swap_max_mib,
        cpu_quota = plan.cpu_quota_percent,
        cpu_weight = plan.cpu_weight,
        io_weight = plan.io_weight,
        io_limits = render_io_limits(plan, &paths.io_limit_path),
        tasks_max = plan.tasks_max,
    )
}

pub fn render_php_fpm_pool(
    paths: &AccountPaths,
    pool: &PhpPoolPaths,
    rec: &AccountRecord,
    plan: &PlanPolicy,
) -> Result<String> {
    render_php_fpm_pool_for_count(paths, pool, rec, plan, 1)
}

pub fn render_php_fpm_pool_for_count(
    paths: &AccountPaths,
    pool: &PhpPoolPaths,
    rec: &AccountRecord,
    plan: &PlanPolicy,
    active_pool_count: usize,
) -> Result<String> {
    let max_children = plan.php_max_children_for_pools(active_pool_count)?;
    Ok(format!(
        "[global]\n\
pid = {run_dir}/php{tag}.pid\n\
error_log = {logs_dir}/php{tag}-fpm-error.log\n\
; A reload lets running requests finish, for this long at most.\n\
process_control_timeout = 5s\n\
\n\
[{account}]\n\
user = {account}\n\
group = {account}\n\
listen = {php_sock}\n\
listen.owner = {account}\n\
listen.group = {account}\n\
listen.mode = 0600\n\
pm = ondemand\n\
pm.max_children = {max_children}\n\
pm.process_idle_timeout = 10s\n\
; Uploads, temp files and sessions stay in the home, inside the disk quota.\n\
; The system session folder is read-only in the sandbox.\n\
php_admin_value[upload_tmp_dir] = {tmp_dir}\n\
php_admin_value[sys_temp_dir] = {tmp_dir}\n\
php_value[session.save_path] = {tmp_dir}/sessions\n\
php_value[session.gc_probability] = 1\n",
        run_dir = paths.run_dir,
        tag = pool.tag,
        logs_dir = paths.logs_dir,
        account = rec.account,
        php_sock = pool.socket,
        tmp_dir = paths.tmp_dir,
    ))
}

/// Sandbox lines shared by units that run account code. `/tmp`, `/var/tmp`
/// and `/dev/shm` are private tmpfs mounts charged to the account's memory,
/// so they cannot fill the host disk or be seen by other accounts. SysV IPC
/// and POSIX message queues get their own namespace.
pub const TENANT_PRIVATE_TMP: &str = "PrivateTmp=disconnected\n\
PrivateIPC=yes\n\
TemporaryFileSystem=/dev/shm:mode=1777,nosuid,nodev\n";

pub fn render_php_fpm_service(
    paths: &AccountPaths,
    pool: &PhpPoolPaths,
    rec: &AccountRecord,
) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel PHP {php_ver} FPM for {account}\n\
After={slice}\n\
Requires={slice}\n\
RequiresMountsFor={home_dir}\n\
\n\
[Service]\n\
Type=simple\n\
Slice={slice}\n\
User={account}\n\
Group={account}\n\
RuntimeDirectory=coco-accounts/{account}\n\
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
ExecStartPre=/usr/sbin/php-fpm{php_ver}{guard} -t -y {conf}\n\
ExecStart=/usr/sbin/php-fpm{php_ver}{guard} --nodaemonize --fpm-config {conf}\n\
ExecReload=/bin/kill -USR2 $MAINPID\n\
Restart=on-failure\n\
RestartSec=2s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        php_ver = pool.version,
        account = rec.account,
        slice = paths.slice_name,
        home_dir = paths.home_dir,
        run_dir = paths.run_dir,
        conf = pool.conf_path,
        guard = php_guard_flag(paths, rec),
        private_tmp = TENANT_PRIVATE_TMP,
    )
}

/// `-d sp.configuration_file=...` when the account has PHP protection on.
/// The flag applies at startup, so `php-fpm -t` also checks the rules.
fn php_guard_flag(paths: &AccountPaths, rec: &AccountRecord) -> String {
    match &rec.php_guard {
        Some(p) if p.mode != coco_guard_core::phpguard::PhpGuardMode::Off => {
            format!(" -d sp.configuration_file={}", paths.php_guard_rules_path)
        }
        _ => String::new(),
    }
}

pub fn render_account_nginx_conf(paths: &AccountPaths, rec: &AccountRecord) -> Result<String> {
    render_account_nginx_conf_with_cap(paths, rec, 32)
}

pub fn render_account_nginx_conf_with_cap(
    paths: &AccountPaths,
    rec: &AccountRecord,
    max_entry_conns: u32,
) -> Result<String> {
    let entry_cap = max_entry_conns.max(4);
    let mut servers = String::new();
    let mut cache_maps = String::new();
    for (i, dom) in rec.all_domains().into_iter().enumerate() {
        if dom.kind == DomainKind::Redirect {
            continue;
        }
        // A Laravel project answers its whole domain: from the project's
        // public folder, with its own PHP version. The domain's folder and
        // .htaccess wait until it is gone.
        let laravel = crate::apps::laravel_site(rec, &dom.domain);
        let dom = match laravel {
            Some(app) => DomainEntry {
                docroot_rel: format!("{}/public", app.root),
                php_version: Some(
                    app.php_version(rec)
                        .ok_or_else(|| format!("choose a PHP version for {}", app.name))?,
                ),
                htaccess: None,
                ..dom
            },
            None => dom,
        };
        // An imported .htaccess was checked when it came in; what it says is
        // part of the site's settings.
        plan_htaccess(dom.htaccess.as_deref().unwrap_or("").as_bytes())?;
        let site = SiteSettings::of(rec, &dom);
        let on = |yes: bool| if yes { "on" } else { "off" };
        let mut pages = format!(
            "        index {};\n        autoindex {};\n        gzip {};\n",
            site.index_files.join(" "),
            on(site.directory_listing),
            on(site.compress),
        );
        if site.cache_days > 0 {
            let name = format!("$coco_cache_{i}");
            cache_maps.push_str(&format!(
                "    map $uri {name} {{ default off; \"~*\\.(?:css|m?js|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp4|webm|ogg|mp3|pdf)$\" {}d; }}\n",
                site.cache_days
            ));
            pages.push_str(&format!("        expires {name};\n"));
        }
        // What answers an address that is no file. An app on "/" answers
        // everything itself.
        let app_root = laravel.is_none()
            && rec
                .apps
                .iter()
                .any(|a| a.enabled && a.domain == dom.domain && a.path == "/");
        let page = match site.rewrite {
            _ if laravel.is_some() => Some("index.php"),
            Rewrite::Auto if dom.php_version.is_some() => Some("index.php"),
            Rewrite::SinglePage => Some("index.html"),
            _ => None,
        };
        let (front, controller) = match page {
            Some(page) => (
                "@coco_front",
                format!(
                    "        location @coco_front {{\n\
            if (!-f $document_root/{page}) {{ return 404; }}\n\
            rewrite ^ /{page} last;\n\
        }}\n"
                ),
            ),
            None => ("=404", String::new()),
        };
        let root_location = if app_root {
            String::new()
        } else {
            format!("        location / {{ try_files $uri $uri/ {front}; }}\n")
        };
        let fallback = root_location + &controller;
        let mut php_block = String::new();
        if laravel.is_some() {
            // Only Laravel's entry point runs; a script someone uploaded to
            // public/storage does not.
            php_block.push_str(
                "        location ~ ^/(?!index\\.php(?:/|$)).*\\.php(?:/|$) { return 404; }\n",
            );
        }
        if let Some(ref ver) = dom.php_version {
            let sock = paths
                .php_socket_for(ver)
                .ok_or("missing PHP-FPM socket for domain")?;
            let missing = format!("try_files $fastcgi_script_name {front};");
            // The script must be a file; what follows its name is PATH_INFO,
            // saved first because try_files clears it.
            php_block.push_str(&format!(
                "        location ~ \\.php(?:/|$) {{\n\
            fastcgi_split_path_info ^(.+?\\.php)(/.*)$;\n\
            set $coco_path_info $fastcgi_path_info;\n\
            {missing}\n\
            include /etc/nginx/fastcgi_params;\n\
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n\
            fastcgi_param PATH_INFO $coco_path_info;\n\
            fastcgi_param HTTPS $coco_https if_not_empty;\n\
            fastcgi_param REQUEST_SCHEME $coco_scheme;\n\
            fastcgi_param SERVER_PORT $coco_port;\n\
            fastcgi_param PHP_VALUE \"{php_value}\";\n\
            fastcgi_read_timeout {seconds}s;\n\
            fastcgi_send_timeout {seconds}s;\n\
            fastcgi_pass unix:{sock};\n\
        }}\n",
                php_value = php_value(rec, &dom)?,
                seconds = site.max_seconds + 10,
            ));
        }
        // A script PHP does not run would be sent as it is, passwords and
        // all.
        php_block.push_str(
            "        location ~* \\.(?:php\\d?|phtml|phps|phar)(?:/|$) { return 403; }\n",
        );
        let docroot = format!("{}/{}", paths.home_dir, dom.docroot_rel);
        let error_pages = rec
            .web_settings
            .get(&dom.domain)
            .map(crate::webprotect::render_error_pages)
            .unwrap_or_default();
        servers.push_str(&format!(
            "    server {{\n\
        listen unix:{web_socket};\n\
        server_name {names};\n\
        root {docroot};\n\
        disable_symlinks if_not_owner;\n\
        client_max_body_size {body}m;\n\
{pages}\
        limit_conn acct_entry {entry_cap};\n\
        error_page 508 @coco_limit;\n\
        location @coco_limit {{\n\
            default_type text/html;\n\
            return 508 '{LIMIT_PAGE}';\n\
        }}\n\
{error_pages}{apps}        location ~ /\\.(?!well-known(?:/|$)) {{ return 404; }}\n\
{fallback}{php_block}    }}\n",
            web_socket = paths.web_socket,
            names = all_names(rec, &dom).join(" "),
            body = site.body_limit_mib(),
            apps = crate::apps::render_app_locations(paths, rec, &dom.domain)?,
        ));
    }

    // One counter for the whole account: every domain shares the key, so ten
    // domains do not get ten times the limit.
    Ok(format!(
        "pid {run_dir}/nginx.pid;\n\
error_log {logs_dir}/nginx-error.log warn;\n\
events {{\n\
    worker_connections 256;\n\
}}\n\
http {{\n\
    include /etc/nginx/mime.types;\n\
    default_type application/octet-stream;\n\
    absolute_redirect off;\n\
    set_real_ip_from unix:;\n\
    real_ip_header X-Real-IP;\n\
    map $http_x_forwarded_proto $coco_scheme {{ https https; default http; }}\n\
    map $http_x_forwarded_proto $coco_https {{ https on; default \"\"; }}\n\
    map $http_x_forwarded_proto $coco_port {{ https 443; default 80; }}\n\
    map $http_upgrade $coco_connection {{ default upgrade; '' close; }}\n\
{cache_maps}\
    server_names_hash_bucket_size 256;\n\
    gzip_min_length 1024;\n\
    gzip_comp_level 5;\n\
    gzip_proxied any;\n\
    gzip_vary on;\n\
    gzip_types text/plain text/css text/xml text/javascript application/javascript application/json application/xml application/rss+xml application/manifest+json image/svg+xml;\n\
    log_format coco_site '$host $remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"';\n\
    access_log {logs_dir}/nginx-access.log coco_site;\n\
    client_body_temp_path {tmp_dir}/nginx-body;\n\
    proxy_temp_path {tmp_dir}/nginx-proxy;\n\
    fastcgi_temp_path {tmp_dir}/nginx-fastcgi;\n\
    uwsgi_temp_path {tmp_dir}/nginx-uwsgi;\n\
    scgi_temp_path {tmp_dir}/nginx-scgi;\n\
    map $host $coco_account {{ default \"{account}\"; }}\n\
    limit_conn_zone $coco_account zone=acct_entry:1m;\n\
    limit_conn_status 508;\n\
{servers}}}\n",
        run_dir = paths.run_dir,
        logs_dir = paths.logs_dir,
        tmp_dir = paths.tmp_dir,
        account = rec.account,
    ))
}

/// Body of the HTTP 508 page shown when an account has too many requests in flight.
const LIMIT_PAGE: &str = "<!doctype html><html><head><meta charset=utf-8><title>Resource limit reached</title></head><body><h1>Resource limit reached</h1><p>This website is handling too many requests at once. Please try again in a moment.</p></body></html>";

pub fn render_account_nginx_service(paths: &AccountPaths, rec: &AccountRecord) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel per-account nginx for {account}\n\
After={slice}\n\
Requires={slice}\n\
RequiresMountsFor={home_dir}\n\
\n\
[Service]\n\
Type=simple\n\
Slice={slice}\n\
User={account}\n\
Group={account}\n\
RuntimeDirectory=coco-accounts/{account}\n\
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
UMask=0000\n\
ExecStartPre=/usr/bin/setfacl -m g:{frontend_group}:--x {run_dir}\n\
ExecStartPre=/usr/sbin/nginx -e stderr -t -c {conf}\n\
ExecStart=/usr/sbin/nginx -e stderr -g \"daemon off;\" -c {conf}\n\
ExecReload=/bin/kill -HUP $MAINPID\n\
Restart=on-failure\n\
RestartSec=2s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        account = rec.account,
        slice = paths.slice_name,
        home_dir = paths.home_dir,
        run_dir = paths.run_dir,
        conf = paths.account_nginx_conf_path,
        frontend_group = paths.customer_nginx_group,
        private_tmp = TENANT_PRIVATE_TMP,
    )
}

/// Addresses people know from cPanel and DirectAdmin, the same for every
/// site, in files of their own: `/cpanel`, `/whm` and `/webmail` on a site,
/// and where `cpanel.<domain>` and `whm.<domain>` lead. Written as patterns
/// (each matches just its file), because nginx accepts a pattern without a
/// match and refuses to start over a missing file.
const PANEL_PATHS: &str = "/etc/nginx/coco-panel-path[s].conf";
const PANEL_NAMES: &str = "/etc/nginx/coco-panel-name[s].conf";

/// Whether a site's owner protects a folder of one of these names with a
/// password. Its location would be there twice, which nginx refuses, and
/// the folder shows that the site uses the name itself.
fn uses_panel_paths(rec: &AccountRecord, domain: &str) -> bool {
    rec.web_settings.get(domain).is_some_and(|ws| {
        ws.protected_dirs.iter().any(|d| {
            let name = d.path.trim_matches('/');
            ["cpanel", "controlpanel", "whm", "webmail"].contains(&name)
        })
    })
}

/// Every name a domain's site has, also one that only redirects.
fn all_names(rec: &AccountRecord, dom: &DomainEntry) -> Vec<String> {
    let (mut names, moved) = site_names(rec, dom);
    names.extend(moved.map(|(from, _)| from));
    names
}

/// How the shared front server passes a request to the account's own.
/// Uploads and answers are never stored on the front server's disk, which
/// no account's quota covers: an upload goes straight on and is stored in
/// the account's home, and an answer waits there until the visitor took it.
fn render_proxy_directives(account: &str, web_sock: &str, seconds: u32) -> String {
    format!(
        "        proxy_http_version 1.1;\n\
        proxy_set_header Host $host;\n\
        proxy_set_header X-Real-IP $remote_addr;\n\
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
        proxy_set_header X-Forwarded-Proto $scheme;\n\
        proxy_set_header Upgrade $http_upgrade;\n\
        proxy_set_header Connection $coco_up_{account};\n\
        proxy_request_buffering off;\n\
        proxy_max_temp_file_size 0;\n\
        proxy_read_timeout {seconds}s;\n\
        proxy_send_timeout {seconds}s;\n\
        proxy_pass http://unix:{web_sock};\n"
    )
}

/// How long the front server waits for a site: a little longer than the
/// site's own limit, so the account's server answers first; at least five
/// minutes for apps, whose WebSockets may be quiet that long.
fn front_seconds(rec: &AccountRecord, dom: &DomainEntry) -> u32 {
    let site = SiteSettings::of(rec, dom).max_seconds + 20;
    if rec.apps.iter().any(|a| a.enabled && a.domain == dom.domain) {
        site.max(310)
    } else {
        site
    }
}

/// ACME HTTP-01 challenges: the panel's challenge files first, then the site
/// itself, so an account can still run its own ACME client. Served on plain
/// HTTP for every domain, also redirect domains and those forcing HTTPS.
fn render_acme_location(paths: &AccountPaths, directives: &str) -> String {
    format!(
        "    location ^~ /.well-known/acme-challenge/ {{\n\
        auth_basic off;\n\
        root {root};\n\
        default_type text/plain;\n\
        disable_symlinks on;\n\
        try_files $uri @coco_site;\n\
    }}\n\
    location @coco_site {{\n{directives}    }}\n",
        root = paths.acme_webroot,
    )
}

fn render_proxy_location(paths: &AccountPaths, directives: &str) -> String {
    // Login URLs go through the brute-force gate first, when it is enabled.
    let gate = paths
        .guard_gate_socket
        .as_deref()
        .and_then(|sock| coco_guard_core::gate::render_nginx_locations(sock, directives).ok())
        .unwrap_or_default();
    format!(
        "{gate}    location / {{\n{}    }}\n",
        render_proxy_body(paths, directives)
    )
}

/// What passes a request on to the account's web server. The traffic
/// snippet may be missing (no limit reached yet): an include pattern with a
/// wildcard matches nothing without an error.
fn render_proxy_body(paths: &AccountPaths, directives: &str) -> String {
    format!(
        "        include {snippet}*;\n{directives}",
        snippet = paths.traffic_snippet_path,
    )
}

/// What a site gets once its account has used its monthly traffic.
pub fn traffic_snippet(over: Option<crate::policy::TrafficOver>) -> String {
    use crate::policy::TrafficOver;
    match over {
        Some(TrafficOver::Block) => "# CocoPanel: monthly traffic used up\n\
default_type text/html;\n\
return 509 '<!doctype html><meta charset=utf-8><title>Bandwidth limit exceeded</title>\
<h1>Bandwidth limit exceeded</h1><p>This site has used its monthly traffic. It is back \
next month, or sooner when its owner upgrades the plan.</p>';\n"
            .to_string(),
        Some(TrafficOver::Throttle) => {
            "# CocoPanel: monthly traffic used up, slowed down\nlimit_rate 64k;\n".to_string()
        }
        _ => "# CocoPanel: traffic within the plan\n".to_string(),
    }
}

/// Connections one account may hold on the shared front web server. Higher
/// than the account's own request limit, so the account server normally shows
/// its 508 page first; static downloads to slow clients also count here.
pub fn frontend_connection_cap(entry_processes: u32) -> u32 {
    entry_processes.saturating_mul(4).max(64)
}

/// Front web server configuration for one account. The front server is shared
/// by all accounts, so each account gets its own connection counter: a slow or
/// attacked site cannot use up the connections of its neighbours.
///
/// Traffic is not logged here: `deploy/nginx/coco-customer-routes.conf` logs
/// every proxied request at `http` level with `$upstream_addr`, the account's
/// own socket. A server-level `access_log` would also stop inheriting the
/// guard's login log.
pub fn render_customer_vhost(
    paths: &AccountPaths,
    rec: &AccountRecord,
    entry_processes: u32,
) -> String {
    let a = &rec.account;
    let limits = format!(
        "    limit_conn coco_fe_{a} {cap};\n    limit_conn_status 508;\n",
        cap = frontend_connection_cap(entry_processes),
    );
    let mut out = format!(
        "map $host $coco_fe_{a} {{ default \"{a}\"; }}\n\
map $http_upgrade $coco_up_{a} {{ default upgrade; '' \"\"; }}\n\
limit_conn_zone $coco_fe_{a} zone=coco_fe_{a}:32k;\n"
    );

    for dom in rec.all_domains() {
        let directives = render_proxy_directives(a, &paths.web_socket, front_seconds(rec, &dom));
        let proxy = render_proxy_location(paths, &directives);
        let acme = render_acme_location(paths, &directives);
        let body = SiteSettings::of(rec, &dom).body_limit_mib();
        let (names, moved) = site_names(rec, &dom);
        let names = names.join(" ");
        // Protected folders and hotlink rules go before the site's own
        // location; blocked addresses and a whole-site password on the server.
        let (guard_lines, protect) = match rec.web_settings.get(&dom.domain) {
            Some(ws) if dom.kind != DomainKind::Redirect => crate::webprotect::render_front(
                ws,
                &dom.domain,
                &paths.htpasswd_dir,
                &render_proxy_body(paths, &directives),
            ),
            _ => (String::new(), String::new()),
        };
        let panel = if uses_panel_paths(rec, &dom.domain) {
            String::new()
        } else {
            format!("    include {PANEL_PATHS};\n")
        };
        let site = format!("{protect}{panel}{proxy}");
        let http_body = if dom.kind == DomainKind::Redirect {
            let target = dom.redirect_target.as_deref().unwrap_or("");
            format!(
                "{acme}    location / {{ return {} {target}; }}\n",
                dom.redirect_status
            )
        } else if dom.has_tls && dom.force_https {
            format!("{acme}    location / {{ return 301 https://$host$request_uri; }}\n")
        } else {
            format!("{acme}{site}")
        };

        // IPv4 and, when the server has it, IPv6 (an AAAA record would
        // otherwise reach no site).
        let listen = |port: u16, extra: &str| {
            let mut l = format!("listen {port}{extra};\n");
            if paths.customer_ipv6 {
                l.push_str(&format!("listen [::]:{port}{extra};\n"));
            }
            l
        };
        out.push_str(&format!(
            "server {{\n\
{listen_http}\
    server_name {names};\n\
    client_max_body_size {body}m;\n\
    open_file_cache off;\n\
{limits}\
{guard_lines}\
    if (!-x {web_access}) {{ return 403; }}\n\
{http_body}}}\n",
            listen_http = listen(paths.customer_http_port, ""),
            web_access = paths.web_access_file,
        ));

        if dom.has_tls {
            let (cert, key) = paths.tls_cert_and_key(&dom.domain);
            let https_body = if dom.kind == DomainKind::Redirect {
                let target = dom.redirect_target.as_deref().unwrap_or("");
                format!("    return {} {target};\n", dom.redirect_status)
            } else {
                site.clone()
            };
            out.push_str(&format!(
                "server {{\n\
{listen_https}\
    http2 on;\n\
    server_name {names};\n\
    client_max_body_size {body}m;\n\
    ssl_certificate {cert};\n\
    ssl_certificate_key {key};\n\
    ssl_protocols TLSv1.2 TLSv1.3;\n\
    open_file_cache off;\n\
{limits}\
{guard_lines}\
    if (!-x {web_access}) {{ return 403; }}\n\
{https_body}}}\n",
                listen_https = listen(paths.customer_https_port, " ssl"),
                web_access = paths.web_access_file,
            ));
        }

        // The name that only sends visitors to the other one.
        if let Some((from, to)) = moved {
            let scheme = if dom.has_tls && dom.force_https {
                "https"
            } else {
                "$scheme"
            };
            out.push_str(&format!(
                "server {{\n\
{listen_http}\
    server_name {from};\n\
{limits}\
{acme}    location / {{ return 301 {scheme}://{to}$request_uri; }}\n\
}}\n",
                listen_http = listen(paths.customer_http_port, ""),
            ));
            if dom.has_tls {
                let (cert, key) = paths.tls_cert_and_key(&dom.domain);
                out.push_str(&format!(
                    "server {{\n\
{listen_https}\
    http2 on;\n\
    server_name {from};\n\
    ssl_certificate {cert};\n\
    ssl_certificate_key {key};\n\
    ssl_protocols TLSv1.2 TLSv1.3;\n\
{limits}\
    return 301 https://{to}$request_uri;\n\
}}\n",
                    listen_https = listen(paths.customer_https_port, " ssl"),
                ));
            }
        }
    }
    out.push_str(&render_webmail_vhosts(paths, rec));
    out
}

/// `webmail.<domain>` on the ordinary web ports, as cPanel serves it, and
/// `cpanel.<domain>` and `whm.<domain>`, which lead to the panel. Their
/// plain HTTP side is the same for all domains (`coco-default.conf`).
///
/// Webmail's PHP pool answers only to the management web server, so this
/// passes the request to it over loopback. Plain HTTP carries nothing but
/// the certificate challenge and a redirect: a mailbox password is never
/// sent before the name has a certificate of its own. Until it has one,
/// nothing answers its HTTPS, so it leads to webmail under the server's name.
fn render_webmail_vhosts(paths: &AccountPaths, rec: &AccountRecord) -> String {
    let mut out = String::new();
    let listen = |port: u16, extra: &str| {
        let mut l = format!("listen {port}{extra};\n");
        if paths.customer_ipv6 {
            l.push_str(&format!("listen [::]:{port}{extra};\n"));
        }
        l
    };
    for dom in rec.all_domains() {
        if dom.kind == DomainKind::Redirect {
            continue;
        }
        let name = format!("webmail.{}", dom.domain);
        let directives = render_proxy_directives(&rec.account, &paths.web_socket, 60);
        let to_server = if dom.has_tls {
            String::new()
        } else {
            format!("include {PANEL_NAMES}; ")
        };
        out.push_str(&format!(
            "server {{\n\
{listen_http}\
    server_name {name};\n\
{acme}    location / {{ {to_server}return 301 https://$host$request_uri; }}\n\
}}\n",
            listen_http = listen(paths.customer_http_port, ""),
            acme = render_acme_location(paths, &directives),
        ));
        if !dom.has_tls {
            continue;
        }
        let (cert, key) = paths.tls_cert_and_key(&dom.domain);
        out.push_str(&format!(
            "server {{\n\
{listen_https}\
    http2 on;\n\
    server_name {name};\n\
    ssl_certificate {cert};\n\
    ssl_certificate_key {key};\n\
    ssl_protocols TLSv1.2 TLSv1.3;\n\
    client_max_body_size 26m;\n\
    location / {{\n\
        proxy_set_header Host $host;\n\
        proxy_set_header X-Forwarded-For $remote_addr;\n\
        proxy_set_header X-Forwarded-Proto https;\n\
        proxy_set_header Connection \"\";\n\
        proxy_read_timeout 120s;\n\
        proxy_pass http://127.0.0.1:{webmail_http};\n\
    }}\n\
}}\n",
            listen_https = listen(paths.customer_https_port, " ssl"),
            webmail_http = paths.webmail_http_port,
        ));
        // A site of the account's own with such a name stays what it is.
        let sites = rec.all_domains();
        let names: Vec<String> = ["cpanel", "whm"]
            .iter()
            .map(|sub| format!("{sub}.{}", dom.domain))
            .filter(|n| !sites.iter().any(|d| d.domain == *n))
            .collect();
        if names.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "server {{\n\
{listen_https}\
    http2 on;\n\
    server_name {names};\n\
    ssl_certificate {cert};\n\
    ssl_certificate_key {key};\n\
    ssl_protocols TLSv1.2 TLSv1.3;\n\
    include {PANEL_NAMES};\n\
}}\n",
            listen_https = listen(paths.customer_https_port, " ssl"),
            names = names.join(" "),
        ));
    }
    out
}

pub fn render_sandbox_manifest(paths: &AccountPaths, rec: &AccountRecord) -> String {
    let php_shims = rec.php_version.as_deref().map(|v| {
        let short = v.replace('.', "");
        json!({
            "/usr/local/bin/php": format!("/usr/bin/php{v}"),
            format!("/opt/cpanel/ea-php{short}/root/usr/bin/php"): format!("/usr/bin/php{v}"),
            format!("/usr/local/php{short}/bin/php"): format!("/usr/bin/php{v}"),
        })
    });
    serde_json::to_string_pretty(&json!({
        "account": rec.account,
        "uid": rec.uid,
        "gid": rec.uid,
        "project": rec.project,
        "shell": rec.shell,
        "slice": paths.slice_name,
        "home": paths.home_dir,
        "domains": rec.all_domains().into_iter().map(|d| d.domain).collect::<Vec<_>>(),
        "private_tmp": "disconnected",
        "private_ipc": true,
        "private_dev_shm": true,
        "protect_home": "tmpfs",
        "protect_proc": "invisible",
        "php_shims": php_shims,
    }))
    .unwrap_or_default()
}

pub fn render_account_cron_units(
    paths: &AccountPaths,
    rec: &AccountRecord,
) -> Result<Vec<(CronUnitPaths, String, String)>> {
    let mut rendered = Vec::with_capacity(rec.cron_jobs.len());
    for (unit_paths, job) in paths.cron_units.iter().zip(rec.cron_jobs.iter()) {
        let (svc, tmr) = render_cron_units(&rec.account, &paths.home_dir, &paths.slice_name, job)?;
        rendered.push((unit_paths.clone(), svc, tmr));
    }
    Ok(rendered)
}

pub fn render_account_sshd_dropin(rec: &AccountRecord) -> Result<String> {
    render_sshd_account_dropin(&rec.account, rec.shell, rec.ssh_keys_only)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;
    use crate::policy::ShellMode;
    use crate::state::{AccountStatus, DomainEntry};

    #[test]
    fn renders_multi_domain_tls_redirect_and_isolated_units() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let rec = AccountRecord {
            account: "alice".to_string(),
            owner: "seller".to_string(),
            uid: 40000,
            project: 100000,
            domain: "alice.example.test".to_string(),
            docroot_rel: "public_html".to_string(),
            plan: "starter".to_string(),
            shell: ShellMode::Sftp,
            php_version: Some("8.4".to_string()),
            htaccess: Some("Options -Indexes\n".to_string()),
            force_https: true,
            has_tls: true,
            extra_domains: vec![DomainEntry {
                domain: "old.example.test".to_string(),
                kind: DomainKind::Redirect,
                docroot_rel: "public_html".to_string(),
                php_version: None,
                htaccess: None,
                force_https: false,
                has_tls: false,
                redirect_target: Some("https://alice.example.test/".to_string()),
                redirect_status: 301,
            }],
            databases: vec![],
            cron_jobs: vec![],
            apps: vec![],
            app_ports: Default::default(),
            ssh_keys_only: false,
            ftp_logins: vec![],
            mailbox_addresses: vec![],
            dns_zones: vec![],
            remote_mail_domains: vec![],
            dnssec_zones: vec![],
            web_settings: Default::default(),
            site_settings: Default::default(),
            db_read_only: false,
            mail_policy: Default::default(),
            php_guard: None,
            status: AccountStatus::Active,
            suspend_reason: String::new(),
            keep_dns: false,
            generation: 1,
        };
        let paths = AccountPaths::for_account(&policy, &rec);
        let plan = &policy.plans["starter"];

        let slice = render_systemd_slice(&paths, &rec, plan);
        assert!(slice.contains("MemoryMax=512M"));
        // Hard disk caps on the tenant volume, from the plan defaults.
        assert!(slice.contains("IOReadBandwidthMax=/home 100M\n"));
        assert!(slice.contains("IOWriteBandwidthMax=/home 50M\n"));
        assert!(slice.contains("IOReadIOPSMax=/home 2000\n"));
        assert!(slice.contains("IOWriteIOPSMax=/home 1000\n"));

        assert_eq!(paths.php_pools.len(), 1);
        let fpm = render_php_fpm_pool(&paths, &paths.php_pools[0], &rec, plan).unwrap();
        assert!(fpm.contains("pm = ondemand"));
        assert!(fpm.contains("pm.max_children = 3"));
        assert!(fpm.contains("php_admin_value[upload_tmp_dir] = /home/alice/tmp\n"));
        assert!(fpm.contains("php_value[session.save_path] = /home/alice/tmp/sessions\n"));

        // No unit that runs account code keeps /var/tmp on the host disk.
        let fpm_unit = render_php_fpm_service(&paths, &paths.php_pools[0], &rec);
        let web_unit = render_account_nginx_service(&paths, &rec);
        for unit in [&fpm_unit, &web_unit] {
            assert!(unit.contains("PrivateTmp=disconnected\n"));
            assert!(!unit.contains("PrivateTmp=yes"));
            assert!(unit.contains("PrivateIPC=yes\n"));
            assert!(unit.contains("TemporaryFileSystem=/dev/shm:mode=1777,nosuid,nodev\n"));
            assert!(unit.contains("RequiresMountsFor=/home/alice\n"));
        }

        // Apps: a sandboxed unit each, and a location on their domain.
        let mut with_apps = rec.clone();
        with_apps.apps = serde_json::from_value(json!([
            {"Name": "shop", "Kind": "node", "Root": "apps/shop", "Startup": "server.js",
             "Domain": "alice.example.test"},
            {"Name": "api", "Kind": "python", "Root": "apps/api", "Startup": "app:app",
             "Domain": "alice.example.test", "Path": "/api", "Enabled": false},
        ]))
        .unwrap();
        assert!(crate::apps::validate_apps(
            &policy,
            &policy.plans["starter"],
            &with_apps,
            &with_apps.apps
        )
        .is_ok());
        let app_paths = AccountPaths::for_account(&policy, &with_apps);
        assert_eq!(
            app_paths.app_units[1].service_name,
            "coco-app-alice-api.service"
        );
        assert_eq!(
            app_paths.app_units[1].env_path,
            "/etc/coco/apps/alice-api.env"
        );
        let unit = |i: usize| {
            let app = crate::apps::render_app(
                &policy,
                &policy.plans["starter"],
                &app_paths,
                &with_apps,
                &with_apps.apps[i],
            );
            app.unwrap().units.remove(0).service
        };
        let node_unit = unit(0);
        for line in [
            "User=alice\n",
            "Slice=coco-acct-alice-shop.slice\n",
            "Requires=coco-acct-alice.slice\n",
            "PrivateTmp=disconnected\n",
            "ProtectSystem=strict\n",
            "NoNewPrivileges=yes\n",
            "WorkingDirectory=/home/alice/apps/shop\n",
            "Environment=PORT=/run/coco-accounts/alice/app-shop.sock\n",
            "EnvironmentFile=-/etc/coco/apps/alice-shop.env\n",
            "ExecStartPre=/bin/rm -f /run/coco-accounts/alice/app-shop.sock\n",
            "ExecStart=/usr/bin/node /home/alice/apps/shop/server.js\n",
        ] {
            assert!(node_unit.contains(line), "{line}");
        }
        let py_unit = unit(1);
        assert!(py_unit.contains(" gunicorn --bind unix:/run/coco-accounts/alice/app-api.sock --umask 0077 --workers 2 --threads 4 --access-logfile - app:app\n"), "{py_unit}");
        let conf = render_account_nginx_conf_with_cap(&app_paths, &with_apps, 8).unwrap();
        assert!(conf.contains("map $http_upgrade $coco_connection { default upgrade; '' close; }"));
        assert!(conf.contains("location ^~ / {\n            proxy_http_version 1.1;"));
        assert!(conf.contains("proxy_pass http://unix:/run/coco-accounts/alice/app-shop.sock;"));
        // A stopped app gets no location.
        assert!(!conf.contains("app-api.sock"));

        // A Laravel project answers its whole domain from its public folder,
        // with a PHP version of its own.
        let mut laravel = rec.clone();
        laravel.apps = serde_json::from_value(json!([
            {"Name": "site", "Kind": "laravel", "Root": "apps/site", "Php": "8.3",
             "Domain": "alice.example.test"},
        ]))
        .unwrap();
        let site_paths = AccountPaths::for_account(&policy, &laravel);
        let versions: Vec<&str> = site_paths
            .php_pools
            .iter()
            .map(|p| p.version.as_str())
            .collect();
        assert_eq!(versions, ["8.3", "8.4"]);
        let conf = render_account_nginx_conf_with_cap(&site_paths, &laravel, 8).unwrap();
        let guard = "location ~ ^/(?!index\\.php(?:/|$)).*\\.php(?:/|$) { return 404; }\n";
        for line in [
            "root /home/alice/apps/site/public;\n",
            "location / { try_files $uri $uri/ @coco_front; }\n",
            "fastcgi_pass unix:/run/coco-accounts/alice/php83.sock;\n",
            guard,
        ] {
            assert!(conf.contains(line), "{line}\n{conf}");
        }
        // nginx takes the first expression that matches: the guard.
        assert!(conf.find(guard) < conf.find("location ~ \\.php(?:/|$) {"));
        // Not the domain's own folder or .htaccess.
        assert!(!conf.contains("public_html"));
        laravel.apps[0].enabled = false;
        let site_paths = AccountPaths::for_account(&policy, &laravel);
        let conf = render_account_nginx_conf_with_cap(&site_paths, &laravel, 8).unwrap();
        assert!(conf.contains("root /home/alice/public_html;\n") && !conf.contains(guard));
        assert!(conf.contains("absolute_redirect off;\n"));

        let acct_nginx = render_account_nginx_conf_with_cap(&paths, &rec, 8).unwrap();
        assert!(acct_nginx.contains("disable_symlinks if_not_owner;"));
        assert!(acct_nginx.contains("autoindex off;"));
        assert!(acct_nginx.contains("limit_conn_status 508;"));
        assert!(!acct_nginx.contains("old.example.test"));
        // One counter per account, not per domain, and a readable limit page.
        assert!(acct_nginx.contains("map $host $coco_account { default \"alice\"; }"));
        // Behind the front server: the visitor's address and HTTPS reach
        // the logs and PHP; the log names the domain.
        assert!(acct_nginx.contains("set_real_ip_from unix:;\nreal_ip_header X-Real-IP;"));
        assert!(acct_nginx.contains("fastcgi_param HTTPS $coco_https if_not_empty;"));
        assert!(acct_nginx
            .contains("map $http_x_forwarded_proto $coco_https { https on; default \"\"; }"));
        assert!(acct_nginx.contains("access_log /home/alice/logs/nginx-access.log coco_site;"));
        assert!(acct_nginx.contains("limit_conn_zone $coco_account zone=acct_entry:1m;"));
        assert!(!acct_nginx.contains("$server_name zone"));
        assert!(acct_nginx.contains("limit_conn acct_entry 8;"));
        assert!(acct_nginx.contains("error_page 508 @coco_limit;"));
        assert!(acct_nginx.contains("Resource limit reached"));

        let user_slice = render_user_slice_dropin(&paths, &rec, plan);
        assert!(user_slice.contains("CPUQuota=100%"));
        assert!(user_slice.contains("MemoryMax=512M"));
        assert!(user_slice.contains("IOWriteBandwidthMax=/home 50M\n"));
        assert!(render_host_system_slice_dropin(256, 500).contains("MemoryMin=256M"));

        let vhost = render_customer_vhost(&paths, &rec, 8);
        assert!(vhost.contains("listen 443 ssl;"));
        // Sites answer over IPv6 too, unless the server has none.
        assert_eq!(
            vhost.matches("listen [::]:80;").count(),
            vhost.matches("listen 80;").count()
        );
        assert!(vhost.contains("listen 443 ssl;\nlisten [::]:443 ssl;\nhttp2 on;"));
        // Every proxied location takes the account's traffic snippet.
        assert_eq!(
            vhost
                .matches("include /etc/coco/traffic/alice.conf*;")
                .count(),
            vhost.matches("location / {\n        include").count()
        );
        assert!(vhost.contains("include /etc/coco/traffic/alice.conf*;"));
        use crate::policy::TrafficOver;
        assert!(traffic_snippet(Some(TrafficOver::Block)).contains("return 509 '"));
        // nginx quotes the page with single quotes: only the two delimiters.
        assert_eq!(
            traffic_snippet(Some(TrafficOver::Block))
                .matches('\'')
                .count(),
            2
        );
        assert!(traffic_snippet(Some(TrafficOver::Throttle)).contains("limit_rate 64k;"));
        assert!(!traffic_snippet(None).contains("return"));
        assert!(!traffic_snippet(Some(TrafficOver::Notify)).contains("return"));
        // Protection settings reach both servers of the domain.
        let mut guarded = rec.clone();
        guarded.web_settings.insert(
            "alice.example.test".into(),
            crate::webprotect::DomainWebSettings {
                deny_ips: vec!["198.51.100.7".into()],
                protected_dirs: vec![crate::webprotect::ProtectedDir {
                    path: "/admin".into(),
                    realm: "Staff".into(),
                    users: vec![crate::webprotect::DirUser {
                        name: "ana".into(),
                        password_hash: None,
                    }],
                }],
                error_pages: vec![crate::webprotect::ErrorPage {
                    code: 404,
                    path: "/missing.html".into(),
                }],
                hotlink: Some(crate::webprotect::Hotlink {
                    extensions: vec!["jpg".into()],
                    allowed_sites: vec![],
                    allow_direct: true,
                }),
            },
        );
        let gv = render_customer_vhost(&paths, &guarded, 8);
        // For live nginx checks: the same site over plain HTTP, and a second
        // site with a password on everything.
        if std::env::var_os("COCO_PRINT_GUARDED").is_some() {
            let mut plain = guarded.clone();
            plain.has_tls = false;
            plain.force_https = false;
            plain.extra_domains = vec![DomainEntry {
                domain: "whole.example.test".to_string(),
                kind: DomainKind::Addon,
                docroot_rel: "public_html".to_string(),
                php_version: None,
                htaccess: None,
                force_https: false,
                has_tls: false,
                redirect_target: None,
                redirect_status: 301,
            }];
            plain.web_settings.insert(
                "whole.example.test".into(),
                crate::webprotect::DomainWebSettings {
                    protected_dirs: vec![crate::webprotect::ProtectedDir {
                        path: "/".into(),
                        realm: "Whole".into(),
                        users: vec![crate::webprotect::DirUser {
                            name: "ana".into(),
                            password_hash: None,
                        }],
                    }],
                    ..Default::default()
                },
            );
            println!(
                "BEGIN-VHOST\n{}END-VHOST",
                render_customer_vhost(&paths, &plain, 8)
            );
            println!(
                "BEGIN-ACCT\n{}END-ACCT",
                render_account_nginx_conf_with_cap(&paths, &plain, 8).unwrap()
            );
        }
        assert_eq!(gv.matches("deny 198.51.100.7;").count(), 2);
        assert!(gv.contains("location ^~ /admin/ {\n        auth_basic \"Staff\";\n        auth_basic_user_file /etc/coco/htpasswd/alice/alice.example.test_admin.htpasswd;\n        include /etc/coco/traffic/alice.conf*;"));
        assert!(render_account_nginx_conf_with_cap(&paths, &guarded, 8)
            .unwrap()
            .contains("error_page 404 /missing.html;"));
        let mut v4 = paths.clone();
        v4.customer_ipv6 = false;
        assert!(!render_customer_vhost(&v4, &rec, 8).contains("[::]"));
        assert!(vhost.contains("return 301 https://$host$request_uri;"));
        assert!(vhost.contains("return 301 https://alice.example.test/;"));
        // Every plain-HTTP server answers ACME challenges, redirects included,
        // from the panel's web root first and then from the site: the site, the
        // redirect left behind by the old name, and webmail.
        let http_blocks = vhost.matches("listen 80;").count();
        assert_eq!(http_blocks, 3);
        assert_eq!(
            vhost
                .matches("location ^~ /.well-known/acme-challenge/ {\nauth_basic off;\nroot /var/lib/coco-acme;\n")
                .count(),
            http_blocks
        );
        assert_eq!(
            vhost.matches("try_files $uri @coco_site;").count(),
            http_blocks
        );
        // Webmail answers on the account's own name, over TLS only: a mailbox
        // password is never asked for before the name has a certificate. The
        // name that only redirects does not get one.
        assert!(vhost.contains("server_name webmail.alice.example.test;"));
        assert!(!vhost.contains("webmail.old.example.test"));
        assert_eq!(
            vhost.matches("proxy_pass http://127.0.0.1:2095;\n").count(),
            1
        );
        // Before that, its plain address leads to webmail on the server's name.
        let own_name = "location / { return 301 https://$host$request_uri; }";
        assert!(vhost.contains(own_name));
        let mut no_cert = rec.clone();
        no_cert.has_tls = false;
        let no_cert = render_customer_vhost(&paths, &no_cert, 8);
        assert!(!no_cert.contains(own_name));
        assert!(no_cert.contains(&format!(
            "location / {{ include {PANEL_NAMES}; return 301 https://$host$request_uri; }}"
        )));
        // The old panels' addresses: on the site itself, not on a domain
        // that only redirects, and names of their own over TLS.
        assert_eq!(
            vhost.matches(&format!("include {PANEL_PATHS};\n")).count(),
            1
        );
        assert!(vhost.contains("server_name cpanel.alice.example.test whm.alice.example.test;"));
        assert!(!vhost.contains("cpanel.old.example.test"));
        let mut own = rec.clone();
        own.web_settings.insert(
            "alice.example.test".to_string(),
            serde_json::from_value(serde_json::json!({
                "ProtectedDirs": [{"Path": "/webmail", "Realm": "Staff", "Users": []}]
            }))
            .unwrap(),
        );
        assert!(!render_customer_vhost(&paths, &own, 8).contains(PANEL_PATHS));
        own.extra_domains[0].domain = "cpanel.alice.example.test".to_string();
        let own = render_customer_vhost(&paths, &own, 8);
        assert!(own.contains("server_name whm.alice.example.test;"));
        assert!(!own.contains("server_name cpanel.alice.example.test whm"));
        assert!(vhost.contains("disable_symlinks on;"));
        assert!(vhost.contains("location / { return 301 https://alice.example.test/; }"));
        assert!(vhost.contains("if (!-x /var/lib/coco-web-access/100000) { return 403; }"));
        // The shared front server caps this account's connections.
        assert!(vhost.contains("limit_conn_zone $coco_fe_alice zone=coco_fe_alice:32k;"));
        assert_eq!(vhost.matches("limit_conn coco_fe_alice 64;").count(), 3);
        // No per-site access_log: it would drop the guard's inherited login log.
        assert!(!vhost.contains("access_log"));
    }

    #[test]
    fn leaves_out_disabled_disk_limits() {
        let mut policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let plan = policy.plans.get_mut("starter").unwrap();
        plan.io_read_mib_per_sec = 0;
        plan.io_write_iops = 0;
        let plan = plan.clone();
        let rendered = render_io_limits(&plan, "/home");
        assert!(!rendered.contains("IOReadBandwidthMax"));
        assert!(!rendered.contains("IOWriteIOPSMax"));
        assert!(rendered.contains("IOWriteBandwidthMax=/home 50M\n"));
        assert!(rendered.contains("IOReadIOPSMax=/home 2000\n"));
    }
}
