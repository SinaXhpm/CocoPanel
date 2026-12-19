use crate::cron::render_cron_units;
use crate::htaccess::plan_htaccess;
use crate::policy::{AgentPolicy, PlanPolicy};
use crate::protocol::DomainKind;
use crate::ssh::render_sshd_account_dropin;
use crate::state::AccountRecord;
use crate::Result;
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhpPoolPaths {
    pub version: String,
    /// `/usr/sbin/php-fpm8.4`, or `/usr/sbin/php-fpm` for the policy's
    /// `SystemPhpVersion`.
    pub fpm_binary: String,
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

/// One app's systemd unit and environment file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUnitPaths {
    pub name: String,
    pub service_name: String,
    pub service_path: String,
    pub env_path: String,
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
    /// The policy's `SystemPhpVersion`: its CLI is `/usr/bin/php`.
    pub system_php_version: Option<String>,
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
    pub container_units: Vec<(String, String)>,
    /// The account's apps, in the record's order.
    pub app_units: Vec<AppUnitPaths>,
    pub tls_dir: String,
    pub acme_webroot: String,
    pub customer_http_port: u16,
    pub customer_https_port: u16,
    pub customer_ipv6: bool,
    /// The account's traffic-limit snippet (see [`traffic_snippet`]).
    pub traffic_snippet_path: String,
    /// The account's protected-folder password files.
    pub htpasswd_dir: String,
    /// Snuffleupagus rules for this account.
    pub php_guard_rules_path: String,
    /// Brute-force gate socket, when the guard is enabled in policy.
    pub guard_gate_socket: Option<String>,
    /// Under-attack mode for every site of the server.
    pub under_attack_all: bool,
    /// A path on the tenant volume; systemd applies `IO*Max=` to its disk.
    pub io_limit_path: String,
    /// How units that run account code get their own `/tmp`.
    pub tenant_tmp: TenantTmp,
    /// nginx before 1.25.1: `listen ... ssl http2` instead of `http2 on;`.
    pub nginx_http2_on_listen: bool,
    /// nginx 1.19.5 and later: account web servers start with `-e stderr`.
    pub nginx_stderr_flag: bool,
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
        let php_pools = versions
            .into_iter()
            .map(|version| {
                let tag = version.replace('.', "");
                PhpPoolPaths {
                    fpm_binary: if policy.system_php_version.as_ref() == Some(&version) {
                        "/usr/sbin/php-fpm".into()
                    } else {
                        format!("/usr/sbin/php-fpm{version}")
                    },
                    socket: format!("{run_dir}/php{tag}.sock"),
                    service_name: format!("adios-fpm-{a}-{tag}.service"),
                    service_path: format!(
                        "{}/adios-fpm-{a}-{tag}.service",
                        policy.systemd_unit_dir
                    ),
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
                service_name: format!("adios-cron-{a}-{}.service", job.name),
                service_path: format!(
                    "{}/adios-cron-{a}-{}.service",
                    policy.systemd_unit_dir, job.name
                ),
                timer_name: format!("adios-cron-{a}-{}.timer", job.name),
                timer_path: format!(
                    "{}/adios-cron-{a}-{}.timer",
                    policy.systemd_unit_dir, job.name
                ),
            })
            .collect();

        let app_units = rec
            .apps
            .iter()
            .map(|app| AppUnitPaths {
                name: app.name.clone(),
                service_name: app.unit_name(a),
                service_path: format!("{}/{}", policy.systemd_unit_dir, app.unit_name(a)),
                env_path: format!("{}/{a}-{}.env", policy.apps_env_dir, app.name),
            })
            .collect();

        let container_units = rec
            .container_names
            .iter()
            .map(|cname| {
                (
                    format!("adios-ctr-{a}-{cname}.service"),
                    format!("{}/adios-ctr-{a}-{cname}.service", policy.systemd_unit_dir),
                )
            })
            .collect();

        Self {
            system_php_version: policy.system_php_version.clone(),
            tenant_tmp: if policy.systemd_disconnected_tmp() {
                TenantTmp::Disconnected
            } else {
                TenantTmp::Tmpfs
            },
            nginx_http2_on_listen: policy.nginx_http2_on_listen(),
            nginx_stderr_flag: policy.nginx_stderr_flag(),
            docroot_dir: format!("{home_dir}/{}", rec.docroot_rel),
            logs_dir: format!("{home_dir}/logs"),
            tmp_dir: format!("{home_dir}/tmp"),
            mail_dir: format!("{home_dir}/mail"),
            ssh_dir: format!("{home_dir}/.ssh"),
            authorized_keys_file: format!("{home_dir}/.ssh/authorized_keys"),
            web_socket: format!("{run_dir}/web.sock"),
            php_pools,
            cron_units,
            slice_name: format!("adios-acct-{a}.slice"),
            slice_unit_path: format!("{}/adios-acct-{a}.slice", policy.systemd_unit_dir),
            web_service_name: format!("adios-web-{a}.service"),
            web_service_path: format!("{}/adios-web-{a}.service", policy.systemd_unit_dir),
            account_nginx_conf_path: format!("{}/{a}.conf", policy.account_nginx_dir),
            customer_vhost_path: format!("{}/{a}.conf", policy.customer_nginx_dir),
            web_access_file: format!("{}/{}", policy.web_access_dir, rec.project),
            sandbox_manifest_path: format!("{}/{a}.sandbox.json", policy.account_nginx_dir),
            sshd_dropin_path: format!("{}/50-adios-{a}.conf", policy.sshd_dropin_dir),
            user_slice_dropin_path: format!(
                "{}/user-{}.slice.d/50-adios.conf",
                policy.systemd_unit_dir, rec.uid
            ),
            container_units,
            app_units,
            tls_dir: policy.tls_dir.clone(),
            acme_webroot: policy.acme_webroot.clone(),
            customer_http_port: policy.customer_http_port,
            customer_nginx_group: policy.customer_nginx_group.clone(),
            customer_https_port: policy.customer_https_port,
            customer_ipv6: policy.customer_ipv6,
            traffic_snippet_path: format!("{}/{a}.conf", policy.traffic_dir),
            htpasswd_dir: format!("{}/{a}", policy.htpasswd_dir),
            php_guard_rules_path: format!("{}/{a}.rules", policy.php_guard_dir),
            guard_gate_socket: policy.guard_gate_socket.clone(),
            under_attack_all: policy.under_attack_all,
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

    /// The PHP command line binary of a version: `/usr/bin/php8.4`, or
    /// `/usr/bin/php` for the system version.
    pub fn php_cli_path(&self, ver: &str) -> String {
        if self.system_php_version.as_deref() == Some(ver) {
            "/usr/bin/php".to_string()
        } else {
            format!("/usr/bin/php{ver}")
        }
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

/// Renders systemd slice limits for interactive SSH/SFTP user sessions (`user-<uid>.slice.d/50-adios.conf`).
/// logind places sessions in `user-<uid>.slice`, outside the account slice, so
/// they get the same plan limits there as a separate budget.
pub fn render_user_slice_dropin(
    paths: &AccountPaths,
    rec: &AccountRecord,
    plan: &PlanPolicy,
) -> String {
    format!(
        "[Unit]\n\
Description=AdiosPanel session slice limits for {account} (uid={uid})\n\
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
Description=AdiosPanel tenant slice for {account}\n\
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

/// [`TENANT_PRIVATE_TMP`] for systemd before 257, which does not know
/// `PrivateTmp=disconnected`: the same private tmpfs mounts, made with
/// `TemporaryFileSystem=`.
pub const TENANT_PRIVATE_TMP_TMPFS: &str =
    "TemporaryFileSystem=/tmp:mode=1777,nosuid,nodev /var/tmp:mode=1777,nosuid,nodev\n\
PrivateIPC=yes\n\
TemporaryFileSystem=/dev/shm:mode=1777,nosuid,nodev\n";

/// How units that run account code get their own `/tmp` and `/var/tmp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantTmp {
    /// `PrivateTmp=disconnected`, systemd 257 and later.
    Disconnected,
    /// `TemporaryFileSystem=` on older systemd.
    Tmpfs,
}

impl TenantTmp {
    /// The line for `/tmp` and `/var/tmp` alone.
    pub fn tmp_line(self) -> &'static str {
        match self {
            TenantTmp::Disconnected => "PrivateTmp=disconnected\n",
            TenantTmp::Tmpfs => {
                "TemporaryFileSystem=/tmp:mode=1777,nosuid,nodev /var/tmp:mode=1777,nosuid,nodev\n"
            }
        }
    }

    /// `/tmp`, `/var/tmp`, `/dev/shm` and IPC lines.
    pub fn unit_lines(self) -> &'static str {
        match self {
            TenantTmp::Disconnected => TENANT_PRIVATE_TMP,
            TenantTmp::Tmpfs => TENANT_PRIVATE_TMP_TMPFS,
        }
    }

    fn manifest_name(self) -> &'static str {
        match self {
            TenantTmp::Disconnected => "disconnected",
            TenantTmp::Tmpfs => "tmpfs",
        }
    }
}

pub fn render_php_fpm_service(
    paths: &AccountPaths,
    pool: &PhpPoolPaths,
    rec: &AccountRecord,
) -> String {
    format!(
        "[Unit]\n\
Description=AdiosPanel PHP {php_ver} FPM for {account}\n\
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
ExecStartPre={fpm}{guard} -t -y {conf}\n\
ExecStart={fpm}{guard} --nodaemonize --fpm-config {conf}\n\
Restart=on-failure\n\
RestartSec=2s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        php_ver = pool.version,
        fpm = pool.fpm_binary,
        account = rec.account,
        slice = paths.slice_name,
        home_dir = paths.home_dir,
        run_dir = paths.run_dir,
        conf = pool.conf_path,
        guard = php_guard_flag(paths, rec),
        private_tmp = paths.tenant_tmp.unit_lines(),
    )
}

/// `-d sp.configuration_file=...` when the account has PHP protection on.
/// The flag applies at startup, so `php-fpm -t` also checks the rules.
fn php_guard_flag(paths: &AccountPaths, rec: &AccountRecord) -> String {
    match &rec.php_guard {
        Some(p) if p.mode != adios_guard_core::phpguard::PhpGuardMode::Off => {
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
    for dom in rec.all_domains() {
        if dom.kind == DomainKind::Redirect {
            continue;
        }
        let ht = plan_htaccess(dom.htaccess.as_deref().unwrap_or("").as_bytes())?;
        let converted: String = if ht.server.is_empty() {
            String::new()
        } else {
            ht.server
                .lines()
                .map(|l| format!("        {l}\n"))
                .collect()
        };
        let mut php_block = String::new();
        if let Some(ref ver) = dom.php_version {
            let sock = paths
                .php_socket_for(ver)
                .ok_or("missing PHP-FPM socket for domain")?;
            php_block = format!(
                "        location ~ \\.php$ {{\n\
            {try_files}\n\
            include /etc/nginx/fastcgi_params;\n\
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n\
            fastcgi_param HTTPS $adios_https if_not_empty;\n\
            fastcgi_param REQUEST_SCHEME $adios_scheme;\n\
            fastcgi_param SERVER_PORT $adios_port;\n\
            fastcgi_pass unix:{sock};\n\
        }}\n",
                try_files = ht.php_try_files,
            );
        }
        let docroot = format!("{}/{}", paths.home_dir, dom.docroot_rel);
        let error_pages = rec
            .web_settings
            .get(&dom.domain)
            .map(crate::webprotect::render_error_pages)
            .unwrap_or_default();
        servers.push_str(&format!(
            "    server {{\n\
        listen unix:{web_socket};\n\
        server_name {domain};\n\
        root {docroot};\n\
        disable_symlinks if_not_owner;\n\
        limit_conn acct_entry {entry_cap};\n\
        error_page 508 @adios_limit;\n\
        location @adios_limit {{\n\
            default_type text/html;\n\
            return 508 '{LIMIT_PAGE}';\n\
        }}\n\
{error_pages}{converted}{apps}        location ~ /\\. {{ return 404; }}\n\
{php_block}    }}\n",
            web_socket = paths.web_socket,
            domain = dom.domain,
            apps = crate::apps::render_app_locations(paths, &rec.apps, &dom.domain),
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
    set_real_ip_from unix:;\n\
    real_ip_header X-Real-IP;\n\
    map $http_x_forwarded_proto $adios_scheme {{ https https; default http; }}\n\
    map $http_x_forwarded_proto $adios_https {{ https on; default \"\"; }}\n\
    map $http_x_forwarded_proto $adios_port {{ https 443; default 80; }}\n\
    map $http_upgrade $adios_connection {{ default upgrade; '' close; }}\n\
    log_format adios_site '$host $remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"';\n\
    access_log {logs_dir}/nginx-access.log adios_site;\n\
    client_body_temp_path {tmp_dir}/nginx-body;\n\
    proxy_temp_path {tmp_dir}/nginx-proxy;\n\
    fastcgi_temp_path {tmp_dir}/nginx-fastcgi;\n\
    uwsgi_temp_path {tmp_dir}/nginx-uwsgi;\n\
    scgi_temp_path {tmp_dir}/nginx-scgi;\n\
    map $host $adios_account {{ default \"{account}\"; }}\n\
    limit_conn_zone $adios_account zone=acct_entry:1m;\n\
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
Description=AdiosPanel per-account nginx for {account}\n\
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
UMask=0000\n\
ExecStartPre=/usr/bin/setfacl -m g:{frontend_group}:--x {run_dir}\n\
ExecStartPre=/usr/sbin/nginx {stderr}-t -c {conf}\n\
ExecStart=/usr/sbin/nginx {stderr}-g \"daemon off;\" -c {conf}\n\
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
        private_tmp = paths.tenant_tmp.unit_lines(),
        stderr = if paths.nginx_stderr_flag {
            "-e stderr "
        } else {
            ""
        },
    )
}

fn render_proxy_directives(web_sock: &str) -> String {
    format!(
        "        proxy_set_header Host $host;\n\
        proxy_set_header X-Real-IP $remote_addr;\n\
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
        proxy_set_header X-Forwarded-Proto $scheme;\n\
        proxy_pass http://unix:{web_sock};\n"
    )
}

/// ACME HTTP-01 challenges: the panel's challenge files first, then the site
/// itself, so an account can still run its own ACME client. Served on plain
/// HTTP for every domain, also redirect domains and those forcing HTTPS.
fn render_acme_location(paths: &AccountPaths) -> String {
    format!(
        "    location ^~ /.well-known/acme-challenge/ {{\n\
        auth_basic off;\n\
        root {root};\n\
        default_type text/plain;\n\
        disable_symlinks on;\n\
        try_files $uri @adios_site;\n\
    }}\n\
    location @adios_site {{\n{directives}    }}\n",
        root = paths.acme_webroot,
        directives = render_proxy_directives(&paths.web_socket),
    )
}

fn render_proxy_location(paths: &AccountPaths) -> String {
    let directives = render_proxy_directives(&paths.web_socket);
    // Login URLs go through the brute-force gate first, when it is enabled.
    let gate = paths
        .guard_gate_socket
        .as_deref()
        .and_then(|sock| adios_guard_core::gate::render_nginx_locations(sock, &directives).ok())
        .unwrap_or_default();
    format!(
        "{gate}    location / {{\n{}    }}\n",
        render_proxy_body(paths)
    )
}

/// A site in under-attack mode: every request passes the guard's browser
/// check first, except `/.well-known/` and the exempt paths. Without the
/// guard's gate in the policy there is nothing to check with, and the site
/// is served as usual.
fn render_site_proxy(paths: &AccountPaths, exempt: &[String], well_known: bool) -> String {
    let body = render_proxy_body(paths);
    // Validated with the settings; anything else is left out.
    let mut usable: Vec<String> = Vec::new();
    for p in exempt {
        if adios_guard_core::gate::valid_exempt_path(p) && !usable.contains(p) {
            usable.push(p.clone());
        }
    }
    usable.truncate(adios_guard_core::gate::MAX_EXEMPT_PATHS);
    paths
        .guard_gate_socket
        .as_deref()
        .and_then(|sock| {
            adios_guard_core::gate::render_site_locations(sock, &body, &usable, well_known).ok()
        })
        .map_or_else(
            || render_proxy_location(paths),
            |gate| {
                format!(
                    "{gate}    location / {{\n{}{body}    }}\n",
                    adios_guard_core::gate::site_check(false)
                )
            },
        )
}

/// What passes a request on to the account's web server. The traffic
/// snippet may be missing (no limit reached yet): an include pattern with a
/// wildcard matches nothing without an error.
fn render_proxy_body(paths: &AccountPaths) -> String {
    format!(
        "        include {snippet}*;\n{directives}",
        snippet = paths.traffic_snippet_path,
        directives = render_proxy_directives(&paths.web_socket)
    )
}

/// What a site gets once its account has used its monthly traffic.
pub fn traffic_snippet(over: Option<crate::policy::TrafficOver>) -> String {
    use crate::policy::TrafficOver;
    match over {
        Some(TrafficOver::Block) => "# AdiosPanel: monthly traffic used up\n\
default_type text/html;\n\
return 509 '<!doctype html><meta charset=utf-8><title>Bandwidth limit exceeded</title>\
<h1>Bandwidth limit exceeded</h1><p>This site has used its monthly traffic. It is back \
next month, or sooner when its owner upgrades the plan.</p>';\n"
            .to_string(),
        Some(TrafficOver::Throttle) => {
            "# AdiosPanel: monthly traffic used up, slowed down\nlimit_rate 64k;\n".to_string()
        }
        _ => "# AdiosPanel: traffic within the plan\n".to_string(),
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
/// Traffic is not logged here: `deploy/nginx/adios-customer-routes.conf` logs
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
        "    limit_conn adios_fe_{a} {cap};\n    limit_conn_status 508;\n",
        cap = frontend_connection_cap(entry_processes),
    );
    let mut out = format!(
        "map $host $adios_fe_{a} {{ default \"{a}\"; }}\n\
limit_conn_zone $adios_fe_{a} zone=adios_fe_{a}:32k;\n"
    );
    let proxy = render_proxy_location(paths);
    let acme = render_acme_location(paths);

    for dom in rec.all_domains() {
        let ws = rec.web_settings.get(&dom.domain);
        // Under-attack mode: the site's own switch or the host's for all
        // sites. Redirects serve nothing to protect.
        let attack = dom.kind != DomainKind::Redirect
            && paths.guard_gate_socket.is_some()
            && (paths.under_attack_all || ws.is_some_and(|w| w.under_attack_on()));
        let check = if attack {
            adios_guard_core::gate::site_check(false)
        } else {
            String::new()
        };
        // Protected folders and hotlink rules go before the site's own
        // location; blocked addresses and a whole-site password on the server.
        let (guard_lines, protect) = match ws {
            Some(ws) if dom.kind != DomainKind::Redirect => crate::webprotect::render_front(
                ws,
                &dom.domain,
                &paths.htpasswd_dir,
                &render_proxy_body(paths),
                &check,
            ),
            _ => (String::new(), String::new()),
        };
        let site = if attack {
            // A protected folder called .well-known has that location.
            let well_known =
                !ws.is_some_and(|w| w.protected_dirs.iter().any(|d| d.path == "/.well-known"));
            let exempt = ws.map_or(&[][..], |w| w.exempt_paths());
            format!("{protect}{}", render_site_proxy(paths, exempt, well_known))
        } else {
            format!("{protect}{proxy}")
        };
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
    server_name {domain};\n\
    open_file_cache off;\n\
{limits}\
{guard_lines}\
    if (!-x {web_access}) {{ return 403; }}\n\
{http_body}}}\n",
            listen_http = listen(paths.customer_http_port, ""),
            domain = dom.domain,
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
            let (listen_extra, http2) = if paths.nginx_http2_on_listen {
                (" ssl http2", "")
            } else {
                (" ssl", "http2 on;\n")
            };
            out.push_str(&format!(
                "server {{\n\
{listen_https}\
{http2}\
    server_name {domain};\n\
    ssl_certificate {cert};\n\
    ssl_certificate_key {key};\n\
    ssl_protocols TLSv1.2 TLSv1.3;\n\
    open_file_cache off;\n\
{limits}\
{guard_lines}\
    if (!-x {web_access}) {{ return 403; }}\n\
{https_body}}}\n",
                listen_https = listen(paths.customer_https_port, listen_extra),
                domain = dom.domain,
                web_access = paths.web_access_file,
            ));
        }
    }
    out
}

pub fn render_sandbox_manifest(paths: &AccountPaths, rec: &AccountRecord) -> String {
    let php_shims = rec.php_version.as_deref().map(|v| {
        let short = v.replace('.', "");
        let cli = paths.php_cli_path(v);
        json!({
            "/usr/local/bin/php": cli,
            format!("/opt/cpanel/ea-php{short}/root/usr/bin/php"): cli,
            format!("/usr/local/php{short}/bin/php"): cli,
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
        "private_tmp": paths.tenant_tmp.manifest_name(),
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
        // Jobs name a versioned PHP (from the panel or a migration); the
        // system version has only the unversioned binary.
        let mut job = job.clone();
        if job
            .command
            .strip_prefix("/usr/bin/php")
            .is_some_and(|ver| paths.system_php_version.as_deref() == Some(ver))
        {
            job.command = "/usr/bin/php".to_string();
        }
        let (svc, tmr) = render_cron_units(
            &rec.account,
            &paths.home_dir,
            &paths.slice_name,
            paths.tenant_tmp.unit_lines(),
            &job,
        )?;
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
            ssh_keys_only: false,
            ftp_logins: vec![],
            mailbox_addresses: vec![],
            dns_zones: vec![],
            container_names: vec![],
            remote_mail_domains: vec![],
            dnssec_zones: vec![],
            web_settings: Default::default(),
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
        with_apps.apps = vec![
            crate::apps::AppSpec {
                name: "shop".into(),
                kind: crate::apps::AppKind::Node,
                root: "apps/shop".into(),
                startup: "server.js".into(),
                domain: "alice.example.test".into(),
                path: "/".into(),
                env: Default::default(),
                enabled: true,
            },
            crate::apps::AppSpec {
                name: "api".into(),
                kind: crate::apps::AppKind::Python,
                root: "apps/api".into(),
                startup: "app:app".into(),
                domain: "alice.example.test".into(),
                path: "/api".into(),
                env: Default::default(),
                enabled: false,
            },
        ];
        assert!(crate::apps::validate_apps(&with_apps, &with_apps.apps).is_ok());
        let app_paths = AccountPaths::for_account(&policy, &with_apps);
        assert_eq!(
            app_paths.app_units[1].service_name,
            "adios-app-alice-api.service"
        );
        assert_eq!(
            app_paths.app_units[1].env_path,
            "/etc/adios/apps/alice-api.env"
        );
        let node_unit = crate::apps::render_app_service(
            &app_paths,
            &with_apps,
            &with_apps.apps[0],
            &app_paths.app_units[0].env_path,
        );
        for line in [
            "User=alice\n",
            "Slice=adios-acct-alice.slice\n",
            "PrivateTmp=disconnected\n",
            "ProtectSystem=strict\n",
            "NoNewPrivileges=yes\n",
            "WorkingDirectory=/home/alice/apps/shop\n",
            "Environment=PORT=/run/adios-accounts/alice/app-shop.sock\n",
            "EnvironmentFile=-/etc/adios/apps/alice-shop.env\n",
            "ExecStartPre=/bin/rm -f /run/adios-accounts/alice/app-shop.sock\n",
            "ExecStart=/usr/bin/node /home/alice/apps/shop/server.js\n",
        ] {
            assert!(node_unit.contains(line), "{line}");
        }
        let py_unit = crate::apps::render_app_service(
            &app_paths,
            &with_apps,
            &with_apps.apps[1],
            &app_paths.app_units[1].env_path,
        );
        assert!(py_unit.contains("gunicorn \"$$@\"; fi' gunicorn --bind unix:/run/adios-accounts/alice/app-api.sock --umask 0077 --workers 2 --threads 4 --access-logfile - app:app\n"), "{py_unit}");
        let conf = render_account_nginx_conf_with_cap(&app_paths, &with_apps, 8).unwrap();
        assert!(conf.contains("map $http_upgrade $adios_connection { default upgrade; '' close; }"));
        assert!(conf.contains("location ^~ / {\n            proxy_http_version 1.1;"));
        assert!(conf.contains("proxy_pass http://unix:/run/adios-accounts/alice/app-shop.sock;"));
        // A stopped app gets no location.
        assert!(!conf.contains("app-api.sock"));

        let acct_nginx = render_account_nginx_conf_with_cap(&paths, &rec, 8).unwrap();
        assert!(acct_nginx.contains("disable_symlinks if_not_owner;"));
        assert!(acct_nginx.contains("autoindex off;"));
        assert!(acct_nginx.contains("limit_conn_status 508;"));
        assert!(!acct_nginx.contains("old.example.test"));
        // One counter per account, not per domain, and a readable limit page.
        assert!(acct_nginx.contains("map $host $adios_account { default \"alice\"; }"));
        // Behind the front server: the visitor's address and HTTPS reach
        // the logs and PHP; the log names the domain.
        assert!(acct_nginx.contains("set_real_ip_from unix:;\nreal_ip_header X-Real-IP;"));
        assert!(acct_nginx.contains("fastcgi_param HTTPS $adios_https if_not_empty;"));
        assert!(acct_nginx
            .contains("map $http_x_forwarded_proto $adios_https { https on; default \"\"; }"));
        assert!(acct_nginx.contains("access_log /home/alice/logs/nginx-access.log adios_site;"));
        assert!(acct_nginx.contains("limit_conn_zone $adios_account zone=acct_entry:1m;"));
        assert!(!acct_nginx.contains("$server_name zone"));
        assert!(acct_nginx.contains("limit_conn acct_entry 8;"));
        assert!(acct_nginx.contains("error_page 508 @adios_limit;"));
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
                .matches("include /etc/adios/traffic/alice.conf*;")
                .count(),
            vhost.matches("location / {\n        include").count()
        );
        assert!(vhost.contains("include /etc/adios/traffic/alice.conf*;"));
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
                under_attack: None,
            },
        );
        let gv = render_customer_vhost(&paths, &guarded, 8);
        // For live nginx checks: the same site over plain HTTP, and a second
        // site with a password on everything.
        if std::env::var_os("ADIOS_PRINT_GUARDED").is_some() {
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
        assert!(gv.contains("location ^~ /admin/ {\n        auth_basic \"Staff\";\n        auth_basic_user_file /etc/adios/htpasswd/alice/alice.example.test_admin.htpasswd;\n        include /etc/adios/traffic/alice.conf*;"));
        assert!(render_account_nginx_conf_with_cap(&paths, &guarded, 8)
            .unwrap()
            .contains("error_page 404 /missing.html;"));
        let mut v4 = paths.clone();
        v4.customer_ipv6 = false;
        assert!(!render_customer_vhost(&v4, &rec, 8).contains("[::]"));
        assert!(vhost.contains("return 301 https://$host$request_uri;"));
        assert!(vhost.contains("return 301 https://alice.example.test/;"));
        // Every plain-HTTP server answers ACME challenges, redirects included,
        // from the panel's web root first and then from the site.
        let http_blocks = vhost.matches("listen 80;").count();
        assert_eq!(http_blocks, 2);
        assert_eq!(
            vhost
                .matches("location ^~ /.well-known/acme-challenge/ {\nauth_basic off;\nroot /var/lib/adios-acme;\n")
                .count(),
            http_blocks
        );
        assert_eq!(
            vhost.matches("try_files $uri @adios_site;").count(),
            http_blocks
        );
        assert!(vhost.contains("disable_symlinks on;"));
        assert!(vhost.contains("location / { return 301 https://alice.example.test/; }"));
        assert!(vhost.contains("if (!-x /var/lib/adios-web-access/100000) { return 403; }"));
        // The shared front server caps this account's connections.
        assert!(vhost.contains("limit_conn_zone $adios_fe_alice zone=adios_fe_alice:32k;"));
        assert_eq!(vhost.matches("limit_conn adios_fe_alice 64;").count(), 3);
        // No per-site access_log: it would drop the guard's inherited login log.
        assert!(!vhost.contains("access_log"));
    }

    /// The server block of `name` (HTTPS or plain HTTP).
    fn server_block(vhost: &str, name: &str, https: bool) -> String {
        vhost
            .split("server {\n")
            .skip(1)
            .find(|b| {
                b.contains(&format!("server_name {name};\n"))
                    && b.contains("ssl_certificate") == https
            })
            .unwrap_or_else(|| panic!("no server block for {name}"))
            .to_string()
    }

    #[test]
    fn under_attack_mode() {
        use crate::webprotect::UnderAttack;
        let mut policy = debian_policy();
        policy.guard_gate_socket = Some("/run/adios-guard/gate.sock".into());
        let mut rec = platform_record("8.4", "8.3");
        let paths = AccountPaths::for_account(&policy, &rec);
        let before = render_customer_vhost(&paths, &rec, 8);
        assert!(before.contains("auth_request /__adios_gate;"));
        assert!(!before.contains("__adios_site_gate"));
        // Off, with paths kept for next time: nothing changes.
        rec.web_settings
            .get_mut("alice.example.test")
            .unwrap()
            .under_attack = Some(UnderAttack {
            on: false,
            exempt_paths: vec!["/api".into(), "/hooks/pay".into()],
        });
        assert_eq!(render_customer_vhost(&paths, &rec, 8), before);

        // On for alice.example.test (HTTPS only, plain HTTP redirects).
        let ws = rec.web_settings.get_mut("alice.example.test").unwrap();
        ws.under_attack.as_mut().unwrap().on = true;
        let v = render_customer_vhost(&paths, &rec, 8);
        // For live nginx checks.
        if std::env::var_os("ADIOS_PRINT_ATTACK").is_some() {
            println!("BEGIN-VHOST\n{v}END-VHOST");
        }
        let site = server_block(&v, "alice.example.test", true);
        let check =
            "        auth_request /__adios_site_gate;\n        auth_request_set $adios_verdict";
        assert!(site.contains(&format!("    location / {{\n{check}")));
        assert!(site.contains(&format!("    location ^~ /admin/ {{\n{check}")));
        assert!(site.contains(&format!("    location = /admin {{\n{check}")));
        assert!(site.contains("        auth_request /__adios_site_gate_login;\n"));
        assert!(site.contains("    location = /__adios_site_gate {\n        internal;\n"));
        assert!(site.contains("    location @adios_closed {\n"));
        assert!(!site.contains("location = /__adios_gate {") && !site.contains("@adios_open"));
        // Every location that reaches the site checks first, except
        // /.well-known/ and the exempt paths (two locations each).
        let web = format!("proxy_pass http://unix:{};", paths.web_socket);
        let checks = site
            .matches("        auth_request /__adios_site_gate")
            .count();
        assert_eq!(checks, 4);
        assert_eq!(site.matches(&web).count(), checks + 1 + 4);
        let exempt = |path: &str| {
            format!("    location {path} {{\n        include /etc/adios/traffic/alice.conf*;\n")
        };
        for path in [
            "^~ /.well-known/",
            "= /api",
            "/api/",
            "= /hooks/pay",
            "/hooks/pay/",
        ] {
            assert!(site.contains(&exempt(path)), "{path} is not exempt");
        }
        // Plain HTTP only redirects, and ACME is answered there as before.
        let http = server_block(&v, "alice.example.test", false);
        assert_eq!(http, server_block(&before, "alice.example.test", false));
        // Other sites of the account keep the login-only check.
        for (name, https) in [("shop.example.test", true), ("shop.example.test", false)] {
            assert_eq!(
                server_block(&v, name, https),
                server_block(&before, name, https)
            );
        }

        // A protected folder called .well-known keeps its location.
        let mut odd = rec.clone();
        odd.web_settings
            .get_mut("alice.example.test")
            .unwrap()
            .protected_dirs[0]
            .path = "/.well-known".into();
        let site = server_block(
            &render_customer_vhost(&paths, &odd, 8),
            "alice.example.test",
            true,
        );
        assert_eq!(site.matches("location ^~ /.well-known/ {").count(), 1);
        assert!(site.contains(&format!("    location ^~ /.well-known/ {{\n{check}")));

        // Every site of the server, each with its own exempt paths.
        let mut all = paths.clone();
        all.under_attack_all = true;
        let v = render_customer_vhost(&all, &platform_record("8.4", "8.3"), 8);
        for (name, https) in [
            ("alice.example.test", true),
            ("shop.example.test", true),
            ("shop.example.test", false),
            ("blog.alice.example.test", false),
            ("alias.example.test", false),
        ] {
            let b = server_block(&v, name, https);
            assert!(b.contains(&format!("    location / {{\n{check}")), "{name}");
        }
        // Plain HTTP answers ACME from the panel's files, then the site,
        // with no check; the rest of /.well-known/ skips it too.
        let http = server_block(&v, "shop.example.test", false);
        let acme = http
            .split("location ^~ /.well-known/acme-challenge/ {")
            .nth(1)
            .unwrap()
            .split("location @adios_site {")
            .next()
            .unwrap();
        assert!(acme.contains("try_files $uri @adios_site;") && !acme.contains("auth_request"));
        let named = http.split("location @adios_site {").nth(1).unwrap();
        assert!(!named
            .split("    }\n")
            .next()
            .unwrap()
            .contains("auth_request"));
        assert!(http.contains(&exempt("^~ /.well-known/")));
        let redirect = server_block(&v, "old.example.test", false);
        assert!(!redirect.contains("auth_request"));

        // Without the guard's gate there is nothing to check with.
        let mut no_gate = all.clone();
        no_gate.guard_gate_socket = None;
        assert!(!render_customer_vhost(&no_gate, &rec, 8).contains("auth_request"));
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

    /// The policy the installer writes: the shipped example with this
    /// host's identifiers and the platform's settings from
    /// `deploy/platform-policy.json`, plus the component versions it detects.
    fn platform_policy(platform: &str, versions: serde_json::Value) -> AgentPolicy {
        let mut v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../deploy/agent.json.example")).unwrap();
        v["PanelUID"] = json!(997);
        v["VolumeUUID"] = json!("6f1d2c3b-4a59-4e8f-9d7c-1b2a3c4d5e6f");
        let platforms: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../deploy/platform-policy.json")).unwrap();
        let settings = platforms[platform]["agent"].as_object().unwrap().clone();
        assert!(versions
            .as_object()
            .unwrap()
            .keys()
            .all(|k| k.ends_with("Version")));
        for (key, value) in settings
            .into_iter()
            .chain(versions.as_object().unwrap().clone())
        {
            v[key] = value;
        }
        AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap()).unwrap()
    }

    fn debian_policy() -> AgentPolicy {
        platform_policy("debian-13", json!({}))
    }

    /// One account that uses every per-account file the agent writes: two
    /// PHP versions (the main domain's and an addon's), TLS, a redirect,
    /// protected folders, PHP protection, cron jobs (PHP and not), apps and
    /// a container.
    fn platform_record(main_php: &str, addon_php: &str) -> AccountRecord {
        let domain =
            |domain: &str, kind, docroot: &str, php: Option<&str>, tls: bool| DomainEntry {
                domain: domain.into(),
                kind,
                docroot_rel: docroot.into(),
                php_version: php.map(Into::into),
                htaccess: None,
                force_https: false,
                has_tls: tls,
                redirect_target: None,
                redirect_status: 301,
            };
        let mut redirect = domain(
            "old.example.test",
            DomainKind::Redirect,
            "public_html",
            None,
            false,
        );
        redirect.redirect_target = Some("https://alice.example.test/".into());
        let mut web_settings = std::collections::BTreeMap::new();
        web_settings.insert(
            "alice.example.test".to_string(),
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
                hotlink: None,
                under_attack: None,
            },
        );
        let cron =
            |name: &str, schedule: &str, command: &str, args: &[&str]| crate::cron::CronJobSpec {
                name: name.into(),
                schedule: schedule.into(),
                command: command.into(),
                args: args.iter().map(|a| a.to_string()).collect(),
            };
        let app = |name: &str, kind, root: &str, startup: &str, path: &str, enabled| {
            crate::apps::AppSpec {
                name: name.into(),
                kind,
                root: root.into(),
                startup: startup.into(),
                domain: "alice.example.test".into(),
                path: path.into(),
                env: [("MODE".to_string(), "live".to_string())].into(),
                enabled,
            }
        };
        AccountRecord {
            account: "alice".into(),
            owner: "seller".into(),
            uid: 40001,
            project: 100001,
            domain: "alice.example.test".into(),
            docroot_rel: "public_html".into(),
            plan: "starter".into(),
            shell: ShellMode::Jailed,
            php_version: Some(main_php.into()),
            htaccess: Some("Options -Indexes\n".into()),
            force_https: true,
            has_tls: true,
            extra_domains: vec![
                domain(
                    "shop.example.test",
                    DomainKind::Addon,
                    "shop",
                    Some(addon_php),
                    true,
                ),
                domain(
                    "blog.alice.example.test",
                    DomainKind::Subdomain,
                    "public_html/blog",
                    Some(main_php),
                    false,
                ),
                domain(
                    "alias.example.test",
                    DomainKind::Alias,
                    "public_html",
                    Some(main_php),
                    false,
                ),
                redirect,
            ],
            databases: vec![],
            cron_jobs: vec![
                cron(
                    "wp",
                    "*:0/15",
                    &format!("/usr/bin/php{main_php}"),
                    &["/home/alice/public_html/wp-cron.php"],
                ),
                cron(
                    "shop",
                    "hourly",
                    &format!("/usr/bin/php{addon_php}"),
                    &["/home/alice/shop/cron.php", "--quiet"],
                ),
                cron("report", "daily", "/home/alice/bin/report.sh", &[]),
            ],
            apps: vec![
                app(
                    "web",
                    crate::apps::AppKind::Node,
                    "apps/web",
                    "server.js",
                    "/app",
                    true,
                ),
                app(
                    "api",
                    crate::apps::AppKind::Python,
                    "apps/api",
                    "app:app",
                    "/api",
                    false,
                ),
            ],
            ssh_keys_only: false,
            ftp_logins: vec![],
            mailbox_addresses: vec![],
            dns_zones: vec![],
            container_names: vec!["cache".into()],
            remote_mail_domains: vec![],
            dnssec_zones: vec![],
            web_settings,
            db_read_only: false,
            mail_policy: Default::default(),
            php_guard: Some(adios_guard_core::phpguard::PhpGuardPolicy {
                mode: adios_guard_core::phpguard::PhpGuardMode::Enforce,
                ..Default::default()
            }),
            status: AccountStatus::Active,
            suspend_reason: String::new(),
            keep_dns: false,
            generation: 7,
        }
    }

    fn platform_container() -> crate::containers::ContainerWorkloadSpec {
        serde_json::from_value(json!({
            "Name": "cache",
            "Image": "docker.io/library/redis:7",
            "MemoryMaxMiB": 256,
            "CPUQuotaPercent": 50,
            "PidsLimit": 64,
            "StorageMiB": 512,
            "Mounts": [{"SourceRel": "data/redis", "Target": "/data"}],
            "Ports": [{"HostPort": 16379, "ContainerPort": 6379}]
        }))
        .unwrap()
    }

    /// Every file the agent writes for `platform_record`, with its path, in
    /// a fixed order, and the services the panel may control.
    fn render_account(policy: &AgentPolicy, main_php: &str, addon_php: &str) -> String {
        let rec = platform_record(main_php, addon_php);
        let plan = &policy.plans[&rec.plan];
        let cfg = crate::state::render_configs(policy, &rec, plan).unwrap();
        let mut out = String::new();
        let mut put = |name: &str, body: &str| {
            out.push_str(&format!("=== {name}\n{body}"));
            if !body.ends_with('\n') {
                out.push('\n');
            }
        };
        put(&cfg.paths.slice_unit_path, &cfg.slice_unit);
        put(&cfg.paths.user_slice_dropin_path, &cfg.user_slice_dropin);
        for pool in &cfg.php_pools {
            put(&pool.paths.service_path, &pool.service_unit);
            put(&pool.paths.conf_path, &pool.pool_conf);
        }
        put(&cfg.paths.account_nginx_conf_path, &cfg.account_nginx_conf);
        put(&cfg.paths.web_service_path, &cfg.account_nginx_service);
        put(&cfg.paths.customer_vhost_path, &cfg.customer_vhost);
        for (unit, service, timer) in &cfg.cron_units {
            put(&unit.service_path, service);
            put(&unit.timer_path, timer);
        }
        for (unit, service, env, _) in &cfg.apps {
            put(&unit.service_path, service);
            put(&unit.env_path, env);
        }
        put(&cfg.paths.sandbox_manifest_path, &cfg.sandbox_manifest);
        put(&cfg.paths.sshd_dropin_path, &cfg.sshd_dropin);
        let (unit, env) = crate::containers::render_rootless_container_service(
            &rec.account,
            &cfg.paths.home_dir,
            &cfg.paths.run_dir,
            &cfg.paths.slice_name,
            cfg.paths.tenant_tmp.tmp_line(),
            &platform_container(),
        )
        .unwrap();
        put(&cfg.paths.container_units[0].1, &unit);
        put("container env", &env);
        let units = crate::services::managed_units(policy);
        let stoppable: Vec<&str> = units
            .iter()
            .map(|u| {
                if crate::services::may_stop(policy, u) {
                    "stop"
                } else {
                    "keep"
                }
            })
            .collect();
        put("managed units", &format!("{units:?}\n{stoppable:?}"));
        out
    }

    /// Debian 13 output is fixed: this file was rendered by the agent before
    /// other platforms were added. Set ADIOS_WRITE_GOLDEN=1 to write it again
    /// after a deliberate change.
    #[test]
    fn debian_render_matches_golden_file() {
        let got = render_account(&debian_policy(), "8.4", "8.3");
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/debian13-account.txt");
        if std::env::var_os("ADIOS_WRITE_GOLDEN").is_some() {
            std::fs::write(path, &got).unwrap();
        }
        let want = std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
        assert!(got == want, "Debian render changed; compare with {path}");
    }

    /// Asserts that `platform` renders exactly the Debian 13 files with
    /// `changes` applied, each of which must occur.
    fn assert_render_differs_by(
        platform: &str,
        versions: serde_json::Value,
        changes: &[(&str, &str)],
    ) {
        // 8.3 is the main domain's version, so EL's system PHP shows up in
        // the PHP shims of the sandbox manifest too.
        let debian = render_account(&debian_policy(), "8.3", "8.4");
        let mut want = debian.clone();
        for (from, to) in changes {
            assert!(
                debian.contains(from),
                "{platform}: Debian render has no {from:?}"
            );
            want = want.replace(from, to);
        }
        let got = render_account(&platform_policy(platform, versions), "8.3", "8.4");
        if got != want {
            let (g, w): (Vec<_>, Vec<_>) = (got.lines().collect(), want.lines().collect());
            let first = g
                .iter()
                .zip(&w)
                .position(|(a, b)| a != b)
                .unwrap_or(g.len().min(w.len()));
            panic!(
                "{platform}: line {} is {:?}, expected {:?}",
                first + 1,
                g.get(first),
                w.get(first)
            );
        }
    }

    const PRIVATE_TMP_TMPFS: &str =
        "TemporaryFileSystem=/tmp:mode=1777,nosuid,nodev /var/tmp:mode=1777,nosuid,nodev\n";

    // Versions are the ones each release ships (Launchpad and the AlmaLinux
    // repositories, December 2026); the installer reads them from the host.
    #[test]
    fn ubuntu_2204_renders_for_nginx_118_and_systemd_249() {
        assert_render_differs_by(
            "ubuntu-22.04",
            json!({"NginxVersion": "1.18.0", "SystemdVersion": 249}),
            &[
                ("PrivateTmp=disconnected\n", PRIVATE_TMP_TMPFS),
                (
                    "\"private_tmp\": \"disconnected\"",
                    "\"private_tmp\": \"tmpfs\"",
                ),
                (
                    "listen 443 ssl;\nlisten [::]:443 ssl;\nhttp2 on;\n",
                    "listen 443 ssl http2;\nlisten [::]:443 ssl http2;\n",
                ),
                ("/usr/sbin/nginx -e stderr ", "/usr/sbin/nginx "),
            ],
        );
    }

    #[test]
    fn ubuntu_2404_renders_for_nginx_124_and_systemd_255() {
        assert_render_differs_by(
            "ubuntu-24.04",
            json!({"NginxVersion": "1.24.0", "SystemdVersion": 255}),
            &[
                ("PrivateTmp=disconnected\n", PRIVATE_TMP_TMPFS),
                (
                    "\"private_tmp\": \"disconnected\"",
                    "\"private_tmp\": \"tmpfs\"",
                ),
                (
                    "listen 443 ssl;\nlisten [::]:443 ssl;\nhttp2 on;\n",
                    "listen 443 ssl http2;\nlisten [::]:443 ssl http2;\n",
                ),
            ],
        );
    }

    #[test]
    fn ubuntu_2604_renders_like_debian() {
        assert_render_differs_by(
            "ubuntu-26.04",
            json!({"NginxVersion": "1.28.3", "SystemdVersion": 259}),
            &[],
        );
    }

    #[test]
    fn el10_renders_system_php_and_its_unit_and_group_names() {
        assert_render_differs_by(
            "el-10",
            json!({"NginxVersion": "1.26.3", "SystemdVersion": 257}),
            &[
                ("/usr/sbin/php-fpm8.3 ", "/usr/sbin/php-fpm "),
                ("/usr/bin/php8.3\"", "/usr/bin/php\""),
                ("ExecStart=/usr/bin/php8.3 ", "ExecStart=/usr/bin/php "),
                ("g:www-data:--x", "g:nginx:--x"),
                ("\"ssh.service\"", "\"sshd.service\""),
                ("\"cron.service\"", "\"crond.service\""),
            ],
        );
    }

    #[test]
    fn el_traffic_log_rotation_differs_only_in_user_and_reopen() {
        let settings = |text: &str| -> String {
            text.lines()
                .filter(|l| !l.starts_with('#'))
                .map(|l| format!("{l}\n"))
                .collect()
        };
        let debian = settings(include_str!("../../../deploy/logrotate/adios-web"));
        let el = settings(include_str!("../../../deploy/logrotate/adios-web-el"));
        let mut want = debian.clone();
        for (from, to) in [
            ("\tcreate 0640 www-data adm\n", "\tcreate 0640 nginx adm\n"),
            (
                "\t\tinvoke-rc.d nginx rotate >/dev/null 2>&1 || true\n",
                "\t\t/bin/kill -USR1 `cat /run/nginx.pid 2>/dev/null` 2>/dev/null || true\n",
            ),
        ] {
            assert!(debian.contains(from), "adios-web has no {from:?}");
            want = want.replace(from, to);
        }
        assert_eq!(el, want);
    }

    #[test]
    fn every_installer_platform_has_a_valid_policy() {
        let platforms: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../deploy/platform-policy.json")).unwrap();
        let script = include_str!("../../../deploy/platform.sh");
        let mut names: Vec<&str> = platforms
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "debian-13",
                "el-10",
                "ubuntu-22.04",
                "ubuntu-24.04",
                "ubuntu-26.04"
            ]
        );
        for name in names {
            assert!(
                script.contains(&format!(") echo {name} ;;")),
                "deploy/platform.sh does not detect {name}"
            );
            let policy = platform_policy(
                name,
                json!({"NginxVersion": "1.18.0", "SystemdVersion": 249}),
            );
            assert!(!policy.php_versions.is_empty());
            if let Some(native) = &policy.system_php_version {
                assert!(policy.php_versions.contains(native));
            }
        }
    }
}
