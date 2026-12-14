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
    pub container_units: Vec<(String, String)>,
    pub tls_dir: String,
    pub customer_http_port: u16,
    pub customer_https_port: u16,
    /// Snuffleupagus rules for this account.
    pub php_guard_rules_path: String,
    /// Brute-force gate socket, when the guard is enabled in policy.
    pub guard_gate_socket: Option<String>,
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
            tls_dir: policy.tls_dir.clone(),
            customer_http_port: policy.customer_http_port,
            customer_nginx_group: policy.customer_nginx_group.clone(),
            customer_https_port: policy.customer_https_port,
            php_guard_rules_path: format!("{}/{a}.rules", policy.php_guard_dir),
            guard_gate_socket: policy.guard_gate_socket.clone(),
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

/// Renders systemd slice limits for interactive SSH/SFTP user sessions (`user-<uid>.slice.d/50-adios.conf`)
/// so interactive logins share the same CPU, memory, and task ceilings as the account plan.
pub fn render_user_slice_dropin(rec: &AccountRecord, plan: &PlanPolicy) -> String {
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

pub fn render_systemd_slice(rec: &AccountRecord, plan: &PlanPolicy) -> String {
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
TasksAccounting=yes\n\
TasksMax={tasks_max}\n",
        account = rec.account,
        mem_high = plan.memory_high_mib,
        mem_max = plan.memory_max_mib,
        swap_max = plan.swap_max_mib,
        cpu_quota = plan.cpu_quota_percent,
        cpu_weight = plan.cpu_weight,
        io_weight = plan.io_weight,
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
pm.process_idle_timeout = 10s\n",
        run_dir = paths.run_dir,
        tag = pool.tag,
        logs_dir = paths.logs_dir,
        account = rec.account,
        php_sock = pool.socket,
    ))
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
\n\
[Service]\n\
Type=simple\n\
Slice={slice}\n\
User={account}\n\
Group={account}\n\
RuntimeDirectory=adios-accounts/{account}\n\
RuntimeDirectoryPreserve=yes\n\
RuntimeDirectoryMode=0710\n\
PrivateTmp=yes\n\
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
            fastcgi_pass unix:{sock};\n\
        }}\n",
                try_files = ht.php_try_files,
            );
        }
        let docroot = format!("{}/{}", paths.home_dir, dom.docroot_rel);
        servers.push_str(&format!(
            "    server {{\n\
        listen unix:{web_socket};\n\
        server_name {domain};\n\
        root {docroot};\n\
        disable_symlinks if_not_owner;\n\
        limit_conn acct_entry {entry_cap};\n\
{converted}        location ~ /\\. {{ return 404; }}\n\
{php_block}    }}\n",
            web_socket = paths.web_socket,
            domain = dom.domain,
        ));
    }

    Ok(format!(
        "pid {run_dir}/nginx.pid;\n\
error_log {logs_dir}/nginx-error.log warn;\n\
events {{\n\
    worker_connections 256;\n\
}}\n\
http {{\n\
    include /etc/nginx/mime.types;\n\
    default_type application/octet-stream;\n\
    access_log {logs_dir}/nginx-access.log;\n\
    client_body_temp_path {tmp_dir}/nginx-body;\n\
    proxy_temp_path {tmp_dir}/nginx-proxy;\n\
    fastcgi_temp_path {tmp_dir}/nginx-fastcgi;\n\
    uwsgi_temp_path {tmp_dir}/nginx-uwsgi;\n\
    scgi_temp_path {tmp_dir}/nginx-scgi;\n\
    limit_conn_zone $server_name zone=acct_entry:1m;\n\
    limit_conn_status 508;\n\
{servers}}}\n",
        run_dir = paths.run_dir,
        logs_dir = paths.logs_dir,
        tmp_dir = paths.tmp_dir,
    ))
}

pub fn render_account_nginx_service(paths: &AccountPaths, rec: &AccountRecord) -> String {
    format!(
        "[Unit]\n\
Description=AdiosPanel per-account nginx for {account}\n\
After={slice}\n\
Requires={slice}\n\
\n\
[Service]\n\
Type=simple\n\
Slice={slice}\n\
User={account}\n\
Group={account}\n\
RuntimeDirectory=adios-accounts/{account}\n\
RuntimeDirectoryPreserve=yes\n\
RuntimeDirectoryMode=0710\n\
PrivateTmp=yes\n\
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

fn render_proxy_location(paths: &AccountPaths) -> String {
    let directives = render_proxy_directives(&paths.web_socket);
    // Login URLs go through the brute-force gate first, when it is enabled.
    let gate = paths
        .guard_gate_socket
        .as_deref()
        .and_then(|sock| adios_guard_core::gate::render_nginx_locations(sock, &directives).ok())
        .unwrap_or_default();
    format!("{gate}    location / {{\n{directives}    }}\n")
}

pub fn render_customer_vhost(paths: &AccountPaths, rec: &AccountRecord) -> String {
    let mut out = String::new();
    let proxy = render_proxy_location(paths);

    for dom in rec.all_domains() {
        let http_body = if dom.kind == DomainKind::Redirect {
            let target = dom.redirect_target.as_deref().unwrap_or("");
            format!("    return {} {target};\n", dom.redirect_status)
        } else if dom.has_tls && dom.force_https {
            format!(
                "    location /.well-known/acme-challenge/ {{\n\
        proxy_set_header Host $host;\n\
        proxy_pass http://unix:{web_sock};\n\
    }}\n\
    location / {{ return 301 https://$host$request_uri; }}\n",
                web_sock = paths.web_socket,
            )
        } else {
            proxy.clone()
        };

        out.push_str(&format!(
            "server {{\n\
    listen {http_port};\n\
    server_name {domain};\n\
    open_file_cache off;\n\
    if (!-x {web_access}) {{ return 403; }}\n\
{http_body}}}\n",
            http_port = paths.customer_http_port,
            domain = dom.domain,
            web_access = paths.web_access_file,
        ));

        if dom.has_tls {
            let (cert, key) = paths.tls_cert_and_key(&dom.domain);
            let https_body = if dom.kind == DomainKind::Redirect {
                let target = dom.redirect_target.as_deref().unwrap_or("");
                format!("    return {} {target};\n", dom.redirect_status)
            } else {
                proxy.clone()
            };
            out.push_str(&format!(
                "server {{\n\
    listen {https_port} ssl;\n\
    http2 on;\n\
    server_name {domain};\n\
    ssl_certificate {cert};\n\
    ssl_certificate_key {key};\n\
    ssl_protocols TLSv1.2 TLSv1.3;\n\
    open_file_cache off;\n\
    if (!-x {web_access}) {{ return 403; }}\n\
{https_body}}}\n",
                https_port = paths.customer_https_port,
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
        "private_tmp": true,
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
            ssh_keys_only: false,
            ftp_logins: vec![],
            mailbox_addresses: vec![],
            dns_zones: vec![],
            container_names: vec![],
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

        let slice = render_systemd_slice(&rec, plan);
        assert!(slice.contains("MemoryMax=512M"));

        assert_eq!(paths.php_pools.len(), 1);
        let fpm = render_php_fpm_pool(&paths, &paths.php_pools[0], &rec, plan).unwrap();
        assert!(fpm.contains("pm = ondemand"));
        assert!(fpm.contains("pm.max_children = 3"));

        let acct_nginx = render_account_nginx_conf(&paths, &rec).unwrap();
        assert!(acct_nginx.contains("disable_symlinks if_not_owner;"));
        assert!(acct_nginx.contains("autoindex off;"));
        assert!(acct_nginx.contains("limit_conn_status 508;"));
        assert!(!acct_nginx.contains("old.example.test"));

        let user_slice = render_user_slice_dropin(&rec, plan);
        assert!(user_slice.contains("CPUQuota=100%"));
        assert!(user_slice.contains("MemoryMax=512M"));
        assert!(render_host_system_slice_dropin(256, 500).contains("MemoryMin=256M"));

        let vhost = render_customer_vhost(&paths, &rec);
        assert!(vhost.contains("listen 443 ssl;"));
        assert!(vhost.contains("return 301 https://$host$request_uri;"));
        assert!(vhost.contains("return 301 https://alice.example.test/;"));
        assert!(vhost.contains("if (!-x /var/lib/adios-web-access/100000) { return 403; }"));
    }
}
