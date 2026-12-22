use crate::validate::{
    is_valid_name, validate_abs_clean_path, validate_php_version, validate_uuid,
};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct IdRange {
    pub first: u32,
    pub last: u32,
}

impl IdRange {
    pub fn contains(&self, value: u32) -> bool {
        value >= self.first && value <= self.last
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ShellMode {
    None,
    #[default]
    Sftp,
    Jailed,
}

/// What happens when an account has used its monthly traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TrafficOver {
    /// Only warn.
    #[default]
    Notify,
    /// Slow every response down until the month ends.
    Throttle,
    /// Answer "509 Bandwidth Limit Exceeded", as cPanel does.
    Block,
}

/// Login shell of SFTP-only accounts: `sftp-server` inside the account jail.
pub const SFTP_SHELL: &str = "/usr/local/bin/coco-sftp-shell";
/// Login shell of jailed-shell accounts: `bash` inside the account jail.
pub const JAIL_SHELL: &str = "/usr/local/bin/coco-jail-shell";

impl ShellMode {
    /// The login shell decides the jail mode. sshd runs `ForceCommand` through
    /// it, so it must be the jail wrapper; the account cannot change it.
    pub fn login_shell_path(self) -> &'static str {
        match self {
            ShellMode::None => "/usr/sbin/nologin",
            ShellMode::Sftp => SFTP_SHELL,
            ShellMode::Jailed => JAIL_SHELL,
        }
    }
}

const fn default_cpu_weight() -> u32 {
    100
}
const fn default_io_weight() -> u32 {
    100
}
const fn default_tasks_max() -> u32 {
    128
}
const fn default_max_domains() -> u32 {
    10
}
const fn default_max_databases() -> u32 {
    10
}
const fn default_max_db_connections() -> u32 {
    20
}
const fn default_max_cron_jobs() -> u32 {
    10
}
const fn default_max_ftp_accounts() -> u32 {
    10
}
const fn default_max_mailboxes() -> u32 {
    50
}
const fn default_max_db_statement_secs() -> u32 {
    60
}
const fn default_container_storage_mib() -> u32 {
    2048
}
const fn default_max_outbound_mail_per_hour() -> u32 {
    200
}
const fn default_io_read_mib_per_sec() -> u32 {
    100
}
const fn default_io_write_mib_per_sec() -> u32 {
    50
}
const fn default_io_read_iops() -> u32 {
    2000
}
const fn default_io_write_iops() -> u32 {
    1000
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct PlanPolicy {
    #[serde(rename = "DiskMiB")]
    pub disk_mib: u32,
    pub inodes: u32,
    #[serde(rename = "MemoryMaxMiB")]
    pub memory_max_mib: u32,
    #[serde(rename = "MemoryHighMiB")]
    pub memory_high_mib: u32,
    #[serde(rename = "SwapMaxMiB", default)]
    pub swap_max_mib: u32,
    #[serde(rename = "CPUQuotaPercent")]
    pub cpu_quota_percent: u32,
    #[serde(rename = "CPUWeight", default = "default_cpu_weight")]
    pub cpu_weight: u32,
    #[serde(rename = "IOWeight", default = "default_io_weight")]
    pub io_weight: u32,
    /// Hard disk limits on the tenant volume (cgroup `io.max`). They work with
    /// every disk scheduler, unlike `IOWeight`. 0 means no limit.
    #[serde(rename = "IOReadMiBps", default = "default_io_read_mib_per_sec")]
    pub io_read_mib_per_sec: u32,
    #[serde(rename = "IOWriteMiBps", default = "default_io_write_mib_per_sec")]
    pub io_write_mib_per_sec: u32,
    #[serde(rename = "IOReadIOPS", default = "default_io_read_iops")]
    pub io_read_iops: u32,
    #[serde(rename = "IOWriteIOPS", default = "default_io_write_iops")]
    pub io_write_iops: u32,
    #[serde(default = "default_tasks_max")]
    pub tasks_max: u32,
    /// Concurrent requests per account. 0 derives it from `PhpConcurrencyCap`.
    #[serde(default)]
    pub max_entry_processes: u32,
    #[serde(rename = "PhpBudgetMiB")]
    pub php_budget_mib: u32,
    #[serde(rename = "PhpReserveMiB")]
    pub php_reserve_mib: u32,
    #[serde(rename = "PhpWorkerMiB")]
    pub php_worker_mib: u32,
    pub php_concurrency_cap: u32,
    #[serde(default)]
    pub max_shell: ShellMode,
    /// Monthly web traffic in MiB; 0 means unlimited.
    #[serde(default, rename = "MonthlyTrafficMiB")]
    pub monthly_traffic_mib: u32,
    #[serde(default)]
    pub traffic_over: TrafficOver,
    #[serde(default = "default_max_domains")]
    pub max_domains: u32,
    #[serde(default = "default_max_databases")]
    pub max_databases: u32,
    #[serde(default = "default_max_db_connections")]
    pub max_db_connections: u32,
    #[serde(default = "default_max_cron_jobs")]
    pub max_cron_jobs: u32,
    #[serde(default = "default_max_ftp_accounts")]
    pub max_ftp_accounts: u32,
    #[serde(default = "default_max_mailboxes")]
    pub max_mailboxes: u32,
    #[serde(default)]
    pub max_db_queries_per_hour: u32,
    #[serde(default = "default_max_db_statement_secs")]
    pub max_db_statement_secs: u32,
    #[serde(default)]
    pub require_db_tls: bool,
    #[serde(default, rename = "MaxDatabaseMiB")]
    pub max_database_mib: u32,
    /// Containers an account may run: each container app, its services and
    /// its workers count as one. 0 means none. Node.js and Python apps with
    /// a version of their own do not count.
    #[serde(default)]
    pub max_containers: u32,
    /// What the account's images may take before no more are fetched. They
    /// count against the disk space as well.
    #[serde(
        default = "default_container_storage_mib",
        rename = "MaxContainerStorageMiB"
    )]
    pub max_container_storage_mib: u32,
    /// No longer used: a container's port is only ever open to its own
    /// account. Kept so that plans saved before still load.
    #[serde(default)]
    pub allow_container_ports: bool,
    #[serde(default = "default_max_outbound_mail_per_hour")]
    pub max_outbound_mail_per_hour: u32,
    /// Parts of the panel the account's own login may not use (cPanel's
    /// feature lists); the panel enforces them. See [`PLAN_FEATURES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_features: Vec<String>,
}

/// The panel features a plan can leave out. The panel's list
/// (`internal/panelapi/features.go`) has the same names.
pub const PLAN_FEATURES: &[&str] = &[
    "files",
    "web-disk",
    "git",
    "apps",
    "wordpress",
    "backups",
    "logs",
    "web-settings",
    "dns",
    "processes",
    "terminal",
    "api-tokens",
    "ai",
];

impl PlanPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.memory_max_mib < 64
            || self.memory_high_mib < 32
            || self.memory_high_mib > self.memory_max_mib
            || self.cpu_quota_percent == 0
            || !(1..=10_000).contains(&self.cpu_weight)
            || !(1..=10_000).contains(&self.io_weight)
            || self.tasks_max < 16
            || self.max_domains == 0
        {
            return Err("plan resource limits out of safe bounds".into());
        }
        if self.php_budget_mib > self.memory_max_mib {
            return Err("PHP pool budget exceeds account memory limit".into());
        }
        for mibps in [self.io_read_mib_per_sec, self.io_write_mib_per_sec] {
            if mibps > 1_000_000 {
                return Err("plan disk bandwidth limit out of safe bounds".into());
            }
        }
        for iops in [self.io_read_iops, self.io_write_iops] {
            if iops != 0 && !(10..=10_000_000).contains(&iops) {
                return Err("plan disk IOPS limit must be 0 or 10..=10000000".into());
            }
        }
        if self.max_entry_processes != 0 && !(4..=100_000).contains(&self.max_entry_processes) {
            return Err("plan MaxEntryProcesses must be 0 or 4..=100000".into());
        }
        for (i, f) in self.disabled_features.iter().enumerate() {
            if !PLAN_FEATURES.contains(&f.as_str()) {
                return Err(format!(
                    "unknown feature {f:?}; features are {}",
                    PLAN_FEATURES.join(", ")
                )
                .into());
            }
            if self.disabled_features[..i].contains(f) {
                return Err(format!("feature {f} is listed twice").into());
            }
        }
        let _ = self.php_max_children()?;
        Ok(())
    }

    /// Concurrent requests one account may have in flight (CloudLinux "entry processes").
    pub fn entry_processes(&self) -> u32 {
        if self.max_entry_processes > 0 {
            self.max_entry_processes
        } else {
            self.php_concurrency_cap.max(4).saturating_mul(2)
        }
    }

    /// Mirrors `cmd/coco-fpm-plan` on-demand worker sizing for a single PHP pool.
    pub fn php_max_children(&self) -> Result<u32> {
        self.php_max_children_for_pools(1)
    }

    /// Sizes `pm.max_children` per pool when multiple PHP versions are active so their
    /// aggregate reserves and worker budgets never exceed `PhpBudgetMiB` or `MemoryMaxMiB`.
    pub fn php_max_children_for_pools(&self, active_pools: usize) -> Result<u32> {
        let count = active_pools.max(1) as u32;
        if self.php_reserve_mib == 0 || self.php_worker_mib == 0 || self.php_concurrency_cap == 0 {
            return Err("invalid PHP pool memory parameters".into());
        }
        let per_pool_budget = self.php_budget_mib / count;
        if self.php_reserve_mib >= per_pool_budget {
            return Err("PHP pool reserve exceeds per-version share of PhpBudgetMiB".into());
        }
        let available = per_pool_budget - self.php_reserve_mib;
        let by_ram = available / self.php_worker_mib;
        let per_pool_cap = (self.php_concurrency_cap / count).max(1);
        let children = by_ram.min(per_pool_cap);
        if children == 0 {
            return Err("PHP pool budget cannot fit one worker across active PHP versions".into());
        }
        Ok(children)
    }
}

fn default_home_base() -> String {
    "/home".to_string()
}
fn default_run_base() -> String {
    "/run/coco-accounts".to_string()
}
fn default_systemd_unit_dir() -> String {
    "/etc/systemd/system".to_string()
}
fn default_customer_nginx_dir() -> String {
    "/etc/nginx/coco-sites.d".to_string()
}
fn default_account_nginx_dir() -> String {
    "/etc/coco/nginx-accounts".to_string()
}
fn default_php_fpm_dir() -> String {
    "/etc/coco/php-fpm".to_string()
}
fn default_web_access_dir() -> String {
    "/var/lib/coco-web-access".to_string()
}
fn default_customer_nginx_unit() -> String {
    "coco-customer-nginx.service".to_string()
}
fn default_customer_nginx_conf() -> String {
    "/etc/nginx/nginx.conf".to_string()
}
fn default_customer_nginx_group() -> String {
    "www-data".to_string()
}
fn default_ssh_unit() -> String {
    "ssh.service".to_string()
}
fn default_cron_unit() -> String {
    "cron.service".to_string()
}
fn default_tls_dir() -> String {
    "/etc/coco/tls".to_string()
}
fn default_acme_webroot() -> String {
    "/var/lib/coco-acme".to_string()
}
fn default_firewall_path() -> String {
    "/etc/nftables.d/coco.nft".to_string()
}
fn default_sshd_dropin_dir() -> String {
    "/etc/ssh/sshd_config.d".to_string()
}
fn default_pureftpd_passwd_file() -> String {
    "/etc/pure-ftpd/pureftpd.passwd".to_string()
}
fn default_dovecot_passwd_file() -> String {
    "/etc/dovecot/coco-users".to_string()
}
fn default_postfix_virtual_dir() -> String {
    "/etc/postfix/coco".to_string()
}
fn default_postfix_sender_access_file() -> String {
    "/etc/postfix/coco_sender_access".to_string()
}
fn default_rspamd_local_dir() -> String {
    "/etc/rspamd/local.d".to_string()
}
fn default_dns_zone_dir() -> String {
    "/etc/powerdns/coco-zones".to_string()
}
fn default_mariadb_tuning_path() -> String {
    "/etc/mysql/mariadb.conf.d/99-coco.cnf".to_string()
}
fn default_postgres_tuning_path() -> String {
    "/etc/postgresql/17/main/conf.d/99-coco.conf".to_string()
}
fn default_sysctl_tuning_path() -> String {
    "/etc/sysctl.d/99-coco-tuning.conf".to_string()
}
fn default_host_slice_dropin_path() -> String {
    "/etc/systemd/system/coco-system.slice.d/50-coco.conf".to_string()
}
fn default_files_bin() -> String {
    "/usr/local/bin/coco-files".to_string()
}
fn default_files_run_dir() -> String {
    "/run/coco-files".to_string()
}
fn default_htpasswd_dir() -> String {
    "/etc/coco/htpasswd".to_string()
}
fn default_plans_file() -> String {
    "/etc/coco/plans.json".to_string()
}
fn default_web_stats_dir() -> String {
    "/var/lib/coco/web-stats".to_string()
}
fn default_country_data_dir() -> String {
    "/var/lib/coco/countries".to_string()
}
fn default_apps_env_dir() -> String {
    "/etc/coco/apps".to_string()
}
fn default_app_ports_file() -> String {
    "/etc/coco/app-ports.nft".to_string()
}
fn default_containers_dir() -> String {
    "/etc/coco/containers".to_string()
}
const fn default_app_port_range() -> IdRange {
    IdRange {
        first: 12000,
        last: 14999,
    }
}
fn default_dns_transfers_file() -> String {
    "/etc/coco/dns-transfers.json".to_string()
}
fn default_pdns_transfers_conf() -> String {
    "/etc/powerdns/pdns.d/coco-transfers.conf".to_string()
}
fn default_skel_dir() -> String {
    "/etc/coco/skel".to_string()
}
fn default_traffic_dir() -> String {
    "/etc/coco/traffic".to_string()
}
fn default_web_log_dir() -> String {
    "/var/log/coco-web".to_string()
}
fn default_io_scheduler_rule_path() -> String {
    "/etc/udev/rules.d/60-coco-iosched.rules".to_string()
}
const fn default_http_port() -> u16 {
    80
}
const fn default_https_port() -> u16 {
    443
}
const fn default_true() -> bool {
    true
}
const fn default_false() -> bool {
    false
}
fn default_waf_rules_path() -> String {
    "/etc/coco/waf/main.conf".into()
}
fn default_waf_nginx_snippet_path() -> String {
    "/etc/nginx/conf.d/coco-waf.conf".into()
}
fn default_waf_audit_log() -> String {
    "/var/log/coco/waf/audit.log".into()
}
fn default_php_guard_dir() -> String {
    "/etc/coco/php-guard".into()
}
fn default_backup_dir() -> String {
    "/var/backups/coco".into()
}
fn default_backup_staging_dir() -> String {
    "/var/lib/coco/backup-staging".into()
}
fn default_rspamd_maps_dir() -> String {
    "/etc/rspamd/coco".into()
}
fn default_backup_incoming_dir() -> String {
    "/var/backups/coco-incoming".into()
}
fn default_backup_bin() -> String {
    "/usr/local/bin/coco-backup".into()
}
fn default_offsite_dir() -> String {
    "/etc/coco/backup".into()
}
fn default_restic_bin() -> String {
    "/usr/bin/restic".into()
}
fn default_restic_cache_dir() -> String {
    "/var/cache/coco-restic".into()
}
fn default_panel_bin() -> String {
    "/usr/local/bin/coco-panel".into()
}
fn default_host_cert_file() -> String {
    "/etc/coco/management-chain.pem".to_string()
}
fn default_host_key_file() -> String {
    "/etc/coco/management-key.pem".to_string()
}
fn default_ftp_cert_file() -> String {
    "/etc/ssl/private/pure-ftpd.pem".to_string()
}
fn default_management_nginx_conf() -> String {
    "/etc/coco/management-nginx.conf".to_string()
}
fn default_management_nginx_unit() -> String {
    "coco-management-nginx.service".to_string()
}
fn default_webmail_php_unit() -> String {
    "php8.4-fpm.service".to_string()
}
fn default_dovecot_group() -> String {
    "dovecot".to_string()
}
fn default_dovecot_master_file() -> String {
    "/etc/dovecot/coco-master".to_string()
}
const fn default_webmail_http_port() -> u16 {
    2095
}
fn default_webmail_group() -> String {
    "coco-webmail".to_string()
}
fn default_webmail_sso_dir() -> String {
    "/run/coco-webmail-sso".to_string()
}
fn default_dav_storage_dir() -> String {
    "/var/lib/radicale/collections".to_string()
}
fn default_dav_user() -> String {
    "radicale".to_string()
}
fn default_dovecot_conf() -> String {
    "/etc/dovecot/dovecot.conf".to_string()
}
fn default_mail_import_dir() -> String {
    "/run/coco-mail-import".to_string()
}
fn default_panel_state_dir() -> String {
    "/var/lib/coco-panel".into()
}
fn default_guard_bin() -> String {
    "/usr/local/sbin/coco-guard".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct AgentPolicy {
    #[serde(rename = "PanelUID")]
    pub panel_uid: u32,
    #[serde(rename = "VolumeUUID")]
    pub volume_uuid: String,
    #[serde(default = "default_home_base")]
    pub home_base: String,
    #[serde(default = "default_run_base")]
    pub run_base: String,
    #[serde(default = "default_systemd_unit_dir")]
    pub systemd_unit_dir: String,
    #[serde(default = "default_customer_nginx_dir")]
    pub customer_nginx_dir: String,
    #[serde(default = "default_account_nginx_dir")]
    pub account_nginx_dir: String,
    #[serde(default = "default_php_fpm_dir")]
    pub php_fpm_dir: String,
    #[serde(default = "default_web_access_dir")]
    pub web_access_dir: String,
    #[serde(default = "default_tls_dir")]
    pub tls_dir: String,
    /// Web root for ACME HTTP-01 challenges, written by the panel. The front
    /// web server answers `/.well-known/acme-challenge/` from here first and
    /// falls back to the site, so accounts can still run their own client.
    #[serde(default = "default_acme_webroot")]
    pub acme_webroot: String,
    #[serde(default = "default_firewall_path")]
    pub firewall_path: String,
    #[serde(default = "default_sshd_dropin_dir")]
    pub sshd_dropin_dir: String,
    #[serde(default = "default_pureftpd_passwd_file")]
    pub pureftpd_passwd_file: String,
    #[serde(default = "default_dovecot_passwd_file")]
    pub dovecot_passwd_file: String,
    /// Dovecot's own group. Its authentication process runs as that user,
    /// not as root, so the mailbox file above has to be readable by the
    /// group or no mailbox can log in at all.
    #[serde(default = "default_dovecot_group")]
    pub dovecot_group: String,
    /// The master login that lets webmail open a mailbox without its own
    /// password, for single sign-on from the panel. Made by the agent on
    /// first use and given to Dovecot's group; no account can read it.
    #[serde(default = "default_dovecot_master_file")]
    pub dovecot_master_file: String,
    /// The user webmail's PHP pool runs as. Single sign-on tickets are
    /// given to its group, so that webmail and nothing else can redeem one.
    #[serde(default = "default_webmail_group")]
    pub webmail_group: String,
    /// Where single sign-on tickets are left for webmail to pick up. On
    /// tmpfs, so a reboot cannot leave an old ticket behind.
    #[serde(default = "default_webmail_sso_dir")]
    pub webmail_sso_dir: String,
    /// Radicale's storage (its filesystem_folder): every mailbox's calendars
    /// and address books. The agent changes it only as Radicale's user, while
    /// holding Radicale's own lock.
    #[serde(default = "default_dav_storage_dir")]
    pub dav_storage_dir: String,
    /// The user Radicale runs as, who owns that folder.
    #[serde(default = "default_dav_user")]
    pub dav_user: String,
    /// Dovecot's own configuration, which a mail import includes before
    /// adding where to fetch from, so the mailbox keeps its usual settings.
    #[serde(default = "default_dovecot_conf")]
    pub dovecot_conf: String,
    /// Where a running mail import keeps its settings and progress. It holds
    /// the old mailbox's password, so it is root-only and on tmpfs: an
    /// import does not survive a reboot, and neither should the password.
    #[serde(default = "default_mail_import_dir")]
    pub mail_import_dir: String,
    #[serde(default = "default_postfix_virtual_dir")]
    pub postfix_virtual_dir: String,
    #[serde(default = "default_postfix_sender_access_file")]
    pub postfix_sender_access_file: String,
    #[serde(default = "default_rspamd_local_dir")]
    pub rspamd_local_dir: String,
    #[serde(default = "default_dns_zone_dir")]
    pub dns_zone_dir: String,
    #[serde(default = "default_mariadb_tuning_path")]
    pub mariadb_tuning_path: String,
    #[serde(default = "default_postgres_tuning_path")]
    pub postgres_tuning_path: String,
    #[serde(default = "default_sysctl_tuning_path")]
    pub sysctl_tuning_path: String,
    #[serde(default = "default_host_slice_dropin_path")]
    pub host_slice_dropin_path: String,
    /// Per-account traffic logs written by the front web server. Root-owned,
    /// outside every home, so an account cannot edit its own traffic record.
    #[serde(default = "default_web_log_dir")]
    pub web_log_dir: String,
    /// Per-account nginx snippets that slow down or stop a site over its
    /// monthly traffic; empty while it is within the plan.
    #[serde(default = "default_traffic_dir")]
    pub traffic_dir: String,
    /// Files every new account starts with (cPanel's skeleton directory),
    /// copied as the account's own user; missing means none.
    #[serde(default = "default_skel_dir")]
    pub skel_dir: String,
    /// Plans managed from the panel, written by the agent. Once it exists it
    /// replaces this file's `Plans`.
    #[serde(default = "default_plans_file")]
    pub plans_file: String,
    /// Each account's visitor statistics history (root only).
    #[serde(default = "default_web_stats_dir")]
    pub web_stats_dir: String,
    /// The firewall's country data (root only writes it).
    #[serde(default = "default_country_data_dir")]
    pub country_data_dir: String,
    /// Environment files of accounts' apps (root only: they may hold
    /// secrets; systemd reads them).
    #[serde(default = "default_apps_env_dir")]
    pub apps_env_dir: String,
    /// TCP ports on 127.0.0.1 for apps that cannot listen on a socket, one
    /// each. Nothing else on the server may use them.
    #[serde(default = "default_app_port_range")]
    pub app_port_range: IdRange,
    /// nftables rules that keep each of those ports to its own account,
    /// written by the agent.
    #[serde(default = "default_app_ports_file")]
    pub app_ports_file: String,
    /// Podman's settings for accounts' containers, written by the agent.
    #[serde(default = "default_containers_dir")]
    pub containers_dir: String,
    /// Other places to get a registry's images from, asked first: for
    /// example `{"docker.io": ["mirror.example.com"]}` where Docker Hub is
    /// slow, limited or blocked.
    #[serde(default)]
    pub registry_mirrors: BTreeMap<String, Vec<String>>,
    /// Zone transfer settings (secondary name servers), written by the agent.
    #[serde(default = "default_dns_transfers_file")]
    pub dns_transfers_file: String,
    /// The PowerDNS settings file for zone transfers (in pdns.d).
    #[serde(default = "default_pdns_transfers_conf")]
    pub pdns_transfers_conf: String,
    /// Password files of protected folders, per account; readable by the
    /// front web server's group only.
    #[serde(default = "default_htpasswd_dir")]
    pub htpasswd_dir: String,
    /// The file manager's program, run as the account's user.
    #[serde(default = "default_files_bin")]
    pub files_bin: String,
    /// The file manager's sockets, one per account; only root writes here
    /// and only the panel's user may connect.
    #[serde(default = "default_files_run_dir")]
    pub files_run_dir: String,
    /// udev rule that puts BFQ on rotational disks, where `IOWeight` applies.
    #[serde(default = "default_io_scheduler_rule_path")]
    pub io_scheduler_rule_path: String,
    #[serde(default = "default_customer_nginx_unit")]
    pub customer_nginx_unit: String,
    #[serde(default = "default_customer_nginx_conf")]
    pub customer_nginx_conf: String,
    #[serde(default = "default_customer_nginx_group")]
    pub customer_nginx_group: String,
    /// The installed nginx version, such as `1.24.0`. The installer writes it
    /// on distributions other than Debian 13. Unset means a current nginx.
    /// Older versions get the syntax they understand: see
    /// [`AgentPolicy::nginx_http2_on_listen`] and
    /// [`AgentPolicy::nginx_stderr_flag`].
    #[serde(default)]
    pub nginx_version: Option<String>,
    /// The installed systemd version, written like `NginxVersion`. Unset
    /// means a current systemd; see [`AgentPolicy::systemd_disconnected_tmp`].
    #[serde(default)]
    pub systemd_version: Option<u32>,
    /// The SSH server's unit: `sshd.service` on AlmaLinux and Rocky Linux.
    #[serde(default = "default_ssh_unit")]
    pub ssh_unit: String,
    /// The cron daemon's unit: `crond.service` on AlmaLinux and Rocky Linux.
    #[serde(default = "default_cron_unit")]
    pub cron_unit: String,
    #[serde(default = "default_http_port")]
    pub customer_http_port: u16,
    #[serde(default = "default_https_port")]
    pub customer_https_port: u16,
    /// Webmail without TLS on loopback, which the sites' web server
    /// proxies for `webmail.<domain>`. Only the management web server
    /// listens on it, and only on 127.0.0.1.
    #[serde(default = "default_webmail_http_port")]
    pub webmail_http_port: u16,
    /// Sites also listen on IPv6. Off only on servers whose kernel has no
    /// IPv6 at all, where nginx could not open `[::]` sockets.
    #[serde(default = "default_true", rename = "CustomerIPv6")]
    pub customer_ipv6: bool,
    #[serde(default = "default_true")]
    pub manage_services: bool,
    #[serde(default = "default_false")]
    pub manage_firewall: bool,
    #[serde(default = "default_false")]
    pub manage_databases: bool,
    #[serde(default = "default_false")]
    pub manage_ssh: bool,
    #[serde(default = "default_false")]
    pub manage_ftp: bool,
    #[serde(default = "default_false")]
    pub manage_mail: bool,
    #[serde(default = "default_false")]
    pub manage_dns: bool,
    #[serde(default = "default_false")]
    pub manage_containers: bool,
    #[serde(default, rename = "PostfixUID")]
    pub postfix_uid: Option<u32>,
    #[serde(rename = "UIDRange")]
    pub uid_range: IdRange,
    pub project_range: IdRange,
    #[serde(default)]
    pub php_versions: Vec<String>,
    /// The PHP version of the distribution's unversioned binaries
    /// (`/usr/sbin/php-fpm`, `/usr/bin/php`), as on AlmaLinux and Rocky
    /// Linux. It must be one of `PhpVersions`; the other versions keep
    /// versioned names such as `/usr/sbin/php-fpm8.4`.
    #[serde(default)]
    pub system_php_version: Option<String>,
    #[serde(default)]
    pub plans: HashMap<String, PlanPolicy>,
    /// ModSecurity rules file loaded by the front nginx.
    #[serde(default = "default_waf_rules_path")]
    pub waf_rules_path: String,
    /// nginx `http` snippet that turns ModSecurity on and loads the rules.
    #[serde(default = "default_waf_nginx_snippet_path")]
    pub waf_nginx_snippet_path: String,
    #[serde(default = "default_waf_audit_log")]
    pub waf_audit_log: String,
    /// Guard gate socket. When set, customer vhosts send login URLs through
    /// the brute-force gate (and fall back to the site if it is down), and
    /// every request of a site in under-attack mode (closed if it is down).
    #[serde(default)]
    pub guard_gate_socket: Option<String>,
    /// Under-attack mode for every site: not part of the policy file, but
    /// the agent's own record, set after the policy is read.
    #[serde(skip)]
    pub under_attack_all: bool,
    /// Whether the PAM service of accounts' SSH logins is installed
    /// (`/etc/pam.d/coco-account`, see `sshscope`). Not part of the policy
    /// file either: the agent looks for the file after it reads the policy.
    /// The installer puts it there only where OpenSSH lets a Match block
    /// name the PAM service.
    #[serde(skip)]
    pub account_pam_installed: bool,
    /// Per-account Snuffleupagus rules.
    #[serde(default = "default_php_guard_dir")]
    pub php_guard_dir: String,
    /// The `coco-guard` binary, run as an account's own user to scan and
    /// quarantine that account's files.
    #[serde(default = "default_guard_bin")]
    pub guard_bin: String,
    /// Account backups: `<backup_dir>/<account>/<id>/`, root-only.
    #[serde(default = "default_backup_dir")]
    pub backup_dir: String,
    /// Per-job folders handed to the account's user while packing or unpacking.
    #[serde(default = "default_backup_staging_dir")]
    pub backup_staging_dir: String,
    /// The `coco-backup` binary, run as the account's own user.
    #[serde(default = "default_backup_bin")]
    pub backup_bin: String,
    /// Folder the panel user owns, where it puts backup files to import
    /// (migrations). Must be on the same filesystem as `backup_dir`, because
    /// files are moved, not copied.
    #[serde(default = "default_backup_incoming_dir")]
    pub backup_incoming_dir: String,
    /// Off-server backup settings, repository password and SSH key; root-only.
    #[serde(default = "default_offsite_dir")]
    pub offsite_dir: String,
    #[serde(default = "default_restic_bin")]
    pub restic_bin: String,
    /// restic's local cache of repository metadata; root-only.
    #[serde(default = "default_restic_cache_dir")]
    pub restic_cache_dir: String,
    /// The panel's binary and state folder, for the nightly copy of its
    /// database (made by the panel itself, as its own user).
    #[serde(default = "default_panel_bin")]
    pub panel_bin: String,
    #[serde(default = "default_panel_state_dir")]
    pub panel_state_dir: String,
    /// The server's own certificate (hostname and panel addresses): used by
    /// the management web server, and by Postfix and Dovecot for mail
    /// hostnames without a certificate of their own.
    #[serde(default = "default_host_cert_file")]
    pub host_cert_file: String,
    #[serde(default = "default_host_key_file")]
    pub host_key_file: String,
    /// The server's certificate and key in one file, where Pure-FTPd looks
    /// for them.
    #[serde(default = "default_ftp_cert_file")]
    pub ftp_cert_file: String,
    #[serde(default = "default_management_nginx_conf")]
    pub management_nginx_conf: String,
    #[serde(default = "default_management_nginx_unit")]
    pub management_nginx_unit: String,
    /// The shared PHP-FPM service that runs the webmail pool. Hosting
    /// accounts get a pool and a unit of their own instead, so this is the
    /// only PHP service the panel shows. An empty name leaves it off the
    /// list, for a server installed without webmail.
    #[serde(default = "default_webmail_php_unit")]
    pub webmail_php_unit: String,
    /// Sender and IP maps read by the CocoPanel Rspamd rule
    /// (`lua.local.d/coco_senders.lua` expects `$LOCAL_CONFDIR/coco`).
    #[serde(default = "default_rspamd_maps_dir")]
    pub rspamd_maps_dir: String,
}

/// `1.24` or `1.24.0`: up to three numbers of at most four digits.
fn parse_version(v: &str) -> Option<(u32, u32, u32)> {
    let mut parts = v.split('.').map(|p| {
        if (1..=4).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()) {
            p.parse::<u32>().ok()
        } else {
            None
        }
    });
    let major = parts.next()??;
    let minor = parts.next()??;
    let patch = match parts.next() {
        Some(p) => p?,
        None => 0,
    };
    parts.next().is_none().then_some((major, minor, patch))
}

fn validate_unit_name(unit: &str) -> Result<()> {
    if !unit.ends_with(".service") || unit.len() <= ".service".len() || unit.len() > 128 {
        return Err("invalid systemd service unit name".into());
    }
    if !unit
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.-@".contains(&b))
    {
        return Err("systemd unit name contains unsafe characters".into());
    }
    Ok(())
}

impl AgentPolicy {
    fn nginx_older_than(&self, version: (u32, u32, u32)) -> bool {
        self.nginx_version
            .as_deref()
            .and_then(parse_version)
            .is_some_and(|have| have < version)
    }

    /// nginx before 1.25.1 has no `http2` directive; HTTP/2 is turned on
    /// with the `listen` line instead.
    pub fn nginx_http2_on_listen(&self) -> bool {
        self.nginx_older_than((1, 25, 1))
    }

    /// nginx before 1.19.4 has no `ssl_reject_handshake`: a server for
    /// unknown names shows the server's own certificate instead.
    pub fn nginx_rejects_handshakes(&self) -> bool {
        !self.nginx_older_than((1, 19, 4))
    }

    /// `nginx -e stderr` (1.19.5) keeps an account's nginx from opening the
    /// system error log, which it cannot write, before it reads its own
    /// configuration. Older nginx only warns about that log.
    pub fn nginx_stderr_flag(&self) -> bool {
        !self.nginx_older_than((1, 19, 5))
    }

    /// `PrivateTmp=disconnected` arrived in systemd 257. Older versions
    /// ignore the value and would share the host's `/tmp`.
    pub fn systemd_disconnected_tmp(&self) -> bool {
        self.systemd_version.is_none_or(|v| v >= 257)
    }

    /// `PrivateUsers=identity` arrived in systemd 257 too. Older versions
    /// ignore the value, which would leave out the namespace.
    pub fn systemd_identity_users(&self) -> bool {
        self.systemd_version.is_none_or(|v| v >= 257)
    }

    /// `systemd-run --expand-environment=` arrived in systemd 254.
    pub fn systemd_run_expands_on_request(&self) -> bool {
        self.systemd_version.is_none_or(|v| v >= 254)
    }

    /// The PAM service sshd uses for accounts' logins, which puts each login
    /// in the account's slice; none while its file is not installed, and
    /// logind then keeps logins in `user-<uid>.slice`.
    pub fn account_pam_service(&self) -> Option<&'static str> {
        self.account_pam_installed
            .then_some(crate::sshscope::ACCOUNT_PAM_SERVICE)
    }

    /// Replaces the plans with those of the panel's plans file.
    pub fn apply_plans_file(&mut self, data: &[u8]) -> Result<()> {
        let plans: HashMap<String, PlanPolicy> = serde_json::from_slice(data)?;
        if plans.is_empty() {
            return Err("the plans file holds no plans".into());
        }
        for (name, plan) in &plans {
            if !is_valid_name(name) {
                return Err("invalid plan name in the plans file".into());
            }
            plan.validate()?;
        }
        self.plans = plans;
        Ok(())
    }

    pub fn from_json_bytes(data: &[u8]) -> Result<Self> {
        let policy: Self = serde_json::from_slice(data)?;
        if policy.panel_uid == 0 {
            return Err("PanelUID must be non-zero".into());
        }
        validate_uuid(&policy.volume_uuid)?;
        crate::containers::validate_mirrors(&policy.registry_mirrors)?;
        let dirs = [
            &policy.home_base,
            &policy.run_base,
            &policy.systemd_unit_dir,
            &policy.customer_nginx_dir,
            &policy.account_nginx_dir,
            &policy.php_fpm_dir,
            &policy.web_access_dir,
            &policy.tls_dir,
            &policy.acme_webroot,
            &policy.sshd_dropin_dir,
            &policy.postfix_virtual_dir,
            &policy.rspamd_local_dir,
            &policy.dns_zone_dir,
        ];
        let mut seen_dirs = HashSet::new();
        for dir in dirs {
            validate_abs_clean_path(dir)?;
            if !seen_dirs.insert(dir.as_str()) {
                return Err("policy directories must be distinct".into());
            }
        }
        validate_abs_clean_path(&policy.firewall_path)?;
        validate_abs_clean_path(&policy.pureftpd_passwd_file)?;
        validate_abs_clean_path(&policy.dovecot_passwd_file)?;
        validate_abs_clean_path(&policy.dovecot_master_file)?;
        if !is_valid_name(&policy.dovecot_group) {
            return Err("invalid Dovecot group".into());
        }
        validate_abs_clean_path(&policy.webmail_sso_dir)?;
        if !is_valid_name(&policy.webmail_group) {
            return Err("invalid webmail group".into());
        }
        validate_abs_clean_path(&policy.dav_storage_dir)?;
        if !is_valid_name(&policy.dav_user) || policy.dav_user == "root" {
            return Err("invalid Radicale user".into());
        }
        validate_abs_clean_path(&policy.dovecot_conf)?;
        validate_abs_clean_path(&policy.mail_import_dir)?;
        validate_abs_clean_path(&policy.postfix_sender_access_file)?;
        for tpath in [
            &policy.mariadb_tuning_path,
            &policy.postgres_tuning_path,
            &policy.sysctl_tuning_path,
            &policy.host_slice_dropin_path,
            &policy.postfix_sender_access_file,
        ] {
            validate_abs_clean_path(tpath)?;
            if !seen_dirs.insert(tpath.as_str()) {
                return Err("policy file paths must be distinct".into());
            }
        }
        for (p, what) in [
            (&policy.waf_rules_path, "WAF rules path"),
            (&policy.waf_nginx_snippet_path, "WAF nginx snippet path"),
            (&policy.waf_audit_log, "WAF audit log"),
            (&policy.php_guard_dir, "PHP guard directory"),
            (&policy.guard_bin, "guard binary"),
            (&policy.backup_dir, "backup directory"),
            (&policy.backup_staging_dir, "backup staging directory"),
            (&policy.backup_bin, "backup binary"),
            (&policy.backup_incoming_dir, "backup incoming directory"),
            (&policy.offsite_dir, "off-server backup directory"),
            (&policy.restic_bin, "restic binary"),
            (&policy.restic_cache_dir, "restic cache directory"),
            (&policy.panel_bin, "panel binary"),
            (&policy.panel_state_dir, "panel state directory"),
            (&policy.host_cert_file, "server certificate"),
            (&policy.host_key_file, "server certificate key"),
            (&policy.ftp_cert_file, "FTP server certificate"),
            (
                &policy.management_nginx_conf,
                "management web server configuration",
            ),
            (&policy.rspamd_maps_dir, "Rspamd maps directory"),
            (&policy.web_log_dir, "web traffic log directory"),
            (&policy.traffic_dir, "traffic limit directory"),
            (&policy.skel_dir, "skeleton directory"),
            (&policy.plans_file, "plans file"),
            (&policy.dns_transfers_file, "zone transfer settings"),
            (&policy.apps_env_dir, "app environment directory"),
            (&policy.app_ports_file, "app port rules"),
            (&policy.containers_dir, "container settings directory"),
            (&policy.web_stats_dir, "visitor statistics directory"),
            (
                &policy.pdns_transfers_conf,
                "PowerDNS zone transfer settings",
            ),
            (&policy.htpasswd_dir, "password folder directory"),
            (&policy.files_bin, "file manager program"),
            (&policy.files_run_dir, "file manager socket directory"),
            (&policy.io_scheduler_rule_path, "I/O scheduler udev rule"),
            (&policy.country_data_dir, "country data directory"),
        ] {
            validate_abs_clean_path(p).map_err(|e| format!("{what}: {e}"))?;
            if !seen_dirs.insert(p.as_str()) {
                return Err("policy file paths must be distinct".into());
            }
        }
        if let Some(sock) = &policy.guard_gate_socket {
            validate_abs_clean_path(sock)?;
            if sock.len() > 100 {
                return Err("guard gate socket path is too long".into());
            }
            // Otherwise the vhosts would leave out the login check and
            // under-attack mode.
            coco_guard_core::gate::check_socket(sock)?;
        }
        if policy.customer_http_port == 0
            || policy.customer_https_port == 0
            || policy.webmail_http_port == 0
            || policy.customer_http_port == policy.customer_https_port
        {
            return Err("invalid customer HTTP/HTTPS ports".into());
        }
        validate_unit_name(&policy.customer_nginx_unit)?;
        validate_unit_name(&policy.management_nginx_unit)?;
        if !policy.webmail_php_unit.is_empty() {
            validate_unit_name(&policy.webmail_php_unit)?;
        }
        validate_unit_name(&policy.ssh_unit)?;
        validate_unit_name(&policy.cron_unit)?;
        validate_abs_clean_path(&policy.customer_nginx_conf)?;
        if !is_valid_name(&policy.customer_nginx_group) {
            return Err("invalid customer nginx group".into());
        }
        if policy
            .nginx_version
            .as_deref()
            .is_some_and(|v| parse_version(v).is_none())
        {
            return Err("NginxVersion must be a version such as 1.24.0".into());
        }
        if policy
            .systemd_version
            .is_some_and(|v| !(200..=9999).contains(&v))
        {
            return Err("SystemdVersion must be a systemd release number such as 255".into());
        }
        if policy.uid_range.first < 1000
            || policy.uid_range.last < policy.uid_range.first
            || policy.uid_range.last >= u32::MAX - 1
        {
            return Err("UIDRange must be an inclusive range within 1000..=u32::MAX-2".into());
        }
        if policy.project_range.first == 0
            || policy.project_range.last < policy.project_range.first
            || policy.project_range.last > i32::MAX as u32
        {
            return Err("ProjectRange must be an inclusive range within 1..=i32::MAX".into());
        }
        if policy.app_port_range.first < 1024
            || policy.app_port_range.last < policy.app_port_range.first
            || policy.app_port_range.last > u32::from(u16::MAX)
        {
            return Err("AppPortRange must be an inclusive range within 1024..=65535".into());
        }
        let mut seen_php = HashSet::new();
        if let Some(native) = &policy.system_php_version {
            if !policy.php_versions.contains(native) {
                return Err("SystemPhpVersion must be one of PhpVersions".into());
            }
        }
        for ver in &policy.php_versions {
            validate_php_version(ver)?;
            if !seen_php.insert(ver.as_str()) {
                return Err("duplicate PHP version in policy".into());
            }
        }
        if policy.plans.is_empty() {
            return Err("policy must define at least one plan".into());
        }
        for (name, plan) in &policy.plans {
            if !is_valid_name(name) {
                return Err("invalid plan name in policy".into());
            }
            plan.validate()?;
        }
        Ok(policy)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample_policy_json() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "PanelUID": 10003,
            "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 40000, "Last": 49999},
            "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"],
            "Plans": {
                "starter": {
                    "DiskMiB": 1024,
                    "Inodes": 50000,
                    "MemoryMaxMiB": 512,
                    "MemoryHighMiB": 384,
                    "SwapMaxMiB": 0,
                    "CPUQuotaPercent": 100,
                    "TasksMax": 128,
                    "PhpBudgetMiB": 256,
                    "PhpReserveMiB": 64,
                    "PhpWorkerMiB": 64,
                    "PhpConcurrencyCap": 4,
                    "MaxShell": "sftp"
                }
            }
        }))
        .unwrap()
    }

    #[test]
    fn parses_valid_policy_and_sizes_php_workers() {
        let p = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        assert_eq!(p.plans["starter"].php_max_children().unwrap(), 3);
        assert_eq!(p.home_base, "/home");
        // Omitted disk limits default to finite caps, not "unlimited".
        let starter = &p.plans["starter"];
        assert_eq!(starter.io_read_mib_per_sec, 100);
        assert_eq!(starter.io_write_iops, 1000);
        assert_eq!(starter.entry_processes(), 8);
        assert_eq!(p.web_log_dir, "/var/log/coco-web");
    }

    #[test]
    fn plans_file_replaces_the_policy_plans() {
        let mut p =
            AgentPolicy::from_json_bytes(include_bytes!("../../../deploy/agent.json.example"))
                .unwrap();
        let mut plans = p.plans.clone();
        let mut gold = plans["pro"].clone();
        gold.disk_mib = 51200;
        plans.insert("gold".into(), gold);
        plans.remove("starter");
        p.apply_plans_file(&serde_json::to_vec(&plans).unwrap())
            .unwrap();
        assert_eq!(p.plans["gold"].disk_mib, 51200);
        assert!(!p.plans.contains_key("starter"));
        assert!(p.apply_plans_file(b"{}").is_err());
        let mut bad = plans.clone();
        bad.get_mut("gold").unwrap().memory_max_mib = 1;
        assert!(p
            .apply_plans_file(&serde_json::to_vec(&bad).unwrap())
            .is_err());
        let mut bad_name = plans;
        let g = bad_name.remove("gold").unwrap();
        bad_name.insert("bad name".into(), g);
        assert!(p
            .apply_plans_file(&serde_json::to_vec(&bad_name).unwrap())
            .is_err());
    }

    #[test]
    fn plans_leave_out_known_features_only() {
        let p = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut plan = p.plans["starter"].clone();
        assert!(plan.disabled_features.is_empty());
        // Unset, the field stays out of the plans file and the panel's list.
        assert!(!serde_json::to_string(&plan)
            .unwrap()
            .contains("DisabledFeatures"));
        plan.disabled_features = vec!["git".into(), "api-tokens".into()];
        assert!(plan.validate().is_ok());
        let json = serde_json::to_string(&plan).unwrap();
        assert!(json.contains(r#""DisabledFeatures":["git","api-tokens"]"#));
        let back: PlanPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(back, plan);
        plan.disabled_features = vec!["gti".into()];
        assert!(plan
            .validate()
            .unwrap_err()
            .to_string()
            .contains("unknown feature"));
        plan.disabled_features = vec!["git".into(), "git".into()];
        assert!(plan.validate().is_err());
    }

    #[test]
    fn shipped_example_policy_parses() {
        let p = AgentPolicy::from_json_bytes(include_bytes!("../../../deploy/agent.json.example"))
            .unwrap();
        assert_eq!(p.plans["starter"].io_write_mib_per_sec, 50);
        assert_eq!(p.plans["pro"].entry_processes(), 40);
        assert_eq!(p.web_log_dir, "/var/log/coco-web");
        assert!(p.customer_ipv6);
        // The installer writes this name; older policies without it keep IPv6 on.
        let mut v: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../deploy/agent.json.example")).unwrap();
        v["CustomerIPv6"] = serde_json::json!(false);
        assert!(
            !AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap())
                .unwrap()
                .customer_ipv6
        );
        v.as_object_mut().unwrap().remove("CustomerIPv6");
        assert!(
            AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap())
                .unwrap()
                .customer_ipv6
        );
    }

    #[test]
    fn the_account_pam_service_depends_on_its_file_only() {
        let mut p = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        assert_eq!(p.account_pam_service(), None);
        p.account_pam_installed = true;
        assert_eq!(p.account_pam_service(), Some("coco-account"));
        // The policy file cannot claim it.
        for name in ["AccountPamInstalled", "account_pam_installed"] {
            let mut v: serde_json::Value = serde_json::from_slice(&sample_policy_json()).unwrap();
            v[name] = serde_json::json!(true);
            assert!(
                AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap()).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn rejects_out_of_range_disk_and_entry_limits() {
        let mut v: serde_json::Value = serde_json::from_slice(&sample_policy_json()).unwrap();
        v["Plans"]["starter"]["IOReadIOPS"] = serde_json::json!(5);
        assert!(AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap()).is_err());
        v["Plans"]["starter"]["IOReadIOPS"] = serde_json::json!(0);
        v["Plans"]["starter"]["MaxEntryProcesses"] = serde_json::json!(2);
        assert!(AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap()).is_err());
        v["Plans"]["starter"]["MaxEntryProcesses"] = serde_json::json!(40);
        let p = AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(p.plans["starter"].entry_processes(), 40);
        assert_eq!(p.plans["starter"].io_read_iops, 0);
    }

    #[test]
    fn gate_socket_suits_nginx() {
        let mut v: serde_json::Value = serde_json::from_slice(&sample_policy_json()).unwrap();
        v["GuardGateSocket"] = serde_json::json!("/run/coco-guard/gate.sock");
        let p = AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(
            p.guard_gate_socket.as_deref(),
            Some("/run/coco-guard/gate.sock")
        );
        // A clean path, but nginx would not take it as the socket alone.
        v["GuardGateSocket"] = serde_json::json!("/run/coco-guard/gate:80.sock");
        assert!(AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    #[test]
    fn rejects_unsafe_uid_range_and_php_overcommit() {
        let bad_uid = serde_json::to_vec(&serde_json::json!({
            "PanelUID": 10003,
            "VolumeUUID": "00000000-0000-4000-8000-000000000001",
            "UIDRange": {"First": 0, "Last": 100},
            "ProjectRange": {"First": 100000, "Last": 109999},
            "PhpVersions": ["8.4"],
            "Plans": {
                "starter": {
                    "DiskMiB": 1024, "Inodes": 50000,
                    "MemoryMaxMiB": 512, "MemoryHighMiB": 384,
                    "CPUQuotaPercent": 100,
                    "PhpBudgetMiB": 256, "PhpReserveMiB": 64,
                    "PhpWorkerMiB": 64, "PhpConcurrencyCap": 4
                }
            }
        }))
        .unwrap();
        assert!(AgentPolicy::from_json_bytes(&bad_uid).is_err());
    }

    #[test]
    fn platform_fields_default_to_debian_13() {
        let p = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        assert_eq!(p.ssh_unit, "ssh.service");
        assert_eq!(p.cron_unit, "cron.service");
        assert_eq!(p.system_php_version, None);
        assert_eq!(
            (p.nginx_version.as_deref(), p.systemd_version),
            (None, None)
        );
        assert!(!p.nginx_http2_on_listen());
        assert!(p.nginx_stderr_flag());
        assert!(p.systemd_disconnected_tmp());
    }

    #[test]
    fn platform_versions_pick_the_syntax() {
        let with = |key: &str, value: serde_json::Value| {
            let mut v: serde_json::Value = serde_json::from_slice(&sample_policy_json()).unwrap();
            v[key] = value;
            AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap())
        };
        for (version, http2_on_listen, stderr) in [
            ("1.18.0", true, false),
            ("1.19.4", true, false),
            ("1.19.5", true, true),
            ("1.24", true, true),
            ("1.25.0", true, true),
            ("1.25.1", false, true),
            ("1.26.3", false, true),
            ("2.0", false, true),
        ] {
            let p = with("NginxVersion", serde_json::json!(version)).unwrap();
            assert_eq!(p.nginx_http2_on_listen(), http2_on_listen, "{version}");
            assert_eq!(p.nginx_stderr_flag(), stderr, "{version}");
        }
        for bad in [
            "", "1", "1.x", "1.24.0.1", "1.24.", "v1.24", "12345.1", "1.24.0 ",
        ] {
            assert!(
                with("NginxVersion", serde_json::json!(bad)).is_err(),
                "{bad:?}"
            );
        }
        for (version, disconnected) in [
            (249, false),
            (255, false),
            (256, false),
            (257, true),
            (259, true),
        ] {
            let p = with("SystemdVersion", serde_json::json!(version)).unwrap();
            assert_eq!(p.systemd_disconnected_tmp(), disconnected, "{version}");
            assert_eq!(p.systemd_identity_users(), disconnected, "{version}");
        }
        for bad in [0, 199, 10000] {
            assert!(
                with("SystemdVersion", serde_json::json!(bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn platform_names_are_checked() {
        let with = |key: &str, value: serde_json::Value| {
            let mut v: serde_json::Value = serde_json::from_slice(&sample_policy_json()).unwrap();
            v[key] = value;
            AgentPolicy::from_json_bytes(&serde_json::to_vec(&v).unwrap())
        };
        assert_eq!(
            with("SshUnit", serde_json::json!("sshd.service"))
                .unwrap()
                .ssh_unit,
            "sshd.service"
        );
        assert_eq!(
            with("CronUnit", serde_json::json!("crond.service"))
                .unwrap()
                .cron_unit,
            "crond.service"
        );
        for bad in ["sshd", "ssh service", "../ssh.service", ".service", ""] {
            assert!(with("SshUnit", serde_json::json!(bad)).is_err(), "{bad:?}");
            assert!(with("CronUnit", serde_json::json!(bad)).is_err(), "{bad:?}");
        }
        let versions = sample_policy_json_value()["PhpVersions"].clone();
        let native = versions[0].as_str().unwrap().to_string();
        assert_eq!(
            with("SystemPhpVersion", serde_json::json!(native))
                .unwrap()
                .system_php_version,
            Some(native)
        );
        assert!(with("SystemPhpVersion", serde_json::json!("7.4")).is_err());
    }

    fn sample_policy_json_value() -> serde_json::Value {
        serde_json::from_slice(&sample_policy_json()).unwrap()
    }
}
