use crate::account_backup::{
    validate_backup_id, validate_incoming_name, BackupFormat, RestoreMode,
};
use crate::addresses::{check_addresses_free, AccountAddresses};
use crate::cron::{validate_cron_jobs, CronJobSpec};
use crate::db::{
    connection_share, grant_name_fits, render_connection_limit_sql, render_db_write_lock_sql,
    render_drop_database_sql, render_drop_sql, render_mariadb_tuning_cnf,
    render_postgres_tuning_conf, render_provision_sql_with_options, validate_db_host,
    validate_db_identifier, DbAuth, DbEngine, DbResourceLimits,
};
use crate::dns::{parse_bind_zone, render_bind_zone, rewrite_zone_for_migration};
use crate::filesvc::{render_files_service, render_files_socket};
use crate::ftp::{render_pureftpd_passwd, validate_ftp_login, FtpChange};
use crate::htaccess::plan_htaccess;
use crate::mail::{
    normalize_and_split_email, render_dovecot_passwd, render_dovecot_passwd_line,
    render_postfix_domains_and_vmailbox, render_postfix_sender_policy, render_postfix_valias_map,
    render_postfix_virtual_maps, render_rspamd_account_conf, MailSecurityPolicy, MailboxSpec,
};
use crate::mailimport::{validate_import, MailImportSpec};
use crate::mailsso::validate_sso_address;
use crate::offsite::{
    render as render_offsite, validate_snapshot_id as validate_restic_id, OffsiteSpec,
};
use crate::policy::{AgentPolicy, PlanPolicy, ShellMode};
use crate::protocol::{
    AccountSummary, AgentRequest, DomainKind, MailControlAction, MailEntryAction, MalwareFileOp,
};
use crate::render::{
    render_account_cron_units, render_account_nginx_conf_with_cap, render_account_nginx_service,
    render_account_sshd_dropin, render_customer_vhost, render_host_system_slice_dropin,
    render_php_fpm_pool_for_count, render_php_fpm_service, render_sandbox_manifest,
    render_systemd_slice, render_user_slice_dropin, AccountPaths, CronUnitPaths, PhpPoolPaths,
};
use crate::sieve::render_sieve;
use crate::sitesettings::SiteSettings;
use crate::snapshot::{plan_snapshot_paths, SnapshotScope};
use crate::spamfilter::{render_spam_filter, RenderedSpamFilter};
use crate::ssh::render_authorized_keys;
use crate::tuning::{
    compute_host_tuning, render_io_scheduler_udev_rule, render_system_slice_protection_dropin,
    render_tenant_parent_slice_dropin, render_tuned_sysctl_conf, system_memory_low_mib,
};
use crate::validate::{
    domains_overlap, is_valid_name, normalize_domain, validate_account_name,
    validate_password_hash, validate_pem_cert_chain, validate_pem_private_key,
    validate_php_version, validate_redirect_url, validate_rel_clean_path, validate_snapshot_id,
    validate_ssh_key,
};
use crate::Result;
use coco_guard_core::phpguard::PhpGuardPolicy;
use coco_guard_core::waf::{
    render_nginx_snippet as render_waf_nginx_snippet, render_rules as render_waf_rules, WafMode,
    WafPaths,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountStatus {
    Active,
    Suspended,
    Terminated,
}

impl AccountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            AccountStatus::Active => "active",
            AccountStatus::Suspended => "suspended",
            AccountStatus::Terminated => "terminated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DomainEntry {
    pub domain: String,
    pub kind: DomainKind,
    pub docroot_rel: String,
    pub php_version: Option<String>,
    pub htaccess: Option<String>,
    #[serde(default)]
    pub force_https: bool,
    #[serde(default)]
    pub has_tls: bool,
    #[serde(default)]
    pub redirect_target: Option<String>,
    #[serde(default = "default_redirect_status")]
    pub redirect_status: u16,
}

const fn default_redirect_status() -> u16 {
    301
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct DatabaseBinding {
    pub engine: DbEngine,
    pub db_name: String,
    pub db_user: String,
    pub host: String,
}

/// Durable account record persisted in `agent.sqlite3`. Never holds shadow hashes, TLS keys, or DB secrets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AccountRecord {
    pub account: String,
    pub owner: String,
    pub uid: u32,
    pub project: u32,
    pub domain: String,
    pub docroot_rel: String,
    pub plan: String,
    pub shell: ShellMode,
    pub php_version: Option<String>,
    pub htaccess: Option<String>,
    #[serde(default)]
    pub force_https: bool,
    #[serde(default)]
    pub has_tls: bool,
    #[serde(default)]
    pub extra_domains: Vec<DomainEntry>,
    #[serde(default)]
    pub databases: Vec<DatabaseBinding>,
    #[serde(default)]
    pub cron_jobs: Vec<CronJobSpec>,
    /// Node.js, Python, Rust and Laravel apps, sites of plain files and
    /// containers.
    #[serde(default)]
    pub apps: Vec<crate::apps::AppSpec>,
    /// The TCP port on 127.0.0.1 of each app that has one, by app name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub app_ports: std::collections::BTreeMap<String, u16>,
    #[serde(default)]
    pub ssh_keys_only: bool,
    #[serde(default)]
    pub ftp_logins: Vec<String>,
    #[serde(default)]
    pub mailbox_addresses: Vec<String>,
    #[serde(default)]
    pub dns_zones: Vec<String>,
    /// Domains whose mail is handled by another server (their MX points
    /// elsewhere): they are not local mail domains here, so mail sent from
    /// this server follows their MX.
    #[serde(default)]
    pub remote_mail_domains: Vec<String>,
    /// IP addresses of the account's own.
    #[serde(default, skip_serializing_if = "AccountAddresses::is_empty")]
    pub addresses: AccountAddresses,
    /// Hosted zones signed with DNSSEC.
    #[serde(default)]
    pub dnssec_zones: Vec<String>,
    /// Per-domain protection and error pages, without passwords.
    #[serde(default)]
    pub web_settings: std::collections::BTreeMap<String, crate::webprotect::DomainWebSettings>,
    /// What the owner set for each site: redirects, upload size, PHP
    /// settings and so on. A domain that is missing has the defaults.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub site_settings: std::collections::BTreeMap<String, SiteSettings>,
    #[serde(default)]
    pub db_read_only: bool,
    #[serde(default)]
    pub mail_policy: MailSecurityPolicy,
    /// Snuffleupagus policy; `None` means PHP protection was never configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub php_guard: Option<PhpGuardPolicy>,
    /// UIDs of the deleted accounts that had this name on this server, oldest
    /// first. When there are any, this account's off-server snapshots carry
    /// its own UID tag, and only those are listed as its.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_uids: Vec<u32>,
    pub status: AccountStatus,
    pub suspend_reason: String,
    pub keep_dns: bool,
    pub generation: i64,
}

impl AccountRecord {
    /// Domains that receive mail: every domain except redirects.
    pub fn mail_domains(&self) -> Vec<String> {
        self.all_domains()
            .into_iter()
            .filter(|d| d.kind != DomainKind::Redirect)
            .map(|d| d.domain)
            .collect()
    }

    pub fn all_domains(&self) -> Vec<DomainEntry> {
        let mut all = Vec::with_capacity(1 + self.extra_domains.len());
        all.push(DomainEntry {
            domain: self.domain.clone(),
            kind: DomainKind::Main,
            docroot_rel: self.docroot_rel.clone(),
            php_version: self.php_version.clone(),
            htaccess: self.htaccess.clone(),
            force_https: self.force_https,
            has_tls: self.has_tls,
            redirect_target: None,
            redirect_status: 301,
        });
        all.extend(self.extra_domains.iter().cloned());
        all
    }

    pub fn summary(&self) -> AccountSummary {
        AccountSummary {
            account: self.account.clone(),
            owner: self.owner.clone(),
            uid: self.uid,
            project: self.project,
            plan: self.plan.clone(),
            status: self.status.as_str().to_string(),
            generation: self.generation,
        }
    }
}

/// The refusal of a create that names the UID or project ID of the deleted
/// account it takes the name of. The panel then frees the name in the
/// identity registry and asks for a new pair.
pub const RETIRED_IDENTITY: &str =
    "the UID and project ID belong to the deleted account of this name; reserve new ones";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredIdentity {
    pub account: String,
    pub owner: String,
    pub uid: u32,
    pub project: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedOp {
    pub generation: i64,
    pub op: String,
    pub fingerprint: String,
    pub completed: bool,
}

/// Read-only view of persisted state needed for policy and conflict planning.
#[derive(Debug, Default)]
pub struct StoreSnapshot {
    pub accounts: HashMap<String, AccountRecord>,
    pub last_ops: HashMap<String, RecordedOp>,
    pub by_uid: HashMap<u32, RetiredIdentity>,
    pub by_project: HashMap<u32, RetiredIdentity>,
    pub domains: HashMap<String, String>,
}

impl StoreSnapshot {
    /// Every app port in use, with the UID of the account that owns it.
    pub fn app_port_owners(&self) -> Vec<(u16, u32)> {
        self.accounts
            .values()
            .filter(|r| r.status != AccountStatus::Terminated)
            .flat_map(|r| r.app_ports.values().map(|port| (*port, r.uid)))
            .collect()
    }

    /// The databases of a deleted account that no other account has: the
    /// name of a_b_shop may be one of a and one of a_b.
    pub fn abandoned_databases<'a>(
        &'a self,
        deleted: &'a AccountRecord,
    ) -> impl Iterator<Item = &'a DatabaseBinding> {
        deleted.databases.iter().filter(|gone| {
            !self
                .accounts
                .values()
                .filter(|r| r.account != deleted.account && r.status != AccountStatus::Terminated)
                .flat_map(|r| &r.databases)
                .any(|d| {
                    d.engine == gone.engine
                        && (d.db_name == gone.db_name || d.db_user == gone.db_user)
                })
        })
    }

    /// Whether another account has a database or a database user of this
    /// name: that of a_b_shop may be one of the account a and one of a_b.
    fn database_taken(&self, account: &str, db_name: &str, db_user: &str) -> bool {
        self.accounts
            .values()
            .filter(|r| r.account != account && r.status != AccountStatus::Terminated)
            .flat_map(|r| &r.databases)
            .any(|d| {
                d.db_name.eq_ignore_ascii_case(db_name) || d.db_user.eq_ignore_ascii_case(db_user)
            })
    }

    /// How much each account's databases take, of these sizes by name. One
    /// that no account has, such as one made by hand, counts for the account
    /// with the longest name that begins it: a_b_shop for a_b and not for a.
    pub fn database_bytes(&self, sizes: &BTreeMap<String, u64>) -> HashMap<&str, u64> {
        let mut whose: HashMap<&str, &str> = HashMap::new();
        let mut names: HashMap<String, &str> = HashMap::new();
        for r in self.accounts.values() {
            if r.status == AccountStatus::Terminated {
                continue;
            }
            names.insert(r.account.to_ascii_lowercase(), &r.account);
            whose.extend(r.databases.iter().map(|d| (&*d.db_name, &*r.account)));
        }
        let mut bytes: HashMap<&str, u64> = HashMap::new();
        for (db, size) in sizes {
            let account = whose.get(&**db).copied().or_else(|| {
                db.rmatch_indices('_')
                    .find_map(|(i, _)| names.get(&db[..i]).copied())
            });
            if let Some(a) = account {
                let sum = bytes.entry(a).or_default();
                *sum = sum.saturating_add(*size);
            }
        }
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPhpPool {
    pub paths: PhpPoolPaths,
    pub pool_conf: String,
    pub service_unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedConfigs {
    pub paths: AccountPaths,
    pub slice_unit: String,
    pub user_slice_dropin: String,
    pub account_nginx_conf: String,
    pub account_nginx_service: String,
    pub customer_vhost: String,
    pub php_pools: Vec<RenderedPhpPool>,
    pub cron_units: Vec<(CronUnitPaths, String, String)>,
    pub sshd_dropin: String,
    pub sandbox_manifest: String,
    /// Snuffleupagus rules, when PHP protection is on.
    pub php_guard_rules: Option<String>,
    /// The file manager's socket and service units.
    pub files_socket_unit: String,
    pub files_service_unit: String,
    /// Each app's settings files, slice and units.
    pub apps: Vec<crate::apps::RenderedApp>,
    /// The service that holds the account's container namespace, when an
    /// app needs it.
    pub containers_service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutationKind {
    Create {
        ssh_keys: Vec<String>,
        has_password: bool,
    },
    Suspend,
    Resume,
    Terminate,
    ChangePlan {
        /// New per-user connection shares from the target plan, per engine.
        db_limits: Vec<(DbEngine, String)>,
    },
    SetPassword,
    ConfigureWeb,
    ConfigureSite,
    AddDomain,
    RemoveDomain {
        removed_domain: String,
    },
    InstallTls {
        domain: String,
    },
    ProvisionDatabase {
        engine: DbEngine,
        sql: String,
    },
    DropDatabase {
        engine: DbEngine,
        sql: String,
    },
    ConfigureCron {
        removed_units: Vec<CronUnitPaths>,
    },
    ConfigureSsh {
        /// `None` leaves the keys as they are.
        authorized_keys_body: Option<String>,
    },
    ConfigureFtp {
        passwd_lines: String,
    },
    /// Merged into the server's password file by the executor, the only one
    /// that can read the other logins' passwords.
    ManageFtp {
        change: FtpChange,
    },
    ConfigureMail {
        dovecot_lines: String,
        domains_map: String,
        vmailbox_map: String,
        valias_map: String,
    },
    ConfigureDnsZone {
        domain: String,
        rendered_zone: String,
    },
    CreateSnapshot {
        snapshot_id: String,
        scope: SnapshotScope,
        reason: String,
        include_databases: bool,
        include_dns: bool,
        root_rel: String,
        required_subdirs: Vec<String>,
    },
    EnforceDbQuota {
        sql_ops: Vec<(DbEngine, String)>,
    },
    ConfigureMailPolicy {
        rspamd_conf: String,
        postfix_hold_lines: String,
    },
    ManageMailEntry {
        dovecot_upsert_addr: Option<String>,
        dovecot_upsert_line: Option<String>,
        dovecot_remove_addr: Option<String>,
        domains_map: Option<String>,
        vmailbox_map: Option<String>,
        valias_map: Option<String>,
    },
    WebmailSsoTicket {
        email: String,
    },
    ImportMail {
        email: String,
        spec: MailImportSpec,
        force: bool,
    },
    DiagnoseMail {
        domain: String,
        server_hostname: String,
        server_ipv4: Option<String>,
        server_ipv6: Option<String>,
        zone_text: Option<String>,
        ptr_hostname: Option<String>,
        scenario: Option<String>,
        dkim_selector: String,
        auto_fix_dns: bool,
        outbound_held: bool,
    },
    MailQueueAction {
        mail_action: MailControlAction,
        queue_id: Option<String>,
        domain: Option<String>,
        dkim_selector: String,
        postfix_hold_lines: Option<String>,
    },
    ApplyHostTuning {
        mariadb_cnf: Option<String>,
        postgres_cnf: Option<String>,
        sysctl_conf: Option<String>,
        host_slice_dropin: String,
        parent_slice_dropin: String,
        /// `coco-acct.slice.d`: memory cap for all customer accounts together.
        tenant_slice_dropin: String,
        /// `system.slice.d`: memory and CPU protection for core host services.
        system_slice_dropin: String,
        /// udev rule selecting BFQ on rotational disks (kernel tuning only).
        io_scheduler_rule: Option<String>,
    },
    ConfigureSpamFilter {
        rendered: RenderedSpamFilter,
    },
    ConfigureWaf {
        rules: String,
        nginx_snippet: String,
    },
    /// Every account's front configuration is written again with the
    /// switch; the agent keeps it in `host_config` (`under-attack-all`).
    SetUnderAttackAll {
        on: bool,
    },
    ConfigurePhpGuard,
    ScanMalware,
    MalwareFileAction {
        file_action: MalwareFileOp,
        path: Option<String>,
        quarantine_id: Option<String>,
    },
    StartBackup {
        format: BackupFormat,
    },
    StartRestore {
        backup_id: String,
        mode: RestoreMode,
        skip_check: bool,
    },
    ListBackups {
        with_result: Option<String>,
    },
    DeleteBackup {
        backup_id: String,
    },
    ImportBackupFile {
        file_name: String,
    },
    /// `script` is None when the mailbox has no filters left.
    ConfigureMailFilters {
        email: String,
        script: Option<String>,
    },
    /// Checked here; the agent renders it again with this server's name.
    ConfigureOffsite {
        spec: OffsiteSpec,
    },
    RunOffsite,
    FetchOffsite {
        snapshot_id: String,
    },
    /// The certificate and key come from the request, like `InstallTls`.
    InstallHostTls,
    /// Only the record changes; the mail maps follow after the mutation.
    ConfigureMailRouting,
    ConfigureAddresses,
    SavePlan {
        name: String,
        plan: crate::policy::PlanPolicy,
    },
    ConfigureDnsTransfers {
        spec: crate::dnstransfer::DnsTransfers,
    },
    ConfigureApps,
    /// Carries the request's settings with their password hashes, which the
    /// executor writes to the password files; the record keeps none.
    ConfigureWebProtection {
        domain: String,
        settings: crate::webprotect::DomainWebSettings,
    },
    DeletePlan {
        name: String,
    },
    /// The executor adds the domain's DKIM key, which only it can read.
    CreateDefaultZone {
        domain: String,
        template: crate::zonetemplate::ZoneTemplate,
    },
    ConfigureDnssec {
        domain: String,
        enabled: bool,
    },
    /// The keys come from the request; the journal keeps only their digest.
    ImportDnssecKeys {
        domain: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedMutation {
    pub kind: MutationKind,
    pub op_name: &'static str,
    pub fingerprint: String,
    pub is_idempotent_noop: bool,
    pub next_record: AccountRecord,
    pub disk_mib: u32,
    pub inodes: u32,
    pub configs: Option<RenderedConfigs>,
    pub web_enabled: bool,
}

impl PlannedMutation {
    /// The zone that automatic DNS repair lists for the first time, if any.
    /// The executor writes its file only when something needed repair.
    pub fn zone_added_by_auto_fix(&self, before: &StoreSnapshot) -> Option<String> {
        let MutationKind::DiagnoseMail {
            domain,
            auto_fix_dns: true,
            ..
        } = &self.kind
        else {
            return None;
        };
        let listed = before
            .accounts
            .get(&self.next_record.account)
            .is_some_and(|r| r.dns_zones.contains(domain));
        (!listed && self.next_record.dns_zones.contains(domain)).then(|| domain.clone())
    }

    /// Takes back a planned zone whose file was never written, so the record
    /// lists only zones this server holds.
    pub fn forget_zone(&mut self, domain: &str) {
        self.next_record.dns_zones.retain(|z| z != domain);
    }
}

pub fn render_configs(
    policy: &AgentPolicy,
    rec: &AccountRecord,
    plan: &PlanPolicy,
) -> Result<RenderedConfigs> {
    let paths = AccountPaths::for_account(policy, rec);
    let pool_count = paths.php_pools.len();
    let mut php_pools = Vec::with_capacity(pool_count);
    for pool in &paths.php_pools {
        php_pools.push(RenderedPhpPool {
            pool_conf: render_php_fpm_pool_for_count(&paths, pool, rec, plan, pool_count)?,
            service_unit: render_php_fpm_service(&paths, pool, rec),
            paths: pool.clone(),
        });
    }
    let cron_units = render_account_cron_units(&paths, rec)?;
    let sshd_dropin = render_account_sshd_dropin(&paths, rec)?;
    let entry_cap = plan.entry_processes();
    let apps = rec
        .apps
        .iter()
        .map(|app| crate::apps::render_app(policy, plan, &paths, rec, app))
        .collect::<Result<_>>()?;
    Ok(RenderedConfigs {
        slice_unit: render_systemd_slice(&paths, rec, plan),
        user_slice_dropin: render_user_slice_dropin(&paths, rec, plan),
        account_nginx_conf: render_account_nginx_conf_with_cap(&paths, rec, entry_cap)?,
        account_nginx_service: render_account_nginx_service(&paths, rec),
        customer_vhost: render_customer_vhost(&paths, rec, entry_cap),
        php_pools,
        cron_units,
        sshd_dropin,
        sandbox_manifest: render_sandbox_manifest(&paths, rec),
        files_socket_unit: render_files_socket(&paths, rec, policy.panel_uid),
        files_service_unit: render_files_service(&paths, rec, &policy.files_bin),
        php_guard_rules: match &rec.php_guard {
            Some(p) => coco_guard_core::phpguard::render_rules(&rec.account, p)?,
            None => None,
        },
        apps,
        containers_service: paths
            .containers_unit
            .is_some()
            .then(|| crate::containers::render_holder_service(policy, &paths, rec)),
        paths,
    })
}

/// An account's front-server configuration and its file, as
/// `render_configs` has them: what a host-wide switch writes again.
pub fn render_front_config(policy: &AgentPolicy, rec: &AccountRecord) -> Result<(String, String)> {
    let plan = policy
        .plans
        .get(&rec.plan)
        .ok_or("account plan missing from policy")?;
    let paths = AccountPaths::for_account(policy, rec);
    let vhost = render_customer_vhost(&paths, rec, plan.entry_processes());
    Ok((paths.customer_vhost_path, vhost))
}

/// The account's distinct database principals for one engine, as
/// `(user, host)`. MariaDB accounts are `'user'@'host'`; a PostgreSQL role is
/// one principal whatever the host.
fn engine_db_users(databases: &[DatabaseBinding], engine: DbEngine) -> Vec<(String, String)> {
    let mut users: Vec<(String, String)> = Vec::new();
    for b in databases.iter().filter(|b| b.engine == engine) {
        if !users
            .iter()
            .any(|(u, h)| same_db_principal(engine, u, h, &b.db_user, &b.host))
        {
            users.push((b.db_user.clone(), b.host.clone()));
        }
    }
    users
}

fn same_db_principal(
    engine: DbEngine,
    user_a: &str,
    host_a: &str,
    user_b: &str,
    host_b: &str,
) -> bool {
    user_a == user_b && (engine == DbEngine::PostgreSql || host_a == host_b)
}

/// SQL giving every database user of the account its share of the plan's
/// connection budget, per engine.
fn render_connection_shares(
    account: &str,
    databases: &[DatabaseBinding],
    budget: u32,
) -> Result<Vec<(DbEngine, String)>> {
    let mut ops = Vec::new();
    for engine in [DbEngine::MariaDb, DbEngine::PostgreSql] {
        let users = engine_db_users(databases, engine);
        if users.is_empty() {
            continue;
        }
        let share = connection_share(budget, users.len())?;
        let mut sql = String::new();
        for (user, host) in &users {
            sql.push_str(&render_connection_limit_sql(
                engine, account, user, host, share,
            )?);
        }
        ops.push((engine, sql));
    }
    Ok(ops)
}

fn check_domain_ownership(
    store: &StoreSnapshot,
    account: &str,
    normalized_domain: &str,
) -> Result<()> {
    for (existing_domain, owner_account) in &store.domains {
        if owner_account != account && domains_overlap(existing_domain, normalized_domain) {
            return Err("domain or parent/child domain belongs to another account".into());
        }
    }
    Ok(())
}

/// The PHP version of a new site when none is named: the one its account
/// uses, else the newest of the server, so that a site works without being
/// set up first. `none` is a site without PHP.
fn php_for_new_site(
    policy: &AgentPolicy,
    wanted: Option<&str>,
    account: Option<&AccountRecord>,
) -> Result<Option<String>> {
    if wanted.is_some() {
        return validate_php_choice(policy, wanted);
    }
    let key = |v: &String| -> (u32, u32) {
        let (a, b) = v.split_once('.').unwrap_or((v, "0"));
        (a.parse().unwrap_or(0), b.parse().unwrap_or(0))
    };
    Ok(account
        .and_then(|a| a.php_version.clone())
        .or_else(|| policy.php_versions.iter().max_by_key(|v| key(v)).cloned()))
}

/// A folder a site may be served from: never one that holds mail, logs,
/// temporary files or keys.
fn validate_docroot(dir: &str) -> Result<()> {
    validate_rel_clean_path(dir)?;
    let top = dir.split('/').next().unwrap_or("");
    if ["mail", "logs", "tmp"].contains(&top) || dir.split('/').any(|s| s.starts_with('.')) {
        return Err(format!("{dir} holds private files and cannot be a site's folder").into());
    }
    Ok(())
}

/// Refuses an FTP login name another account has: the FTP server knows one
/// password per name, so one account could lock another's customers out.
fn check_ftp_login_free(store: &StoreSnapshot, account: &str, login: &str) -> Result<()> {
    let taken = store.accounts.values().any(|r| {
        r.account != account
            && r.status != AccountStatus::Terminated
            && (r.account.eq_ignore_ascii_case(login)
                || r.ftp_logins.iter().any(|l| l.eq_ignore_ascii_case(login)))
    });
    if taken {
        return Err(format!("the FTP login {login} is already taken").into());
    }
    Ok(())
}

fn validate_php_choice(policy: &AgentPolicy, php_version: Option<&str>) -> Result<Option<String>> {
    match php_version {
        None | Some("none") => Ok(None),
        Some(ver) => {
            validate_php_version(ver)?;
            if !policy.php_versions.iter().any(|v| v == ver) {
                return Err("requested PHP version is not enabled in root policy".into());
            }
            Ok(Some(ver.to_string()))
        }
    }
}

fn check_generation(
    store: &StoreSnapshot,
    key: &str,
    generation: i64,
    op_name: &str,
    fingerprint: &str,
) -> Result<bool> {
    if generation < 1 {
        return Err("generation must be positive".into());
    }
    if let Some(prev) = store.last_ops.get(key) {
        if prev.generation > generation {
            // The panel goes on from the number named here.
            return Err(format!("stale generation; the last one was {}", prev.generation).into());
        }
        if prev.generation == generation {
            if prev.op != op_name || prev.fingerprint != fingerprint {
                return Err("conflicting operation at existing generation".into());
            }
            return Ok(prev.completed);
        }
    }
    Ok(false)
}

fn build_fingerprint(parts: &[&str]) -> String {
    serde_json::to_string(parts).unwrap_or_default()
}

fn active_account<'a>(
    store: &'a StoreSnapshot,
    account: &str,
    owner: &str,
) -> Result<&'a AccountRecord> {
    let existing = store.accounts.get(account).ok_or("unknown account")?;
    if existing.owner != owner || existing.status == AccountStatus::Terminated {
        return Err("account unavailable or owner mismatch".into());
    }
    Ok(existing)
}

/// Under-attack mode only works through the guard's gate; without it a
/// site would be served as usual, so turning the mode on is refused.
const UNDER_ATTACK_NEEDS_GATE: &str =
    "under-attack mode needs the guard's gate (GuardGateSocket in the agent policy)";

/// What the key of every server-wide change (`__host_waf__`, …) starts with.
pub const HOST_KEY_PREFIX: &str = "__host_";

/// A server-wide change is kept in the operations log only, for its
/// generations: it is no account, and the uid and project of its record (0)
/// would clash with the next kind's. Account names start with a letter or a
/// digit, so none has such a key.
pub fn is_host_key(account: &str) -> bool {
    account.starts_with(HOST_KEY_PREFIX)
}

fn dummy_host_record(key: &str, owner: &str, generation: i64) -> AccountRecord {
    debug_assert!(is_host_key(key) || key == "__system_snapshot__", "{key}");
    AccountRecord {
        account: key.to_string(),
        owner: owner.to_string(),
        uid: 0,
        project: 0,
        addresses: Default::default(),
        domain: String::new(),
        docroot_rel: String::new(),
        plan: String::new(),
        shell: ShellMode::None,
        php_version: None,
        htaccess: None,
        force_https: false,
        has_tls: false,
        extra_domains: Vec::new(),
        databases: Vec::new(),
        cron_jobs: Vec::new(),
        apps: Vec::new(),
        app_ports: Default::default(),
        ssh_keys_only: false,
        ftp_logins: Vec::new(),
        mailbox_addresses: Vec::new(),
        dns_zones: Vec::new(),
        remote_mail_domains: Vec::new(),
        dnssec_zones: Vec::new(),
        web_settings: Default::default(),
        site_settings: Default::default(),
        db_read_only: false,
        mail_policy: MailSecurityPolicy::default(),
        php_guard: None,
        previous_uids: Vec::new(),
        status: AccountStatus::Active,
        suspend_reason: String::new(),
        keep_dns: false,
        generation,
    }
}

/// Validates policy, ownership, identity immutability, domain takeover rules,
/// generation ordering, and renders deterministic configuration outputs before any host mutation.
pub fn plan_mutation(
    policy: &AgentPolicy,
    store: &StoreSnapshot,
    req: &AgentRequest,
) -> Result<PlannedMutation> {
    if !is_valid_name(req.owner()) {
        return Err("invalid owner name".into());
    }
    let op_name = req.op_name();
    let generation = req.generation();

    if matches!(
        req,
        AgentRequest::ApplyFirewall { .. }
            | AgentRequest::ConfirmFirewall { .. }
            | AgentRequest::UndoFirewall { .. }
            | AgentRequest::FirewallStatus { .. }
            | AgentRequest::UpdateCountries { .. }
    ) {
        return Err("firewall changes run as trials, not as planned mutations".into());
    }

    if let AgentRequest::ApplyHostTuning {
        owner,
        profile,
        pins,
        mariadb_max_connections,
        postgres_max_connections,
        system_mem_min_mib,
        apply_databases,
        apply_sysctl,
        ..
    } = req
    {
        let tuned = compute_host_tuning(profile, pins.as_ref())?;
        let ram_u32 = profile.total_ram_mib.min(u64::from(u32::MAX)) as u32;
        // One account may hold its plan's whole connection budget. The server
        // limit must leave room for everyone else, so it never drops below
        // twice the largest plan budget plus a reserve.
        let largest_plan_conns = policy
            .plans
            .values()
            .map(|p| p.max_db_connections)
            .max()
            .unwrap_or(0);
        let conn_floor = largest_plan_conns.saturating_mul(2).saturating_add(10);
        let server_conns = |pinned: Option<u32>, tuned_value: u32| -> Result<u32> {
            match pinned {
                Some(p) if p <= largest_plan_conns.saturating_add(10) => Err(
                    "pinned max_connections must exceed the largest plan's MaxDbConnections by more than 10"
                        .into(),
                ),
                Some(p) => Ok(p),
                None => Ok(tuned_value.max(conn_floor)),
            }
        };
        let mariadb_cnf = if *apply_databases {
            Some(render_mariadb_tuning_cnf(
                ram_u32,
                server_conns(*mariadb_max_connections, tuned.mariadb_max_connections)?,
            )?)
        } else {
            None
        };
        let postgres_cnf = if *apply_databases {
            Some(render_postgres_tuning_conf(
                ram_u32,
                server_conns(
                    *postgres_max_connections,
                    tuned.mariadb_max_connections.min(2048),
                )?,
            )?)
        } else {
            None
        };
        let sysctl_conf = if *apply_sysctl {
            Some(render_tuned_sysctl_conf(&tuned, policy.app_port_range))
        } else {
            None
        };
        let io_scheduler_rule = if *apply_sysctl {
            Some(render_io_scheduler_udev_rule(&tuned))
        } else {
            None
        };
        let mem_min = system_mem_min_mib.unwrap_or_else(|| {
            if profile.total_ram_mib >= 8192 {
                512
            } else {
                256
            }
        });
        let host_slice_dropin = render_host_system_slice_dropin(mem_min, 500);
        let parent_slice_dropin = format!("[Slice]\nMemoryMin={}M\n", mem_min.max(64));
        // All accounts together get the memory the tuner leaves for customer
        // code (admin pins included); core services keep the rest.
        let tenant_max = tuned.php_total_budget_mib.max(256);
        let tenant_slice_dropin = render_tenant_parent_slice_dropin(tenant_max);
        let system_slice_dropin = render_system_slice_protection_dropin(system_memory_low_mib(
            profile.total_ram_mib,
            tenant_max,
            u64::from(mem_min.max(64)),
        ));
        let fp = build_fingerprint(&[
            owner,
            mariadb_cnf.as_deref().unwrap_or(""),
            postgres_cnf.as_deref().unwrap_or(""),
            sysctl_conf.as_deref().unwrap_or(""),
            &host_slice_dropin,
            &tenant_slice_dropin,
            &system_slice_dropin,
            io_scheduler_rule.as_deref().unwrap_or(""),
        ]);
        let completed = check_generation(store, "__host_tuning__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::ApplyHostTuning {
                mariadb_cnf,
                postgres_cnf,
                sysctl_conf,
                host_slice_dropin,
                parent_slice_dropin,
                tenant_slice_dropin,
                system_slice_dropin,
                io_scheduler_rule,
            },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_tuning__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::ConfigureWaf { owner, spec, .. } = req {
        let paths = WafPaths {
            rules_file: policy.waf_rules_path.clone(),
            audit_log: policy.waf_audit_log.clone(),
        };
        let rules = render_waf_rules(spec, &paths)?;
        let enabled = spec.default_mode != WafMode::Off
            || spec.domains.iter().any(|d| d.mode != WafMode::Off);
        // When everything is off, the rule set is not loaded at all.
        let nginx_snippet = if enabled {
            render_waf_nginx_snippet(&paths)?
        } else {
            "# Managed by CocoPanel. The WAF is off.\n".to_string()
        };
        let fp = build_fingerprint(&[owner, &rules, &nginx_snippet]);
        let completed = check_generation(store, "__host_waf__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::ConfigureWaf {
                rules,
                nginx_snippet,
            },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_waf__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::SetUnderAttackAll { owner, on, .. } = req {
        if *on && policy.guard_gate_socket.is_none() {
            return Err(UNDER_ATTACK_NEEDS_GATE.into());
        }
        let fp = build_fingerprint(&[owner, if *on { "on" } else { "off" }]);
        let completed = check_generation(store, "__host_under_attack__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::SetUnderAttackAll { on: *on },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_under_attack__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::TraceMail { .. } = req {
        // Read-only: the agent answers it without a mutation.
        return Err("trace-mail is answered without planning".into());
    }
    if let AgentRequest::ManageDav { .. } = req {
        // Radicale's files only: the agent answers it without a mutation.
        return Err("manage-dav is answered without planning".into());
    }

    if let AgentRequest::ConfigureSpamFilter { owner, spec, .. } = req {
        let rendered = render_spam_filter(spec)?;
        let fp = build_fingerprint(&[
            owner,
            &rendered.rbl_conf,
            &rendered.rbl_group_conf,
            &rendered.allow_map,
            &rendered.block_map,
            &rendered.block_ip_map,
        ]);
        let completed = check_generation(store, "__host_spam__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::ConfigureSpamFilter { rendered },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_spam__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::ConfigureOffsiteBackup { owner, spec, .. } = req {
        // Settings are checked here; the password and keys stay out of the
        // journal's fingerprint.
        let forbidden = [
            policy.home_base.as_str(),
            policy.backup_dir.as_str(),
            policy.backup_staging_dir.as_str(),
            policy.backup_incoming_dir.as_str(),
            policy.offsite_dir.as_str(),
            policy.restic_cache_dir.as_str(),
        ];
        render_offsite(
            spec,
            &format!("{}/ssh", policy.offsite_dir),
            "localhost",
            &forbidden,
        )?;
        let fp = build_fingerprint(&[owner, &spec.public_fields()]);
        let completed = check_generation(store, "__host_offsite__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::ConfigureOffsite { spec: spec.clone() },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_offsite__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::RunOffsiteBackup { owner, .. } = req {
        let fp = build_fingerprint(&[owner, op_name]);
        let completed = check_generation(store, "__host_offsite__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::RunOffsite,
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_offsite__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::SavePlan {
        owner, name, plan, ..
    } = req
    {
        if !is_valid_name(name) {
            return Err("invalid plan name".into());
        }
        plan.validate()?;
        let fp = build_fingerprint(&[owner, name, &serde_json::to_string(plan)?]);
        let completed = check_generation(store, "__host_plans__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::SavePlan {
                name: name.clone(),
                plan: plan.clone(),
            },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_plans__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::ConfigureDnsTransfers { owner, spec, .. } = req {
        spec.validate()?;
        let fp = build_fingerprint(&[owner, &serde_json::to_string(spec)?]);
        let completed =
            check_generation(store, "__host_dns_transfers__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::ConfigureDnsTransfers { spec: spec.clone() },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_dns_transfers__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::DeletePlan { owner, name, .. } = req {
        if !policy.plans.contains_key(name) {
            return Err("no such plan".into());
        }
        if policy.plans.len() == 1 {
            return Err("the last plan cannot be deleted".into());
        }
        if store
            .accounts
            .values()
            .any(|r| &r.plan == name && r.status != AccountStatus::Terminated)
        {
            return Err("accounts still use this plan; move them to another first".into());
        }
        let fp = build_fingerprint(&[owner, name]);
        let completed = check_generation(store, "__host_plans__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::DeletePlan { name: name.clone() },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_plans__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::InstallHostCertificate {
        owner,
        cert_pem,
        key_pem,
        ..
    } = req
    {
        validate_pem_cert_chain(cert_pem)?;
        validate_pem_private_key(key_pem)?;
        // The certificate is public; the key stays out of the journal.
        let fp = build_fingerprint(&[owner, cert_pem]);
        let completed = check_generation(store, "__host_tls__", generation, op_name, &fp)?;
        return Ok(PlannedMutation {
            kind: MutationKind::InstallHostTls,
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record: dummy_host_record("__host_tls__", owner, generation),
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    if let AgentRequest::ListPlans { .. }
    | AgentRequest::AccountUsage { .. }
    | AgentRequest::DnssecDs { .. }
    | AgentRequest::DnssecKeys { .. }
    | AgentRequest::DnssecKey { .. }
    | AgentRequest::ServiceStatus { .. }
    | AgentRequest::ServiceAction { .. }
    | AgentRequest::ServiceLogs { .. }
    | AgentRequest::ProcessList { .. }
    | AgentRequest::KillProcess { .. }
    | AgentRequest::AccountLogs { .. }
    | AgentRequest::AccountStats { .. }
    | AgentRequest::OpenFiles { .. }
    | AgentRequest::AccountDetails { .. }
    | AgentRequest::CronAction { .. }
    | AgentRequest::DnsZoneRecords { .. }
    | AgentRequest::GitOp { .. }
    | AgentRequest::AppAction { .. }
    | AgentRequest::WordpressAction { .. }
    | AgentRequest::RegistryLogin { .. }
    | AgentRequest::TerminalKey { .. } = req
    {
        return Err("plans and usage are answered without planning".into());
    }

    if let AgentRequest::SetAcmeChallenge { .. } = req {
        // A temporary DNS record that changes nothing else.
        return Err("set-acme-challenge is answered without planning".into());
    }

    if let AgentRequest::HostHealth { .. } | AgentRequest::SendAlertMail { .. } = req {
        // Answered without a mutation: they read the host or send one mail.
        return Err("host health and alert mail are answered without planning".into());
    }

    if let AgentRequest::NullRoute { .. } = req {
        // The administrator's own script; the agent keeps nothing about it.
        return Err("null-route is answered without planning".into());
    }

    if let AgentRequest::OffsiteStatus { .. } | AgentRequest::ListOffsiteSnapshots { .. } = req {
        // Read-only: the agent answers them without a mutation.
        return Err("off-server backup status and lists are answered without planning".into());
    }

    if let AgentRequest::MailImportStatus { .. } = req {
        // Read-only, and asked again every few seconds while an import runs:
        // planning it would spend a generation on every look.
        return Err("mail import status is answered without planning".into());
    }

    if let AgentRequest::CreateSnapshot {
        account,
        owner,
        snapshot_id,
        reason,
        include_databases,
        include_dns,
        ..
    } = req
    {
        validate_snapshot_id(snapshot_id)?;
        if reason.is_empty() || reason.len() > 256 || reason.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err("invalid snapshot reason".into());
        }
        let scope = if let Some(ref acct) = account {
            let _ = active_account(store, acct, owner)?;
            SnapshotScope::SingleAccount(acct.clone())
        } else {
            SnapshotScope::SystemAndAllAccounts
        };
        let (root_rel, required_subdirs) = plan_snapshot_paths(snapshot_id, &scope)?;
        let key = account.as_deref().unwrap_or("__system_snapshot__");
        let fp = build_fingerprint(&[
            owner,
            snapshot_id,
            key,
            reason,
            if *include_databases { "1" } else { "0" },
            if *include_dns { "1" } else { "0" },
        ]);
        let completed = check_generation(store, key, generation, op_name, &fp)?;
        let next_record = if let Some(acct) = account.as_deref() {
            let mut rec = store.accounts.get(acct).ok_or("unknown account")?.clone();
            rec.generation = generation;
            rec
        } else {
            dummy_host_record("__system_snapshot__", owner, generation)
        };
        return Ok(PlannedMutation {
            kind: MutationKind::CreateSnapshot {
                snapshot_id: snapshot_id.clone(),
                scope,
                reason: reason.clone(),
                include_databases: *include_databases,
                include_dns: *include_dns,
                root_rel,
                required_subdirs,
            },
            op_name,
            fingerprint: fp,
            is_idempotent_noop: completed,
            next_record,
            disk_mib: 0,
            inodes: 0,
            configs: None,
            web_enabled: false,
        });
    }

    validate_account_name(req.account())?;

    match req {
        AgentRequest::CreateAccount {
            account,
            owner,
            uid,
            project,
            domain,
            plan,
            shell,
            php_version,
            docroot_rel,
            ssh_keys,
            password_hash,
            htaccess,
            billing,
            ..
        } => {
            if !policy.uid_range.contains(*uid) {
                return Err("UID outside policy UIDRange".into());
            }
            if !policy.project_range.contains(*project) {
                return Err("project ID outside policy ProjectRange".into());
            }
            let plan_policy = policy.plans.get(plan).ok_or("unknown plan")?;
            if *shell > plan_policy.max_shell {
                return Err("requested shell exceeds plan MaxShell policy".into());
            }
            let normalized_domain = normalize_domain(domain)?;
            validate_rel_clean_path(docroot_rel)?;
            let php = php_for_new_site(policy, php_version.as_deref(), None)?;
            if ssh_keys.len() > 32 {
                return Err("too many SSH keys".into());
            }
            for key in ssh_keys {
                validate_ssh_key(key)?;
            }
            if let Some(hash) = password_hash.as_deref() {
                validate_password_hash(hash)?;
            }
            if let Some(b) = billing {
                if b.owner != *owner || b.disk != plan_policy.disk_mib {
                    return Err("billing binding differs from create policy".into());
                }
            }
            let _ = plan_htaccess(htaccess.as_deref().unwrap_or("").as_bytes())?;

            let fp = build_fingerprint(&[
                owner,
                &uid.to_string(),
                &project.to_string(),
                &normalized_domain,
                plan,
                &format!("{shell:?}"),
                php.as_deref().unwrap_or(""),
                docroot_rel,
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            // The name of a deleted account may be used again, by a new
            // account with a UID and project ID of its own: the old pair stays
            // retired. Operation numbers go on from the old account's (the
            // panel steps past them), so none of its requests reach the new one.
            let deleted = store
                .accounts
                .get(account)
                .filter(|r| r.status == AccountStatus::Terminated);
            if let Some(existing) = store.accounts.get(account).filter(|_| deleted.is_none()) {
                if existing.owner != *owner || existing.uid != *uid || existing.project != *project
                {
                    return Err("existing account identity mismatch".into());
                }
                if !completed && existing.generation < generation {
                    return Err("account already exists".into());
                }
            } else {
                if deleted.is_some_and(|d| d.uid == *uid || d.project == *project) {
                    return Err(RETIRED_IDENTITY.into());
                }
                if store.by_uid.contains_key(uid) {
                    return Err("UID is already bound or retired".into());
                }
                if store.by_project.contains_key(project) {
                    return Err("project ID is already bound or retired".into());
                }
            }
            check_domain_ownership(store, account, &normalized_domain)?;
            // A retry keeps the list; a new holder of the name adds the old UID.
            let previous_uids = store
                .accounts
                .get(account)
                .map(|r| {
                    let mut uids = r.previous_uids.clone();
                    if deleted.is_some() {
                        uids.push(r.uid);
                    }
                    uids
                })
                .unwrap_or_default();

            let next_record = AccountRecord {
                account: account.clone(),
                owner: owner.clone(),
                uid: *uid,
                project: *project,
                domain: normalized_domain,
                docroot_rel: docroot_rel.clone(),
                plan: plan.clone(),
                shell: *shell,
                php_version: php,
                htaccess: htaccess.clone(),
                force_https: false,
                has_tls: false,
                extra_domains: Vec::new(),
                databases: Vec::new(),
                cron_jobs: Vec::new(),
                apps: Vec::new(),
                app_ports: Default::default(),
                ssh_keys_only: false,
                ftp_logins: Vec::new(),
                mailbox_addresses: Vec::new(),
                dns_zones: Vec::new(),
                remote_mail_domains: Vec::new(),
                addresses: Default::default(),
                dnssec_zones: Vec::new(),
                web_settings: Default::default(),
                site_settings: Default::default(),
                db_read_only: false,
                mail_policy: MailSecurityPolicy::default(),
                php_guard: None,
                previous_uids,
                status: AccountStatus::Active,
                suspend_reason: String::new(),
                keep_dns: false,
                generation,
            };
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::Create {
                    ssh_keys: ssh_keys.clone(),
                    has_password: password_hash.is_some(),
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                next_record,
                configs: Some(configs),
                web_enabled: true,
            })
        }

        AgentRequest::SuspendAccount {
            account,
            owner,
            reason,
            ..
        } => {
            if reason.len() > 256 || reason.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("invalid suspend reason".into());
            }
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let fp = build_fingerprint(&[owner, reason]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.status = AccountStatus::Suspended;
            next_record.suspend_reason = reason.clone();
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::Suspend,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                next_record,
                configs: None,
                web_enabled: false,
            })
        }

        AgentRequest::ResumeAccount { account, owner, .. } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let fp = build_fingerprint(&[owner]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.status = AccountStatus::Active;
            next_record.suspend_reason.clear();
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::Resume,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                next_record,
                configs: Some(configs),
                web_enabled: true,
            })
        }

        AgentRequest::TerminateAccount {
            account,
            owner,
            keep_dns,
            ..
        } => {
            let existing = store.accounts.get(account).ok_or("unknown account")?;
            if existing.owner != *owner {
                return Err("account owner mismatch".into());
            }
            let fp = build_fingerprint(&[owner, if *keep_dns { "1" } else { "0" }]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            if existing.status == AccountStatus::Terminated && !completed {
                return Err("account already terminated".into());
            }
            let mut next_record = existing.clone();
            next_record.status = AccountStatus::Terminated;
            next_record.keep_dns = *keep_dns;
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::Terminate,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: 0,
                inodes: 0,
                next_record,
                configs: None,
                web_enabled: false,
            })
        }

        AgentRequest::ChangePlan {
            account,
            owner,
            plan,
            billing,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy.plans.get(plan).ok_or("unknown plan")?;
            if existing.shell > plan_policy.max_shell {
                return Err("existing account shell exceeds target plan MaxShell".into());
            }
            if existing.all_domains().len() > plan_policy.max_domains as usize
                || existing.databases.len() > plan_policy.max_databases as usize
                || existing.ftp_logins.len() > plan_policy.max_ftp_accounts as usize
                || existing.mailbox_addresses.len() > plan_policy.max_mailboxes as usize
                || existing.cron_jobs.len() > plan_policy.max_cron_jobs as usize
                || existing
                    .apps
                    .iter()
                    .map(crate::apps::AppSpec::container_count)
                    .sum::<usize>()
                    > plan_policy.max_containers as usize
            {
                return Err("existing usage exceeds target plan limits".into());
            }
            if let Some(b) = billing {
                if b.owner != *owner || b.disk != plan_policy.disk_mib {
                    return Err("billing binding differs from target plan policy".into());
                }
            }
            let fp = build_fingerprint(&[owner, plan]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.plan = plan.clone();
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            let db_limits = render_connection_shares(
                account,
                &next_record.databases,
                plan_policy.max_db_connections,
            )?;
            Ok(PlannedMutation {
                kind: MutationKind::ChangePlan { db_limits },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::SetPassword {
            account,
            owner,
            password_hash,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            validate_password_hash(password_hash)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let fp = build_fingerprint(&[owner, "password-update"]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::SetPassword,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ConfigureWeb {
            account,
            owner,
            domain,
            docroot_rel,
            php_version,
            htaccess,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized_domain = normalize_domain(domain)?;
            validate_rel_clean_path(docroot_rel)?;
            let php = validate_php_choice(policy, php_version.as_deref())?;
            let _ = plan_htaccess(htaccess.as_deref().unwrap_or("").as_bytes())?;
            check_domain_ownership(store, account, &normalized_domain)?;
            if existing
                .extra_domains
                .iter()
                .any(|d| d.domain == normalized_domain)
            {
                return Err("domain already configured as secondary domain".into());
            }
            let fp = build_fingerprint(&[
                owner,
                &normalized_domain,
                docroot_rel,
                php.as_deref().unwrap_or(""),
                htaccess.as_deref().unwrap_or(""),
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            if next_record.domain != normalized_domain {
                next_record.has_tls = false;
                next_record.force_https = false;
                if let Some(s) = next_record.site_settings.remove(&existing.domain) {
                    next_record
                        .site_settings
                        .insert(normalized_domain.clone(), s);
                }
            }
            next_record.domain = normalized_domain;
            next_record.docroot_rel = docroot_rel.clone();
            next_record.php_version = php;
            next_record.htaccess = htaccess.clone();
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureWeb,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::AddDomain {
            account,
            owner,
            domain,
            kind,
            docroot_rel,
            php_version,
            htaccess,
            force_https,
            redirect_target,
            redirect_status,
            ..
        } => {
            if *kind == DomainKind::Main {
                return Err("use configure-web to modify the main domain".into());
            }
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            check_domain_ownership(store, account, &normalized)?;
            let fp = build_fingerprint(&[
                owner,
                &normalized,
                &format!("{kind:?}"),
                docroot_rel,
                php_version.as_deref().unwrap_or(""),
                redirect_target.as_deref().unwrap_or(""),
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            if !completed
                && existing
                    .all_domains()
                    .iter()
                    .any(|d| d.domain == normalized)
            {
                return Err("domain already exists on account".into());
            }
            if !completed && existing.all_domains().len() >= plan_policy.max_domains as usize {
                return Err("account exceeds plan MaxDomains".into());
            }

            let php = if *kind == DomainKind::Redirect {
                let target = redirect_target
                    .as_deref()
                    .ok_or("redirect domain requires RedirectTarget")?;
                validate_redirect_url(target)?;
                if *redirect_status != 301 && *redirect_status != 302 {
                    return Err("redirect status must be 301 or 302".into());
                }
                None
            } else {
                validate_rel_clean_path(docroot_rel)?;
                let _ = plan_htaccess(htaccess.as_deref().unwrap_or("").as_bytes())?;
                php_for_new_site(policy, php_version.as_deref(), Some(existing))?
            };

            let mut next_record = existing.clone();
            if !completed {
                next_record.extra_domains.push(DomainEntry {
                    domain: normalized,
                    kind: *kind,
                    docroot_rel: docroot_rel.clone(),
                    php_version: php,
                    htaccess: htaccess.clone(),
                    force_https: *force_https,
                    has_tls: false,
                    redirect_target: redirect_target.clone(),
                    redirect_status: *redirect_status,
                });
            }
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::AddDomain,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::RemoveDomain {
            account,
            owner,
            domain,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            if existing.domain == normalized {
                return Err("cannot remove the account main domain".into());
            }
            let fp = build_fingerprint(&[owner, &normalized]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            let before = next_record.extra_domains.len();
            next_record.extra_domains.retain(|d| d.domain != normalized);
            next_record.web_settings.remove(&normalized);
            next_record.site_settings.remove(&normalized);
            // Its apps go with it, and their ports become free.
            next_record.apps.retain(|a| a.domain != normalized);
            let kept = &next_record.apps;
            next_record
                .app_ports
                .retain(|name, _| kept.iter().any(|a| &a.name == name));
            if !completed && next_record.extra_domains.len() == before {
                return Err("domain not found on account".into());
            }
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::RemoveDomain {
                    removed_domain: normalized,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::ConfigureApps {
            account,
            owner,
            apps,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            crate::apps::validate_apps(policy, plan_policy, existing, apps)?;
            let fp = build_fingerprint(&[owner, &serde_json::to_string(apps)?]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.app_ports = crate::apps::assign_ports(
                policy.app_port_range,
                &existing.app_ports,
                &store
                    .app_port_owners()
                    .into_iter()
                    .filter(|(_, uid)| *uid != existing.uid)
                    .map(|(port, _)| port)
                    .collect(),
                apps,
            )?;
            next_record.apps = apps.clone();
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureApps,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                next_record,
                configs: Some(configs),
                web_enabled: true,
            })
        }

        AgentRequest::ConfigureSite {
            account,
            owner,
            domain,
            changes,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            let mut entry = existing
                .all_domains()
                .into_iter()
                .find(|d| d.domain == normalized)
                .ok_or("domain does not belong to account")?;
            if entry.kind == DomainKind::Redirect {
                if changes.touches_site() {
                    return Err("this domain only sends visitors elsewhere; it has no site".into());
                }
                if let Some(target) = &changes.redirect_target {
                    validate_redirect_url(target)?;
                    entry.redirect_target = Some(target.clone());
                }
                if let Some(status) = changes.redirect_status {
                    if status != 301 && status != 302 {
                        return Err("redirect status must be 301 or 302".into());
                    }
                    entry.redirect_status = status;
                }
            } else if changes.redirect_target.is_some() || changes.redirect_status.is_some() {
                return Err("only a redirect domain has a target".into());
            }
            let mut settings = SiteSettings::of(existing, &entry);
            changes.apply(&mut settings);
            settings.validate(plan_policy)?;
            if let Some(dir) = &changes.docroot_rel {
                validate_docroot(dir)?;
                entry.docroot_rel = dir.clone();
            }
            if let Some(v) = &changes.php_version {
                entry.php_version = validate_php_choice(policy, Some(v))?;
            }
            if let Some(on) = changes.force_https {
                entry.force_https = on;
            }
            let fp = build_fingerprint(&[owner, &normalized, &serde_json::to_string(changes)?]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let mut next_record = existing.clone();
            if next_record.domain == normalized {
                next_record.docroot_rel = entry.docroot_rel.clone();
                next_record.php_version = entry.php_version.clone();
                next_record.force_https = entry.force_https;
            } else if let Some(d) = next_record
                .extra_domains
                .iter_mut()
                .find(|d| d.domain == normalized)
            {
                *d = entry.clone();
            }
            // Only what differs from the defaults is kept, so later defaults
            // reach everybody who did not choose.
            next_record.site_settings.remove(&normalized);
            if settings != SiteSettings::of(&next_record, &entry) {
                next_record.site_settings.insert(normalized, settings);
            }
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureSite,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::ManageFtp {
            account,
            owner,
            change,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            change.validate()?;
            let login = &change.username;
            if login == account {
                return Err(
                    "this is the account's own login; it has the account's password and folder"
                        .into(),
                );
            }
            let known = existing.ftp_logins.contains(login);
            // The password stays out of the journal.
            let fp = build_fingerprint(&[
                owner,
                login,
                if change.delete { "delete" } else { "set" },
                if change.password_hash.is_some() {
                    "password"
                } else {
                    ""
                },
                change.rel_home.as_deref().unwrap_or(""),
                &change.quota_mib.map_or(String::new(), |q| q.to_string()),
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            if change.delete {
                if !known && !completed {
                    return Err("no such FTP login".into());
                }
                next_record.ftp_logins.retain(|l| l != login);
            } else if !known {
                validate_ftp_login(login)?;
                let own = login
                    .rsplit_once('@')
                    .is_some_and(|(_, d)| existing.all_domains().iter().any(|o| o.domain == d));
                if !own {
                    return Err("an FTP login ends with @ and one of the account's domains".into());
                }
                check_ftp_login_free(store, account, login)?;
                if existing.ftp_logins.len() >= plan_policy.max_ftp_accounts as usize {
                    return Err("account exceeds plan MaxFtpAccounts".into());
                }
                if change.password_hash.is_none() {
                    return Err("a new FTP login needs a password".into());
                }
                next_record.ftp_logins.push(login.clone());
            }
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ManageFtp {
                    change: change.clone(),
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ConfigureWebProtection {
            account,
            owner,
            domain,
            settings,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            match existing
                .all_domains()
                .iter()
                .find(|d| d.domain == normalized)
            {
                None => return Err("domain does not belong to account".into()),
                Some(d) if d.kind == crate::protocol::DomainKind::Redirect => {
                    return Err("a redirect domain serves no site to protect".into())
                }
                Some(_) => {}
            }
            settings.validate()?;
            if settings.under_attack_on() && policy.guard_gate_socket.is_none() {
                return Err(UNDER_ATTACK_NEEDS_GATE.into());
            }
            let kept = settings.without_secrets();
            let fp = build_fingerprint(&[owner, &normalized, &serde_json::to_string(&kept)?]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            if kept.is_empty() {
                next_record.web_settings.remove(&normalized);
            } else {
                next_record.web_settings.insert(normalized.clone(), kept);
            }
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureWebProtection {
                    domain: normalized,
                    settings: settings.clone(),
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::CreateDefaultZone {
            account,
            owner,
            domain,
            template,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            if !existing
                .all_domains()
                .iter()
                .any(|d| d.domain == normalized)
            {
                return Err("domain does not belong to account".into());
            }
            if existing.dns_zones.contains(&normalized) {
                return Err("the domain already has a DNS zone here".into());
            }
            // Checked now; the executor renders it again with the DKIM key.
            crate::zonetemplate::render_default_zone(&normalized, template, 1, None)?;
            let fp = build_fingerprint(&[
                owner,
                &normalized,
                &serde_json::to_string(template).unwrap_or_default(),
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.dns_zones.push(normalized.clone());
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::CreateDefaultZone {
                    domain: normalized,
                    template: template.clone(),
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ConfigureDnssec {
            account,
            owner,
            domain,
            enabled,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            if !existing.dns_zones.contains(&normalized) {
                return Err("the domain's DNS zone is not hosted here".into());
            }
            let fp = build_fingerprint(&[owner, &normalized, if *enabled { "on" } else { "off" }]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.dnssec_zones.retain(|d| d != &normalized);
            if *enabled {
                next_record.dnssec_zones.push(normalized.clone());
                next_record.dnssec_zones.sort();
            }
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureDnssec {
                    domain: normalized,
                    enabled: *enabled,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ImportDnssecKeys {
            account,
            owner,
            domain,
            keys,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            if !existing.dns_zones.contains(&normalized) {
                return Err("the domain's DNS zone is not hosted here".into());
            }
            crate::dnssec::validate_import(keys)?;
            let fp = build_fingerprint(&[owner, &normalized, &crate::dnssec::keys_digest(keys)]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            // Signed afterwards either way: with these keys, or with the
            // keys the zone already has here.
            let mut next_record = existing.clone();
            if !next_record.dnssec_zones.contains(&normalized) {
                next_record.dnssec_zones.push(normalized.clone());
                next_record.dnssec_zones.sort();
            }
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ImportDnssecKeys { domain: normalized },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ConfigureMailRouting {
            account,
            owner,
            domain,
            remote,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            if !existing
                .all_domains()
                .iter()
                .any(|d| d.domain == normalized)
            {
                return Err("domain does not belong to account".into());
            }
            let fp =
                build_fingerprint(&[owner, &normalized, if *remote { "remote" } else { "local" }]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.remote_mail_domains.retain(|d| d != &normalized);
            if *remote {
                next_record.remote_mail_domains.push(normalized);
                next_record.remote_mail_domains.sort();
            }
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureMailRouting,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ConfigureAddresses {
            account,
            owner,
            addresses,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let addresses = addresses.checked(
                &existing
                    .all_domains()
                    .into_iter()
                    .map(|d| d.domain)
                    .collect::<Vec<_>>(),
                policy.customer_ipv6,
            )?;
            if !addresses.mail_domains.is_empty() && !policy.manage_mail {
                return Err("this server does not handle mail".into());
            }
            check_addresses_free(store.accounts.values(), account, &addresses)?;
            let fp = build_fingerprint(&[owner, &serde_json::to_string(&addresses)?]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.addresses = addresses;
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureAddresses,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::InstallTlsCertificate {
            account,
            owner,
            domain,
            cert_pem,
            key_pem,
            force_https,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let normalized = normalize_domain(domain)?;
            validate_pem_cert_chain(cert_pem)?;
            validate_pem_private_key(key_pem)?;
            // Never record cert or private key contents in journal fingerprint.
            let force = match force_https {
                Some(true) => "1",
                Some(false) => "0",
                None => "keep",
            };
            let fp = build_fingerprint(&[owner, &normalized, force]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let mut next_record = existing.clone();
            if next_record.domain == normalized {
                next_record.has_tls = true;
                next_record.force_https = force_https.unwrap_or(next_record.force_https);
            } else if let Some(entry) = next_record
                .extra_domains
                .iter_mut()
                .find(|d| d.domain == normalized)
            {
                entry.has_tls = true;
                entry.force_https = force_https.unwrap_or(entry.force_https);
            } else {
                return Err("domain does not belong to account".into());
            }
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::InstallTls { domain: normalized },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::ProvisionDatabase {
            account,
            owner,
            engine,
            db_name,
            db_user,
            host,
            secret,
            password_hash,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            validate_db_identifier(account, db_name)?;
            validate_db_identifier(account, db_user)?;
            if store.database_taken(account, db_name, db_user) {
                return Err(format!(
                    "another account has a database or a database user of this name: {db_name}, {db_user}"
                )
                .into());
            }
            let is_new = !existing
                .databases
                .iter()
                .any(|d| d.engine == *engine && d.db_name == *db_name);
            if is_new && *engine == DbEngine::MariaDb && !grant_name_fits(db_name) {
                return Err(format!(
                    "the name {db_name} is too long: a MariaDB database may have 64 characters, and each _ counts as two"
                )
                .into());
            }
            let norm_host = validate_db_host(*engine, host)?;
            let mode = if password_hash.is_some() {
                "hash"
            } else {
                "secret"
            };
            let fp =
                build_fingerprint(&[owner, engine.as_str(), db_name, db_user, &norm_host, mode]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let binding = DatabaseBinding {
                engine: *engine,
                db_name: db_name.clone(),
                db_user: db_user.clone(),
                host: norm_host.clone(),
            };
            let mut next_record = existing.clone();
            if !next_record.databases.contains(&binding) {
                if next_record.databases.len() >= plan_policy.max_databases as usize {
                    return Err("account exceeds plan MaxDatabases".into());
                }
                next_record.databases.push(binding);
            }
            next_record.generation = generation;

            // The plan's connection budget is for the whole account: each
            // database user of this engine gets an equal share, and the other
            // users are adjusted in the same transaction.
            let users = engine_db_users(&next_record.databases, *engine);
            let share = connection_share(plan_policy.max_db_connections, users.len())?;
            let limits = DbResourceLimits {
                max_connections: share,
                max_queries_per_hour: plan_policy.max_db_queries_per_hour,
                max_updates_per_hour: 0,
                max_statement_secs: plan_policy.max_db_statement_secs,
                require_tls: plan_policy.require_db_tls,
            };
            let auth = DbAuth::from_parts(secret.as_deref(), password_hash.as_deref())?;
            let mut sql = render_provision_sql_with_options(
                *engine, account, db_name, db_user, &norm_host, auth, limits,
            )?;
            // A new password does not open databases that are over their limit.
            if existing.db_read_only {
                sql.push_str(&render_db_write_lock_sql(
                    *engine, account, db_name, db_user, &norm_host, true,
                )?);
            }
            for (user, user_host) in &users {
                if !same_db_principal(*engine, user, user_host, db_user, &norm_host) {
                    sql.push_str(&render_connection_limit_sql(
                        *engine, account, user, user_host, share,
                    )?);
                }
            }
            Ok(PlannedMutation {
                kind: MutationKind::ProvisionDatabase {
                    engine: *engine,
                    sql,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::DropDatabase {
            account,
            owner,
            engine,
            db_name,
            db_user,
            host,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let norm_host = validate_db_host(*engine, host)?;
            let fp = build_fingerprint(&[owner, engine.as_str(), db_name, db_user, &norm_host]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let binding = DatabaseBinding {
                engine: *engine,
                db_name: db_name.clone(),
                db_user: db_user.clone(),
                host: norm_host.clone(),
            };
            let mut next_record = existing.clone();
            let before = next_record.databases.len();
            next_record.databases.retain(|d| d != &binding);
            if !completed && next_record.databases.len() == before {
                return Err("database binding not found on account".into());
            }
            next_record.generation = generation;

            let users = engine_db_users(&next_record.databases, *engine);
            // A user still bound to another database keeps working: only the
            // database is dropped.
            let user_still_used = users
                .iter()
                .any(|(u, h)| same_db_principal(*engine, u, h, db_user, &norm_host));
            let mut sql = if store.database_taken(account, db_name, db_user) {
                // It stays for the other account that has one of this name.
                String::new()
            } else if user_still_used {
                render_drop_database_sql(*engine, account, db_name, db_user, &norm_host)?
            } else {
                render_drop_sql(*engine, account, db_name, db_user, &norm_host)?
            };
            // The remaining users share the freed connection budget.
            let share = connection_share(plan_policy.max_db_connections, users.len())?;
            for (user, user_host) in &users {
                sql.push_str(&render_connection_limit_sql(
                    *engine, account, user, user_host, share,
                )?);
            }
            Ok(PlannedMutation {
                kind: MutationKind::DropDatabase {
                    engine: *engine,
                    sql,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ConfigureCron {
            account,
            owner,
            jobs,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            validate_cron_jobs(jobs, plan_policy.max_cron_jobs)?;
            let jobs_json = serde_json::to_string(jobs).unwrap_or_default();
            let fp = build_fingerprint(&[owner, &jobs_json]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let old_paths = AccountPaths::for_account(policy, existing);
            let mut next_record = existing.clone();
            next_record.cron_jobs = jobs.clone();
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;

            let new_names: std::collections::HashSet<&str> =
                jobs.iter().map(|j| j.name.as_str()).collect();
            let removed_units: Vec<CronUnitPaths> = old_paths
                .cron_units
                .into_iter()
                .filter(|u| !new_names.contains(u.name.as_str()))
                .collect();

            Ok(PlannedMutation {
                kind: MutationKind::ConfigureCron { removed_units },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::ConfigureSsh {
            account,
            owner,
            shell,
            ssh_keys,
            keys_only,
            keep_keys,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            if *shell > plan_policy.max_shell {
                return Err("requested shell exceeds plan MaxShell policy".into());
            }
            let authorized_keys_body = if *keep_keys {
                None
            } else {
                Some(render_authorized_keys(
                    ssh_keys,
                    *shell != ShellMode::Jailed,
                )?)
            };
            let keys_marker = if *keep_keys {
                "keep".to_string()
            } else {
                ssh_keys.join("\n")
            };
            let fp = build_fingerprint(&[
                owner,
                &format!("{shell:?}"),
                if *keys_only { "1" } else { "0" },
                &keys_marker,
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let mut next_record = existing.clone();
            next_record.shell = *shell;
            next_record.ssh_keys_only = *keys_only;
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;

            Ok(PlannedMutation {
                kind: MutationKind::ConfigureSsh {
                    authorized_keys_body,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::ConfigurePhpGuard {
            account,
            owner,
            policy: guard,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            guard.validate()?;
            let guard_json = serde_json::to_string(guard).unwrap_or_default();
            let fp = build_fingerprint(&[owner, &guard_json]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.php_guard = Some(guard.clone());
            next_record.generation = generation;
            let configs = render_configs(policy, &next_record, plan_policy)?;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigurePhpGuard,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: Some(configs),
            })
        }

        AgentRequest::ScanMalware { account, owner, .. } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let fp = build_fingerprint(&[owner, "scan"]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ScanMalware,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::MalwareFileAction {
            account,
            owner,
            file_action,
            path,
            quarantine_id,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let (path, quarantine_id) = match file_action {
                MalwareFileOp::Quarantine | MalwareFileOp::Clean => {
                    let p = path.as_deref().ok_or("file path is required")?;
                    validate_rel_clean_path(p)?;
                    if quarantine_id.is_some() {
                        return Err("quarantine ID is only used to restore".into());
                    }
                    (Some(p.to_string()), None)
                }
                MalwareFileOp::Restore => {
                    let id = quarantine_id
                        .as_deref()
                        .ok_or("quarantine ID is required")?;
                    if id.is_empty()
                        || id.len() > 64
                        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    {
                        return Err("invalid quarantine ID".into());
                    }
                    if path.is_some() {
                        return Err("restore uses the path stored with the quarantine entry".into());
                    }
                    (None, Some(id.to_string()))
                }
            };
            let action_name = serde_json::to_string(file_action).unwrap_or_default();
            let fp = build_fingerprint(&[
                owner,
                &action_name,
                path.as_deref().unwrap_or(""),
                quarantine_id.as_deref().unwrap_or(""),
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::MalwareFileAction {
                    file_action: *file_action,
                    path,
                    quarantine_id,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::StartBackup { account, owner, .. }
        | AgentRequest::StartRestore { account, owner, .. }
        | AgentRequest::ListBackups { account, owner, .. }
        | AgentRequest::DeleteBackup { account, owner, .. }
        | AgentRequest::ImportBackupFile { account, owner, .. }
        | AgentRequest::FetchOffsiteSnapshot { account, owner, .. } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let kind = match req {
                AgentRequest::StartBackup { format, .. } => {
                    MutationKind::StartBackup { format: *format }
                }
                AgentRequest::StartRestore {
                    backup_id,
                    mode,
                    skip_check,
                    ..
                } => {
                    validate_backup_id(backup_id)?;
                    if *skip_check && *mode != RestoreMode::Unpack {
                        return Err("only a restore can skip the check".into());
                    }
                    MutationKind::StartRestore {
                        backup_id: backup_id.clone(),
                        mode: *mode,
                        skip_check: *skip_check,
                    }
                }
                AgentRequest::ListBackups { with_result, .. } => {
                    if let Some(id) = with_result {
                        validate_backup_id(id)?;
                    }
                    MutationKind::ListBackups {
                        with_result: with_result.clone(),
                    }
                }
                AgentRequest::DeleteBackup { backup_id, .. } => {
                    validate_backup_id(backup_id)?;
                    MutationKind::DeleteBackup {
                        backup_id: backup_id.clone(),
                    }
                }
                AgentRequest::ImportBackupFile { file_name, .. } => {
                    validate_incoming_name(file_name)?;
                    MutationKind::ImportBackupFile {
                        file_name: file_name.clone(),
                    }
                }
                AgentRequest::FetchOffsiteSnapshot { snapshot_id, .. } => {
                    validate_restic_id(snapshot_id)?;
                    MutationKind::FetchOffsite {
                        snapshot_id: snapshot_id.clone(),
                    }
                }
                _ => unreachable!(),
            };
            let fp = build_fingerprint(&[owner, op_name, &format!("{kind:?}")]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind,
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }

        AgentRequest::ApplyFirewall { .. }
        | AgentRequest::ConfirmFirewall { .. }
        | AgentRequest::UndoFirewall { .. }
        | AgentRequest::FirewallStatus { .. }
        | AgentRequest::UpdateCountries { .. }
        | AgentRequest::ApplyHostTuning { .. }
        | AgentRequest::ConfigureWaf { .. }
        | AgentRequest::SetUnderAttackAll { .. }
        | AgentRequest::ConfigureSpamFilter { .. }
        | AgentRequest::ConfigureOffsiteBackup { .. }
        | AgentRequest::RunOffsiteBackup { .. }
        | AgentRequest::OffsiteStatus { .. }
        | AgentRequest::ListOffsiteSnapshots { .. }
        | AgentRequest::HostHealth { .. }
        | AgentRequest::SendAlertMail { .. }
        | AgentRequest::NullRoute { .. }
        | AgentRequest::SetAcmeChallenge { .. }
        | AgentRequest::InstallHostCertificate { .. }
        | AgentRequest::ListPlans { .. }
        | AgentRequest::SavePlan { .. }
        | AgentRequest::DeletePlan { .. }
        | AgentRequest::ConfigureDnsTransfers { .. }
        | AgentRequest::AccountUsage { .. }
        | AgentRequest::DnssecDs { .. }
        | AgentRequest::DnssecKeys { .. }
        | AgentRequest::DnssecKey { .. }
        | AgentRequest::ServiceStatus { .. }
        | AgentRequest::ServiceAction { .. }
        | AgentRequest::ServiceLogs { .. }
        | AgentRequest::ProcessList { .. }
        | AgentRequest::KillProcess { .. }
        | AgentRequest::AccountLogs { .. }
        | AgentRequest::AccountStats { .. }
        | AgentRequest::OpenFiles { .. }
        | AgentRequest::AccountDetails { .. }
        | AgentRequest::CronAction { .. }
        | AgentRequest::DnsZoneRecords { .. }
        | AgentRequest::GitOp { .. }
        | AgentRequest::AppAction { .. }
        | AgentRequest::WordpressAction { .. }
        | AgentRequest::RegistryLogin { .. }
        | AgentRequest::TerminalKey { .. }
        | AgentRequest::TraceMail { .. }
        | AgentRequest::ManageDav { .. }
        | AgentRequest::MailImportStatus { .. }
        | AgentRequest::CreateSnapshot { .. } => unreachable!(),
        AgentRequest::ConfigureFtp {
            account,
            owner,
            accounts,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            // The account's own login comes with the account.
            let extra = accounts.iter().filter(|a| a.username != *account);
            if extra.clone().count() > plan_policy.max_ftp_accounts as usize {
                return Err("FTP account count exceeds plan MaxFtpAccounts".into());
            }
            for a in accounts {
                check_ftp_login_free(store, account, &a.username)?;
            }
            let passwd_lines =
                render_pureftpd_passwd(account, existing.uid, &policy.home_base, accounts, false)?;
            let login_list: Vec<String> = accounts
                .iter()
                .map(|a| format!("{}:{}", a.username, a.rel_home))
                .collect();
            let marker = login_list.join(",");
            let fp = build_fingerprint(&[owner, &marker]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let mut next_record = existing.clone();
            next_record.ftp_logins = extra.map(|a| a.username.clone()).collect();
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureFtp { passwd_lines },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::ConfigureMail {
            account,
            owner,
            mailboxes,
            forwarders,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            if mailboxes.len() > plan_policy.max_mailboxes as usize {
                return Err("mailbox count exceeds plan MaxMailboxes".into());
            }
            let owned_domains: Vec<String> = existing
                .all_domains()
                .into_iter()
                .filter(|d| d.kind != DomainKind::Redirect)
                .map(|d| d.domain)
                .collect();
            let dovecot_lines = render_dovecot_passwd(
                account,
                existing.uid,
                &policy.home_base,
                &owned_domains,
                mailboxes,
            )?;
            let (domains_map, vmailbox_map, valias_map) =
                render_postfix_virtual_maps(&owned_domains, mailboxes, forwarders)?;
            let mut mailbox_addresses = Vec::with_capacity(mailboxes.len());
            for mb in mailboxes {
                let (l, d) = normalize_and_split_email(&mb.email, &owned_domains)?;
                mailbox_addresses.push(format!("{l}@{d}"));
            }
            let summary = format!(
                "{}|{}",
                mailbox_addresses.join(","),
                valias_map.replace('\n', ";")
            );
            let fp = build_fingerprint(&[owner, &summary]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let mut next_record = existing.clone();
            next_record.mailbox_addresses = mailbox_addresses;
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureMail {
                    dovecot_lines,
                    domains_map,
                    vmailbox_map,
                    valias_map,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::ConfigureDnsZone {
            account,
            owner,
            domain,
            zone_text,
            zone,
            ip_rewrite,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let norm_dom = normalize_domain(domain)?;
            if !existing.all_domains().iter().any(|d| d.domain == norm_dom) {
                return Err("DNS zone domain does not belong to account".into());
            }
            let parsed_zone = match (zone, zone_text.as_deref()) {
                (Some(z), None) => {
                    if z.origin != norm_dom {
                        return Err("DNS zone origin mismatch".into());
                    }
                    z.clone()
                }
                (None, Some(txt)) => parse_bind_zone(&norm_dom, txt)?,
                _ => return Err("configure-dns-zone requires either Zone or ZoneText".into()),
            };
            let migrated = if let Some(plan) = ip_rewrite {
                rewrite_zone_for_migration(&parsed_zone, plan)?.zone
            } else {
                parsed_zone
            };
            let rendered_zone = render_bind_zone(&migrated);
            let fp = build_fingerprint(&[owner, &norm_dom, &rendered_zone]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;

            let mut next_record = existing.clone();
            if !next_record.dns_zones.contains(&norm_dom) {
                next_record.dns_zones.push(norm_dom.clone());
            }
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureDnsZone {
                    domain: norm_dom,
                    rendered_zone,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::EnforceDbQuota {
            account,
            owner,
            read_only,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let fp = build_fingerprint(&[owner, if *read_only { "ro" } else { "rw" }]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut sql_ops = Vec::with_capacity(existing.databases.len());
            for b in &existing.databases {
                let sql = render_db_write_lock_sql(
                    b.engine, account, &b.db_name, &b.db_user, &b.host, *read_only,
                )?;
                sql_ops.push((b.engine, sql));
            }
            let mut next_record = existing.clone();
            next_record.db_read_only = *read_only;
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::EnforceDbQuota { sql_ops },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::ConfigureMailFilters {
            account,
            owner,
            email,
            filters,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let email = email.trim().to_ascii_lowercase();
            if !existing
                .mailbox_addresses
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&email))
            {
                return Err("no such mailbox in this account".into());
            }
            let script = if filters.is_empty() {
                None
            } else {
                Some(render_sieve(filters, &email)?)
            };
            let fp = build_fingerprint(&[owner, op_name, &email, script.as_deref().unwrap_or("")]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureMailFilters { email, script },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::ConfigureMailPolicy {
            account,
            owner,
            policy: mail_pol,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let validated_mail = mail_pol.validate(plan_policy)?;
            let owned_domains: Vec<String> = existing
                .all_domains()
                .into_iter()
                .filter(|d| d.kind != DomainKind::Redirect)
                .map(|d| d.domain)
                .collect();
            let rspamd_conf = render_rspamd_account_conf(account, &owned_domains, &validated_mail)?;
            let postfix_hold_lines = render_postfix_sender_policy(
                account,
                &owned_domains,
                validated_mail.outbound_spam_hold,
                &existing.mailbox_addresses,
            )?;
            let lists = format!(
                "{:?}{:?}",
                validated_mail.allowlist_senders, validated_mail.blocklist_senders
            );
            let fp = build_fingerprint(&[owner, &rspamd_conf, &postfix_hold_lines, &lists]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.mail_policy = validated_mail;
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ConfigureMailPolicy {
                    rspamd_conf,
                    postfix_hold_lines,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::ManageMailEntry {
            account,
            owner,
            entry_action,
            email,
            password_hash,
            quota_mib,
            forwarders,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let owned_domains: Vec<String> = existing
                .all_domains()
                .into_iter()
                .filter(|d| d.kind != DomainKind::Redirect)
                .map(|d| d.domain)
                .collect();
            let mut next_record = existing.clone();
            let mut dovecot_upsert_addr = None;
            let mut dovecot_upsert_line = None;
            let mut dovecot_remove_addr = None;
            let domains_map;
            let mut vmailbox_map = None;
            let mut valias_map = None;
            let marker: String;

            match entry_action {
                MailEntryAction::UpsertMailbox => {
                    let raw_email = email.as_deref().ok_or("email required")?;
                    let hash = password_hash
                        .as_deref()
                        .ok_or("password_hash required for mailbox upsert")?;
                    let mb = MailboxSpec {
                        email: raw_email.to_string(),
                        password_hash: hash.to_string(),
                        quota_mib: *quota_mib,
                    };
                    let (addr, line) = render_dovecot_passwd_line(
                        account,
                        existing.uid,
                        &policy.home_base,
                        &owned_domains,
                        &mb,
                    )?;
                    if !next_record.mailbox_addresses.contains(&addr) {
                        if next_record.mailbox_addresses.len() >= plan_policy.max_mailboxes as usize
                        {
                            return Err("mailbox count exceeds plan MaxMailboxes".into());
                        }
                        next_record.mailbox_addresses.push(addr.clone());
                    }
                    let (dm, vmb) = render_postfix_domains_and_vmailbox(
                        &owned_domains,
                        &next_record.mailbox_addresses,
                    )?;
                    dovecot_upsert_addr = Some(addr.clone());
                    dovecot_upsert_line = Some(line);
                    domains_map = Some(dm);
                    vmailbox_map = Some(vmb);
                    marker = format!("upsert:{addr}:{quota_mib}");
                }
                MailEntryAction::DeleteMailbox => {
                    let raw_email = email.as_deref().ok_or("email required")?;
                    let (local, dom) = normalize_and_split_email(raw_email, &owned_domains)?;
                    let addr = format!("{local}@{dom}");
                    next_record.mailbox_addresses.retain(|a| a != &addr);
                    let (dm, vmb) = render_postfix_domains_and_vmailbox(
                        &owned_domains,
                        &next_record.mailbox_addresses,
                    )?;
                    dovecot_remove_addr = Some(addr.clone());
                    domains_map = Some(dm);
                    vmailbox_map = Some(vmb);
                    marker = format!("delete:{addr}");
                }
                MailEntryAction::SyncForwarders => {
                    let (dm, _) = render_postfix_domains_and_vmailbox(
                        &owned_domains,
                        &next_record.mailbox_addresses,
                    )?;
                    let val = render_postfix_valias_map(&owned_domains, forwarders)?;
                    marker = format!("forwarders:{}", val.replace('\n', ";"));
                    domains_map = Some(dm);
                    valias_map = Some(val);
                }
            }
            let fp = build_fingerprint(&[owner, &marker]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::ManageMailEntry {
                    dovecot_upsert_addr,
                    dovecot_upsert_line,
                    dovecot_remove_addr,
                    domains_map,
                    vmailbox_map,
                    valias_map,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::WebmailSsoTicket {
            account,
            owner,
            email,
            generation,
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            if !policy.manage_mail {
                return Err("mail is not managed on this server".into());
            }
            // Only a mailbox of this account, and only one Dovecot holds a
            // password for: the master login opens an address it is given,
            // so an unknown one would open an empty session instead.
            let addr = validate_sso_address(email)?;
            if !existing.mailbox_addresses.iter().any(|m| m == &addr) {
                return Err("mailbox does not belong to account".into());
            }
            let fp = build_fingerprint(&[owner, &addr]);
            let completed = check_generation(store, account, *generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.generation = *generation;
            Ok(PlannedMutation {
                kind: MutationKind::WebmailSsoTicket { email: addr },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::ImportMail {
            account,
            owner,
            email,
            spec,
            force,
            generation,
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            if !policy.manage_mail {
                return Err("mail is not managed on this server".into());
            }
            let addr = email.trim().to_ascii_lowercase();
            if !existing.mailbox_addresses.iter().any(|m| m == &addr) {
                return Err("mailbox does not belong to account".into());
            }
            validate_import(spec)?;
            // The password is left out of the fingerprint: asking again with
            // the same generation must mean the same job, and a password is
            // not something to keep in the state database.
            let fp = build_fingerprint(&[
                owner,
                &addr,
                &spec.host,
                &spec.user,
                &spec.effective_port().to_string(),
            ]);
            let completed = check_generation(store, account, *generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            next_record.generation = *generation;
            Ok(PlannedMutation {
                kind: MutationKind::ImportMail {
                    email: addr,
                    spec: spec.clone(),
                    force: *force,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::DiagnoseMail {
            account,
            owner,
            domain,
            server_hostname,
            server_ipv4,
            server_ipv6,
            zone_text,
            ptr_hostname,
            scenario,
            auto_fix_dns,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            let norm_dom = normalize_domain(domain)?;
            if !existing.all_domains().iter().any(|d| d.domain == norm_dom) {
                return Err("diagnostic domain does not belong to account".into());
            }
            let norm_srv = normalize_domain(server_hostname)?;
            let fp = build_fingerprint(&[
                owner,
                &norm_dom,
                &norm_srv,
                if *auto_fix_dns { "autofix" } else { "check" },
            ]);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            let mut next_record = existing.clone();
            if *auto_fix_dns && !next_record.dns_zones.contains(&norm_dom) {
                next_record.dns_zones.push(norm_dom.clone());
            }
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::DiagnoseMail {
                    domain: norm_dom,
                    server_hostname: norm_srv,
                    server_ipv4: server_ipv4.clone(),
                    server_ipv6: server_ipv6.clone(),
                    zone_text: zone_text.clone(),
                    ptr_hostname: ptr_hostname.clone(),
                    scenario: scenario.clone(),
                    dkim_selector: existing.mail_policy.dkim_selector.clone(),
                    auto_fix_dns: *auto_fix_dns,
                    outbound_held: existing.mail_policy.outbound_spam_hold,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
        AgentRequest::MailQueueAction {
            account,
            owner,
            mail_action,
            queue_id,
            domain,
            ..
        } => {
            let existing = active_account(store, account, owner)?;
            if matches!(
                mail_action,
                MailControlAction::TrainHam
                    | MailControlAction::TrainSpam
                    | MailControlAction::ReleaseQueue
            ) && (!policy.manage_mail || queue_id.is_none() || domain.is_none())
            {
                return Err("mail action requires managed mail, a queue ID and domain".into());
            }
            let plan_policy = policy
                .plans
                .get(&existing.plan)
                .ok_or("account plan missing from policy")?;
            if let Some(ref qid) = queue_id {
                if !(4..=20).contains(&qid.len()) || !qid.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err("invalid Postfix queue ID".into());
                }
            }
            let norm_dom = match domain {
                Some(ref dom) => {
                    let norm = normalize_domain(dom)?;
                    if !existing.all_domains().iter().any(|d| d.domain == norm) {
                        return Err("mail action domain does not belong to account".into());
                    }
                    Some(norm)
                }
                None => None,
            };
            let owned_domains: Vec<String> = existing
                .all_domains()
                .into_iter()
                .filter(|d| d.kind != DomainKind::Redirect)
                .map(|d| d.domain)
                .collect();
            let mut next_record = existing.clone();
            let postfix_hold_lines = match mail_action {
                MailControlAction::HoldAccountOutbound => {
                    next_record.mail_policy.outbound_spam_hold = true;
                    Some(render_postfix_sender_policy(
                        account,
                        &owned_domains,
                        true,
                        &existing.mailbox_addresses,
                    )?)
                }
                MailControlAction::UnholdAccountOutbound => {
                    next_record.mail_policy.outbound_spam_hold = false;
                    Some(String::new())
                }
                _ => None,
            };
            let action_name = format!("{mail_action:?}");
            let mut fields = vec![
                owner.as_str(),
                action_name.as_str(),
                queue_id.as_deref().unwrap_or(""),
            ];
            if matches!(
                mail_action,
                MailControlAction::TrainHam | MailControlAction::TrainSpam
            ) {
                // Earlier versions recorded these actions without invoking the learner.
                fields.extend(["rspamd-learn-v1", norm_dom.as_deref().unwrap_or("")]);
            }
            if *mail_action == MailControlAction::ReleaseQueue {
                fields.extend(["confirmed-release-v1", norm_dom.as_deref().unwrap_or("")]);
            }
            let fp = build_fingerprint(&fields);
            let completed = check_generation(store, account, generation, op_name, &fp)?;
            next_record.generation = generation;
            Ok(PlannedMutation {
                kind: MutationKind::MailQueueAction {
                    mail_action: *mail_action,
                    queue_id: queue_id.clone(),
                    domain: norm_dom,
                    dkim_selector: existing.mail_policy.dkim_selector.clone(),
                    postfix_hold_lines,
                },
                op_name,
                fingerprint: fp,
                is_idempotent_noop: completed,
                disk_mib: plan_policy.disk_mib,
                inodes: plan_policy.inodes,
                web_enabled: existing.status == AccountStatus::Active,
                next_record,
                configs: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;

    fn apply_to_snapshot(store: &mut StoreSnapshot, planned: &PlannedMutation) {
        let rec = planned.next_record.clone();
        store.last_ops.insert(
            rec.account.clone(),
            RecordedOp {
                generation: rec.generation,
                op: planned.op_name.to_string(),
                fingerprint: planned.fingerprint.clone(),
                completed: true,
            },
        );
        // As in the agent's store: a server-wide change keeps no account.
        if is_host_key(&rec.account) {
            return;
        }
        store.domains.retain(|_, acct| acct != &rec.account);
        if rec.status != AccountStatus::Terminated {
            for dom in rec.all_domains() {
                store.domains.insert(dom.domain, rec.account.clone());
            }
        }
        let retired = RetiredIdentity {
            account: rec.account.clone(),
            owner: rec.owner.clone(),
            uid: rec.uid,
            project: rec.project,
        };
        store.by_uid.insert(rec.uid, retired.clone());
        store.by_project.insert(rec.project, retired);
        store.accounts.insert(rec.account.clone(), rec);
    }

    /// The exact JSON the Go panel sends (internal/panelapi/addresses_test.go).
    #[test]
    fn plans_addresses_of_an_accounts_own() {
        let mut policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        for (name, uid) in [("alice", 40000), ("bob", 40001)] {
            let create = AgentRequest::parse(
                format!(
                    r#"{{"Action":"create-account","Account":"{name}","Owner":"seller","UID":{uid},"Project":{},"Domain":"{name}.example.test","Plan":"starter","PhpVersion":"8.4","Generation":1}}"#,
                    uid + 60000
                )
                .as_bytes(),
            )
            .unwrap();
            let planned = plan_mutation(&policy, &store, &create).unwrap();
            apply_to_snapshot(&mut store, &planned);
        }
        let set = |account: &str, addresses: &str, gen: i64| {
            AgentRequest::parse(
                format!(
                    r#"{{"Action":"configure-addresses","Account":"{account}","Owner":"seller","Addresses":{addresses},"Generation":{gen}}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };
        let sources =
            |store: &StoreSnapshot| crate::addresses::mail_sources(store.accounts.values());

        let own = r#"{"Ipv4":"203.0.113.5","Ipv6":"2001:db8::5","MailDomains":["alice.example.test"],"Helo":"mail.alice.example.test"}"#;
        let e = plan_mutation(&policy, &store, &set("alice", own, 2)).unwrap_err();
        assert_eq!(e.to_string(), "this server does not handle mail");
        policy.manage_mail = true;
        let planned = plan_mutation(&policy, &store, &set("alice", own, 2)).unwrap();
        assert!(matches!(planned.kind, MutationKind::ConfigureAddresses));
        let vhost = &planned.configs.as_ref().unwrap().customer_vhost;
        assert!(vhost.contains("listen 203.0.113.5:80 default_server;"));
        apply_to_snapshot(&mut store, &planned);
        let retry = plan_mutation(&policy, &store, &set("alice", own, 2)).unwrap();
        assert!(retry.is_idempotent_noop);
        let out = sources(&store);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].domains, ["alice.example.test"]);
        // The record survives being stored, and older ones have no field.
        let json = serde_json::to_string(&store.accounts["alice"]).unwrap();
        let back: AccountRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.addresses, store.accounts["alice"].addresses);
        assert!(!serde_json::to_string(&store.accounts["bob"])
            .unwrap()
            .contains("\"addresses\":"));

        // One account per address, and only its own domains.
        for taken in [
            r#"{"Ipv4":"203.0.113.5"}"#,
            r#"{"Ipv4":"203.0.113.6","Ipv6":"2001:db8::5"}"#,
        ] {
            let e = plan_mutation(&policy, &store, &set("bob", taken, 2)).unwrap_err();
            assert_eq!(e.to_string(), "another account has this address");
        }
        let foreign = r#"{"Ipv4":"203.0.113.6","MailDomains":["alice.example.test"]}"#;
        assert!(plan_mutation(&policy, &store, &set("bob", foreign, 2)).is_err());

        // Given back, it is free for the next account.
        let planned = plan_mutation(&policy, &store, &set("alice", "{}", 3)).unwrap();
        assert!(!planned
            .configs
            .as_ref()
            .unwrap()
            .customer_vhost
            .contains("203.0.113.5"));
        apply_to_snapshot(&mut store, &planned);
        assert!(sources(&store).is_empty());
        let planned =
            plan_mutation(&policy, &store, &set("bob", r#"{"Ipv4":"203.0.113.5"}"#, 2)).unwrap();
        apply_to_snapshot(&mut store, &planned);
        // An address without mail domains sends nothing.
        assert!(sources(&store).is_empty());
    }

    /// The exact JSON the Go panel sends (internal/panelapi/apps.go).
    #[test]
    fn plans_apps_and_drops_them_with_their_domain() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        let create = AgentRequest::parse(
            br#"{"Action":"create-account","Account":"alice","Owner":"seller","UID":40000,
                "Project":100000,"Domain":"alice.example.test","Plan":"starter","PhpVersion":"8.4",
                "Generation":1}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &create).unwrap();
        apply_to_snapshot(&mut store, &planned);
        let add = AgentRequest::parse(
            br#"{"Action":"add-domain","Account":"alice","Owner":"seller","Domain":"shop.example.test",
                "Kind":"addon","DocrootRel":"shop","PhpVersion":"8.4","Generation":2}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &add).unwrap();
        apply_to_snapshot(&mut store, &planned);

        let apps = |domain: &str, gen: i64| {
            AgentRequest::parse(format!(
                r#"{{"Action":"configure-apps","Account":"alice","Owner":"seller","Apps":[{{"Name":"shop","Kind":"node","Root":"apps/shop","Startup":"server.js","Domain":"{domain}","Path":"/","Env":{{"NODE_OPTIONS":"--max-old-space-size=256"}},"Enabled":true}}],"Generation":{gen}}}"#
            ).as_bytes())
            .unwrap()
        };
        assert!(plan_mutation(&policy, &store, &apps("elsewhere.example.test", 3)).is_err());
        let planned = plan_mutation(&policy, &store, &apps("shop.example.test", 3)).unwrap();
        assert!(matches!(planned.kind, MutationKind::ConfigureApps));
        let cfg = planned.configs.as_ref().unwrap();
        assert_eq!(cfg.apps.len(), 1);
        assert!(cfg.apps[0].units[0]
            .service
            .contains("ExecStart=/usr/bin/node /home/alice/apps/shop/server.js\n"));
        assert_eq!(
            cfg.apps[0].envs[0].text,
            "NODE_OPTIONS=\"--max-old-space-size=256\"\n"
        );
        assert!(cfg.account_nginx_conf.contains("app-shop.sock"));
        apply_to_snapshot(&mut store, &planned);
        assert_eq!(store.accounts["alice"].apps.len(), 1);

        let action = AgentRequest::parse(
            br#"{"Action":"app-action","Account":"alice","Owner":"seller","Name":"shop","Verb":"restart","Generation":3}"#,
        )
        .unwrap();
        assert_eq!(
            (action.op_name(), action.account()),
            ("app-action", "alice")
        );
        // Answered by the agent itself: it changes no record.
        assert!(plan_mutation(&policy, &store, &action).is_err());

        let wordpress = AgentRequest::parse(
            br#"{"Action":"wordpress-action","Account":"alice","Owner":"seller","Verb":"task","Domain":"shop.example.test","Path":"blog","Task":{"Op":"update","Core":"minor","Plugins":["*"]},"Generation":3}"#,
        )
        .unwrap();
        assert_eq!(
            (
                wordpress.op_name(),
                wordpress.account(),
                wordpress.owner(),
                wordpress.generation()
            ),
            ("wordpress-action", "alice", "seller", 3)
        );
        assert!(plan_mutation(&policy, &store, &wordpress).is_err());
        for bad in [
            r#""Task":{"Op":"eval","Code":"1"}"#,
            r#""Task":{"Op":"verify","Extra":1}"#,
        ] {
            let json = format!(
                r#"{{"Action":"wordpress-action","Account":"alice","Owner":"seller","Verb":"task",{bad},"Generation":3}}"#
            );
            assert!(AgentRequest::parse(json.as_bytes()).is_err(), "{bad}");
        }

        // Removing the domain takes its apps along.
        let remove = AgentRequest::parse(
            br#"{"Action":"remove-domain","Account":"alice","Owner":"seller","Domain":"shop.example.test","Generation":4}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &remove).unwrap();
        assert!(planned.next_record.apps.is_empty());
    }

    /// The accounts alice and bob of the seller.
    fn two_accounts() -> (AgentPolicy, StoreSnapshot) {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        for (name, uid, project) in [("alice", 40000, 100000), ("bob", 40001, 100001)] {
            let create = format!(
                r#"{{"Action":"create-account","Account":"{name}","Owner":"seller","UID":{uid},"Project":{project},"Domain":"{name}.example.test","Plan":"starter","Generation":1}}"#
            );
            let planned = plan_mutation(
                &policy,
                &store,
                &AgentRequest::parse(create.as_bytes()).unwrap(),
            )
            .unwrap();
            apply_to_snapshot(&mut store, &planned);
        }
        (policy, store)
    }

    #[test]
    fn a_databases_name_is_one_accounts() {
        let (policy, mut store) = two_accounts();
        // The databases of an account alice_b begin with alice_ too.
        let mut other = store.accounts["bob"].clone();
        other.account = "alice_b".into();
        store.accounts.remove("bob");
        store.accounts.insert("alice_b".into(), other);
        let ask = |store: &StoreSnapshot,
                   action: &str,
                   account: &str,
                   name: &str,
                   user: &str,
                   engine: &str| {
            let secret = if action == "drop-database" {
                ""
            } else {
                r#""Secret":"StrongTokenValue1234","#
            };
            let req = AgentRequest::parse(format!(
                r#"{{"Action":"{action}","Account":"{account}","Owner":"seller","Engine":"{engine}","DbName":"{name}","DbUser":"{user}","Host":"localhost",{secret}"Generation":7}}"#
            ).as_bytes())
            .unwrap();
            plan_mutation(&policy, store, &req)
        };
        let provision = "provision-database";
        let theirs = ask(
            &store,
            provision,
            "alice_b",
            "alice_b_shop",
            "alice_b_shop",
            "mariadb",
        )
        .unwrap();
        apply_to_snapshot(&mut store, &theirs);
        for (name, user, engine) in [
            ("alice_b_shop", "alice_b_shop", "mariadb"),
            ("alice_wiki", "alice_b_shop", "mariadb"),
            ("alice_b_shop", "alice_wiki", "mariadb"),
            ("alice_b_shop", "alice_wiki", "postgresql"),
        ] {
            let e = ask(&store, provision, "alice", name, user, engine).unwrap_err();
            assert!(
                e.to_string().starts_with("another account has a database"),
                "{e}"
            );
        }
        // Their own account gives them another password.
        ask(
            &store,
            provision,
            "alice_b",
            "alice_b_shop",
            "alice_b_shop",
            "mariadb",
        )
        .unwrap();
        ask(
            &store,
            provision,
            "alice",
            "alice_b_wiki",
            "alice_b_wiki",
            "mariadb",
        )
        .unwrap();

        // MariaDB has no room for the exact name of some. One from before
        // keeps working, with a new password too.
        let long = format!("alice_{}", "a_".repeat(25));
        let e = ask(&store, provision, "alice", &long, &long, "mariadb").unwrap_err();
        assert!(e.to_string().ends_with("each _ counts as two"), "{e}");
        ask(&store, provision, "alice", &long, &long, "postgresql").unwrap();
        store.accounts.get_mut("alice").unwrap().databases = vec![DatabaseBinding {
            engine: DbEngine::MariaDb,
            db_name: long.clone(),
            db_user: long.clone(),
            host: "localhost".into(),
        }];
        ask(&store, provision, "alice", &long, &long, "mariadb").unwrap();

        // Two that got one name before this rule: neither drops the other's.
        let mine = store.accounts["alice_b"].databases.clone();
        store.accounts.get_mut("alice").unwrap().databases = mine;
        let p = ask(
            &store,
            "drop-database",
            "alice",
            "alice_b_shop",
            "alice_b_shop",
            "mariadb",
        )
        .unwrap();
        assert!(p.next_record.databases.is_empty());
        match p.kind {
            MutationKind::DropDatabase { sql, .. } => assert!(!sql.contains("DROP"), "{sql}"),
            _ => panic!("expected DropDatabase"),
        }
        store.accounts.get_mut("alice").unwrap().databases.clear();

        let sizes: BTreeMap<String, u64> = [
            ("alice_b_shop", 1),
            ("alice_b_by_hand", 10),
            ("alice_by_hand", 100),
            ("alicex_main", 1000),
            ("mysql", 10000),
        ]
        .map(|(n, s)| (n.to_string(), s))
        .into();
        let used = store.database_bytes(&sizes);
        assert_eq!((used["alice"], used["alice_b"], used.len()), (100, 11, 2));
    }

    #[test]
    fn imports_dnssec_keys_only_into_the_accounts_own_zones() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        for (name, uid, project) in [("alice", 40000, 100000), ("bob", 40001, 100001)] {
            let create = format!(
                r#"{{"Action":"create-account","Account":"{name}","Owner":"seller","UID":{uid},"Project":{project},"Domain":"{name}.example.test","Plan":"starter","Generation":1}}"#
            );
            let planned = plan_mutation(
                &policy,
                &store,
                &AgentRequest::parse(create.as_bytes()).unwrap(),
            )
            .unwrap();
            apply_to_snapshot(&mut store, &planned);
            let rec = store.accounts.get_mut(name).unwrap();
            rec.dns_zones.push(format!("{name}.example.test"));
        }
        let key = |fill: char| {
            format!(
                r#"{{"Flags":257,"Algorithm":13,"Active":true,"Published":true,"Private":"Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: {}=\n"}}"#,
                fill.to_string().repeat(43)
            )
        };
        let import = |account: &str, owner: &str, domain: &str, keys: &str, gen: i64| {
            AgentRequest::parse(format!(
                r#"{{"Action":"import-dnssec-keys","Account":"{account}","Owner":"{owner}","Domain":"{domain}","Keys":[{keys}],"Generation":{gen}}}"#
            ).as_bytes())
            .unwrap()
        };

        let planned = plan_mutation(
            &policy,
            &store,
            &import("alice", "seller", "Alice.Example.Test", &key('A'), 2),
        )
        .unwrap();
        assert_eq!(
            planned.kind,
            MutationKind::ImportDnssecKeys {
                domain: "alice.example.test".into()
            }
        );
        assert_eq!(planned.next_record.dnssec_zones, ["alice.example.test"]);
        // The journal never holds the keys.
        assert!(!planned.fingerprint.contains("AAAA") && !planned.fingerprint.contains("Private"));
        apply_to_snapshot(&mut store, &planned);

        // The same request again is done; other keys at its generation are not.
        let again = plan_mutation(
            &policy,
            &store,
            &import("alice", "seller", "alice.example.test", &key('A'), 2),
        )
        .unwrap();
        assert!(again.is_idempotent_noop);
        let other = plan_mutation(
            &policy,
            &store,
            &import("alice", "seller", "alice.example.test", &key('B'), 2),
        )
        .unwrap_err();
        assert!(other.to_string().contains("conflicting"), "{other}");

        for (account, owner, domain, keys, why) in [
            (
                "alice",
                "seller",
                "bob.example.test",
                key('A'),
                "not hosted here",
            ),
            (
                "alice",
                "other",
                "alice.example.test",
                key('A'),
                "owner mismatch",
            ),
            (
                "bob",
                "seller",
                "alice.example.test",
                key('A'),
                "not hosted here",
            ),
            (
                "alice",
                "seller",
                "alice.example.test",
                key('A').replace("257", "256"),
                "SEP",
            ),
            (
                "alice",
                "seller",
                "alice.example.test",
                key('A').replace("PrivateKey", "Engine"),
                "Engine",
            ),
        ] {
            let err = plan_mutation(&policy, &store, &import(account, owner, domain, &keys, 3))
                .unwrap_err();
            assert!(err.to_string().contains(why), "{account} {domain}: {err}");
        }

        // Key reads and steps are answered without planning.
        for json in [
            r#"{"Action":"dnssec-keys","Account":"alice","Owner":"seller","Domain":"alice.example.test","Generation":3}"#,
            r#"{"Action":"dnssec-key","Account":"alice","Owner":"seller","Domain":"alice.example.test","KeyOp":"add-zsk","Generation":3}"#,
        ] {
            assert!(plan_mutation(
                &policy,
                &store,
                &AgentRequest::parse(json.as_bytes()).unwrap()
            )
            .is_err());
        }
    }

    #[test]
    fn only_a_restore_may_skip_the_check() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        let create = AgentRequest::parse(
            br#"{"Action":"create-account","Account":"alice","Owner":"seller","UID":40000,
                "Project":100000,"Domain":"alice.example.test","Plan":"starter","Generation":1}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &create).unwrap();
        apply_to_snapshot(&mut store, &planned);
        let restore = |mode: &str, skip: bool| {
            AgentRequest::parse(format!(
                r#"{{"Action":"start-restore","Account":"alice","Owner":"seller","BackupId":"20261214-100000","Mode":"{mode}","SkipCheck":{skip},"Generation":2}}"#
            ).as_bytes())
            .unwrap()
        };
        let checked = plan_mutation(&policy, &store, &restore("unpack", false)).unwrap();
        let skipped = plan_mutation(&policy, &store, &restore("unpack", true)).unwrap();
        assert!(matches!(
            skipped.kind,
            MutationKind::StartRestore {
                skip_check: true,
                ..
            }
        ));
        // A replay at the same generation cannot turn one into the other.
        assert_ne!(checked.fingerprint, skipped.fingerprint);
        assert!(plan_mutation(&policy, &store, &restore("inspect", true)).is_err());
    }

    #[test]
    fn auto_fix_lists_a_zone_only_once_it_is_written() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        let create = AgentRequest::parse(
            br#"{"Action":"create-account","Account":"alice","Owner":"seller","UID":40000,
                "Project":100000,"Domain":"alice.example.test","Plan":"starter","PhpVersion":"8.4",
                "Generation":1}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &create).unwrap();
        apply_to_snapshot(&mut store, &planned);

        let diagnose = |fix: bool, gen: i64| {
            AgentRequest::parse(format!(
                r#"{{"Action":"diagnose-mail","Account":"alice","Owner":"seller","Domain":"alice.example.test","ServerHostname":"srv1.example.net","AutoFixDns":{fix},"Generation":{gen}}}"#
            ).as_bytes())
            .unwrap()
        };
        // A check alone never lists a zone.
        let check = plan_mutation(&policy, &store, &diagnose(false, 2)).unwrap();
        assert_eq!(check.zone_added_by_auto_fix(&store), None);

        // A repair that found nothing to repair wrote no zone file.
        let mut fix = plan_mutation(&policy, &store, &diagnose(true, 2)).unwrap();
        let zone = fix.zone_added_by_auto_fix(&store).unwrap();
        assert_eq!(zone, "alice.example.test");
        fix.forget_zone(&zone);
        assert!(fix.next_record.dns_zones.is_empty());
        apply_to_snapshot(&mut store, &fix);

        // A repair that wrote the zone keeps it; a later one adds nothing new.
        let fix = plan_mutation(&policy, &store, &diagnose(true, 3)).unwrap();
        assert!(fix.zone_added_by_auto_fix(&store).is_some());
        apply_to_snapshot(&mut store, &fix);
        assert_eq!(
            store.accounts["alice"].dns_zones,
            vec!["alice.example.test"]
        );
        let again = plan_mutation(&policy, &store, &diagnose(true, 4)).unwrap();
        assert_eq!(again.zone_added_by_auto_fix(&store), None);
    }

    #[test]
    fn plans_security_actions() {
        let mut policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        policy.guard_gate_socket = Some("/run/coco-guard/gate.sock".into());
        let mut store = StoreSnapshot::default();
        let create = AgentRequest::parse(
            br#"{"Action":"create-account","Account":"alice","Owner":"seller","UID":40000,
                "Project":100000,"Domain":"alice.example.test","Plan":"starter","PhpVersion":"8.4",
                "Generation":1}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &create).unwrap();
        let cfg = planned.configs.as_ref().unwrap();
        // Login URLs go through the gate; PHP protection is off until configured.
        assert!(cfg.customer_vhost.contains("auth_request /__coco_gate;"));
        assert!(cfg.customer_vhost.contains("location @coco_open {"));
        assert!(cfg.php_guard_rules.is_none());
        assert!(!cfg.php_pools[0]
            .service_unit
            .contains("sp.configuration_file"));
        apply_to_snapshot(&mut store, &planned);

        let guard = AgentRequest::parse(
            br#"{"Action":"configure-php-guard","Account":"alice","Owner":"seller","Generation":2,
                "Policy":{"Mode":"detect-only"}}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &guard).unwrap();
        assert_eq!(planned.kind, MutationKind::ConfigurePhpGuard);
        let cfg = planned.configs.as_ref().unwrap();
        assert!(cfg
            .php_guard_rules
            .as_deref()
            .unwrap()
            .contains(".drop().simulation();"));
        assert!(cfg.php_pools[0]
            .service_unit
            .contains("/usr/sbin/php-fpm8.4 -d sp.configuration_file=/etc/coco/php-guard/alice.rules --nodaemonize"));
        apply_to_snapshot(&mut store, &planned);
        assert!(store.accounts["alice"].php_guard.is_some());

        // Another owner cannot scan or touch alice's files.
        let foreign = AgentRequest::parse(
            br#"{"Action":"scan-malware","Account":"alice","Owner":"other","Generation":3}"#,
        )
        .unwrap();
        assert!(plan_mutation(&policy, &store, &foreign).is_err());
        for bad in [
            br#"{"Action":"malware-file-action","Account":"alice","Owner":"seller","Generation":3,"FileAction":"quarantine","Path":"../bob/x.php"}"#.as_slice(),
            br#"{"Action":"malware-file-action","Account":"alice","Owner":"seller","Generation":3,"FileAction":"clean","Path":"/etc/passwd"}"#,
            br#"{"Action":"malware-file-action","Account":"alice","Owner":"seller","Generation":3,"FileAction":"restore","QuarantineId":"../x"}"#,
            br#"{"Action":"malware-file-action","Account":"alice","Owner":"seller","Generation":3,"FileAction":"quarantine"}"#,
        ] {
            let req = AgentRequest::parse(bad).unwrap();
            assert!(plan_mutation(&policy, &store, &req).is_err());
        }
        let ok = AgentRequest::parse(
            br#"{"Action":"malware-file-action","Account":"alice","Owner":"seller","Generation":3,"FileAction":"clean","Path":"public_html/index.php"}"#,
        )
        .unwrap();
        let planned = plan_mutation(&policy, &store, &ok).unwrap();
        assert!(matches!(
            planned.kind,
            MutationKind::MalwareFileAction {
                file_action: MalwareFileOp::Clean,
                ..
            }
        ));

        let waf = AgentRequest::parse(
            br#"{"Action":"configure-waf","Owner":"root","Generation":1,
                "Spec":{"DefaultMode":"off","CrsDir":"/usr/share/coco/crs/4.10.0","CrsVersion":"4.10.0"}}"#,
        )
        .unwrap();
        match plan_mutation(&policy, &store, &waf).unwrap().kind {
            MutationKind::ConfigureWaf {
                nginx_snippet,
                rules,
            } => {
                assert!(!nginx_snippet.contains("modsecurity on"));
                assert!(rules.contains("SecRuleEngine Off"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn enforces_lifecycle_generations_domain_takeover_and_id_retirement() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();

        let create_alice = AgentRequest::parse(
            br#"{
                "Action": "create-account",
                "Account": "alice",
                "Owner": "seller",
                "UID": 40000,
                "Project": 100000,
                "Domain": "alice.example.test",
                "Plan": "starter",
                "PhpVersion": "8.4",
                "Generation": 1
            }"#,
        )
        .unwrap();

        let planned = plan_mutation(&policy, &store, &create_alice).unwrap();
        assert!(!planned.is_idempotent_noop);
        assert!(planned.configs.is_some());
        apply_to_snapshot(&mut store, &planned);

        let retry = plan_mutation(&policy, &store, &create_alice).unwrap();
        assert!(retry.is_idempotent_noop);

        // Addon domain, TLS installation, DB provisioning, and cron configuration.
        let add_dom = AgentRequest::parse(
            br#"{
                "Action": "add-domain",
                "Account": "alice",
                "Owner": "seller",
                "Domain": "shop.example.test",
                "Kind": "addon",
                "DocrootRel": "domains/shop/public_html",
                "PhpVersion": "8.4",
                "Generation": 2
            }"#,
        )
        .unwrap();
        let add_plan = plan_mutation(&policy, &store, &add_dom).unwrap();
        apply_to_snapshot(&mut store, &add_plan);

        let tls = AgentRequest::parse(
            br#"{
                "Action": "install-tls-certificate",
                "Account": "alice",
                "Owner": "seller",
                "Domain": "shop.example.test",
                "CertPem": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
                "KeyPem": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49\n-----END PRIVATE KEY-----\n",
                "ForceHttps": true,
                "Generation": 3
            }"#,
        )
        .unwrap();
        let tls_plan = plan_mutation(&policy, &store, &tls).unwrap();
        assert!(!tls_plan.fingerprint.contains("PRIVATE KEY"));
        let vhost = &tls_plan.configs.as_ref().unwrap().customer_vhost;
        assert!(vhost.contains("listen 443 ssl;"));
        apply_to_snapshot(&mut store, &tls_plan);

        // A renewal that leaves out ForceHttps keeps the owner's redirect.
        let renew = AgentRequest::parse(
            br#"{
                "Action": "install-tls-certificate",
                "Account": "alice",
                "Owner": "seller",
                "Domain": "shop.example.test",
                "CertPem": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
                "KeyPem": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49\n-----END PRIVATE KEY-----\n",
                "Generation": 4
            }"#,
        )
        .unwrap();
        let renew_plan = plan_mutation(&policy, &store, &renew).unwrap();
        let vhost = &renew_plan.configs.as_ref().unwrap().customer_vhost;
        assert!(vhost.contains("location / { return 301 https://$host$request_uri; }"));
        assert_ne!(renew_plan.fingerprint, tls_plan.fingerprint);

        // The server's own certificate is host-level; its key never reaches
        // the journal, and a broken key is refused before anything runs.
        let host_tls = |key: &str| {
            let body = serde_json::json!({
                "Action": "install-host-certificate",
                "Owner": "root",
                "CertPem": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
                "KeyPem": key,
                "Generation": 1
            });
            AgentRequest::parse(body.to_string().as_bytes()).unwrap()
        };
        let host_plan = plan_mutation(
            &policy,
            &store,
            &host_tls("-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        assert!(matches!(host_plan.kind, MutationKind::InstallHostTls));
        assert_eq!(host_plan.next_record.account, "__host_tls__");
        assert!(!host_plan.fingerprint.contains("PRIVATE KEY"));
        assert!(plan_mutation(&policy, &store, &host_tls("not a key")).is_err());
        // Plans: a plan in use or unknown cannot be deleted; saving checks it.
        let req =
            |json: serde_json::Value| AgentRequest::parse(json.to_string().as_bytes()).unwrap();
        let in_use = req(
            serde_json::json!({"Action": "delete-plan", "Owner": "root", "Name": "starter", "Generation": 1}),
        );
        assert!(plan_mutation(&policy, &store, &in_use).is_err());
        let unknown = req(
            serde_json::json!({"Action": "delete-plan", "Owner": "root", "Name": "nope", "Generation": 1}),
        );
        assert!(plan_mutation(&policy, &store, &unknown).is_err());
        let mut gold = serde_json::to_value(&policy.plans["starter"]).unwrap();
        let save = req(
            serde_json::json!({"Action": "save-plan", "Owner": "root", "Name": "gold", "Plan": gold.clone(), "Generation": 1}),
        );
        assert!(matches!(
            plan_mutation(&policy, &store, &save).unwrap().kind,
            MutationKind::SavePlan { .. }
        ));
        let bad_name = req(
            serde_json::json!({"Action": "save-plan", "Owner": "root", "Name": "bad name", "Plan": gold.clone(), "Generation": 1}),
        );
        assert!(plan_mutation(&policy, &store, &bad_name).is_err());
        gold["MemoryMaxMiB"] = serde_json::json!(1);
        let bad_plan = req(
            serde_json::json!({"Action": "save-plan", "Owner": "root", "Name": "gold", "Plan": gold, "Generation": 1}),
        );
        assert!(plan_mutation(&policy, &store, &bad_plan).is_err());
        // DNS-01 records are answered without planning.
        let acme = AgentRequest::parse(
            br#"{"Action":"set-acme-challenge","Account":"alice","Owner":"seller","Domain":"shop.example.test","Generation":4}"#,
        )
        .unwrap();
        assert!(plan_mutation(&policy, &store, &acme).is_err());

        // Subdomain takeover of alice's addon domain by bob must fail.
        let takeover = AgentRequest::parse(
            br#"{
                "Action": "create-account",
                "Account": "bob",
                "Owner": "seller",
                "UID": 40001,
                "Project": 100001,
                "Domain": "sub.shop.example.test",
                "Plan": "starter",
                "Generation": 1
            }"#,
        )
        .unwrap();
        assert!(plan_mutation(&policy, &store, &takeover).is_err());

        let db_req = AgentRequest::parse(
            br#"{
                "Action": "provision-database",
                "Account": "alice",
                "Owner": "seller",
                "Engine": "mariadb",
                "DbName": "alice_wp",
                "DbUser": "alice_wpuser",
                "Host": "localhost",
                "Secret": "StrongTokenValue1234",
                "Generation": 4
            }"#,
        )
        .unwrap();
        let db_plan = plan_mutation(&policy, &store, &db_req).unwrap();
        assert!(!db_plan.fingerprint.contains("StrongTokenValue1234"));
        apply_to_snapshot(&mut store, &db_plan);

        let cron_req = AgentRequest::parse(
            br#"{
                "Action": "configure-cron",
                "Account": "alice",
                "Owner": "seller",
                "Jobs": [{"Name": "wp", "Schedule": "hourly", "Command": "/usr/bin/php8.4", "Args": ["/home/alice/public_html/wp-cron.php"]}],
                "Generation": 5
            }"#,
        )
        .unwrap();
        let cron_plan = plan_mutation(&policy, &store, &cron_req).unwrap();
        assert_eq!(cron_plan.configs.as_ref().unwrap().cron_units.len(), 1);
        apply_to_snapshot(&mut store, &cron_plan);

        // Firewall changes run as trials (crate::firewall), never through
        // the generation planner.
        let fw = AgentRequest::parse(
            br#"{
                "Action": "apply-firewall",
                "Owner": "admin",
                "Spec": {"TcpPorts": [80, 443], "AdminAllowCidrs": ["192.0.2.0/24"]},
                "Generation": 1
            }"#,
        )
        .unwrap();
        assert!(plan_mutation(&policy, &store, &fw).is_err());

        // ConfigureSsh enforces MaxShell and renders sshd drop-in.
        let bad_ssh = AgentRequest::parse(
            br#"{
                "Action": "configure-ssh",
                "Account": "alice",
                "Owner": "seller",
                "Shell": "jailed",
                "KeysOnly": true,
                "Generation": 6
            }"#,
        )
        .unwrap();
        assert!(plan_mutation(&policy, &store, &bad_ssh).is_err());

        let ok_ssh = AgentRequest::parse(
            br#"{
                "Action": "configure-ssh",
                "Account": "alice",
                "Owner": "seller",
                "Shell": "sftp",
                "SSHKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterialForTestingOnly user@host"],
                "KeysOnly": true,
                "Generation": 6
            }"#,
        )
        .unwrap();
        let ssh_plan = plan_mutation(&policy, &store, &ok_ssh).unwrap();
        assert!(ssh_plan
            .configs
            .as_ref()
            .unwrap()
            .sshd_dropin
            .contains("PasswordAuthentication no"));
        apply_to_snapshot(&mut store, &ssh_plan);

        // Password change does not leak password hash into fingerprint or record.
        let pw = AgentRequest::parse(
            br#"{
                "Action": "set-password",
                "Account": "alice",
                "Owner": "seller",
                "PasswordHash": "$argon2id$v=19$m=65536,t=3,p=1$saltsalt$hashhash",
                "Generation": 7
            }"#,
        )
        .unwrap();
        let pw_plan = plan_mutation(&policy, &store, &pw).unwrap();
        assert!(!pw_plan.fingerprint.contains("argon2id"));
        apply_to_snapshot(&mut store, &pw_plan);

        // Terminate alice, then verify her UID and project stay retired.
        let term = AgentRequest::parse(
            br#"{
                "Action": "terminate-account",
                "Account": "alice",
                "Owner": "seller",
                "KeepDNS": true,
                "Generation": 8
            }"#,
        )
        .unwrap();
        let term_plan = plan_mutation(&policy, &store, &term).unwrap();
        apply_to_snapshot(&mut store, &term_plan);

        let reuse_uid = AgentRequest::parse(
            br#"{
                "Action": "create-account",
                "Account": "charlie",
                "Owner": "seller",
                "UID": 40000,
                "Project": 100002,
                "Domain": "charlie.example.test",
                "Plan": "starter",
                "Generation": 1
            }"#,
        )
        .unwrap();
        assert!(plan_mutation(&policy, &store, &reuse_uid).is_err());

        // alice's name may be used again, by a new account with a new UID
        // and project ID, numbered on from the deleted account's operations.
        let again_for = |owner: &str, uid: u32, project: u32, generation: i64| {
            AgentRequest::parse(
                format!(
                    r#"{{"Action": "create-account", "Account": "alice", "Owner": "{owner}",
                    "UID": {uid}, "Project": {project}, "Domain": "alice.example.test",
                    "Plan": "starter", "Generation": {generation}}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };
        let again = |uid, project, generation| again_for("seller", uid, project, generation);
        // Another reseller may have the name too.
        assert!(plan_mutation(&policy, &store, &again_for("other", 40007, 100007, 9)).is_ok());
        let refused = |store: &StoreSnapshot, req: &AgentRequest| {
            plan_mutation(&policy, store, req).unwrap_err().to_string()
        };
        assert_eq!(refused(&store, &again(40000, 100000, 9)), RETIRED_IDENTITY);
        assert_eq!(refused(&store, &again(40007, 100000, 9)), RETIRED_IDENTITY);
        assert_eq!(
            refused(&store, &again(40007, 100007, 1)),
            "stale generation; the last one was 8"
        );
        let new_alice = plan_mutation(&policy, &store, &again(40007, 100007, 9)).unwrap();
        assert!(!new_alice.is_idempotent_noop);
        let rec = &new_alice.next_record;
        assert_eq!(
            (rec.uid, rec.project, rec.status),
            (40007, 100007, AccountStatus::Active)
        );
        assert!(rec.databases.is_empty() && !rec.ssh_keys_only);
        assert_eq!(rec.previous_uids, vec![40000]);
        apply_to_snapshot(&mut store, &new_alice);
        // A late repeat of the old account's last request finds a newer number.
        assert!(refused(&store, &term).starts_with("stale generation"));
        // The new account's create repeats as done; both pairs stay retired.
        let retry = plan_mutation(&policy, &store, &again(40007, 100007, 9)).unwrap();
        assert!(retry.is_idempotent_noop);
        assert_eq!(retry.next_record.previous_uids, vec![40000]);
        assert!(store.by_uid.contains_key(&40000) && store.by_uid.contains_key(&40007));

        // A third holder of the name hears of both earlier UIDs.
        let term2 = AgentRequest::parse(
            br#"{"Action": "terminate-account", "Account": "alice", "Owner": "seller",
                "Generation": 10}"#,
        )
        .unwrap();
        let term2_plan = plan_mutation(&policy, &store, &term2).unwrap();
        apply_to_snapshot(&mut store, &term2_plan);
        let third = plan_mutation(&policy, &store, &again(40008, 100008, 11)).unwrap();
        assert_eq!(third.next_record.previous_uids, vec![40000, 40007]);
    }

    #[test]
    fn plans_migrated_ftp_mail_dns_db_hash_and_pre_migration_snapshots() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();

        let create = AgentRequest::parse(
            br#"{
                "Action": "create-account",
                "Account": "alice",
                "Owner": "seller",
                "UID": 40000,
                "Project": 100000,
                "Domain": "alice.example.test",
                "Plan": "starter",
                "Generation": 1
            }"#,
        )
        .unwrap();
        let p1 = plan_mutation(&policy, &store, &create).unwrap();
        apply_to_snapshot(&mut store, &p1);

        let snap = AgentRequest::parse(
            br#"{
                "Action": "create-snapshot",
                "Account": "alice",
                "Owner": "seller",
                "SnapshotId": "pre-mig-alice-01",
                "Reason": "pre-migration backup",
                "IncludeDatabases": true,
                "IncludeDns": true,
                "Generation": 2
            }"#,
        )
        .unwrap();
        let p_snap = plan_mutation(&policy, &store, &snap).unwrap();
        apply_to_snapshot(&mut store, &p_snap);

        let ftp_req = AgentRequest::parse(
            br#"{
                "Action": "configure-ftp",
                "Account": "alice",
                "Owner": "seller",
                "Accounts": [{
                    "Username": "deploy@alice.example.test",
                    "PasswordHash": "$6$rounds=5000$saltsalt12345678$1234567890abcdef1234567890abcdef",
                    "RelHome": "public_html",
                    "QuotaMiB": 100
                }],
                "Generation": 3
            }"#,
        )
        .unwrap();
        let p_ftp = plan_mutation(&policy, &store, &ftp_req).unwrap();
        assert!(!p_ftp.fingerprint.contains("$6$"));
        apply_to_snapshot(&mut store, &p_ftp);

        let mail_req = AgentRequest::parse(
            br#"{
                "Action": "configure-mail",
                "Account": "alice",
                "Owner": "seller",
                "Mailboxes": [{
                    "Email": "info@alice.example.test",
                    "PasswordHash": "$6$rounds=5000$saltsalt12345678$1234567890abcdef1234567890abcdef",
                    "QuotaMiB": 250
                }],
                "Forwarders": [{
                    "Source": "sales@alice.example.test",
                    "Destinations": ["info@alice.example.test"]
                }],
                "Generation": 4
            }"#,
        )
        .unwrap();
        let p_mail = plan_mutation(&policy, &store, &mail_req).unwrap();
        assert!(!p_mail.fingerprint.contains("$6$"));
        apply_to_snapshot(&mut store, &p_mail);

        let dns_req = AgentRequest::parse(
            br#"{
                "Action": "configure-dns-zone",
                "Account": "alice",
                "Owner": "seller",
                "Domain": "alice.example.test",
                "ZoneText": "$TTL 3600\n@ IN SOA ns1.alice.example.test. hostmaster.alice.example.test. 1 3600 600 604800 300\n@ IN A 198.51.100.10\n",
                "IpRewrite": {
                    "old_ipv4": ["198.51.100.10"],
                    "new_ipv4": "203.0.113.50",
                    "old_ipv6": [],
                    "ensure_service_subdomains": true,
                    "include_legacy_panel_subdomains": false
                },
                "Generation": 5
            }"#,
        )
        .unwrap();
        let p_dns = plan_mutation(&policy, &store, &dns_req).unwrap();
        match &p_dns.kind {
            MutationKind::ConfigureDnsZone { rendered_zone, .. } => {
                assert!(rendered_zone.contains("203.0.113.50"));
                assert!(rendered_zone.contains("mail.alice.example.test."));
            }
            _ => panic!("expected ConfigureDnsZone"),
        }
        apply_to_snapshot(&mut store, &p_dns);

        let db_hash_req = AgentRequest::parse(
            br#"{
                "Action": "provision-database",
                "Account": "alice",
                "Owner": "seller",
                "Engine": "mariadb",
                "DbName": "alice_migrated",
                "DbUser": "alice_migrated",
                "Host": "localhost",
                "PasswordHash": "*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9",
                "Generation": 6
            }"#,
        )
        .unwrap();
        let p_db = plan_mutation(&policy, &store, &db_hash_req).unwrap();
        match &p_db.kind {
            MutationKind::ProvisionDatabase { sql, .. } => {
                assert!(sql.contains("IDENTIFIED VIA mysql_native_password USING '*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9'"));
            }
            _ => panic!("expected ProvisionDatabase"),
        }
        apply_to_snapshot(&mut store, &p_db);

        // Containers are apps: the plan says how many, and the server must
        // have Podman. The sample plan has none.
        let ctr_req = AgentRequest::parse(
            br#"{
                "Action": "configure-apps",
                "Account": "alice",
                "Owner": "seller",
                "Apps": [{"Name": "cache", "Kind": "container", "Root": "apps/cache",
                          "Image": "redis:8", "Port": 6379, "Limits": {"MemoryMiB": 128}}],
                "Generation": 7
            }"#,
        )
        .unwrap();
        let mut ctr_policy = policy.clone();
        for (change, why) in [
            (
                (|_| ()) as fn(&mut AgentPolicy),
                "this server runs no containers",
            ),
            (
                |p| p.manage_containers = true,
                "this plan has no containers",
            ),
        ] {
            change(&mut ctr_policy);
            let e = plan_mutation(&ctr_policy, &store, &ctr_req).unwrap_err();
            assert!(e.to_string().starts_with(why), "{e}");
        }
        ctr_policy.plans.get_mut("starter").unwrap().max_containers = 1;
        let p_ctr = plan_mutation(&ctr_policy, &store, &ctr_req).unwrap();
        let cfg = p_ctr.configs.as_ref().unwrap();
        let (_, slice) = cfg.apps[0].slice.as_ref().unwrap();
        assert!(slice.contains("MemoryMax=128M\n"));
        assert!(cfg
            .containers_service
            .as_ref()
            .unwrap()
            .contains("ExecStart=/usr/bin/podman unshare /bin/true\n"));
        // It answers no address, but the account's programs reach its port.
        assert_eq!(p_ctr.next_record.app_ports["cache"], 12000);
        assert!(!cfg.account_nginx_conf.contains("12000"));
        // A smaller plan has no room for it.
        apply_to_snapshot(&mut store, &p_ctr);
        let mut none = ctr_policy.plans["starter"].clone();
        none.max_containers = 0;
        ctr_policy.plans.insert("none".into(), none);
        let change = AgentRequest::parse(
            br#"{"Action":"change-plan","Account":"alice","Owner":"seller","Plan":"none","Generation":8}"#,
        )
        .unwrap();
        assert!(plan_mutation(&ctr_policy, &store, &change).is_err());

        // Multi-PHP budget division prevents overcommit across concurrent PHP pools.
        let starter_plan = &ctr_policy.plans["starter"];
        assert_eq!(starter_plan.php_max_children().unwrap(), 3);
        // 256 MiB budget across 2 pools = 128 MiB each - 64 MiB reserve = 64 MiB -> 1 worker per pool!
        assert_eq!(starter_plan.php_max_children_for_pools(2).unwrap(), 1);

        // EnforceDbQuota toggles read-only write locks across provisioned DBs.
        let lock_req = AgentRequest::parse(
            br#"{
                "Action": "enforce-db-quota",
                "Account": "alice",
                "Owner": "seller",
                "ReadOnly": true,
                "Generation": 8
            }"#,
        )
        .unwrap();
        let p_lock = plan_mutation(&policy, &store, &lock_req).unwrap();
        assert!(p_lock.next_record.db_read_only);
        // A new password for one of them does not open it again.
        let mut locked = StoreSnapshot::default();
        apply_to_snapshot(&mut locked, &p_lock);
        let mut again = db_hash_req.clone();
        if let AgentRequest::ProvisionDatabase { generation, .. } = &mut again {
            *generation = 9;
        }
        match plan_mutation(&policy, &locked, &again).unwrap().kind {
            MutationKind::ProvisionDatabase { sql, .. } => {
                let (_, after) = sql.split_once("GRANT ALL PRIVILEGES ON").unwrap();
                assert!(after.contains("REVOKE ALL PRIVILEGES ON `alice\\_migrated`.*"));
            }
            _ => panic!("expected ProvisionDatabase"),
        }
        match &p_lock.kind {
            MutationKind::EnforceDbQuota { sql_ops } => {
                assert_eq!(sql_ops.len(), 1);
                assert!(sql_ops[0].1.contains("REVOKE ALL PRIVILEGES"));
            }
            _ => panic!("expected EnforceDbQuota"),
        }

        // ApplyHostTuning computes presets and renders DB, sysctl, and system slice drop-in configs.
        let tune_req = AgentRequest::parse(
            br#"{
                "Action": "apply-host-tuning",
                "Owner": "root",
                "Profile": {
                    "cpu_cores": 4,
                    "total_ram_mib": 8192,
                    "disk_kind": "nvme",
                    "active_accounts": 40,
                    "enable_clamav": false,
                    "host_databases": true
                },
                "ApplyDatabases": true,
                "ApplySysctl": true,
                "Generation": 1
            }"#,
        )
        .unwrap();
        let p_tune = plan_mutation(&policy, &store, &tune_req).unwrap();
        match &p_tune.kind {
            MutationKind::ApplyHostTuning {
                mariadb_cnf,
                postgres_cnf,
                sysctl_conf,
                host_slice_dropin,
                parent_slice_dropin,
                tenant_slice_dropin,
                system_slice_dropin,
                io_scheduler_rule,
            } => {
                assert!(mariadb_cnf
                    .as_ref()
                    .unwrap()
                    .contains("innodb_buffer_pool_size"));
                assert!(postgres_cnf.as_ref().unwrap().contains("shared_buffers"));
                assert!(sysctl_conf.as_ref().unwrap().contains("vm.swappiness"));
                assert!(host_slice_dropin.contains("MemoryMin=512M"));
                assert!(parent_slice_dropin.contains("MemoryMin=512M"));
                // All accounts together are capped; core services are protected.
                assert!(tenant_slice_dropin.contains("MemoryMax="));
                assert!(system_slice_dropin.contains("MemoryLow="));
                assert!(io_scheduler_rule.as_ref().unwrap().contains("bfq"));
                // 40 accounts tune to 160 connections, above the 2 x 20 + 10 floor.
                assert!(mariadb_cnf
                    .as_ref()
                    .unwrap()
                    .contains("max_connections = 160\n"));
            }
            _ => panic!("expected ApplyHostTuning"),
        }

        // A pinned server limit that one account's budget could exhaust is refused.
        let low_pin = AgentRequest::parse(
            br#"{
                "Action": "apply-host-tuning",
                "Owner": "root",
                "Profile": {
                    "cpu_cores": 1,
                    "total_ram_mib": 2048,
                    "disk_kind": "ssd",
                    "active_accounts": 1,
                    "enable_clamav": false,
                    "host_databases": true
                },
                "MariadbMaxConnections": 25,
                "ApplyDatabases": true,
                "ApplySysctl": false,
                "Generation": 2
            }"#,
        )
        .unwrap();
        assert!(plan_mutation(&policy, &store, &low_pin).is_err());

        // Central email policy, auto-diagnose, and outbound hold actions plan cleanly.
        let mail_pol_req = AgentRequest::parse(
            br#"{
                "Action": "configure-mail-policy",
                "Account": "alice",
                "Owner": "seller",
                "Policy": {
                    "Preset": "strict",
                    "GreylistEnabled": true,
                    "QuarantineTenths": 55,
                    "RejectTenths": 90,
                    "OutboundHourlyLimit": 120,
                    "OutboundSpamHold": true,
                    "DkimSelector": "default",
                    "AllowlistSenders": ["vip@partner.test"]
                },
                "Generation": 8
            }"#,
        )
        .unwrap();
        let p_mp = plan_mutation(&policy, &store, &mail_pol_req).unwrap();
        assert!(p_mp.next_record.mail_policy.outbound_spam_hold);
        match &p_mp.kind {
            MutationKind::ConfigureMailPolicy {
                rspamd_conf,
                postfix_hold_lines,
            } => {
                assert!(rspamd_conf.contains("coco_acct_alice"));
                assert!(!rspamd_conf.contains("vip@partner.test"));
                assert!(postfix_hold_lines.contains("HOLD Outbound mail held"));
            }
            _ => panic!("expected ConfigureMailPolicy"),
        }
        assert_eq!(
            p_mp.next_record.mail_policy.allowlist_senders,
            vec!["vip@partner.test".to_string()]
        );
        apply_to_snapshot(&mut store, &p_mp);

        let diag_req = AgentRequest::parse(
            br#"{
                "Action": "diagnose-mail",
                "Account": "alice",
                "Owner": "seller",
                "Domain": "alice.example.test",
                "ServerHostname": "srv1.example.net",
                "ServerIpv4": "203.0.113.25",
                "AutoFixDns": true,
                "Generation": 9
            }"#,
        )
        .unwrap();
        let p_diag = plan_mutation(&policy, &store, &diag_req).unwrap();
        assert!(matches!(
            p_diag.kind,
            MutationKind::DiagnoseMail {
                auto_fix_dns: true,
                ..
            }
        ));
        apply_to_snapshot(&mut store, &p_diag);

        let unhold_req = AgentRequest::parse(
            br#"{
                "Action": "mail-queue-action",
                "Account": "alice",
                "Owner": "seller",
                "MailAction": "unhold-account-outbound",
                "Generation": 10
            }"#,
        )
        .unwrap();
        let p_unhold = plan_mutation(&policy, &store, &unhold_req).unwrap();
        assert!(!p_unhold.next_record.mail_policy.outbound_spam_hold);
        apply_to_snapshot(&mut store, &p_unhold);

        // Incremental mailbox add/delete & forwarder sync keep earlier mailboxes intact.
        let mb1_req = AgentRequest::parse(
            br#"{
                "Action": "manage-mail-entry",
                "Account": "alice",
                "Owner": "seller",
                "EntryAction": "upsert-mailbox",
                "Email": "info@alice.example.test",
                "PasswordHash": "$6$rounds=5000$saltsalt$1234567890abcdef1234567890abcdef",
                "QuotaMiB": 512,
                "Generation": 11
            }"#,
        )
        .unwrap();
        let p_mb1 = plan_mutation(&policy, &store, &mb1_req).unwrap();
        assert_eq!(
            p_mb1.next_record.mailbox_addresses,
            vec!["info@alice.example.test"]
        );
        apply_to_snapshot(&mut store, &p_mb1);

        let mb2_req = AgentRequest::parse(
            br#"{
                "Action": "manage-mail-entry",
                "Account": "alice",
                "Owner": "seller",
                "EntryAction": "upsert-mailbox",
                "Email": "sales@alice.example.test",
                "PasswordHash": "$6$rounds=5000$saltsalt$fedcba0987654321fedcba0987654321",
                "QuotaMiB": 1024,
                "Generation": 12
            }"#,
        )
        .unwrap();
        let p_mb2 = plan_mutation(&policy, &store, &mb2_req).unwrap();
        assert_eq!(p_mb2.next_record.mailbox_addresses.len(), 2);
        match &p_mb2.kind {
            MutationKind::ManageMailEntry {
                dovecot_upsert_addr,
                vmailbox_map,
                ..
            } => {
                assert_eq!(
                    dovecot_upsert_addr.as_deref(),
                    Some("sales@alice.example.test")
                );
                let vmb = vmailbox_map.as_deref().unwrap();
                assert!(vmb.contains("info@alice.example.test"));
                assert!(vmb.contains("sales@alice.example.test"));
            }
            _ => panic!("expected ManageMailEntry"),
        }
        apply_to_snapshot(&mut store, &p_mb2);

        let fwd_req = AgentRequest::parse(
            br#"{
                "Action": "manage-mail-entry",
                "Account": "alice",
                "Owner": "seller",
                "EntryAction": "sync-forwarders",
                "Forwarders": [{"Source": "support@alice.example.test", "Destinations": ["info@alice.example.test"]}],
                "Generation": 13
            }"#,
        )
        .unwrap();
        let p_fwd = plan_mutation(&policy, &store, &fwd_req).unwrap();
        match &p_fwd.kind {
            MutationKind::ManageMailEntry {
                dovecot_upsert_line,
                valias_map,
                ..
            } => {
                assert!(dovecot_upsert_line.is_none());
                assert!(valias_map
                    .as_deref()
                    .unwrap()
                    .contains("support@alice.example.test info@alice.example.test"));
            }
            _ => panic!("expected SyncForwarders"),
        }
        apply_to_snapshot(&mut store, &p_fwd);

        let dkim_req = AgentRequest::parse(
            br#"{
                "Action": "mail-queue-action",
                "Account": "alice",
                "Owner": "seller",
                "MailAction": "ensure-dkim-key",
                "Domain": "alice.example.test",
                "Generation": 14
            }"#,
        )
        .unwrap();
        let p_dkim = plan_mutation(&policy, &store, &dkim_req).unwrap();
        assert!(matches!(
            p_dkim.kind,
            MutationKind::MailQueueAction {
                mail_action: MailControlAction::EnsureDkimKey,
                domain: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn under_attack_requests() {
        let mut policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        let parse = |json: &str| AgentRequest::parse(json.as_bytes()).unwrap();
        let create = parse(
            r#"{"Action":"create-account","Account":"alice","Owner":"seller","UID":40000,"Project":100000,"Domain":"alice.example.test","Plan":"starter","PhpVersion":"8.4","Generation":1}"#,
        );
        let planned = plan_mutation(&policy, &store, &create).unwrap();
        apply_to_snapshot(&mut store, &planned);
        let site = |on: bool| {
            parse(&format!(
                r#"{{"Action":"configure-web-protection","Account":"alice","Owner":"seller","Domain":"alice.example.test","Settings":{{"ProtectedDirs":[],"DenyIps":[],"ErrorPages":[],"UnderAttack":{{"On":{on},"ExemptPaths":["/api"]}}}},"Generation":2}}"#
            ))
        };
        let all = |on: bool, generation: i64| {
            parse(&format!(
                r#"{{"Action":"set-under-attack-all","Owner":"root","On":{on},"Generation":{generation}}}"#
            ))
        };
        let gate = "auth_request /__coco_site_gate;";

        // Without the guard's gate the mode would do nothing: turning it
        // on is refused, turning it off is not.
        for req in [site(true), all(true, 5)] {
            let err = plan_mutation(&policy, &store, &req).unwrap_err();
            assert!(err.to_string().contains("GuardGateSocket"), "{err}");
        }
        let off = plan_mutation(&policy, &store, &site(false)).unwrap();
        assert_eq!(
            off.next_record.web_settings["alice.example.test"].exempt_paths(),
            ["/api"]
        );
        assert!(plan_mutation(&policy, &store, &all(false, 5)).is_ok());

        policy.guard_gate_socket = Some("/run/coco-guard/gate.sock".into());
        let on = plan_mutation(&policy, &store, &site(true)).unwrap();
        let configs = on.configs.as_ref().unwrap();
        assert!(configs.customer_vhost.contains(gate));
        // A host-wide switch writes the same file with the same text.
        assert_eq!(
            render_front_config(&policy, &on.next_record).unwrap(),
            (
                configs.paths.customer_vhost_path.clone(),
                configs.customer_vhost.clone()
            )
        );

        let rec = store.accounts["alice"].clone();
        assert!(!render_front_config(&policy, &rec).unwrap().1.contains(gate));
        policy.under_attack_all = true;
        let (path, every) = render_front_config(&policy, &rec).unwrap();
        assert!(every.contains(gate));
        let configs = render_configs(&policy, &rec, &policy.plans["starter"]).unwrap();
        assert_eq!(
            (path, every),
            (configs.paths.customer_vhost_path, configs.customer_vhost)
        );
        let mut lost = rec.clone();
        lost.plan = "gone".into();
        assert!(render_front_config(&policy, &lost).is_err());

        // The switch for every site is a host change with its own
        // generations, kept out of the accounts.
        let p = plan_mutation(&policy, &store, &all(true, 5)).unwrap();
        assert_eq!(p.kind, MutationKind::SetUnderAttackAll { on: true });
        assert_eq!(
            (p.op_name, p.next_record.account.as_str()),
            ("set-under-attack-all", "__host_under_attack__")
        );
        assert!(p.configs.is_none() && !p.is_idempotent_noop);
        store.last_ops.insert(
            "__host_under_attack__".into(),
            RecordedOp {
                generation: 5,
                op: p.op_name.into(),
                fingerprint: p.fingerprint.clone(),
                completed: true,
            },
        );
        assert!(
            plan_mutation(&policy, &store, &all(true, 5))
                .unwrap()
                .is_idempotent_noop
        );
        for (req, why) in [(all(false, 5), "conflicting"), (all(false, 4), "stale")] {
            let err = plan_mutation(&policy, &store, &req).unwrap_err();
            assert!(err.to_string().contains(why), "{err}");
        }
        let p = plan_mutation(&policy, &store, &all(false, 6)).unwrap();
        assert_eq!(p.kind, MutationKind::SetUnderAttackAll { on: false });
    }

    #[test]
    fn server_wide_changes_are_no_accounts() {
        for key in ["__host_waf__", "__host_plans__", "__host_tls__"] {
            assert!(is_host_key(key), "{key}");
        }
        for name in ["alice", "host_waf", "_host_waf", "__system_snapshot__"] {
            assert!(!is_host_key(name), "{name}");
        }

        // Two kinds of server-wide change, one after the other: each keeps
        // its own generations, and neither needs an account for them.
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let mut store = StoreSnapshot::default();
        let req =
            |json: serde_json::Value| AgentRequest::parse(json.to_string().as_bytes()).unwrap();
        let tls = req(serde_json::json!({
            "Action": "install-host-certificate",
            "Owner": "root",
            "CertPem": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
            "KeyPem": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49\n-----END PRIVATE KEY-----\n",
            "Generation": 1
        }));
        let plan = serde_json::to_value(&policy.plans["starter"]).unwrap();
        let save = req(serde_json::json!(
            {"Action": "save-plan", "Owner": "root", "Name": "gold", "Plan": plan, "Generation": 1}
        ));
        for r in [&tls, &save] {
            let p = plan_mutation(&policy, &store, r).unwrap();
            assert!(is_host_key(&p.next_record.account) && !p.is_idempotent_noop);
            apply_to_snapshot(&mut store, &p);
        }
        assert!(store.accounts.is_empty() && store.by_uid.is_empty());
        for r in [&tls, &save] {
            assert!(
                plan_mutation(&policy, &store, r)
                    .unwrap()
                    .is_idempotent_noop
            );
        }
    }
}
