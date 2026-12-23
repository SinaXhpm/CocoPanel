use crate::account_backup::{BackupFormat, RestoreMode};
use crate::cron::CronJobSpec;
use crate::db::DbEngine;
use crate::dns::{DnsZone, IpRewritePlan};
use crate::firewall::FirewallSpec;
use crate::ftp::FtpAccountSpec;
use crate::mail::{MailForwarderSpec, MailSecurityPolicy, MailboxSpec};
use crate::mailimport::MailImportSpec;
use crate::offsite::OffsiteSpec;
use crate::policy::ShellMode;
use crate::quota::Billing;
use crate::sieve::MailFilters;
use crate::spamfilter::SpamFilterSpec;
use crate::tuning::{HostHardwareProfile, PinnedOverrides};
use crate::Result;
use coco_guard_core::phpguard::PhpGuardPolicy;
use coco_guard_core::waf::WafSpec;
use serde::{Deserialize, Serialize};

pub const MAX_REQUEST_BYTES: usize = 512 * 1024;

fn default_docroot() -> String {
    "public_html".to_string()
}
const fn default_redirect_status() -> u16 {
    301
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DomainKind {
    #[default]
    Main,
    Addon,
    Subdomain,
    Alias,
    Redirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "Action", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AgentRequest {
    #[serde(rename_all = "PascalCase")]
    CreateAccount {
        account: String,
        owner: String,
        #[serde(rename = "UID")]
        uid: u32,
        project: u32,
        domain: String,
        plan: String,
        #[serde(default)]
        shell: ShellMode,
        #[serde(default)]
        php_version: Option<String>,
        #[serde(default = "default_docroot")]
        docroot_rel: String,
        #[serde(default, rename = "SSHKeys")]
        ssh_keys: Vec<String>,
        #[serde(default)]
        password_hash: Option<String>,
        #[serde(default)]
        htaccess: Option<String>,
        generation: i64,
        #[serde(default)]
        billing: Option<Billing>,
    },
    #[serde(rename_all = "PascalCase")]
    SuspendAccount {
        account: String,
        owner: String,
        #[serde(default)]
        reason: String,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ResumeAccount {
        account: String,
        owner: String,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    TerminateAccount {
        account: String,
        owner: String,
        #[serde(default, rename = "KeepDNS")]
        keep_dns: bool,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ChangePlan {
        account: String,
        owner: String,
        plan: String,
        generation: i64,
        #[serde(default)]
        billing: Option<Billing>,
    },
    #[serde(rename_all = "PascalCase")]
    SetPassword {
        account: String,
        owner: String,
        password_hash: String,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ConfigureWeb {
        account: String,
        owner: String,
        domain: String,
        #[serde(default = "default_docroot")]
        docroot_rel: String,
        #[serde(default)]
        php_version: Option<String>,
        #[serde(default)]
        htaccess: Option<String>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    AddDomain {
        account: String,
        owner: String,
        domain: String,
        #[serde(default)]
        kind: DomainKind,
        #[serde(default = "default_docroot")]
        docroot_rel: String,
        #[serde(default)]
        php_version: Option<String>,
        #[serde(default)]
        htaccess: Option<String>,
        #[serde(default)]
        force_https: bool,
        #[serde(default)]
        redirect_target: Option<String>,
        #[serde(default = "default_redirect_status")]
        redirect_status: u16,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    RemoveDomain {
        account: String,
        owner: String,
        domain: String,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    InstallTlsCertificate {
        account: String,
        owner: String,
        domain: String,
        cert_pem: String,
        key_pem: String,
        /// Redirect HTTP to HTTPS. Left out, the domain keeps its setting:
        /// automatic renewals must not change what the owner chose.
        #[serde(default)]
        force_https: Option<bool>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ProvisionDatabase {
        account: String,
        owner: String,
        engine: DbEngine,
        db_name: String,
        db_user: String,
        host: String,
        #[serde(default)]
        secret: Option<String>,
        #[serde(default)]
        password_hash: Option<String>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    DropDatabase {
        account: String,
        owner: String,
        engine: DbEngine,
        db_name: String,
        db_user: String,
        host: String,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ConfigureCron {
        account: String,
        owner: String,
        jobs: Vec<CronJobSpec>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ConfigureSsh {
        account: String,
        owner: String,
        #[serde(default)]
        shell: ShellMode,
        #[serde(default, rename = "SSHKeys")]
        ssh_keys: Vec<String>,
        #[serde(default)]
        keys_only: bool,
        /// Leaves the keys as they are and ignores `SSHKeys`.
        #[serde(default)]
        keep_keys: bool,
        generation: i64,
    },
    /// Puts firewall rules in force on trial: they are undone after
    /// `firewall::TRIAL_SECS` unless confirmed. `DryRun` only checks them.
    /// `ClientIp` and `ClientPort` are the admin's address and panel port,
    /// checked against the rules; a change that shuts them out needs
    /// `AcceptLockout`. Trials replace generations here.
    #[serde(rename_all = "PascalCase")]
    ApplyFirewall {
        owner: String,
        spec: FirewallSpec,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        client_ip: Option<String>,
        #[serde(default)]
        client_port: Option<u16>,
        #[serde(default)]
        dry_run: bool,
        #[serde(default)]
        accept_lockout: bool,
        #[serde(default)]
        generation: i64,
    },
    /// Keeps the firewall change on trial, when its rules let the
    /// confirming address reach the panel.
    #[serde(rename_all = "PascalCase")]
    ConfirmFirewall {
        owner: String,
        trial: String,
        client_ip: String,
        client_port: u16,
        #[serde(default)]
        generation: i64,
    },
    /// Takes the firewall change on trial back now.
    #[serde(rename_all = "PascalCase")]
    UndoFirewall {
        owner: String,
        trial: String,
        #[serde(default)]
        generation: i64,
    },
    /// The firewall's rules, trial and country data. Read-only, except that
    /// a trial left past its deadline is undone first.
    #[serde(rename_all = "PascalCase")]
    FirewallStatus {
        owner: String,
        #[serde(default)]
        generation: i64,
    },
    /// Starts downloading the country data in the background.
    #[serde(rename_all = "PascalCase")]
    UpdateCountries {
        owner: String,
        #[serde(default)]
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ConfigureFtp {
        account: String,
        owner: String,
        accounts: Vec<FtpAccountSpec>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ConfigureMail {
        account: String,
        owner: String,
        #[serde(default)]
        mailboxes: Vec<MailboxSpec>,
        #[serde(default)]
        forwarders: Vec<MailForwarderSpec>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ConfigureDnsZone {
        account: String,
        owner: String,
        domain: String,
        #[serde(default)]
        zone_text: Option<String>,
        #[serde(default)]
        zone: Option<DnsZone>,
        #[serde(default)]
        ip_rewrite: Option<IpRewritePlan>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    CreateSnapshot {
        #[serde(default)]
        account: Option<String>,
        owner: String,
        snapshot_id: String,
        reason: String,
        #[serde(default)]
        include_databases: bool,
        #[serde(default)]
        include_dns: bool,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    EnforceDbQuota {
        account: String,
        owner: String,
        read_only: bool,
        generation: i64,
    },
    /// Filters and autoreply for one mailbox (a Sieve script).
    #[serde(rename_all = "PascalCase")]
    ConfigureMailFilters {
        account: String,
        owner: String,
        email: String,
        filters: MailFilters,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ConfigureMailPolicy {
        account: String,
        owner: String,
        policy: MailSecurityPolicy,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ManageMailEntry {
        account: String,
        owner: String,
        entry_action: MailEntryAction,
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        password_hash: Option<String>,
        #[serde(default, rename = "QuotaMiB")]
        quota_mib: u32,
        #[serde(default)]
        forwarders: Vec<MailForwarderSpec>,
        generation: i64,
    },
    /// A one-time ticket that lets webmail open `email` without the
    /// mailbox's password. Answered with the ticket's name; the password
    /// itself goes into a file only webmail can read.
    #[serde(rename_all = "PascalCase")]
    WebmailSsoTicket {
        account: String,
        owner: String,
        email: String,
        generation: i64,
    },
    /// Copies a mailbox from another provider into `email` with `doveadm
    /// backup`. Starts a background job and is answered with its name; the
    /// old server's password goes into a root-only file, never a command
    /// line. The local mailbox becomes a copy of the old one, so an import
    /// into a mailbox that already holds mail needs `Force`.
    #[serde(rename_all = "PascalCase")]
    ImportMail {
        account: String,
        owner: String,
        email: String,
        spec: MailImportSpec,
        #[serde(default)]
        force: bool,
        generation: i64,
    },
    /// How this account's mail imports are going. Read-only.
    #[serde(rename_all = "PascalCase")]
    MailImportStatus {
        account: String,
        owner: String,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    DiagnoseMail {
        account: String,
        owner: String,
        domain: String,
        server_hostname: String,
        #[serde(default)]
        server_ipv4: Option<String>,
        #[serde(default)]
        server_ipv6: Option<String>,
        #[serde(default)]
        zone_text: Option<String>,
        #[serde(default)]
        ptr_hostname: Option<String>,
        #[serde(default)]
        scenario: Option<String>,
        #[serde(default)]
        auto_fix_dns: bool,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    MailQueueAction {
        account: String,
        owner: String,
        mail_action: MailControlAction,
        #[serde(default)]
        queue_id: Option<String>,
        #[serde(default)]
        domain: Option<String>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ApplyHostTuning {
        owner: String,
        profile: HostHardwareProfile,
        #[serde(default)]
        pins: Option<PinnedOverrides>,
        #[serde(default)]
        mariadb_max_connections: Option<u32>,
        #[serde(default)]
        postgres_max_connections: Option<u32>,
        #[serde(default)]
        system_mem_min_mib: Option<u32>,
        #[serde(default)]
        apply_databases: bool,
        #[serde(default)]
        apply_sysctl: bool,
        generation: i64,
    },
    /// Host-wide ModSecurity/CRS settings for the front web server.
    #[serde(rename_all = "PascalCase")]
    ConfigureWaf {
        owner: String,
        spec: WafSpec,
        generation: i64,
    },
    /// Under-attack mode for every site of the server at once; a site's own
    /// switch is in its web settings (`ConfigureWebProtection`).
    #[serde(rename_all = "PascalCase")]
    SetUnderAttackAll {
        owner: String,
        on: bool,
        generation: i64,
    },
    /// Mail Doctor: what happened to recent mail of one address (read-only).
    #[serde(rename_all = "PascalCase")]
    TraceMail {
        account: String,
        owner: String,
        address: String,
        #[serde(default)]
        peer: Option<String>,
        hours: u32,
        generation: i64,
    },
    /// A mailbox's calendars and address books, in Radicale's storage:
    /// lists them, or makes, changes or removes one. It changes no account
    /// record, so it spends no generation.
    #[serde(rename_all = "PascalCase")]
    ManageDav {
        account: String,
        owner: String,
        email: String,
        op: crate::dav::DavAction,
        #[serde(default)]
        kind: Option<crate::dav::DavKind>,
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        color: Option<String>,
        generation: i64,
    },
    /// Server-wide spam filter: public blocklists and the admin's lists.
    #[serde(rename_all = "PascalCase")]
    ConfigureSpamFilter {
        owner: String,
        spec: SpamFilterSpec,
        generation: i64,
    },
    /// Snuffleupagus policy for one account's PHP.
    #[serde(rename_all = "PascalCase")]
    ConfigurePhpGuard {
        account: String,
        owner: String,
        policy: PhpGuardPolicy,
        generation: i64,
    },
    /// Scans the account's files for malware. Read-only.
    #[serde(rename_all = "PascalCase")]
    ScanMalware {
        account: String,
        owner: String,
        generation: i64,
    },
    /// Quarantines, restores or cleans one file in the account.
    #[serde(rename_all = "PascalCase")]
    MalwareFileAction {
        account: String,
        owner: String,
        file_action: MalwareFileOp,
        /// Path relative to the account's home, for quarantine and clean.
        #[serde(default)]
        path: Option<String>,
        /// Quarantine entry, for restore.
        #[serde(default)]
        quarantine_id: Option<String>,
        generation: i64,
    },
    /// Starts a background job that backs up the whole account.
    #[serde(rename_all = "PascalCase")]
    StartBackup {
        account: String,
        owner: String,
        format: BackupFormat,
        generation: i64,
    },
    /// Starts a background job that reads (inspect) or restores (unpack) a
    /// backup stored under the account's backup folder. A restore needs a
    /// current check of the backup without holds, unless `skip_check`: the
    /// migration tool plans and holds accounts itself.
    #[serde(rename_all = "PascalCase")]
    StartRestore {
        account: String,
        owner: String,
        backup_id: String,
        mode: RestoreMode,
        #[serde(default)]
        skip_check: bool,
        generation: i64,
    },
    /// Lists the account's backups and job states. Read-only.
    #[serde(rename_all = "PascalCase")]
    ListBackups {
        account: String,
        owner: String,
        #[serde(default)]
        with_result: Option<String>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    DeleteBackup {
        account: String,
        owner: String,
        backup_id: String,
        generation: i64,
    },
    /// Takes a backup file the panel placed in the incoming folder (for
    /// example one copied from an old server) as a new backup of the account.
    #[serde(rename_all = "PascalCase")]
    ImportBackupFile {
        account: String,
        owner: String,
        file_name: String,
        generation: i64,
    },
    /// Scheduled off-server backups: where they go, when, and how long they
    /// are kept. The agent checks the target before saving.
    #[serde(rename_all = "PascalCase")]
    ConfigureOffsiteBackup {
        owner: String,
        spec: OffsiteSpec,
        generation: i64,
    },
    /// Starts the nightly off-server backup now.
    #[serde(rename_all = "PascalCase")]
    RunOffsiteBackup { owner: String, generation: i64 },
    /// Off-server backup settings (without secrets) and the last run. Read-only.
    #[serde(rename_all = "PascalCase")]
    OffsiteStatus { owner: String, generation: i64 },
    /// One account's off-server backups. Read-only.
    #[serde(rename_all = "PascalCase")]
    ListOffsiteSnapshots {
        account: String,
        owner: String,
        generation: i64,
    },
    /// Disk use, failed services and the mail queue, for the panel's alerts.
    /// Read-only.
    #[serde(rename_all = "PascalCase")]
    HostHealth { owner: String, generation: i64 },
    /// Hands one alert message to the local mail system. Changes nothing.
    #[serde(rename_all = "PascalCase")]
    SendAlertMail {
        owner: String,
        to: Vec<String>,
        subject: String,
        body: String,
        /// The sender's name: a hosting company's own. Empty for CocoPanel.
        #[serde(default)]
        from_name: String,
        generation: i64,
    },
    /// Runs the administrator's null-route script ([`crate::nullroute`]) for
    /// blocked addresses that came and went. Without any it only looks at
    /// the script. The panel keeps the list, so this bypasses generations.
    #[serde(rename_all = "PascalCase")]
    NullRoute {
        owner: String,
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
        generation: i64,
    },
    /// Publishes the DNS-01 answers of a domain whose DNS zone this server
    /// hosts, as `_acme-challenge` TXT; no values remove them. The record
    /// goes only into PowerDNS, never into the zone file, and nothing else
    /// changes, so this bypasses generations.
    #[serde(rename_all = "PascalCase")]
    SetAcmeChallenge {
        account: String,
        owner: String,
        domain: String,
        #[serde(default)]
        values: Vec<String>,
        generation: i64,
    },
    /// A domain's protected folders, hotlink protection, blocked addresses
    /// and error pages. Replaces what the domain had.
    #[serde(rename_all = "PascalCase")]
    ConfigureWebProtection {
        account: String,
        owner: String,
        domain: String,
        settings: crate::webprotect::DomainWebSettings,
        generation: i64,
    },
    /// Whether a domain's mail is handled here (local) or by another server
    /// (remote: not a local mail domain, so mail sent from here follows its
    /// MX). cPanel's "Email Routing".
    #[serde(rename_all = "PascalCase")]
    ConfigureMailRouting {
        account: String,
        owner: String,
        domain: String,
        remote: bool,
        generation: i64,
    },
    /// Gives an account IP addresses of its own, in place of those it had;
    /// none takes them away. Its sites answer there too, and mail of the
    /// domains named leaves from there.
    #[serde(rename_all = "PascalCase")]
    ConfigureAddresses {
        account: String,
        owner: String,
        addresses: crate::addresses::AccountAddresses,
        generation: i64,
    },
    /// Creates a domain's DNS zone from the server's template (SOA, NS, CAA,
    /// and every record mail needs). Refused when the domain already has a
    /// zone here.
    #[serde(rename_all = "PascalCase")]
    CreateDefaultZone {
        account: String,
        owner: String,
        domain: String,
        template: crate::zonetemplate::ZoneTemplate,
        generation: i64,
    },
    /// Signs a hosted zone with DNSSEC, or stops signing it. Answers the DS
    /// records to give the registrar.
    #[serde(rename_all = "PascalCase")]
    ConfigureDnssec {
        account: String,
        owner: String,
        domain: String,
        enabled: bool,
        generation: i64,
    },
    /// A signed zone's DS records. Read-only.
    #[serde(rename_all = "PascalCase")]
    DnssecDs {
        account: String,
        owner: String,
        domain: String,
        generation: i64,
    },
    /// A signed zone's keys as PowerDNS has them, and the TTLs a key
    /// rollover waits for. Read-only.
    #[serde(rename_all = "PascalCase")]
    DnssecKeys {
        account: String,
        owner: String,
        domain: String,
        generation: i64,
    },
    /// One step of a key rollover in a signed zone: add a key (published,
    /// not signing), activate one (retiring another), deactivate, unpublish
    /// or remove one. Keys live only in PowerDNS and the record does not
    /// change, so this bypasses generations; `dnssec::plan_key_op` keeps
    /// each step safe.
    #[serde(rename_all = "PascalCase")]
    DnssecKey {
        account: String,
        owner: String,
        domain: String,
        key_op: crate::dnssec::KeyOp,
        #[serde(default)]
        key_id: Option<u32>,
        #[serde(default)]
        retire: Option<u32>,
        generation: i64,
    },
    /// Signs a hosted zone with the keys a backup brought, when it has no
    /// keys here yet. A zone already signed here keeps its own keys.
    #[serde(rename_all = "PascalCase")]
    ImportDnssecKeys {
        account: String,
        owner: String,
        domain: String,
        keys: Vec<crate::dnssec::KeyMaterial>,
        generation: i64,
    },
    /// Lets the panel's web terminal log in to the account over SSH once:
    /// a short-lived ed25519 key from localhost only.
    #[serde(rename_all = "PascalCase")]
    TerminalKey {
        account: String,
        owner: String,
        public_key: String,
        generation: i64,
    },
    /// Replaces an account's apps (Node.js, Python, Rust, Laravel, sites of
    /// plain files and containers).
    #[serde(rename_all = "PascalCase")]
    ConfigureApps {
        account: String,
        owner: String,
        apps: Vec<crate::apps::AppSpec>,
        generation: i64,
    },
    /// Runs one of an account's apps: start, stop, restart, status, logs,
    /// install (its dependencies and build) or run (`args`: one command of
    /// the app). The last two work in the background; install-status and
    /// run-status say how they went.
    #[serde(rename_all = "PascalCase")]
    AppAction {
        account: String,
        owner: String,
        name: String,
        verb: String,
        #[serde(default)]
        args: Vec<String>,
        generation: i64,
    },
    /// The account's WordPress sites (see [`crate::wordpress`]): `find` lists
    /// them; with `Domain` and `Path`, `info` reads one, `password` gives its
    /// `User` a new password and `task` starts `Task`; `task-status` shows
    /// the account's last task.
    #[serde(rename_all = "PascalCase")]
    WordpressAction {
        account: String,
        owner: String,
        verb: String,
        #[serde(default)]
        domain: String,
        #[serde(default)]
        path: String,
        #[serde(default)]
        task: Option<crate::wordpress::WpTask>,
        #[serde(default)]
        user: Option<u64>,
        generation: i64,
    },
    /// The account's logins to image registries: lists them, or keeps one
    /// (`Registry` with `Username` and `Password`) or forgets it (`Registry`
    /// alone). They stay in the account's home.
    #[serde(rename_all = "PascalCase")]
    RegistryLogin {
        account: String,
        owner: String,
        #[serde(default)]
        registry: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        generation: i64,
    },
    /// One Git deployment step in the account's home, run as the account's
    /// user: key (its deploy key), clone, pull, deploy (a branch's files
    /// into a folder) or status.
    #[serde(rename_all = "PascalCase")]
    GitOp {
        account: String,
        owner: String,
        op: String,
        #[serde(default)]
        path: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        branch: Option<String>,
        #[serde(default)]
        target: Option<String>,
        generation: i64,
    },
    /// Makes sure the account's file manager answers: writes its socket and
    /// service units again and opens the socket. The panel asks for it when
    /// it cannot connect. Changes nothing in the account.
    #[serde(rename_all = "PascalCase")]
    OpenFiles {
        account: String,
        owner: String,
        generation: i64,
    },
    /// Everything the owner can see and set for the account: domains with
    /// their settings, databases, cron jobs, FTP logins, limits. Read-only,
    /// and without passwords or keys.
    #[serde(rename_all = "PascalCase")]
    AccountDetails {
        account: String,
        owner: String,
        generation: i64,
    },
    /// Changes what a site's owner can set for one domain: its folder, PHP
    /// version and settings, HTTPS and `www` redirects, upload size and so
    /// on. What is left out stays as it is.
    #[serde(rename_all = "PascalCase")]
    ConfigureSite {
        account: String,
        owner: String,
        domain: String,
        changes: crate::sitesettings::SiteChanges,
        generation: i64,
    },
    /// The account's cron jobs on the running system. `status`: when each
    /// last ran, how it ended, and when it runs next. `run`: starts one
    /// now. `log`: what one printed lately. Changes no settings.
    #[serde(rename_all = "PascalCase")]
    CronAction {
        account: String,
        owner: String,
        verb: String,
        #[serde(default)]
        name: Option<String>,
        generation: i64,
    },
    /// The records of one of the account's DNS zones, as the name server
    /// has them now. Read-only.
    #[serde(rename_all = "PascalCase")]
    DnsZoneRecords {
        account: String,
        owner: String,
        domain: String,
        generation: i64,
    },
    /// Adds, changes or deletes one FTP login; the others keep their
    /// passwords.
    #[serde(rename_all = "PascalCase")]
    ManageFtp {
        account: String,
        owner: String,
        change: crate::ftp::FtpChange,
        generation: i64,
    },
    /// The last lines of one of the account's web logs. Read-only.
    #[serde(rename_all = "PascalCase")]
    AccountLogs {
        account: String,
        owner: String,
        /// access, error or php
        kind: String,
        lines: u32,
        generation: i64,
    },
    /// Visitor statistics from the account's access log. Read-only.
    #[serde(rename_all = "PascalCase")]
    AccountStats {
        account: String,
        owner: String,
        #[serde(default)]
        domain: Option<String>,
        /// Days of history (up to 400); 0 for the last two logs only.
        #[serde(default)]
        days: u32,
        generation: i64,
    },
    /// The state of the services the panel manages. Read-only.
    #[serde(rename_all = "PascalCase")]
    ServiceStatus { owner: String, generation: i64 },
    /// Starts, stops, restarts or reloads one managed service.
    #[serde(rename_all = "PascalCase")]
    ServiceAction {
        owner: String,
        unit: String,
        verb: ServiceVerb,
        generation: i64,
    },
    /// A managed service's recent log lines. Read-only.
    #[serde(rename_all = "PascalCase")]
    ServiceLogs {
        owner: String,
        unit: String,
        lines: u32,
        generation: i64,
    },
    /// The busiest processes: every one, or one account's. Read-only.
    #[serde(rename_all = "PascalCase")]
    ProcessList {
        owner: String,
        #[serde(default)]
        account: Option<String>,
        generation: i64,
    },
    /// Stops a process of a hosting account (never a system one).
    #[serde(rename_all = "PascalCase")]
    KillProcess {
        owner: String,
        #[serde(default)]
        account: Option<String>,
        pid: u32,
        generation: i64,
    },
    /// Each account's disk, database and traffic use, for the panel and
    /// billing systems. Brings the traffic counters up to date.
    #[serde(rename_all = "PascalCase")]
    AccountUsage { owner: String, generation: i64 },
    /// Zone transfers to secondary name servers, for the whole server.
    /// Every hosted zone follows in a background job.
    #[serde(rename_all = "PascalCase")]
    ConfigureDnsTransfers {
        owner: String,
        spec: crate::dnstransfer::DnsTransfers,
        generation: i64,
    },
    /// Adds or changes a hosting plan (cPanel's package). Accounts on it get
    /// the new limits from a background job.
    #[serde(rename_all = "PascalCase")]
    SavePlan {
        owner: String,
        name: String,
        plan: crate::policy::PlanPolicy,
        generation: i64,
    },
    /// Deletes a plan no account uses.
    #[serde(rename_all = "PascalCase")]
    DeletePlan {
        owner: String,
        name: String,
        generation: i64,
    },
    /// The hosting plans and their limits, for billing systems. Read-only.
    #[serde(rename_all = "PascalCase")]
    ListPlans { owner: String, generation: i64 },
    /// Installs the server's own certificate (hostname and panel addresses)
    /// for the management web server, and for Postfix and Dovecot on mail
    /// hostnames without a certificate of their own.
    #[serde(rename_all = "PascalCase")]
    InstallHostCertificate {
        owner: String,
        cert_pem: String,
        key_pem: String,
        generation: i64,
    },
    /// Copies an off-server backup back to this server as a local backup of
    /// the account, ready to check and restore.
    #[serde(rename_all = "PascalCase")]
    FetchOffsiteSnapshot {
        account: String,
        owner: String,
        snapshot_id: String,
        generation: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceVerb {
    Start,
    Stop,
    Restart,
    Reload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MalwareFileOp {
    Quarantine,
    Restore,
    /// Remove injected code if the rest of the file scans clean; otherwise quarantine.
    Clean,
}

impl AgentRequest {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.is_empty() || data.len() > MAX_REQUEST_BYTES {
            return Err("request size out of bounds".into());
        }
        let req: Self = serde_json::from_slice(data)?;
        Ok(req)
    }

    pub fn account(&self) -> &str {
        match self {
            AgentRequest::CreateAccount { account, .. }
            | AgentRequest::SuspendAccount { account, .. }
            | AgentRequest::ResumeAccount { account, .. }
            | AgentRequest::TerminateAccount { account, .. }
            | AgentRequest::ChangePlan { account, .. }
            | AgentRequest::SetPassword { account, .. }
            | AgentRequest::ConfigureWeb { account, .. }
            | AgentRequest::AddDomain { account, .. }
            | AgentRequest::RemoveDomain { account, .. }
            | AgentRequest::InstallTlsCertificate { account, .. }
            | AgentRequest::ProvisionDatabase { account, .. }
            | AgentRequest::DropDatabase { account, .. }
            | AgentRequest::ConfigureCron { account, .. }
            | AgentRequest::ConfigureSsh { account, .. }
            | AgentRequest::ConfigureFtp { account, .. }
            | AgentRequest::ConfigureMail { account, .. }
            | AgentRequest::ConfigureDnsZone { account, .. }
            | AgentRequest::EnforceDbQuota { account, .. }
            | AgentRequest::ConfigureMailPolicy { account, .. }
            | AgentRequest::ManageMailEntry { account, .. }
            | AgentRequest::WebmailSsoTicket { account, .. }
            | AgentRequest::ImportMail { account, .. }
            | AgentRequest::MailImportStatus { account, .. }
            | AgentRequest::DiagnoseMail { account, .. }
            | AgentRequest::MailQueueAction { account, .. }
            | AgentRequest::ConfigurePhpGuard { account, .. }
            | AgentRequest::ScanMalware { account, .. }
            | AgentRequest::MalwareFileAction { account, .. }
            | AgentRequest::StartBackup { account, .. }
            | AgentRequest::StartRestore { account, .. }
            | AgentRequest::ListBackups { account, .. }
            | AgentRequest::DeleteBackup { account, .. }
            | AgentRequest::ImportBackupFile { account, .. }
            | AgentRequest::ListOffsiteSnapshots { account, .. }
            | AgentRequest::FetchOffsiteSnapshot { account, .. }
            | AgentRequest::SetAcmeChallenge { account, .. }
            | AgentRequest::ConfigureMailRouting { account, .. }
            | AgentRequest::ConfigureAddresses { account, .. }
            | AgentRequest::ConfigureWebProtection { account, .. }
            | AgentRequest::AccountLogs { account, .. }
            | AgentRequest::OpenFiles { account, .. }
            | AgentRequest::AccountDetails { account, .. }
            | AgentRequest::CronAction { account, .. }
            | AgentRequest::DnsZoneRecords { account, .. }
            | AgentRequest::ConfigureSite { account, .. }
            | AgentRequest::ManageFtp { account, .. }
            | AgentRequest::GitOp { account, .. }
            | AgentRequest::ConfigureApps { account, .. }
            | AgentRequest::AppAction { account, .. }
            | AgentRequest::WordpressAction { account, .. }
            | AgentRequest::RegistryLogin { account, .. }
            | AgentRequest::TerminalKey { account, .. }
            | AgentRequest::AccountStats { account, .. }
            | AgentRequest::CreateDefaultZone { account, .. }
            | AgentRequest::ConfigureDnssec { account, .. }
            | AgentRequest::DnssecDs { account, .. }
            | AgentRequest::DnssecKeys { account, .. }
            | AgentRequest::DnssecKey { account, .. }
            | AgentRequest::ImportDnssecKeys { account, .. }
            | AgentRequest::TraceMail { account, .. }
            | AgentRequest::ManageDav { account, .. }
            | AgentRequest::ConfigureMailFilters { account, .. } => account,
            AgentRequest::ApplyFirewall { .. }
            | AgentRequest::ConfirmFirewall { .. }
            | AgentRequest::UndoFirewall { .. }
            | AgentRequest::FirewallStatus { .. }
            | AgentRequest::UpdateCountries { .. } => "__host_firewall__",
            AgentRequest::ConfigureWaf { .. } => "__host_waf__",
            AgentRequest::SetUnderAttackAll { .. } => "__host_under_attack__",
            AgentRequest::NullRoute { .. } => "__host_null_route__",
            AgentRequest::ConfigureSpamFilter { .. } => "__host_spam__",
            AgentRequest::ConfigureOffsiteBackup { .. }
            | AgentRequest::RunOffsiteBackup { .. }
            | AgentRequest::OffsiteStatus { .. } => "__host_offsite__",
            AgentRequest::HostHealth { .. } | AgentRequest::SendAlertMail { .. } => {
                "__host_health__"
            }
            AgentRequest::ApplyHostTuning { .. } => "__host_tuning__",
            AgentRequest::InstallHostCertificate { .. } => "__host_tls__",
            AgentRequest::ListPlans { .. }
            | AgentRequest::SavePlan { .. }
            | AgentRequest::DeletePlan { .. } => "__host_plans__",
            AgentRequest::ConfigureDnsTransfers { .. } => "__host_dns_transfers__",
            AgentRequest::AccountUsage { .. } => "__host_usage__",
            AgentRequest::ServiceStatus { .. }
            | AgentRequest::ServiceAction { .. }
            | AgentRequest::ServiceLogs { .. } => "__host_services__",
            AgentRequest::ProcessList { account, .. }
            | AgentRequest::KillProcess { account, .. } => {
                account.as_deref().unwrap_or("__host_processes__")
            }
            AgentRequest::CreateSnapshot { account, .. } => {
                account.as_deref().unwrap_or("__system_snapshot__")
            }
        }
    }

    pub fn owner(&self) -> &str {
        match self {
            AgentRequest::CreateAccount { owner, .. }
            | AgentRequest::SuspendAccount { owner, .. }
            | AgentRequest::ResumeAccount { owner, .. }
            | AgentRequest::TerminateAccount { owner, .. }
            | AgentRequest::ChangePlan { owner, .. }
            | AgentRequest::SetPassword { owner, .. }
            | AgentRequest::ConfigureWeb { owner, .. }
            | AgentRequest::AddDomain { owner, .. }
            | AgentRequest::RemoveDomain { owner, .. }
            | AgentRequest::InstallTlsCertificate { owner, .. }
            | AgentRequest::ProvisionDatabase { owner, .. }
            | AgentRequest::DropDatabase { owner, .. }
            | AgentRequest::ConfigureCron { owner, .. }
            | AgentRequest::ConfigureSsh { owner, .. }
            | AgentRequest::ApplyFirewall { owner, .. }
            | AgentRequest::ConfirmFirewall { owner, .. }
            | AgentRequest::UndoFirewall { owner, .. }
            | AgentRequest::FirewallStatus { owner, .. }
            | AgentRequest::UpdateCountries { owner, .. }
            | AgentRequest::ConfigureFtp { owner, .. }
            | AgentRequest::ConfigureMail { owner, .. }
            | AgentRequest::ConfigureDnsZone { owner, .. }
            | AgentRequest::CreateSnapshot { owner, .. }
            | AgentRequest::EnforceDbQuota { owner, .. }
            | AgentRequest::ConfigureMailPolicy { owner, .. }
            | AgentRequest::ManageMailEntry { owner, .. }
            | AgentRequest::WebmailSsoTicket { owner, .. }
            | AgentRequest::ImportMail { owner, .. }
            | AgentRequest::MailImportStatus { owner, .. }
            | AgentRequest::DiagnoseMail { owner, .. }
            | AgentRequest::MailQueueAction { owner, .. }
            | AgentRequest::ApplyHostTuning { owner, .. }
            | AgentRequest::ConfigureWaf { owner, .. }
            | AgentRequest::SetUnderAttackAll { owner, .. }
            | AgentRequest::ConfigureSpamFilter { owner, .. }
            | AgentRequest::ConfigurePhpGuard { owner, .. }
            | AgentRequest::ScanMalware { owner, .. }
            | AgentRequest::MalwareFileAction { owner, .. }
            | AgentRequest::StartBackup { owner, .. }
            | AgentRequest::StartRestore { owner, .. }
            | AgentRequest::ListBackups { owner, .. }
            | AgentRequest::DeleteBackup { owner, .. }
            | AgentRequest::ImportBackupFile { owner, .. }
            | AgentRequest::ConfigureOffsiteBackup { owner, .. }
            | AgentRequest::RunOffsiteBackup { owner, .. }
            | AgentRequest::OffsiteStatus { owner, .. }
            | AgentRequest::HostHealth { owner, .. }
            | AgentRequest::SendAlertMail { owner, .. }
            | AgentRequest::NullRoute { owner, .. }
            | AgentRequest::ListOffsiteSnapshots { owner, .. }
            | AgentRequest::FetchOffsiteSnapshot { owner, .. }
            | AgentRequest::SetAcmeChallenge { owner, .. }
            | AgentRequest::InstallHostCertificate { owner, .. }
            | AgentRequest::ListPlans { owner, .. }
            | AgentRequest::SavePlan { owner, .. }
            | AgentRequest::ConfigureDnsTransfers { owner, .. }
            | AgentRequest::DeletePlan { owner, .. }
            | AgentRequest::ConfigureMailRouting { owner, .. }
            | AgentRequest::ConfigureAddresses { owner, .. }
            | AgentRequest::ConfigureWebProtection { owner, .. }
            | AgentRequest::AccountLogs { owner, .. }
            | AgentRequest::OpenFiles { owner, .. }
            | AgentRequest::AccountDetails { owner, .. }
            | AgentRequest::CronAction { owner, .. }
            | AgentRequest::DnsZoneRecords { owner, .. }
            | AgentRequest::ConfigureSite { owner, .. }
            | AgentRequest::ManageFtp { owner, .. }
            | AgentRequest::GitOp { owner, .. }
            | AgentRequest::ConfigureApps { owner, .. }
            | AgentRequest::AppAction { owner, .. }
            | AgentRequest::WordpressAction { owner, .. }
            | AgentRequest::RegistryLogin { owner, .. }
            | AgentRequest::TerminalKey { owner, .. }
            | AgentRequest::AccountStats { owner, .. }
            | AgentRequest::AccountUsage { owner, .. }
            | AgentRequest::ServiceStatus { owner, .. }
            | AgentRequest::ServiceAction { owner, .. }
            | AgentRequest::ServiceLogs { owner, .. }
            | AgentRequest::ProcessList { owner, .. }
            | AgentRequest::KillProcess { owner, .. }
            | AgentRequest::CreateDefaultZone { owner, .. }
            | AgentRequest::ConfigureDnssec { owner, .. }
            | AgentRequest::DnssecDs { owner, .. }
            | AgentRequest::DnssecKeys { owner, .. }
            | AgentRequest::DnssecKey { owner, .. }
            | AgentRequest::ImportDnssecKeys { owner, .. }
            | AgentRequest::TraceMail { owner, .. }
            | AgentRequest::ManageDav { owner, .. }
            | AgentRequest::ConfigureMailFilters { owner, .. } => owner,
        }
    }

    pub fn generation(&self) -> i64 {
        match self {
            AgentRequest::CreateAccount { generation, .. }
            | AgentRequest::SuspendAccount { generation, .. }
            | AgentRequest::ResumeAccount { generation, .. }
            | AgentRequest::TerminateAccount { generation, .. }
            | AgentRequest::ChangePlan { generation, .. }
            | AgentRequest::SetPassword { generation, .. }
            | AgentRequest::ConfigureWeb { generation, .. }
            | AgentRequest::AddDomain { generation, .. }
            | AgentRequest::RemoveDomain { generation, .. }
            | AgentRequest::InstallTlsCertificate { generation, .. }
            | AgentRequest::ProvisionDatabase { generation, .. }
            | AgentRequest::DropDatabase { generation, .. }
            | AgentRequest::ConfigureCron { generation, .. }
            | AgentRequest::ConfigureSsh { generation, .. }
            | AgentRequest::ApplyFirewall { generation, .. }
            | AgentRequest::ConfirmFirewall { generation, .. }
            | AgentRequest::UndoFirewall { generation, .. }
            | AgentRequest::FirewallStatus { generation, .. }
            | AgentRequest::UpdateCountries { generation, .. }
            | AgentRequest::ConfigureFtp { generation, .. }
            | AgentRequest::ConfigureMail { generation, .. }
            | AgentRequest::ConfigureDnsZone { generation, .. }
            | AgentRequest::CreateSnapshot { generation, .. }
            | AgentRequest::EnforceDbQuota { generation, .. }
            | AgentRequest::ConfigureMailPolicy { generation, .. }
            | AgentRequest::ManageMailEntry { generation, .. }
            | AgentRequest::WebmailSsoTicket { generation, .. }
            | AgentRequest::ImportMail { generation, .. }
            | AgentRequest::MailImportStatus { generation, .. }
            | AgentRequest::DiagnoseMail { generation, .. }
            | AgentRequest::MailQueueAction { generation, .. }
            | AgentRequest::ApplyHostTuning { generation, .. }
            | AgentRequest::ConfigureWaf { generation, .. }
            | AgentRequest::SetUnderAttackAll { generation, .. }
            | AgentRequest::ConfigureSpamFilter { generation, .. }
            | AgentRequest::ConfigurePhpGuard { generation, .. }
            | AgentRequest::ScanMalware { generation, .. }
            | AgentRequest::MalwareFileAction { generation, .. }
            | AgentRequest::StartBackup { generation, .. }
            | AgentRequest::StartRestore { generation, .. }
            | AgentRequest::ListBackups { generation, .. }
            | AgentRequest::DeleteBackup { generation, .. }
            | AgentRequest::ImportBackupFile { generation, .. }
            | AgentRequest::ConfigureOffsiteBackup { generation, .. }
            | AgentRequest::RunOffsiteBackup { generation, .. }
            | AgentRequest::OffsiteStatus { generation, .. }
            | AgentRequest::HostHealth { generation, .. }
            | AgentRequest::SendAlertMail { generation, .. }
            | AgentRequest::NullRoute { generation, .. }
            | AgentRequest::ListOffsiteSnapshots { generation, .. }
            | AgentRequest::FetchOffsiteSnapshot { generation, .. }
            | AgentRequest::SetAcmeChallenge { generation, .. }
            | AgentRequest::InstallHostCertificate { generation, .. }
            | AgentRequest::ListPlans { generation, .. }
            | AgentRequest::SavePlan { generation, .. }
            | AgentRequest::ConfigureDnsTransfers { generation, .. }
            | AgentRequest::DeletePlan { generation, .. }
            | AgentRequest::ConfigureMailRouting { generation, .. }
            | AgentRequest::ConfigureAddresses { generation, .. }
            | AgentRequest::ConfigureWebProtection { generation, .. }
            | AgentRequest::AccountLogs { generation, .. }
            | AgentRequest::OpenFiles { generation, .. }
            | AgentRequest::AccountDetails { generation, .. }
            | AgentRequest::CronAction { generation, .. }
            | AgentRequest::DnsZoneRecords { generation, .. }
            | AgentRequest::ConfigureSite { generation, .. }
            | AgentRequest::ManageFtp { generation, .. }
            | AgentRequest::GitOp { generation, .. }
            | AgentRequest::ConfigureApps { generation, .. }
            | AgentRequest::AppAction { generation, .. }
            | AgentRequest::WordpressAction { generation, .. }
            | AgentRequest::RegistryLogin { generation, .. }
            | AgentRequest::TerminalKey { generation, .. }
            | AgentRequest::AccountStats { generation, .. }
            | AgentRequest::AccountUsage { generation, .. }
            | AgentRequest::ServiceStatus { generation, .. }
            | AgentRequest::ServiceAction { generation, .. }
            | AgentRequest::ServiceLogs { generation, .. }
            | AgentRequest::ProcessList { generation, .. }
            | AgentRequest::KillProcess { generation, .. }
            | AgentRequest::CreateDefaultZone { generation, .. }
            | AgentRequest::ConfigureDnssec { generation, .. }
            | AgentRequest::DnssecDs { generation, .. }
            | AgentRequest::DnssecKeys { generation, .. }
            | AgentRequest::DnssecKey { generation, .. }
            | AgentRequest::ImportDnssecKeys { generation, .. }
            | AgentRequest::TraceMail { generation, .. }
            | AgentRequest::ManageDav { generation, .. }
            | AgentRequest::ConfigureMailFilters { generation, .. } => *generation,
        }
    }

    pub fn op_name(&self) -> &'static str {
        match self {
            AgentRequest::CreateAccount { .. } => "create-account",
            AgentRequest::SuspendAccount { .. } => "suspend-account",
            AgentRequest::ResumeAccount { .. } => "resume-account",
            AgentRequest::TerminateAccount { .. } => "terminate-account",
            AgentRequest::ChangePlan { .. } => "change-plan",
            AgentRequest::SetPassword { .. } => "set-password",
            AgentRequest::ConfigureWeb { .. } => "configure-web",
            AgentRequest::AddDomain { .. } => "add-domain",
            AgentRequest::RemoveDomain { .. } => "remove-domain",
            AgentRequest::InstallTlsCertificate { .. } => "install-tls",
            AgentRequest::ProvisionDatabase { .. } => "provision-database",
            AgentRequest::DropDatabase { .. } => "drop-database",
            AgentRequest::ConfigureCron { .. } => "configure-cron",
            AgentRequest::ConfigureSsh { .. } => "configure-ssh",
            AgentRequest::ApplyFirewall { .. } => "apply-firewall",
            AgentRequest::ConfirmFirewall { .. } => "confirm-firewall",
            AgentRequest::UndoFirewall { .. } => "undo-firewall",
            AgentRequest::FirewallStatus { .. } => "firewall-status",
            AgentRequest::UpdateCountries { .. } => "update-countries",
            AgentRequest::ConfigureFtp { .. } => "configure-ftp",
            AgentRequest::ConfigureMail { .. } => "configure-mail",
            AgentRequest::ConfigureDnsZone { .. } => "configure-dns-zone",
            AgentRequest::CreateSnapshot { .. } => "create-snapshot",
            AgentRequest::EnforceDbQuota { .. } => "enforce-db-quota",
            AgentRequest::ConfigureMailPolicy { .. } => "configure-mail-policy",
            AgentRequest::ManageMailEntry { .. } => "manage-mail-entry",
            AgentRequest::WebmailSsoTicket { .. } => "webmail-sso-ticket",
            AgentRequest::ImportMail { .. } => "import-mail",
            AgentRequest::MailImportStatus { .. } => "mail-import-status",
            AgentRequest::DiagnoseMail { .. } => "diagnose-mail",
            AgentRequest::MailQueueAction { .. } => "mail-queue-action",
            AgentRequest::ApplyHostTuning { .. } => "apply-host-tuning",
            AgentRequest::ConfigureWaf { .. } => "configure-waf",
            AgentRequest::SetUnderAttackAll { .. } => "set-under-attack-all",
            AgentRequest::ConfigureSpamFilter { .. } => "configure-spam-filter",
            AgentRequest::ConfigurePhpGuard { .. } => "configure-php-guard",
            AgentRequest::ScanMalware { .. } => "scan-malware",
            AgentRequest::MalwareFileAction { .. } => "malware-file-action",
            AgentRequest::StartBackup { .. } => "start-backup",
            AgentRequest::StartRestore { .. } => "start-restore",
            AgentRequest::ListBackups { .. } => "list-backups",
            AgentRequest::DeleteBackup { .. } => "delete-backup",
            AgentRequest::ImportBackupFile { .. } => "import-backup-file",
            AgentRequest::ConfigureOffsiteBackup { .. } => "configure-offsite-backup",
            AgentRequest::RunOffsiteBackup { .. } => "run-offsite-backup",
            AgentRequest::OffsiteStatus { .. } => "offsite-status",
            AgentRequest::HostHealth { .. } => "host-health",
            AgentRequest::SendAlertMail { .. } => "send-alert-mail",
            AgentRequest::NullRoute { .. } => "null-route",
            AgentRequest::ListOffsiteSnapshots { .. } => "list-offsite-snapshots",
            AgentRequest::FetchOffsiteSnapshot { .. } => "fetch-offsite-snapshot",
            AgentRequest::SetAcmeChallenge { .. } => "set-acme-challenge",
            AgentRequest::InstallHostCertificate { .. } => "install-host-certificate",
            AgentRequest::ListPlans { .. } => "list-plans",
            AgentRequest::SavePlan { .. } => "save-plan",
            AgentRequest::ConfigureDnsTransfers { .. } => "configure-dns-transfers",
            AgentRequest::DeletePlan { .. } => "delete-plan",
            AgentRequest::ConfigureMailRouting { .. } => "configure-mail-routing",
            AgentRequest::ConfigureAddresses { .. } => "configure-addresses",
            AgentRequest::ConfigureWebProtection { .. } => "configure-web-protection",
            AgentRequest::AccountLogs { .. } => "account-logs",
            AgentRequest::OpenFiles { .. } => "open-files",
            AgentRequest::AccountDetails { .. } => "account-details",
            AgentRequest::CronAction { .. } => "cron-action",
            AgentRequest::DnsZoneRecords { .. } => "dns-zone-records",
            AgentRequest::ConfigureSite { .. } => "configure-site",
            AgentRequest::ManageFtp { .. } => "manage-ftp",
            AgentRequest::GitOp { .. } => "git-op",
            AgentRequest::ConfigureApps { .. } => "configure-apps",
            AgentRequest::AppAction { .. } => "app-action",
            AgentRequest::WordpressAction { .. } => "wordpress-action",
            AgentRequest::RegistryLogin { .. } => "registry-login",
            AgentRequest::TerminalKey { .. } => "terminal-key",
            AgentRequest::AccountStats { .. } => "account-stats",
            AgentRequest::AccountUsage { .. } => "account-usage",
            AgentRequest::ServiceStatus { .. } => "service-status",
            AgentRequest::ServiceAction { .. } => "service-action",
            AgentRequest::ServiceLogs { .. } => "service-logs",
            AgentRequest::ProcessList { .. } => "process-list",
            AgentRequest::KillProcess { .. } => "kill-process",
            AgentRequest::CreateDefaultZone { .. } => "create-default-zone",
            AgentRequest::ConfigureDnssec { .. } => "configure-dnssec",
            AgentRequest::DnssecDs { .. } => "dnssec-ds",
            AgentRequest::DnssecKeys { .. } => "dnssec-keys",
            AgentRequest::DnssecKey { .. } => "dnssec-key",
            AgentRequest::ImportDnssecKeys { .. } => "import-dnssec-keys",
            AgentRequest::TraceMail { .. } => "trace-mail",
            AgentRequest::ManageDav { .. } => "manage-dav",
            AgentRequest::ConfigureMailFilters { .. } => "configure-mail-filters",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    pub account: String,
    pub owner: String,
    pub uid: u32,
    pub project: u32,
    pub plan: String,
    pub status: String,
    pub generation: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MailEntryAction {
    UpsertMailbox,
    DeleteMailbox,
    SyncForwarders,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MailControlAction {
    ReleaseQueue,
    DeleteQueue,
    FlushQueue,
    HoldAccountOutbound,
    UnholdAccountOutbound,
    TrainHam,
    TrainSpam,
    EnsureDkimKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<AccountSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl AgentResponse {
    pub fn ok(account: Option<AccountSummary>) -> Self {
        Self {
            ok: true,
            error: None,
            account,
            details: None,
        }
    }

    pub fn ok_with_details(account: Option<AccountSummary>, details: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            account,
            details: Some(details),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            account: None,
            details: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tagged_requests() {
        let json = br#"{
            "Action": "create-account",
            "Account": "alice",
            "Owner": "seller",
            "UID": 40000,
            "Project": 100000,
            "Domain": "alice.example.test",
            "Plan": "starter",
            "PhpVersion": "8.4",
            "Generation": 1
        }"#;
        let req = AgentRequest::parse(json).unwrap();
        assert_eq!(req.op_name(), "create-account");
        assert_eq!(req.account(), "alice");
        assert_eq!(req.generation(), 1);
    }

    #[test]
    fn parses_security_requests() {
        let waf = br#"{"Action":"configure-waf","Owner":"root","Generation":3,
            "Spec":{"DefaultMode":"on","CrsDir":"/usr/share/coco/crs/4.10.0","CrsVersion":"4.10.0",
            "Domains":[{"Domain":"blog.example","Mode":"detect-only","Cms":["wordpress"]}]}}"#;
        let req = AgentRequest::parse(waf).unwrap();
        assert_eq!(
            (req.op_name(), req.account()),
            ("configure-waf", "__host_waf__")
        );
        let php =
            br#"{"Action":"configure-php-guard","Account":"alice","Owner":"seller","Generation":4,
            "Policy":{"Mode":"enforce","Profile":"strict","AllowFunctions":["exec"]}}"#;
        assert_eq!(
            AgentRequest::parse(php).unwrap().op_name(),
            "configure-php-guard"
        );
        let act =
            br#"{"Action":"malware-file-action","Account":"alice","Owner":"seller","Generation":5,
            "FileAction":"quarantine","Path":"public_html/x.php"}"#;
        assert_eq!(AgentRequest::parse(act).unwrap().account(), "alice");
        let bad = br#"{"Action":"scan-malware","Account":"alice","Owner":"seller","Generation":6,"Path":"x"}"#;
        assert!(AgentRequest::parse(bad).is_err());
    }

    /// The exact JSON the Go panel client produces (internal/panelapi/security_test.go).
    #[test]
    fn parses_go_client_security_requests() {
        let cases: [(&str, &str, &str); 4] = [
            (
                r#"{"Action":"configure-waf","Owner":"root","Spec":{"DefaultMode":"on","CrsDir":"/usr/share/coco/crs/4.10.0","CrsVersion":"4.10.0","Domains":[{"Domain":"blog.example","Mode":"detect-only","Cms":["wordpress"],"Exclusions":[{"RuleId":942100,"PathPrefix":"/wp-admin/post.php","Target":"ARGS:content"}]}]},"Generation":7}"#,
                "configure-waf",
                "__host_waf__",
            ),
            (
                r#"{"Action":"configure-php-guard","Account":"alice","Owner":"seller1","Policy":{"Mode":"enforce","Profile":"strict","AllowFunctions":["exec"]},"Generation":8}"#,
                "configure-php-guard",
                "alice",
            ),
            (
                r#"{"Action":"scan-malware","Account":"alice","Owner":"seller1","Generation":9}"#,
                "scan-malware",
                "alice",
            ),
            (
                r#"{"Action":"malware-file-action","Account":"alice","Owner":"seller1","FileAction":"restore","QuarantineId":"1700000000-abcdef012345","Generation":10}"#,
                "malware-file-action",
                "alice",
            ),
        ];
        for (json, op, account) in cases {
            let req = AgentRequest::parse(json.as_bytes()).unwrap();
            assert_eq!((req.op_name(), req.account()), (op, account));
        }
    }

    /// The exact JSON the Go panel client produces for under-attack mode
    /// (internal/panelapi/underattack_test.go).
    #[test]
    fn parses_go_client_under_attack_requests() {
        // internal/panelapi/upstream_test.go.
        let hook = AgentRequest::parse(
            br#"{"Action":"null-route","Owner":"root","Add":["203.0.113.5"],"Remove":["2001:db8:1:2::/64"],"Generation":1}"#,
        )
        .unwrap();
        assert_eq!(
            (hook.op_name(), hook.account(), hook.owner()),
            ("null-route", "__host_null_route__", "root")
        );
        assert!(matches!(&hook, AgentRequest::NullRoute { add, remove, .. }
            if add.len() == 1 && remove.len() == 1));
        let all = AgentRequest::parse(
            br#"{"Action":"set-under-attack-all","Owner":"root","On":true,"Generation":7}"#,
        )
        .unwrap();
        assert_eq!(
            (all.op_name(), all.account(), all.owner(), all.generation()),
            ("set-under-attack-all", "__host_under_attack__", "root", 7)
        );
        assert!(matches!(
            all,
            AgentRequest::SetUnderAttackAll { on: true, .. }
        ));
        let site = AgentRequest::parse(
            br#"{"Action":"configure-web-protection","Account":"alice","Owner":"seller1","Domain":"shop.example","Settings":{"ProtectedDirs":[],"DenyIps":[],"ErrorPages":[],"UnderAttack":{"On":true,"ExemptPaths":["/api","/hooks/pay"]}},"Generation":9}"#,
        )
        .unwrap();
        let AgentRequest::ConfigureWebProtection { settings, .. } = &site else {
            panic!("wrong request");
        };
        settings.validate().unwrap();
        assert!(settings.under_attack_on());
        assert_eq!(settings.exempt_paths(), ["/api", "/hooks/pay"]);
        // Settings from a panel that does not know the mode.
        let before = AgentRequest::parse(
            br#"{"Action":"configure-web-protection","Account":"alice","Owner":"seller1","Domain":"shop.example","Settings":{"ProtectedDirs":[],"DenyIps":[],"ErrorPages":[]},"Generation":9}"#,
        )
        .unwrap();
        let AgentRequest::ConfigureWebProtection { settings, .. } = &before else {
            panic!("wrong request");
        };
        assert!(settings.under_attack.is_none());
        for bad in [
            r#"{"Action":"set-under-attack-all","Owner":"root","Generation":7}"#,
            r#"{"Action":"set-under-attack-all","Owner":"root","On":"yes","Generation":7}"#,
        ] {
            assert!(AgentRequest::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// The exact JSON the Go panel sends for backups (internal/panelapi/backups_test.go).
    #[test]
    fn parses_go_client_backup_requests() {
        for (json, op) in [
            (
                r#"{"Action":"start-backup","Account":"alice","Owner":"seller1","Format":"cpanel","Generation":11}"#,
                "start-backup",
            ),
            (
                r#"{"Action":"start-restore","Account":"alice","Owner":"seller1","BackupId":"20261214-100000","Mode":"inspect","Generation":12}"#,
                "start-restore",
            ),
            (
                r#"{"Action":"start-restore","Account":"alice","Owner":"seller1","BackupId":"imp-1","Mode":"unpack","SkipCheck":true,"Generation":18}"#,
                "start-restore",
            ),
            (
                r#"{"Action":"list-backups","Account":"alice","Owner":"seller1","WithResult":"20261214-100000","Generation":13}"#,
                "list-backups",
            ),
            (
                r#"{"Action":"delete-backup","Account":"alice","Owner":"seller1","BackupId":"20261214-100000","Generation":14}"#,
                "delete-backup",
            ),
            (
                r#"{"Action":"import-backup-file","Account":"alice","Owner":"seller1","FileName":"m1-alice.tar.zst","Generation":15}"#,
                "import-backup-file",
            ),
            (
                r#"{"Action":"trace-mail","Account":"alice","Owner":"seller1","Address":"info@alice.example","Peer":"@gmail.com","Hours":24,"Generation":16}"#,
                "trace-mail",
            ),
            (
                r#"{"Action":"configure-mail-filters","Account":"alice","Owner":"seller1","Email":"info@alice.example","Filters":{"Rules":[{"Field":"from","Op":"is","Value":"boss@corp.example","Action":"move","Target":"Work"}],"Autoreply":{"Enabled":true,"Subject":"Away","Message":"Back soon","Days":1,"Start":"","End":""}},"Generation":17}"#,
                "configure-mail-filters",
            ),
        ] {
            let req = AgentRequest::parse(json.as_bytes()).unwrap();
            assert_eq!((req.op_name(), req.account()), (op, "alice"));
        }
        // Only the migration tool (internal/remotemig) skips the check.
        let skips = |json: &str| match AgentRequest::parse(json.as_bytes()).unwrap() {
            AgentRequest::StartRestore { skip_check, .. } => skip_check,
            _ => panic!("wrong variant"),
        };
        assert!(!skips(
            r#"{"Action":"start-restore","Account":"alice","Owner":"seller1","BackupId":"20261214-100000","Mode":"unpack","Generation":19}"#
        ));
        assert!(skips(
            r#"{"Action":"start-restore","Account":"alice","Owner":"seller1","BackupId":"imp-1","Mode":"unpack","SkipCheck":true,"Generation":18}"#
        ));
    }

    /// The exact JSON the Go panel sends (internal/panelapi/gitdeploy.go).
    #[test]
    fn parses_go_client_git_requests() {
        let clone = r#"{"Action":"git-op","Account":"alice","Owner":"seller1","Op":"clone","Path":"repositories/site","Url":"https://git.example/site.git","Generation":4}"#;
        let req = AgentRequest::parse(clone.as_bytes()).unwrap();
        assert_eq!(
            (req.op_name(), req.account(), req.owner()),
            ("git-op", "alice", "seller1")
        );
        let deploy = r#"{"Action":"git-op","Account":"alice","Owner":"seller1","Op":"deploy","Path":"repositories/site","Branch":"origin/production","Target":"public_html","Generation":4}"#;
        match AgentRequest::parse(deploy.as_bytes()).unwrap() {
            AgentRequest::GitOp {
                branch,
                target,
                url,
                ..
            } => {
                assert_eq!(branch.as_deref(), Some("origin/production"));
                assert_eq!(target.as_deref(), Some("public_html"));
                assert!(url.is_none());
            }
            _ => panic!("wrong variant"),
        }
        let key =
            r#"{"Action":"git-op","Account":"alice","Owner":"seller1","Op":"key","Generation":4}"#;
        assert!(AgentRequest::parse(key.as_bytes()).is_ok());
    }

    /// The exact JSON the Go panel sends (internal/panelapi/calendars.go).
    #[test]
    fn parses_go_client_dav_requests() {
        let list = r#"{"Action":"manage-dav","Account":"alice","Owner":"seller1","Email":"info@alice.test","Op":"list","Generation":7}"#;
        let req = AgentRequest::parse(list.as_bytes()).unwrap();
        assert_eq!(
            (req.op_name(), req.account(), req.owner(), req.generation()),
            ("manage-dav", "alice", "seller1", 7)
        );
        let create = r##"{"Action":"manage-dav","Account":"alice","Owner":"seller1","Email":"info@alice.test","Op":"create","Kind":"addressbook","Id":"6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a","Name":"Team","Description":"","Color":"#3a87ad","Generation":7}"##;
        match AgentRequest::parse(create.as_bytes()).unwrap() {
            AgentRequest::ManageDav {
                op,
                kind,
                id,
                name,
                color,
                ..
            } => {
                assert_eq!(op, crate::dav::DavAction::Create);
                assert_eq!(kind, Some(crate::dav::DavKind::Addressbook));
                assert_eq!(id.as_deref(), Some("6f1c0b2e-8d4a-4c3e-9b7f-2a5d1e0c9b8a"));
                assert_eq!(
                    (name.as_deref(), color.as_deref()),
                    (Some("Team"), Some("#3a87ad"))
                );
            }
            _ => panic!("wrong variant"),
        }
        for bad in [
            r#"{"Action":"manage-dav","Account":"alice","Owner":"seller1","Email":"info@alice.test","Op":"rename","Generation":7}"#,
            r#"{"Action":"manage-dav","Account":"alice","Owner":"seller1","Email":"info@alice.test","Op":"list","Kind":"todo","Generation":7}"#,
            r#"{"Action":"manage-dav","Account":"alice","Owner":"seller1","Email":"info@alice.test","Op":"list","Path":"/etc","Generation":7}"#,
        ] {
            assert!(AgentRequest::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// The exact JSON the Go panel sends (internal/panelapi/senders_test.go).
    #[test]
    fn parses_go_client_spam_filter_request() {
        let json = r#"{"Action":"configure-spam-filter","Owner":"root","Spec":{"SpamhausDqsKey":"abcdefghijklmnop1234567890","ExtraBlocklists":["spamcop"],"GlobalAllow":["@partner.test"],"GlobalBlock":["192.0.2.7","@spam.test"]},"Generation":3}"#;
        let req = AgentRequest::parse(json.as_bytes()).unwrap();
        assert_eq!(
            (req.op_name(), req.account(), req.generation()),
            ("configure-spam-filter", "__host_spam__", 3)
        );
        match req {
            AgentRequest::ConfigureSpamFilter { spec, .. } => {
                assert_eq!(spec.global_block, vec!["192.0.2.7", "@spam.test"]);
                assert!(crate::spamfilter::render_spam_filter(&spec).is_ok());
            }
            _ => panic!("wrong variant"),
        }
    }

    /// The exact JSON the Go panel sends (internal/panelapi/offsite_test.go).
    #[test]
    fn parses_go_client_offsite_requests() {
        let json = r#"{"Action":"configure-offsite-backup","Owner":"root","Spec":{"Enabled":true,"Kind":"s3","Path":"web1","Host":"","Port":0,"User":"","Endpoint":"s3.example.com","Bucket":"acme-backups","Region":"eu-1","AccessKey":"AKIAEXAMPLE","SecretKey":"secret-key-1","Password":"correct-horse-battery-staple","ServerName":"","Time":"02:30","KeepDaily":7,"KeepWeekly":4,"KeepMonthly":6,"CpuPercent":50},"Generation":2}"#;
        let req = AgentRequest::parse(json.as_bytes()).unwrap();
        assert_eq!(
            (req.op_name(), req.account(), req.generation()),
            ("configure-offsite-backup", "__host_offsite__", 2)
        );
        let AgentRequest::ConfigureOffsiteBackup { spec, .. } = req else {
            panic!("wrong variant")
        };
        let cfg = crate::offsite::render(&spec, "/etc/coco/backup/ssh", "web1", &[]).unwrap();
        assert_eq!(
            cfg.repository,
            "s3:https://s3.example.com/acme-backups/web1"
        );

        for (json, op, account) in [
            (
                r#"{"Action":"run-offsite-backup","Owner":"root","Generation":3}"#,
                "run-offsite-backup",
                "__host_offsite__",
            ),
            (
                r#"{"Action":"offsite-status","Owner":"root","Generation":1}"#,
                "offsite-status",
                "__host_offsite__",
            ),
            (
                r#"{"Action":"host-health","Owner":"root","Generation":1}"#,
                "host-health",
                "__host_health__",
            ),
            (
                r#"{"Action":"send-alert-mail","Owner":"root","To":["ops@example.com"],"Subject":"CocoPanel web1: 1 new problem","Body":"Disk / is 91% full.","Generation":1}"#,
                "send-alert-mail",
                "__host_health__",
            ),
            (
                r#"{"Action":"send-alert-mail","Owner":"root","To":["ops@example.com"],"Subject":"Reset your panel password","Body":"x","FromName":"Müller Hosting","Generation":1}"#,
                "send-alert-mail",
                "__host_health__",
            ),
            (
                r#"{"Action":"list-offsite-snapshots","Account":"alice","Owner":"seller1","Generation":9}"#,
                "list-offsite-snapshots",
                "alice",
            ),
            (
                r#"{"Action":"set-acme-challenge","Account":"alice","Owner":"seller1","Domain":"alice.example","Values":["LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"],"Generation":9}"#,
                "set-acme-challenge",
                "alice",
            ),
            (
                r#"{"Action":"configure-mail-routing","Account":"alice","Owner":"seller1","Domain":"alice.example","Remote":true,"Generation":9}"#,
                "configure-mail-routing",
                "alice",
            ),
            (
                r#"{"Action":"configure-addresses","Account":"alice","Owner":"seller1","Addresses":{"Ipv4":"203.0.113.5","Ipv6":"2001:db8::5","MailDomains":["alice.example"],"Helo":"mail.alice.example"},"Generation":9}"#,
                "configure-addresses",
                "alice",
            ),
            (
                r#"{"Action":"configure-addresses","Account":"alice","Owner":"seller1","Addresses":{},"Generation":10}"#,
                "configure-addresses",
                "alice",
            ),
            (
                r#"{"Action":"service-action","Owner":"root","Unit":"nginx.service","Verb":"restart","Generation":1}"#,
                "service-action",
                "__host_services__",
            ),
            (
                r#"{"Action":"process-list","Owner":"seller1","Account":"alice","Generation":1}"#,
                "process-list",
                "alice",
            ),
            (
                r#"{"Action":"kill-process","Owner":"root","Pid":812,"Generation":1}"#,
                "kill-process",
                "__host_processes__",
            ),
            (
                r#"{"Action":"create-default-zone","Account":"alice","Owner":"seller1","Domain":"alice.example","Template":{"Nameservers":["ns1.host.example","ns2.host.example"],"Ipv4":"203.0.113.10","CaaIssuers":["letsencrypt.org"]},"Generation":9}"#,
                "create-default-zone",
                "alice",
            ),
            (
                r#"{"Action":"configure-dnssec","Account":"alice","Owner":"seller1","Domain":"alice.example","Enabled":true,"Generation":9}"#,
                "configure-dnssec",
                "alice",
            ),
            (
                r#"{"Action":"dnssec-ds","Account":"alice","Owner":"seller1","Domain":"alice.example","Generation":9}"#,
                "dnssec-ds",
                "alice",
            ),
            (
                r#"{"Action":"account-usage","Owner":"root","Generation":1}"#,
                "account-usage",
                "__host_usage__",
            ),
            (
                r#"{"Action":"list-plans","Owner":"root","Generation":1}"#,
                "list-plans",
                "__host_plans__",
            ),
            (
                r#"{"Action":"configure-dns-transfers","Owner":"root","Spec":{"Secondaries":["192.0.2.53"],"Catalog":"catalog.invalid","Tsig":true},"Generation":3}"#,
                "configure-dns-transfers",
                "__host_dns_transfers__",
            ),
            (
                r#"{"Action":"install-host-certificate","Owner":"root","CertPem":"x","KeyPem":"y","Generation":2}"#,
                "install-host-certificate",
                "__host_tls__",
            ),
            (
                r#"{"Action":"fetch-offsite-snapshot","Account":"alice","Owner":"seller1","SnapshotId":"0123abcd","Generation":9}"#,
                "fetch-offsite-snapshot",
                "alice",
            ),
        ] {
            let req = AgentRequest::parse(json.as_bytes()).unwrap();
            assert_eq!((req.op_name(), req.account()), (op, account), "{json}");
        }
    }

    /// The exact JSON the Go panel sends for DNSSEC keys
    /// (internal/agentclient/client_test.go).
    #[test]
    fn parses_go_client_dnssec_key_requests() {
        use crate::dnssec::KeyOp;
        let keys = r#"{"Action":"dnssec-keys","Account":"alice","Owner":"seller1","Domain":"alice.example.test","Generation":4}"#;
        let req = AgentRequest::parse(keys.as_bytes()).unwrap();
        assert_eq!(
            (req.op_name(), req.account(), req.owner(), req.generation()),
            ("dnssec-keys", "alice", "seller1", 4)
        );

        let step = r#"{"Action":"dnssec-key","Account":"alice","Owner":"seller1","Domain":"alice.example.test","KeyOp":"activate","KeyId":3,"Retire":2,"Generation":4}"#;
        let req = AgentRequest::parse(step.as_bytes()).unwrap();
        assert_eq!(req.op_name(), "dnssec-key");
        let AgentRequest::DnssecKey {
            key_op,
            key_id,
            retire,
            ..
        } = req
        else {
            panic!("wrong variant")
        };
        assert_eq!(
            (key_op, key_id, retire),
            (KeyOp::Activate, Some(3), Some(2))
        );

        let add = r#"{"Action":"dnssec-key","Account":"alice","Owner":"seller1","Domain":"alice.example.test","KeyOp":"add-zsk","Generation":4}"#;
        let AgentRequest::DnssecKey {
            key_op,
            key_id,
            retire,
            ..
        } = AgentRequest::parse(add.as_bytes()).unwrap()
        else {
            panic!("wrong variant")
        };
        assert_eq!((key_op, key_id, retire), (KeyOp::AddZsk, None, None));
        for op in ["add-ksk", "deactivate", "unpublish", "remove"] {
            let json = add.replace("add-zsk", op);
            assert!(AgentRequest::parse(json.as_bytes()).is_ok(), "{op}");
        }
        assert!(AgentRequest::parse(add.replace("add-zsk", "rollover").as_bytes()).is_err());

        let import = r#"{"Action":"import-dnssec-keys","Account":"alice","Owner":"seller1","Domain":"alice.example.test","Keys":[{"Flags":257,"Algorithm":13,"Active":true,"Published":true,"Private":"Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"}],"Generation":7}"#;
        let req = AgentRequest::parse(import.as_bytes()).unwrap();
        assert_eq!(
            (req.op_name(), req.account(), req.generation()),
            ("import-dnssec-keys", "alice", 7)
        );
        let AgentRequest::ImportDnssecKeys { keys, .. } = req else {
            panic!("wrong variant")
        };
        assert_eq!((keys[0].flags, keys[0].algorithm), (257, 13));
        crate::dnssec::validate_import(&keys).unwrap();
        // A key with a field the agent does not know is refused whole.
        let extra = import.replace(r#""Published":true"#, r#""Published":true,"Engine":"x""#);
        assert!(AgentRequest::parse(extra.as_bytes()).is_err());
    }

    /// The exact JSON the Go panel client produces (TestFirewallRequestsWire
    /// in internal/agentclient/client_test.go).
    #[test]
    fn parses_go_client_firewall_requests() {
        use crate::firewall::CountryScope;
        let apply = br#"{"Action":"apply-firewall","Owner":"root","Spec":{"SshPort":22,"UserPanelPort":2083,"AdminPanelPort":2087,"WebmailPort":2096,"AdminAllowCidrs":["203.0.113.0/24"],"TcpPorts":[25,80,443],"UdpPorts":[443],"EnableFtpPassive":true,"RestrictOutboundSmtp":false,"BlockedCountries":["CN","RU"],"CountryScope":"logins","CountryAllowCidrs":["198.51.100.0/24"]},"Label":"lockdown","ClientIp":"192.0.2.1","ClientPort":2087,"AcceptLockout":true,"Generation":0}"#;
        let req = AgentRequest::parse(apply).unwrap();
        assert_eq!(
            (req.op_name(), req.account(), req.owner()),
            ("apply-firewall", "__host_firewall__", "root")
        );
        let AgentRequest::ApplyFirewall {
            spec,
            label,
            client_ip,
            client_port,
            dry_run,
            accept_lockout,
            ..
        } = req
        else {
            panic!("wrong variant")
        };
        assert!(!spec.restrict_outbound_smtp && spec.enable_ftp_passive);
        assert_eq!(spec.blocked_countries, ["CN", "RU"]);
        assert_eq!(spec.country_scope, CountryScope::Logins);
        assert_eq!(spec.country_allow_cidrs, ["198.51.100.0/24"]);
        assert_eq!(spec.dav_port, 2080);
        assert_eq!(label.as_deref(), Some("lockdown"));
        assert_eq!(
            (client_ip.as_deref(), client_port),
            (Some("192.0.2.1"), Some(2087))
        );
        assert!(!dry_run && accept_lockout);

        // An empty spec takes the defaults, outgoing SMTP limited included.
        let dry =
            br#"{"Action":"apply-firewall","Owner":"root","Spec":{},"DryRun":true,"Generation":0}"#;
        let AgentRequest::ApplyFirewall {
            spec,
            dry_run,
            client_ip,
            ..
        } = AgentRequest::parse(dry).unwrap()
        else {
            panic!("wrong variant")
        };
        assert!(dry_run && client_ip.is_none() && spec.restrict_outbound_smtp);
        assert_eq!(
            (spec.ssh_port, spec.admin_panel_port, spec.country_scope),
            (22, 2087, CountryScope::All)
        );
        // What older panels sent still parses.
        let old =
            br#"{"Action":"apply-firewall","Owner":"root","Spec":{"SshPort":22},"Generation":3}"#;
        assert_eq!(AgentRequest::parse(old).unwrap().generation(), 3);

        let confirm = br#"{"Action":"confirm-firewall","Owner":"root","Trial":"00112233445566aa","ClientIp":"2001:db8::1","ClientPort":2087,"Generation":0}"#;
        let AgentRequest::ConfirmFirewall {
            trial,
            client_ip,
            client_port,
            ..
        } = AgentRequest::parse(confirm).unwrap()
        else {
            panic!("wrong variant")
        };
        assert_eq!(
            (trial.as_str(), client_ip.as_str(), client_port),
            ("00112233445566aa", "2001:db8::1", 2087)
        );
        let undo = br#"{"Action":"undo-firewall","Owner":"root","Trial":"00112233445566aa","Generation":0}"#;
        assert_eq!(
            AgentRequest::parse(undo).unwrap().op_name(),
            "undo-firewall"
        );
        for (json, op) in [
            (
                &br#"{"Action":"firewall-status","Owner":"root","Generation":1}"#[..],
                "firewall-status",
            ),
            (
                br#"{"Action":"update-countries","Owner":"root","Generation":1}"#,
                "update-countries",
            ),
        ] {
            let req = AgentRequest::parse(json).unwrap();
            assert_eq!((req.op_name(), req.account()), (op, "__host_firewall__"));
        }
        // A confirmation names its address; unknown fields are refused.
        assert!(AgentRequest::parse(
            br#"{"Action":"confirm-firewall","Owner":"root","Trial":"00112233445566aa","Generation":0}"#
        )
        .is_err());
        assert!(AgentRequest::parse(
            br#"{"Action":"undo-firewall","Owner":"root","Trial":"00112233445566aa","Force":true}"#
        )
        .is_err());
        assert!(AgentRequest::parse(
            br#"{"Action":"apply-firewall","Owner":"root","Spec":{"CountryScope":"web"}}"#
        )
        .is_err());
    }

    #[test]
    fn rejects_empty_or_oversized_requests() {
        assert!(AgentRequest::parse(b"").is_err());
        let big = vec![b' '; MAX_REQUEST_BYTES + 1];
        assert!(AgentRequest::parse(&big).is_err());
    }

    #[test]
    fn rejects_unknown_fields_in_variants() {
        let bad = br#"{
            "Action": "suspend-account",
            "Account": "alice",
            "Owner": "seller",
            "Generation": 2,
            "Unexpected": true
        }"#;
        assert!(AgentRequest::parse(bad).is_err());
    }
}
