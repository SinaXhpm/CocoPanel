use crate::containers::ContainerWorkloadSpec;
use crate::cron::CronJobSpec;
use crate::db::DbEngine;
use crate::dns::{DnsZone, IpRewritePlan};
use crate::firewall::FirewallSpec;
use crate::ftp::FtpAccountSpec;
use crate::mail::{MailForwarderSpec, MailSecurityPolicy, MailboxSpec};
use crate::policy::ShellMode;
use crate::quota::Billing;
use crate::tuning::{HostHardwareProfile, PinnedOverrides};
use crate::Result;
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
        #[serde(default)]
        force_https: bool,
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
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    ApplyFirewall {
        owner: String,
        spec: FirewallSpec,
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
    ConfigureContainers {
        account: String,
        owner: String,
        #[serde(default)]
        workloads: Vec<ContainerWorkloadSpec>,
        generation: i64,
    },
    #[serde(rename_all = "PascalCase")]
    EnforceDbQuota {
        account: String,
        owner: String,
        read_only: bool,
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
            | AgentRequest::ConfigureContainers { account, .. }
            | AgentRequest::EnforceDbQuota { account, .. }
            | AgentRequest::ConfigureMailPolicy { account, .. }
            | AgentRequest::ManageMailEntry { account, .. }
            | AgentRequest::DiagnoseMail { account, .. }
            | AgentRequest::MailQueueAction { account, .. } => account,
            AgentRequest::ApplyFirewall { .. } => "__host_firewall__",
            AgentRequest::ApplyHostTuning { .. } => "__host_tuning__",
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
            | AgentRequest::ConfigureFtp { owner, .. }
            | AgentRequest::ConfigureMail { owner, .. }
            | AgentRequest::ConfigureDnsZone { owner, .. }
            | AgentRequest::CreateSnapshot { owner, .. }
            | AgentRequest::ConfigureContainers { owner, .. }
            | AgentRequest::EnforceDbQuota { owner, .. }
            | AgentRequest::ConfigureMailPolicy { owner, .. }
            | AgentRequest::ManageMailEntry { owner, .. }
            | AgentRequest::DiagnoseMail { owner, .. }
            | AgentRequest::MailQueueAction { owner, .. }
            | AgentRequest::ApplyHostTuning { owner, .. } => owner,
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
            | AgentRequest::ConfigureFtp { generation, .. }
            | AgentRequest::ConfigureMail { generation, .. }
            | AgentRequest::ConfigureDnsZone { generation, .. }
            | AgentRequest::CreateSnapshot { generation, .. }
            | AgentRequest::ConfigureContainers { generation, .. }
            | AgentRequest::EnforceDbQuota { generation, .. }
            | AgentRequest::ConfigureMailPolicy { generation, .. }
            | AgentRequest::ManageMailEntry { generation, .. }
            | AgentRequest::DiagnoseMail { generation, .. }
            | AgentRequest::MailQueueAction { generation, .. }
            | AgentRequest::ApplyHostTuning { generation, .. } => *generation,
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
            AgentRequest::ConfigureFtp { .. } => "configure-ftp",
            AgentRequest::ConfigureMail { .. } => "configure-mail",
            AgentRequest::ConfigureDnsZone { .. } => "configure-dns-zone",
            AgentRequest::CreateSnapshot { .. } => "create-snapshot",
            AgentRequest::ConfigureContainers { .. } => "configure-containers",
            AgentRequest::EnforceDbQuota { .. } => "enforce-db-quota",
            AgentRequest::ConfigureMailPolicy { .. } => "configure-mail-policy",
            AgentRequest::ManageMailEntry { .. } => "manage-mail-entry",
            AgentRequest::DiagnoseMail { .. } => "diagnose-mail",
            AgentRequest::MailQueueAction { .. } => "mail-queue-action",
            AgentRequest::ApplyHostTuning { .. } => "apply-host-tuning",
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
