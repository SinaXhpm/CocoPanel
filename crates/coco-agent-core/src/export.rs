use crate::backup::SourceProduct;
use crate::cron::CronJobSpec;
use crate::db::DbEngine;
use crate::dns::{render_bind_zone, DnsZone};
use crate::mail::MailForwarderSpec;
use crate::policy::ShellMode;
use crate::protocol::DomainKind;
use crate::state::{AccountRecord, AccountStatus};
use crate::validate::validate_account_name;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Non-secret auxiliary host state supplied during account export (DNS zones, mail aliases, FTP hints).
#[derive(Debug, Clone, Default)]
pub struct ExportContext {
    pub contact_email: Option<String>,
    pub zones: Vec<DnsZone>,
    pub forwarders: Vec<MailForwarderSpec>,
    pub php_versions_map: BTreeMap<String, String>,
    pub source_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ExportedArchiveTree {
    pub product: SourceProduct,
    pub root_prefix: String,
    pub files: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

fn cpanel_shell_path(shell: ShellMode) -> &'static str {
    match shell {
        ShellMode::Jailed => "/usr/local/cpanel/bin/jailshell",
        ShellMode::Sftp => "/usr/sbin/nologin",
        ShellMode::None => "/usr/local/cpanel/bin/noshell",
    }
}

fn format_ea_php(ver: &str) -> String {
    format!("ea-php{}", ver.replace('.', ""))
}

fn format_cron_entry(job: &CronJobSpec) -> String {
    let args = if job.args.is_empty() {
        String::new()
    } else {
        format!(" {}", job.args.join(" "))
    };
    let sched = match job.schedule.as_str() {
        "hourly" => "@hourly",
        "daily" => "@daily",
        "weekly" => "@weekly",
        "monthly" => "@monthly",
        other => other,
    };
    format!("{sched} {}{args}", job.command)
}

/// Exports an CocoPanel `AccountRecord` (plus optional non-secret DNS/forwarder context)
/// into a standard cPanel `cpmove-<account>/` or DirectAdmin `backup/` file tree without secrets.
pub fn export_account_layout(
    product: SourceProduct,
    rec: &AccountRecord,
    ctx: &ExportContext,
) -> Result<ExportedArchiveTree> {
    validate_account_name(&rec.account)?;
    let mut warnings = Vec::new();
    let mut files = BTreeMap::new();

    if rec
        .databases
        .iter()
        .any(|d| matches!(d.engine, DbEngine::MariaDb | DbEngine::PostgreSql))
    {
        warnings.push(
            "database schema dumps and password hashes are omitted from metadata-only exports; run live dump before packaging"
                .to_string(),
        );
    }

    match product {
        SourceProduct::Cpanel => {
            let root = format!("cpmove-{}", rec.account);
            let version = ctx
                .source_version
                .clone()
                .unwrap_or_else(|| "11.122.0.99".to_string());
            files.insert(format!("{root}/version"), format!("{version}\n"));

            let mut cp_lines = vec![
                format!("DOMAIN={}", rec.domain),
                format!("OWNER={}", rec.owner),
                format!("PLAN={}", rec.plan),
                format!(
                    "SUSPENDED={}",
                    if rec.status == AccountStatus::Suspended {
                        1
                    } else {
                        0
                    }
                ),
                format!("SHELL={}", cpanel_shell_path(rec.shell)),
            ];
            if let Some(ref php) = rec.php_version {
                cp_lines.push(format!("PHP_VERSION={}", format_ea_php(php)));
            }
            if let Some(ref mail) = ctx.contact_email {
                cp_lines.push(format!("CONTACTEMAIL={mail}"));
            }
            files.insert(
                format!("{root}/cp/{}", rec.account),
                cp_lines.join("\n") + "\n",
            );
            files.insert(
                format!("{root}/shell"),
                format!("{}\n", cpanel_shell_path(rec.shell)),
            );

            let mut addons = Vec::new();
            let mut sds2 = Vec::new();
            let mut pds = Vec::new();

            for dom in rec.all_domains() {
                let mut ud = format!("documentroot: /home/{}/{}\n", rec.account, dom.docroot_rel);
                if let Some(ref ver) = dom.php_version {
                    ud.push_str(&format!("phpversion: {}\n", format_ea_php(ver)));
                }
                if dom.kind != DomainKind::Redirect {
                    files.insert(format!("{root}/userdata/{}", dom.domain), ud);
                }
                match dom.kind {
                    DomainKind::Main => {}
                    DomainKind::Addon => {
                        addons.push(format!(
                            "{}=/home/{}/{}",
                            dom.domain, rec.account, dom.docroot_rel
                        ));
                    }
                    DomainKind::Subdomain => {
                        sds2.push(format!(
                            "{}=/home/{}/{}",
                            dom.domain, rec.account, dom.docroot_rel
                        ));
                    }
                    DomainKind::Alias => {
                        pds.push(dom.domain);
                    }
                    DomainKind::Redirect => {
                        pds.push(dom.domain.clone());
                        warnings.push(format!(
                            "redirect domain `{}` exported as parked alias; configure target redirect post-import",
                            dom.domain
                        ));
                    }
                }
            }
            if !addons.is_empty() {
                files.insert(format!("{root}/addons"), addons.join("\n") + "\n");
            }
            if !sds2.is_empty() {
                files.insert(format!("{root}/sds2"), sds2.join("\n") + "\n");
            }
            if !pds.is_empty() {
                files.insert(format!("{root}/pds"), pds.join("\n") + "\n");
            }

            for zone in &ctx.zones {
                files.insert(
                    format!("{root}/dnszones/{}.db", zone.origin),
                    render_bind_zone(zone),
                );
            }

            if !ctx.forwarders.is_empty() {
                let mut by_dom: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for fwd in &ctx.forwarders {
                    if let Some((local, dom)) = fwd.source.split_once('@') {
                        let key = if local.is_empty() { "*" } else { local };
                        by_dom
                            .entry(dom.to_string())
                            .or_default()
                            .push(format!("{key}: {}", fwd.destinations.join(", ")));
                    }
                }
                for (dom, lines) in by_dom {
                    files.insert(format!("{root}/va/{dom}"), lines.join("\n") + "\n");
                }
            }

            if !rec.cron_jobs.is_empty() {
                let cron_body: Vec<String> = rec.cron_jobs.iter().map(format_cron_entry).collect();
                files.insert(
                    format!("{root}/cron/{}", rec.account),
                    cron_body.join("\n") + "\n",
                );
            }

            Ok(ExportedArchiveTree {
                product,
                root_prefix: root,
                files,
                warnings,
            })
        }
        SourceProduct::DirectAdmin => {
            let mut uconf = vec![
                format!("username={}", rec.account),
                format!("creator={}", rec.owner),
                format!("package={}", rec.plan),
                format!("domain={}", rec.domain),
                format!(
                    "suspended={}",
                    if rec.status == AccountStatus::Suspended {
                        "yes"
                    } else {
                        "no"
                    }
                ),
                format!(
                    "ssh={}",
                    if rec.shell == ShellMode::Jailed {
                        "ON"
                    } else {
                        "OFF"
                    }
                ),
            ];
            if let Some(ref php) = rec.php_version {
                uconf.push(format!("php1_release={php}"));
            }
            if let Some(ref mail) = ctx.contact_email {
                uconf.push(format!("email={mail}"));
            }
            files.insert("backup/user.conf".to_string(), uconf.join("\n") + "\n");

            let mut domain_list = vec![rec.domain.clone()];
            for dom in &rec.extra_domains {
                if matches!(dom.kind, DomainKind::Addon) && !domain_list.contains(&dom.domain) {
                    domain_list.push(dom.domain.clone());
                }
            }
            files.insert(
                "backup/domains.list".to_string(),
                domain_list.join("\n") + "\n",
            );

            for primary_dom in &domain_list {
                if let Some(entry) = rec
                    .all_domains()
                    .into_iter()
                    .find(|d| &d.domain == primary_dom)
                {
                    let mut dconf = vec![format!(
                        "docroot=/home/{}/{}",
                        rec.account, entry.docroot_rel
                    )];
                    if let Some(ref ver) = entry.php_version {
                        dconf.push(format!("php1_select={ver}"));
                    }
                    dconf.push(format!(
                        "force_ssl={}",
                        if entry.force_https { "yes" } else { "no" }
                    ));
                    files.insert(
                        format!("backup/{primary_dom}/domain.conf"),
                        dconf.join("\n") + "\n",
                    );
                }
            }

            let mut subs_by_parent: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut pointers = Vec::new();
            for dom in &rec.extra_domains {
                match dom.kind {
                    DomainKind::Subdomain => {
                        if let Some(parent) = domain_list
                            .iter()
                            .find(|p| dom.domain.ends_with(&format!(".{p}")))
                        {
                            let prefix = dom
                                .domain
                                .strip_suffix(&format!(".{parent}"))
                                .unwrap_or(&dom.domain);
                            subs_by_parent
                                .entry(parent.clone())
                                .or_default()
                                .push(prefix.to_string());
                        }
                    }
                    DomainKind::Alias => {
                        pointers.push(format!("{}=alias", dom.domain));
                    }
                    DomainKind::Redirect => {
                        pointers.push(format!("{}=pointer", dom.domain));
                    }
                    DomainKind::Main | DomainKind::Addon => {}
                }
            }
            for (parent, subs) in subs_by_parent {
                files.insert(
                    format!("backup/{parent}/subdomains.list"),
                    subs.join("\n") + "\n",
                );
            }
            if !pointers.is_empty() {
                files.insert(
                    format!("backup/{}/pointers.list", rec.domain),
                    pointers.join("\n") + "\n",
                );
            }

            for zone in &ctx.zones {
                files.insert(
                    format!("backup/{}/domain.db", zone.origin),
                    render_bind_zone(zone),
                );
            }

            if !ctx.forwarders.is_empty() {
                let mut by_dom: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for fwd in &ctx.forwarders {
                    if let Some((local, dom)) = fwd.source.split_once('@') {
                        let key = if local.is_empty() { "*" } else { local };
                        by_dom
                            .entry(dom.to_string())
                            .or_default()
                            .push(format!("{key}: {}", fwd.destinations.join(",")));
                    }
                }
                for (dom, lines) in by_dom {
                    files.insert(format!("backup/{dom}/aliases"), lines.join("\n") + "\n");
                }
            }

            if !rec.cron_jobs.is_empty() {
                let lines: Vec<String> = rec
                    .cron_jobs
                    .iter()
                    .enumerate()
                    .map(|(i, job)| format!("{}={}", i + 1, format_cron_entry(job)))
                    .collect();
                files.insert("backup/crontab.conf".to_string(), lines.join("\n") + "\n");
            }

            Ok(ExportedArchiveTree {
                product,
                root_prefix: "backup".to_string(),
                files,
                warnings,
            })
        }
    }
}

/// Validates domain list bounds cleanly during export round-trips (re-export guard helper).
pub fn verify_export_domain_bounds(rec: &AccountRecord, max_domains: u32) -> Result<()> {
    if rec.all_domains().len() > max_domains as usize {
        return Err("exported account domain count exceeds target plan MaxDomains".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{parse_bind_zone, IpRewritePlan};
    use crate::migrate::{build_migration_plan, ArchiveSourceInputs};
    use crate::state::DomainEntry;

    #[test]
    fn round_trips_account_through_cpanel_and_directadmin_exports() {
        let rec = AccountRecord {
            account: "alice".to_string(),
            owner: "seller".to_string(),
            uid: 40000,
            project: 100000,
            domain: "alice.example.test".to_string(),
            docroot_rel: "public_html".to_string(),
            plan: "starter".to_string(),
            shell: ShellMode::Jailed,
            php_version: Some("8.4".to_string()),
            htaccess: None,
            force_https: true,
            has_tls: true,
            extra_domains: vec![
                DomainEntry {
                    domain: "blog.alice.example.test".to_string(),
                    kind: DomainKind::Subdomain,
                    docroot_rel: "public_html/blog".to_string(),
                    php_version: Some("8.3".to_string()),
                    htaccess: None,
                    force_https: true,
                    has_tls: false,
                    redirect_target: None,
                    redirect_status: 301,
                },
                DomainEntry {
                    domain: "alice-parked.example.test".to_string(),
                    kind: DomainKind::Alias,
                    docroot_rel: "public_html".to_string(),
                    php_version: Some("8.4".to_string()),
                    htaccess: None,
                    force_https: false,
                    has_tls: false,
                    redirect_target: None,
                    redirect_status: 301,
                },
            ],
            databases: vec![],
            cron_jobs: vec![],
            apps: vec![],
            app_ports: Default::default(),
            ssh_keys_only: false,
            ftp_logins: vec![],
            mailbox_addresses: vec![],
            dns_zones: vec!["alice.example.test".to_string()],
            remote_mail_domains: vec![],
            addresses: Default::default(),
            dnssec_zones: vec![],
            web_settings: Default::default(),
            site_settings: Default::default(),
            db_read_only: false,
            mail_policy: Default::default(),
            php_guard: None,
            previous_uids: Vec::new(),
            status: AccountStatus::Active,
            suspend_reason: String::new(),
            keep_dns: false,
            generation: 4,
        };

        let zone = parse_bind_zone(
            "alice.example.test",
            "$TTL 3600\n@ IN SOA ns1.alice.example.test. hostmaster.alice.example.test. 1 3600 600 604800 300\n@ IN A 203.0.113.50\n",
        )
        .unwrap();
        let ctx = ExportContext {
            contact_email: Some("alice@example.test".to_string()),
            zones: vec![zone],
            forwarders: vec![MailForwarderSpec {
                source: "sales@alice.example.test".to_string(),
                destinations: vec!["alice@example.test".to_string()],
            }],
            ..ExportContext::default()
        };

        for product in [SourceProduct::Cpanel, SourceProduct::DirectAdmin] {
            let exported = export_account_layout(product, &rec, &ctx).unwrap();
            let inputs = ArchiveSourceInputs {
                product: None,
                version_hint: None,
                tree_paths: exported.files.keys().cloned().collect(),
                files: exported.files,
            };
            let reimported = build_migration_plan(
                "alice",
                "seller",
                "pre-mig-roundtrip-01",
                &["8.4".to_string(), "8.3".to_string()],
                &IpRewritePlan::default(),
                &inputs,
            )
            .unwrap();
            assert_eq!(reimported.settings.source_product, product);
            assert_eq!(reimported.primary_domain, "alice.example.test");
            assert_eq!(reimported.domains.len(), 3);
            assert_eq!(reimported.dns_zones.len(), 1);
            assert_eq!(reimported.forwarders.len(), 1);
        }
    }
}
