use crate::cli::{parse_args, CliMode};
use crate::exec::{probe_nss, run_timeout};
use crate::fs_ops::{
    ensure_owned_dir, ensure_run_base, load_etc_file, load_root_file, prepare_account_storage,
    read_optional_regular_bounded, remove_account_storage, remove_domain_tls_dir,
    remove_web_access_state, verify_ext4_prjquota, write_authorized_keys_body,
    write_web_access_state,
};
use crate::scanner::scan_document_root;
use crate::store::{
    backup_agent_db_to, load_firewall_ruleset, load_snapshot, open_state, record_applied,
    record_failed, record_planned,
};
use crate::tx::ConfigTransaction;
use adios_agent_core::account_backup::RestoreMode;
use adios_agent_core::db::{
    parse_db_sizes_tsv, render_db_usage_query_sql, render_drop_sql, sum_account_db_bytes, DbEngine,
};
use adios_agent_core::mail::{
    diagnose_mail_deliverability, parse_postqueue_json_lines, render_combined_postfix_maps,
    render_sender_maps, AccountMailMaps, DeliverabilityInput, MailSecurityPolicy,
};
use adios_agent_core::policy::AgentPolicy;
use adios_agent_core::protocol::{
    AgentRequest, AgentResponse, DomainKind, MailControlAction, MalwareFileOp, MAX_REQUEST_BYTES,
};
use adios_agent_core::render::{AccountPaths, CronUnitPaths};
use adios_agent_core::snapshot::{
    plan_snapshot_paths, PreMigrationSnapshotManifest, SnapshotScope,
};
use adios_agent_core::spamfilter::RenderedSpamFilter;
use adios_agent_core::state::{
    plan_mutation, render_configs, AccountRecord, AccountStatus, MutationKind, PlannedMutation,
    RenderedConfigs, RenderedContainerUnit, StoreSnapshot,
};
use adios_agent_core::usage::{
    build_account_usage, parse_cgroup_cpu_stat, parse_cgroup_io_stat, parse_cgroup_memory_events,
    parse_cgroup_u64, parse_repquota_csv, sum_nginx_access_log_bytes, AccountUsageInput,
    AccountUsageReport, CgroupSliceUsage,
};
use adios_agent_core::Result;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{chown, Gid, Uid};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::fs::DirBuilder;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::UNIX_EPOCH;
use std::time::{Duration, Instant};

fn receive_request(expected_uid: u32) -> Result<AgentRequest> {
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    socket.peer_addr()?;
    if getsockopt(&socket, PeerCredentials)?.uid() != expected_uid {
        return Err("unauthorized Unix peer".into());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        socket.set_read_timeout(Some(
            deadline
                .checked_duration_since(Instant::now())
                .ok_or("request timed out")?,
        ))?;
        let n = socket.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if data.len() + n > MAX_REQUEST_BYTES {
            return Err("request too large".into());
        }
        data.extend_from_slice(&buf[..n]);
    }
    AgentRequest::parse(&data)
}

fn verify_nss_identity(
    deadline: Instant,
    account: &str,
    uid: u32,
    allow_existing_exact: bool,
) -> Result<bool> {
    let nsswitch = load_etc_file(Path::new("/etc/nsswitch.conf"), 64 << 10)?;
    let passwd = load_etc_file(Path::new("/etc/passwd"), 4 << 20)?;
    let group = load_etc_file(Path::new("/etc/group"), 4 << 20)?;

    let local = adios_agent_core::validate::check_local_identity_databases(
        &nsswitch,
        &passwd,
        &group,
        account,
        uid,
        allow_existing_exact,
    )?;

    if !probe_nss(deadline, "passwd", &local.known_passwd_uid)? {
        return Err("NSS passwd failed to resolve known UID".into());
    }
    if !probe_nss(deadline, "group", &local.known_group_gid)? {
        return Err("NSS group failed to resolve known GID".into());
    }

    let uid_str = uid.to_string();
    let user_name_found = probe_nss(deadline, "passwd", account)?;
    let user_uid_found = probe_nss(deadline, "passwd", &uid_str)?;
    let grp_name_found = probe_nss(deadline, "group", account)?;
    let grp_gid_found = probe_nss(deadline, "group", &uid_str)?;

    if local.already_provisioned_exact {
        if !(user_name_found && user_uid_found && grp_name_found && grp_gid_found) {
            return Err("NSS inconsistency during interrupted creation recovery".into());
        }
        return Ok(true);
    }
    if user_name_found || user_uid_found || grp_name_found || grp_gid_found {
        return Err("NSS already reports reserved account or UID/GID".into());
    }
    Ok(false)
}

// The checkers open log, pid and temp paths. Run them with exactly the
// tenant's credentials so all accesses and newly created files belong to it.
fn test_tenant_config(deadline: Instant, uid: u32, program: &str, args: &[&str]) -> Result<()> {
    let uid = uid.to_string();
    let mut command = vec![
        "--reuid",
        &uid,
        "--regid",
        &uid,
        "--clear-groups",
        "--no-new-privs",
        "--",
        program,
    ];
    command.extend_from_slice(args);
    run_timeout(deadline, "/usr/bin/setpriv", &command, None)?;
    Ok(())
}

fn set_project_quota(
    deadline: Instant,
    dev: &str,
    project: u32,
    disk_mib: u32,
    inodes: u32,
) -> Result<()> {
    run_timeout(
        deadline,
        "/usr/sbin/setquota",
        &[
            "-P",
            &project.to_string(),
            "0",
            &(u64::from(disk_mib) * 1024).to_string(),
            "0",
            &inodes.to_string(),
            dev,
        ],
        None,
    )?;
    Ok(())
}

fn set_account_password(deadline: Instant, account: &str, password_hash: &str) -> Result<()> {
    let payload = format!("{account}:{password_hash}\n");
    run_timeout(
        deadline,
        "/usr/sbin/chpasswd",
        &["-e"],
        Some(payload.as_bytes()),
    )?;
    Ok(())
}

fn run_db_sql(deadline: Instant, engine: DbEngine, sql: &str) -> Result<()> {
    match engine {
        DbEngine::MariaDb => {
            run_timeout(deadline, "/usr/bin/mariadb", &[], Some(sql.as_bytes()))?;
        }
        DbEngine::PostgreSql => {
            run_timeout(
                deadline,
                "/usr/sbin/runuser",
                &[
                    "-u",
                    "postgres",
                    "--",
                    "/usr/bin/psql",
                    "-v",
                    "ON_ERROR_STOP=1",
                ],
                Some(sql.as_bytes()),
            )?;
        }
    }
    Ok(())
}

fn apply_firewall_tx(deadline: Instant, policy: &AgentPolicy, ruleset: &str) -> Result<()> {
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        tx.write_atomic(&policy.firewall_path, ruleset.as_bytes(), 0o600)?;
        if policy.manage_firewall {
            run_timeout(
                deadline,
                "/usr/sbin/nft",
                &["-c", "-f", &policy.firewall_path],
                None,
            )?;
            run_timeout(
                deadline,
                "/usr/sbin/nft",
                &["-f", &policy.firewall_path],
                None,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

fn apply_waf_tx(deadline: Instant, policy: &AgentPolicy, rules: &str, snippet: &str) -> Result<()> {
    if let Some(dir) = Path::new(&policy.waf_audit_log).parent() {
        // The nginx master opens the audit log as root before dropping
        // privileges. The guard daemon reads it through Debian's static `adm`
        // log group (GID 4); setgid keeps new files in that group.
        fs::create_dir_all(dir)?;
        std::os::unix::fs::chown(dir, Some(0), Some(4))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o2750))?;
    }
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        tx.write_atomic(&policy.waf_rules_path, rules.as_bytes(), 0o644)?;
        tx.write_atomic(&policy.waf_nginx_snippet_path, snippet.as_bytes(), 0o644)?;
        if policy.manage_services {
            run_timeout(
                deadline,
                "/usr/sbin/nginx",
                &["-t", "-c", &policy.customer_nginx_conf],
                None,
            )?;
            run_timeout(
                deadline,
                "/usr/bin/systemctl",
                &["reload", &policy.customer_nginx_unit],
                None,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

/// Runs `adios-guard` as the account's own user, in the account's slice, with
/// no network and only the home visible. Scans get the home read-only.
fn run_tenant_guard(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
    writable: bool,
    args: &[&str],
) -> Result<serde_json::Value> {
    let uid = format!("--uid={}", rec.uid);
    let gid = format!("--gid={}", rec.uid);
    let slice = format!("--slice={}", paths.slice_name);
    let bind = format!("--property=BindPaths={}", paths.home_dir);
    let access = if writable {
        format!("--property=ReadWritePaths={}", paths.home_dir)
    } else {
        format!("--property=ReadOnlyPaths={}", paths.home_dir)
    };
    let mut cmd: Vec<&str> = vec![
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        &uid,
        &gid,
        &slice,
        "--property=NoNewPrivileges=yes",
        "--property=PrivateNetwork=yes",
        "--property=PrivateTmp=yes",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=tmpfs",
        &bind,
        &access,
        "--property=Nice=10",
        "--property=IOSchedulingClass=idle",
        "--",
        &policy.guard_bin,
    ];
    cmd.extend_from_slice(args);
    let out = run_timeout(deadline, "/usr/bin/systemd-run", &cmd, None)?;
    serde_json::from_str(&out).map_err(|_| "malware helper returned invalid output".into())
}

/// Reports whether each PHP version of the account has Snuffleupagus loaded.
fn php_guard_status(deadline: Instant, cfg: &RenderedConfigs) -> serde_json::Value {
    let mut loaded = serde_json::Map::new();
    for pool in &cfg.php_pools {
        let bin = format!("/usr/sbin/php-fpm{}", pool.paths.version);
        let present = run_timeout(deadline, &bin, &["-m"], None)
            .map(|out| {
                out.lines()
                    .any(|l| l.trim().eq_ignore_ascii_case("snuffleupagus"))
            })
            .unwrap_or(false);
        loaded.insert(pool.paths.version.clone(), serde_json::Value::Bool(present));
    }
    serde_json::json!({
        "rules_written": cfg.php_guard_rules.is_some(),
        "extension_loaded": loaded,
    })
}

fn prepare_docroots_for_record(
    deadline: Instant,
    policy: &AgentPolicy,
    paths: &AccountPaths,
    rec: &AccountRecord,
    ssh_keys: &[String],
) -> Result<()> {
    let all_doms = rec.all_domains();
    let docroots: Vec<&str> = all_doms
        .iter()
        .filter(|d| d.kind != DomainKind::Redirect)
        .map(|d| d.docroot_rel.as_str())
        .collect();
    prepare_account_storage(
        deadline,
        &policy.home_base,
        paths,
        &docroots,
        rec.uid,
        rec.project,
        ssh_keys,
    )
}

fn apply_configs_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    cfg: &RenderedConfigs,
    start_or_reload: bool,
    tls_material: Option<(&str, &str, &str)>,
    removed_cron: &[CronUnitPaths],
) -> Result<()> {
    ensure_run_base(&policy.run_base)?;
    if policy.manage_services {
        ensure_owned_dir(Path::new(&cfg.paths.run_dir), rec.uid, rec.uid, 0o710)?;
    }

    let mut tx = ConfigTransaction::default();
    let result = (|| -> Result<()> {
        tx.write_atomic(&cfg.paths.slice_unit_path, cfg.slice_unit.as_bytes(), 0o644)?;
        tx.write_atomic(
            &cfg.paths.user_slice_dropin_path,
            cfg.user_slice_dropin.as_bytes(),
            0o644,
        )?;
        tx.write_atomic(
            &cfg.paths.sandbox_manifest_path,
            cfg.sandbox_manifest.as_bytes(),
            0o644,
        )?;
        // Written before the pools are tested, so `php-fpm -t` checks the rules too.
        if let Some(rules) = &cfg.php_guard_rules {
            tx.write_atomic(&cfg.paths.php_guard_rules_path, rules.as_bytes(), 0o644)?;
        }

        if let Some((domain, cert_pem, key_pem)) = tls_material {
            let (cert_path, key_path) = cfg.paths.tls_cert_and_key(domain);
            tx.write_atomic(&cert_path, cert_pem.as_bytes(), 0o644)?;
            tx.write_atomic(&key_path, key_pem.as_bytes(), 0o600)?;
        }

        for pool in &cfg.php_pools {
            tx.write_atomic(&pool.paths.conf_path, pool.pool_conf.as_bytes(), 0o644)?;
            if policy.manage_services {
                let bin = format!("/usr/sbin/php-fpm{}", pool.paths.version);
                test_tenant_config(
                    deadline,
                    rec.uid,
                    &bin,
                    &["-t", "-y", &pool.paths.conf_path],
                )?;
            }
            tx.write_atomic(
                &pool.paths.service_path,
                pool.service_unit.as_bytes(),
                0o644,
            )?;
        }

        tx.write_atomic(
            &cfg.paths.account_nginx_conf_path,
            cfg.account_nginx_conf.as_bytes(),
            0o644,
        )?;
        if policy.manage_services {
            test_tenant_config(
                deadline,
                rec.uid,
                "/usr/sbin/nginx",
                &[
                    "-e",
                    "stderr",
                    "-t",
                    "-c",
                    &cfg.paths.account_nginx_conf_path,
                ],
            )?;
        }
        tx.write_atomic(
            &cfg.paths.web_service_path,
            cfg.account_nginx_service.as_bytes(),
            0o644,
        )?;
        tx.write_atomic(
            &cfg.paths.customer_vhost_path,
            cfg.customer_vhost.as_bytes(),
            0o644,
        )?;
        tx.write_atomic(
            &cfg.paths.sshd_dropin_path,
            cfg.sshd_dropin.as_bytes(),
            0o644,
        )?;
        if policy.manage_ssh {
            run_timeout(deadline, "/usr/sbin/sshd", &["-t"], None)?;
        }

        for (unit_paths, svc_body, timer_body) in &cfg.cron_units {
            tx.write_atomic(&unit_paths.service_path, svc_body.as_bytes(), 0o644)?;
            tx.write_atomic(&unit_paths.timer_path, timer_body.as_bytes(), 0o644)?;
        }
        for old in removed_cron {
            if policy.manage_services {
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["disable", "--now", &old.timer_name],
                    None,
                );
            }
            tx.remove_if_exists(&old.timer_path)?;
            tx.remove_if_exists(&old.service_path)?;
        }

        if policy.manage_services {
            run_timeout(
                deadline,
                "/usr/sbin/nginx",
                &["-t", "-c", &policy.customer_nginx_conf],
                None,
            )?;
            run_timeout(deadline, "/usr/bin/systemctl", &["daemon-reload"], None)?;
            if policy.manage_ssh {
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["reload-or-restart", "ssh.service"],
                    None,
                );
            }
            if start_or_reload {
                run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["start", &cfg.paths.slice_name],
                    None,
                )?;
                for pool in &cfg.php_pools {
                    run_timeout(
                        deadline,
                        "/usr/bin/systemctl",
                        &["reload-or-restart", &pool.paths.service_name],
                        None,
                    )?;
                }
                run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["reload-or-restart", &cfg.paths.web_service_name],
                    None,
                )?;
                run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["reload-or-restart", &policy.customer_nginx_unit],
                    None,
                )?;
                for (unit_paths, _, _) in &cfg.cron_units {
                    run_timeout(
                        deadline,
                        "/usr/bin/systemctl",
                        &["enable", "--now", &unit_paths.timer_name],
                        None,
                    )?;
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = result {
        let _ = tx.rollback();
        if policy.manage_services {
            let _ = run_timeout(
                Instant::now() + Duration::from_secs(5),
                "/usr/bin/systemctl",
                &["daemon-reload"],
                None,
            );
        }
        return Err(err);
    }
    Ok(())
}

fn stop_account_services(
    deadline: Instant,
    policy: &AgentPolicy,
    paths: &AccountPaths,
) -> Result<()> {
    if !policy.manage_services {
        return Ok(());
    }
    for (svc_name, _) in &paths.container_units {
        let _ = run_timeout(deadline, "/usr/bin/systemctl", &["stop", svc_name], None);
    }
    for cron in &paths.cron_units {
        let _ = run_timeout(
            deadline,
            "/usr/bin/systemctl",
            &["stop", &cron.timer_name],
            None,
        );
    }
    let _ = run_timeout(
        deadline,
        "/usr/bin/systemctl",
        &["stop", &paths.web_service_name],
        None,
    );
    for pool in &paths.php_pools {
        let _ = run_timeout(
            deadline,
            "/usr/bin/systemctl",
            &["stop", &pool.service_name],
            None,
        );
    }
    let _ = run_timeout(
        deadline,
        "/usr/bin/systemctl",
        &["stop", &paths.slice_name],
        None,
    );
    Ok(())
}

fn ensure_os_identity(deadline: Instant, rec: &AccountRecord, paths: &AccountPaths) -> Result<()> {
    let existed = verify_nss_identity(deadline, &rec.account, rec.uid, true)?;
    let uid_str = rec.uid.to_string();
    if !existed {
        run_timeout(
            deadline,
            "/usr/sbin/groupadd",
            &["--gid", &uid_str, &rec.account],
            None,
        )?;
        run_timeout(
            deadline,
            "/usr/sbin/useradd",
            &[
                "--uid",
                &uid_str,
                "--gid",
                &uid_str,
                "--home-dir",
                &paths.home_dir,
                "--no-create-home",
                "--shell",
                rec.shell.login_shell_path(),
                &rec.account,
            ],
            None,
        )?;
    } else {
        run_timeout(
            deadline,
            "/usr/sbin/usermod",
            &["--shell", rec.shell.login_shell_path(), &rec.account],
            None,
        )?;
    }
    Ok(())
}

fn cleanup_terminated_account(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
) -> Result<()> {
    let dev = verify_ext4_prjquota(deadline, &policy.volume_uuid, &policy.home_base)?;
    stop_account_services(deadline, policy, paths)?;

    let mut tx = ConfigTransaction::default();
    let cfg_res = (|| -> Result<()> {
        tx.remove_if_exists(&paths.customer_vhost_path)?;
        tx.remove_if_exists(&paths.sshd_dropin_path)?;
        tx.remove_if_exists(&paths.web_service_path)?;
        tx.remove_if_exists(&paths.account_nginx_conf_path)?;
        tx.remove_if_exists(&paths.sandbox_manifest_path)?;
        for pool in &paths.php_pools {
            tx.remove_if_exists(&pool.service_path)?;
            tx.remove_if_exists(&pool.conf_path)?;
        }
        for (svc_name, _) in &paths.container_units {
            let _ = run_timeout(deadline, "/usr/bin/systemctl", &["stop", svc_name], None);
        }
        for cron in &paths.cron_units {
            if policy.manage_services {
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["disable", "--now", &cron.timer_name],
                    None,
                );
            }
            tx.remove_if_exists(&cron.timer_path)?;
            tx.remove_if_exists(&cron.service_path)?;
        }
        for (svc_name, svc_path) in &paths.container_units {
            if policy.manage_services {
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["disable", "--now", svc_name],
                    None,
                );
            }
            tx.remove_if_exists(svc_path)?;
        }
        tx.remove_if_exists(&paths.user_slice_dropin_path)?;
        tx.remove_if_exists(&paths.slice_unit_path)?;
        if policy.manage_services {
            run_timeout(
                deadline,
                "/usr/sbin/nginx",
                &["-t", "-c", &policy.customer_nginx_conf],
                None,
            )?;
            run_timeout(deadline, "/usr/bin/systemctl", &["daemon-reload"], None)?;
            if policy.manage_ssh {
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["reload-or-restart", "ssh.service"],
                    None,
                );
            }
            run_timeout(
                deadline,
                "/usr/bin/systemctl",
                &["reload-or-restart", &policy.customer_nginx_unit],
                None,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = cfg_res {
        let _ = tx.rollback();
        return Err(e);
    }

    for dom in rec.all_domains() {
        let _ = remove_domain_tls_dir(&policy.tls_dir, &dom.domain);
        if !rec.keep_dns && policy.manage_dns {
            let zone_path = Path::new(&policy.dns_zone_dir).join(format!("{}.zone", dom.domain));
            let _ = fs::remove_file(zone_path);
            let _ = run_timeout(
                deadline,
                "/usr/bin/pdnsutil",
                &["delete-zone", &dom.domain],
                None,
            );
        }
    }
    if policy.manage_ftp {
        let _ = apply_ftp_passwd_tx(deadline, policy, rec.uid, "");
    }
    if policy.manage_mail {
        let _ = replace_uid_scoped_passwd_lines(&policy.dovecot_passwd_file, rec.uid, "", 0o640);
        let vdir = Path::new(&policy.postfix_virtual_dir);
        for suffix in ["domains", "vmailbox", "valias"] {
            let _ = fs::remove_file(vdir.join(format!("{}.{suffix}", rec.account)));
            let _ = fs::remove_file(vdir.join(format!("{}.{suffix}.db", rec.account)));
        }
        let _ = fs::remove_file(
            Path::new(&policy.rspamd_local_dir).join(format!("adios_acct_{}.conf", rec.account)),
        );
        let _ = apply_postfix_sender_hold_tx(deadline, policy, &rec.account, "");
    }
    if policy.manage_databases {
        for db_binding in &rec.databases {
            if let Ok(sql) = render_drop_sql(
                db_binding.engine,
                &rec.account,
                &db_binding.db_name,
                &db_binding.db_user,
                &db_binding.host,
            ) {
                let _ = run_db_sql(deadline, db_binding.engine, &sql);
            }
        }
    }

    remove_web_access_state(&policy.web_access_dir, rec.project)?;
    let _ = set_project_quota(deadline, &dev, rec.project, 0, 0);

    if probe_nss(deadline, "passwd", &rec.account)? {
        run_timeout(deadline, "/usr/sbin/userdel", &[&rec.account], None)?;
    }
    if probe_nss(deadline, "group", &rec.account)? {
        run_timeout(deadline, "/usr/sbin/groupdel", &[&rec.account], None)?;
    }
    remove_account_storage(&policy.home_base, &rec.account, rec.uid)?;
    Ok(())
}

fn replace_scoped_lines<F>(path: &str, mode: u32, keep: F, new_lines: &str) -> Result<()>
where
    F: Fn(&str) -> bool,
{
    let existing = read_optional_regular_bounded(Path::new(path), 8 << 20)?;
    let existing_str = String::from_utf8(existing).map_err(|_| "scoped map is not UTF-8")?;
    let mut next = String::new();
    for line in existing_str.lines() {
        if !line.trim().is_empty() && keep(line) {
            next.push_str(line);
            next.push('\n');
        }
    }
    next.push_str(new_lines);
    let mut tx = ConfigTransaction::default();
    tx.write_atomic(path, next.as_bytes(), mode)?;
    Ok(())
}

fn replace_uid_scoped_passwd_lines(path: &str, uid: u32, new_lines: &str, mode: u32) -> Result<()> {
    let uid_needle = format!(":{uid}:{uid}:");
    replace_scoped_lines(path, mode, |line| !line.contains(&uid_needle), new_lines)
}

fn apply_postfix_sender_hold_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    account: &str,
    hold_lines: &str,
) -> Result<()> {
    let suffix = format!(" for {account}");
    replace_scoped_lines(
        &policy.postfix_sender_access_file,
        0o644,
        |line| !line.trim_end().ends_with(&suffix),
        hold_lines,
    )?;
    run_timeout(
        deadline,
        "/usr/sbin/postmap",
        &[&policy.postfix_sender_access_file],
        None,
    )?;
    if policy.manage_services {
        let _ = run_timeout(
            deadline,
            "/usr/bin/systemctl",
            &["reload", "postfix.service"],
            None,
        );
    }
    Ok(())
}

/// Rebuilds the server-wide Postfix maps (`_all.domains`, `_all.vmailbox`,
/// `_all.valias`, `_all.senders`) from every account's map files, when they
/// changed. Postfix notices rebuilt tables on its own.
fn refresh_postfix_maps(policy: &AgentPolicy) -> Result<()> {
    if !policy.manage_mail {
        return Ok(());
    }
    let dir = Path::new(&policy.postfix_virtual_dir);
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let mut accounts: BTreeMap<String, AccountMailMaps> = BTreeMap::new();
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some((acct, kind)) = name.rsplit_once('.') else {
            continue;
        };
        if !matches!(kind, "domains" | "vmailbox" | "valias")
            || adios_agent_core::validate::validate_account_name(acct).is_err()
            || !e.file_type().map(|t| t.is_file()).unwrap_or(false)
        {
            continue;
        }
        let text = String::from_utf8_lossy(&read_optional_regular_bounded(&e.path(), 16 << 20)?)
            .into_owned();
        let m = accounts
            .entry(acct.to_string())
            .or_insert_with(|| AccountMailMaps {
                account: acct.to_string(),
                ..Default::default()
            });
        match kind {
            "domains" => m.domains = text,
            "vmailbox" => m.vmailbox = text,
            _ => m.valias = text,
        }
    }
    let all: Vec<AccountMailMaps> = accounts.into_values().collect();
    let m = render_combined_postfix_maps(&all);
    let deadline = Instant::now() + Duration::from_secs(20);
    for (name, text) in [
        ("_all.domains", m.domains),
        ("_all.vmailbox", m.vmailbox),
        ("_all.valias", m.valias),
        ("_all.senders", m.senders),
    ] {
        let p = dir.join(name);
        let built = dir.join(format!("{name}.db")).exists();
        if built && fs::read_to_string(&p).ok().as_deref() == Some(text.as_str()) {
            continue;
        }
        let mut tx = ConfigTransaction::default();
        tx.write_atomic(&p, text.as_bytes(), 0o644)?;
        let table = format!("hash:{}", p.to_str().ok_or("non-UTF8 postfix map path")?);
        if let Err(e) = run_timeout(deadline, "/usr/sbin/postmap", &[&table], None) {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    Ok(())
}

/// Rewrites Rspamd's per-domain sender maps from every account, when they
/// changed. Rspamd re-reads changed map files by itself, without a reload.
fn refresh_sender_maps(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    changed: Option<&AccountRecord>,
) -> Result<()> {
    if !policy.manage_mail {
        return Ok(());
    }
    let mut recs: BTreeMap<&str, &AccountRecord> = snapshot
        .accounts
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    if let Some(r) = changed {
        recs.insert(r.account.as_str(), r);
    }
    let lists: Vec<(Vec<String>, &MailSecurityPolicy)> = recs
        .values()
        .filter(|r| r.status != AccountStatus::Terminated && !r.account.starts_with("__"))
        .map(|r| (r.mail_domains(), &r.mail_policy))
        .collect();
    let (allow, block) = render_sender_maps(lists.iter().map(|(d, p)| (d.as_slice(), *p)));
    let dir = Path::new(&policy.rspamd_maps_dir);
    DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    let mut tx = ConfigTransaction::default();
    for (name, text) in [("user-allow.map", allow), ("user-block.map", block)] {
        let p = dir.join(name);
        if fs::read_to_string(&p).ok().as_deref() != Some(text.as_str()) {
            tx.write_atomic(&p, text.as_bytes(), 0o644)?;
        }
    }
    Ok(())
}

/// Writes the server-wide blocklist settings and lists, checks Rspamd's
/// configuration and reloads it; on any error the old files come back.
fn apply_spam_filter_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    r: &RenderedSpamFilter,
) -> Result<()> {
    let maps = Path::new(&policy.rspamd_maps_dir);
    let local = Path::new(&policy.rspamd_local_dir);
    DirBuilder::new().recursive(true).mode(0o755).create(maps)?;
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        tx.write_atomic(local.join("rbl.conf"), r.rbl_conf.as_bytes(), 0o644)?;
        tx.write_atomic(
            local.join("rbl_group.conf"),
            r.rbl_group_conf.as_bytes(),
            0o644,
        )?;
        tx.write_atomic(maps.join("global-allow.map"), r.allow_map.as_bytes(), 0o644)?;
        tx.write_atomic(maps.join("global-block.map"), r.block_map.as_bytes(), 0o644)?;
        tx.write_atomic(
            maps.join("global-block-ip.map"),
            r.block_ip_map.as_bytes(),
            0o644,
        )?;
        if policy.manage_services {
            run_timeout(deadline, "/usr/bin/rspamadm", &["configtest"], None)?;
            run_timeout(
                deadline,
                "/usr/bin/systemctl",
                &["reload", "rspamd.service"],
                None,
            )?;
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

fn apply_mail_policy_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    account: &str,
    rspamd_conf: &str,
    postfix_hold_lines: &str,
) -> Result<()> {
    let rspamd_path =
        Path::new(&policy.rspamd_local_dir).join(format!("adios_acct_{account}.conf"));
    let mut tx = ConfigTransaction::default();
    if let Err(e) = tx.write_atomic(&rspamd_path, rspamd_conf.as_bytes(), 0o644) {
        let _ = tx.rollback();
        return Err(e);
    }
    apply_postfix_sender_hold_tx(deadline, policy, account, postfix_hold_lines)?;
    if policy.manage_services {
        let _ = run_timeout(
            deadline,
            "/usr/bin/systemctl",
            &["reload", "rspamd.service"],
            None,
        );
    }
    Ok(())
}

fn ensure_domain_dkim_key(deadline: Instant, domain: &str, selector: &str) -> Result<String> {
    let dkim_dir = Path::new("/var/lib/rspamd/dkim");
    DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dkim_dir)?;
    let pub_path = dkim_dir.join(format!("{domain}.{selector}.txt"));
    let existing = read_optional_regular_bounded(&pub_path, 8 << 10)?;
    if !existing.is_empty() {
        let s = String::from_utf8(existing).map_err(|_| "DKIM public record is not UTF-8")?;
        let trimmed = s.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    let key_path = dkim_dir.join(format!("{domain}.{selector}.key"));
    let key_str = key_path.to_str().ok_or("non-UTF8 DKIM key path")?;
    let generated = run_timeout(
        deadline,
        "/usr/bin/rspamadm",
        &[
            "dkim_keygen",
            "-s",
            selector,
            "-d",
            domain,
            "-b",
            "2048",
            "-k",
            key_str,
        ],
        None,
    )?;
    let trimmed = generated.trim().to_string();
    if trimmed.is_empty() {
        return Err("rspamadm dkim_keygen produced empty public TXT".into());
    }
    let mut tx = ConfigTransaction::default();
    tx.write_atomic(&pub_path, trimmed.as_bytes(), 0o644)?;
    Ok(trimmed)
}

fn release_held_message(deadline: Instant, qid: &str, domain: &str) -> Result<()> {
    crate::training::check_held_domain(deadline, qid, domain)?;
    let result = crate::exec::run_output(deadline, "/usr/sbin/postsuper", &["-H", qid], None)?;
    let receipt = format!(": {qid}: released from hold");
    if !String::from_utf8_lossy(&result.stderr)
        .lines()
        .any(|line| line.ends_with(&receipt))
    {
        return Err("Postfix did not confirm release of the requested queue ID".into());
    }
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "requires a synthetic held message in the Debian mail fixture"]
fn confirms_postfix_release() {
    let qid = std::env::var("ADIOS_TEST_RELEASE_ID").unwrap();
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    assert!(release_held_message(deadline, &qid, "neighbor.example.test").is_err());
    release_held_message(deadline, &qid, "mailbox.example.test").unwrap();
    assert!(release_held_message(deadline, &qid, "mailbox.example.test").is_err());
}

fn execute_mail_queue_action(
    deadline: Instant,
    policy: &AgentPolicy,
    account: &str,
    mail_action: MailControlAction,
    queue_id: Option<&str>,
    domain: Option<&str>,
    dkim_selector: &str,
    postfix_hold_lines: Option<&str>,
) -> Result<Option<serde_json::Value>> {
    if !policy.manage_mail {
        return Ok(None);
    }
    match mail_action {
        MailControlAction::ReleaseQueue => {
            let qid = queue_id.ok_or("queue_id required for release-queue")?;
            release_held_message(deadline, qid, domain.ok_or("release domain required")?)?;
            return Ok(Some(serde_json::json!({"released":true})));
        }
        MailControlAction::DeleteQueue => {
            let qid = queue_id.ok_or("queue_id required for delete-queue")?;
            run_timeout(deadline, "/usr/sbin/postsuper", &["-d", qid], None)?;
        }
        MailControlAction::FlushQueue => {
            run_timeout(deadline, "/usr/sbin/postqueue", &["-f"], None)?;
        }
        MailControlAction::HoldAccountOutbound | MailControlAction::UnholdAccountOutbound => {
            let lines = postfix_hold_lines.unwrap_or("");
            apply_postfix_sender_hold_tx(deadline, policy, account, lines)?;
        }
        MailControlAction::EnsureDkimKey => {
            let dom = domain.ok_or("domain required for ensure-dkim-key")?;
            let pub_txt = ensure_domain_dkim_key(deadline, dom, dkim_selector)?;
            return Ok(Some(serde_json::json!({
                "domain": dom,
                "dkim_selector": dkim_selector,
                "dkim_public_txt": pub_txt
            })));
        }
        MailControlAction::TrainHam | MailControlAction::TrainSpam => {
            crate::training::train(
                deadline,
                queue_id.ok_or("queue ID required for training")?,
                domain.ok_or("domain required for training")?,
                mail_action == MailControlAction::TrainSpam,
            )?;
            return Ok(Some(serde_json::json!({"trained": true})));
        }
    }
    Ok(None)
}

fn execute_mail_diagnose(
    deadline: Instant,
    policy: &AgentPolicy,
    domain: &str,
    server_hostname: &str,
    server_ipv4: Option<&str>,
    server_ipv6: Option<&str>,
    zone_text: Option<&str>,
    ptr_hostname: Option<&str>,
    scenario: Option<&str>,
    dkim_selector: &str,
    auto_fix_dns: bool,
    outbound_held: bool,
) -> Result<serde_json::Value> {
    let loaded_zone = match zone_text {
        Some(txt) if !txt.trim().is_empty() => Some(txt.to_string()),
        _ => {
            let zone_path = Path::new(&policy.dns_zone_dir).join(format!("{domain}.zone"));
            let bytes = read_optional_regular_bounded(&zone_path, 4 << 20)?;
            if bytes.is_empty() {
                None
            } else {
                String::from_utf8(bytes).ok()
            }
        }
    };
    let dkim_pub_path =
        Path::new("/var/lib/rspamd/dkim").join(format!("{domain}.{dkim_selector}.txt"));
    let dkim_pub = read_optional_regular_bounded(&dkim_pub_path, 8 << 10)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let host_fqdn = run_timeout(deadline, "/bin/hostname", &["-f"], None)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| server_hostname.to_string());

    let (queue_count, held_count) = run_timeout(deadline, "/usr/sbin/postqueue", &["-j"], None)
        .ok()
        .map(|s| parse_postqueue_json_lines(s.as_bytes()))
        .unwrap_or((0, 0));

    let input = DeliverabilityInput {
        domain: domain.to_string(),
        server_hostname: host_fqdn,
        server_ipv4: server_ipv4.map(str::to_string),
        server_ipv6: server_ipv6.map(str::to_string),
        zone_text: loaded_zone,
        dkim_selector: Some(dkim_selector.to_string()),
        dkim_public_txt: dkim_pub,
        ptr_hostname: ptr_hostname.map(str::to_string),
        tls_valid: None,
        ports_open: Vec::new(),
        rbl_hits: Vec::new(),
        queue_count,
        mailbox_quota_used_pct: 0,
        outbound_held: outbound_held || held_count > 0,
        scenario: scenario.map(str::to_string),
    };
    let report = diagnose_mail_deliverability(&input)?;
    if auto_fix_dns && policy.manage_dns {
        if let Some(ref fixed) = report.fixed_zone_text {
            apply_dns_zone_tx(deadline, policy, domain, fixed)?;
        }
    }
    Ok(serde_json::to_value(report)?)
}

fn apply_ftp_passwd_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    uid: u32,
    passwd_lines: &str,
) -> Result<()> {
    replace_uid_scoped_passwd_lines(&policy.pureftpd_passwd_file, uid, passwd_lines, 0o600)?;
    let pdb_path = format!("{}.pdb", policy.pureftpd_passwd_file);
    run_timeout(
        deadline,
        "/usr/bin/pure-pw",
        &["mkdb", &pdb_path, "-f", &policy.pureftpd_passwd_file],
        None,
    )?;
    Ok(())
}

fn write_postfix_virtual_parts_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    account: &str,
    domains_map: Option<&str>,
    vmailbox_map: Option<&str>,
    valias_map: Option<&str>,
) -> Result<()> {
    let vdir = Path::new(&policy.postfix_virtual_dir);
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        for (suffix, content_opt) in [
            ("domains", domains_map),
            ("vmailbox", vmailbox_map),
            ("valias", valias_map),
        ] {
            if let Some(content) = content_opt {
                let path = vdir.join(format!("{account}.{suffix}"));
                tx.write_atomic(&path, content.as_bytes(), 0o644)?;
                let s = path.to_str().ok_or("non-UTF8 postfix map path")?;
                run_timeout(deadline, "/usr/sbin/postmap", &[s], None)?;
            }
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

fn apply_mail_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    dovecot_lines: &str,
    domains_map: &str,
    vmailbox_map: &str,
    valias_map: &str,
) -> Result<()> {
    replace_uid_scoped_passwd_lines(&policy.dovecot_passwd_file, rec.uid, dovecot_lines, 0o640)?;
    write_postfix_virtual_parts_tx(
        deadline,
        policy,
        &rec.account,
        Some(domains_map),
        Some(vmailbox_map),
        Some(valias_map),
    )
}

fn apply_mail_entry_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    account: &str,
    dovecot_upsert_addr: Option<&str>,
    dovecot_upsert_line: Option<&str>,
    dovecot_remove_addr: Option<&str>,
    domains_map: Option<&str>,
    vmailbox_map: Option<&str>,
    valias_map: Option<&str>,
) -> Result<()> {
    if let (Some(addr), Some(line)) = (dovecot_upsert_addr, dovecot_upsert_line) {
        let prefix = format!("{addr}:");
        replace_scoped_lines(
            &policy.dovecot_passwd_file,
            0o640,
            |l| !l.starts_with(&prefix),
            line,
        )?;
    } else if let Some(addr) = dovecot_remove_addr {
        let prefix = format!("{addr}:");
        replace_scoped_lines(
            &policy.dovecot_passwd_file,
            0o640,
            |l| !l.starts_with(&prefix),
            "",
        )?;
    }
    write_postfix_virtual_parts_tx(
        deadline,
        policy,
        account,
        domains_map,
        vmailbox_map,
        valias_map,
    )
}

fn apply_dns_zone_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    domain: &str,
    rendered_zone: &str,
) -> Result<()> {
    let zone_path = Path::new(&policy.dns_zone_dir).join(format!("{domain}.zone"));
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        tx.write_atomic(&zone_path, rendered_zone.as_bytes(), 0o644)?;
        let zp = zone_path.to_str().ok_or("non-UTF8 DNS zone path")?;
        run_timeout(
            deadline,
            "/usr/bin/pdnsutil",
            &["load-zone", domain, zp],
            None,
        )?;
        run_timeout(deadline, "/usr/bin/pdnsutil", &["check-zone", domain], None)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

struct SnapshotSpec<'a> {
    snapshot_id: &'a str,
    scope: &'a SnapshotScope,
    reason: &'a str,
    include_databases: bool,
    include_dns: bool,
}

fn execute_pre_migration_snapshot(
    deadline: Instant,
    state_dir: &Path,
    db: &Connection,
    snapshot: &StoreSnapshot,
    policy: &AgentPolicy,
    spec: &SnapshotSpec<'_>,
) -> Result<PreMigrationSnapshotManifest> {
    let (root_rel, subdirs) = plan_snapshot_paths(spec.snapshot_id, spec.scope)?;
    for rel in &subdirs {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir.join(rel))?;
    }
    let snap_dir = state_dir.join(&root_rel);
    let agent_db_dest = snap_dir.join("agent.sqlite3");
    backup_agent_db_to(db, &agent_db_dest)?;

    let mut backed_up_dbs = Vec::new();
    if spec.include_databases && policy.manage_databases {
        let targets: Vec<&AccountRecord> = match spec.scope {
            SnapshotScope::SingleAccount(acct) => snapshot.accounts.get(acct).into_iter().collect(),
            SnapshotScope::SystemAndAllAccounts => snapshot.accounts.values().collect(),
        };
        for rec in targets {
            for binding in &rec.databases {
                let dump_sql = match binding.engine {
                    DbEngine::MariaDb => run_timeout(
                        deadline,
                        "/usr/bin/mariadb-dump",
                        &[
                            "--single-transaction",
                            "--routines",
                            "--triggers",
                            &binding.db_name,
                        ],
                        None,
                    )?,
                    DbEngine::PostgreSql => run_timeout(
                        deadline,
                        "/usr/sbin/runuser",
                        &["-u", "postgres", "--", "/usr/bin/pg_dump", &binding.db_name],
                        None,
                    )?,
                };
                let dump_path = snap_dir.join("db-dumps").join(format!(
                    "{}-{}.sql",
                    binding.engine.as_str(),
                    binding.db_name
                ));
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&dump_path)?;
                f.write_all(dump_sql.as_bytes())?;
                f.sync_all()?;
                backed_up_dbs.push(format!("{}:{}", binding.engine.as_str(), binding.db_name));
            }
        }
    }

    let mut backed_up_zones = Vec::new();
    if spec.include_dns && policy.manage_dns {
        let targets: Vec<&AccountRecord> = match spec.scope {
            SnapshotScope::SingleAccount(acct) => snapshot.accounts.get(acct).into_iter().collect(),
            SnapshotScope::SystemAndAllAccounts => snapshot.accounts.values().collect(),
        };
        for rec in targets {
            for zdom in &rec.dns_zones {
                let src = Path::new(&policy.dns_zone_dir).join(format!("{zdom}.zone"));
                let bytes = read_optional_regular_bounded(&src, 4 << 20)?;
                if !bytes.is_empty() {
                    let dst = snap_dir.join("dns-zones").join(format!("{zdom}.zone"));
                    fs::write(&dst, &bytes)?;
                    backed_up_zones.push(zdom.clone());
                }
            }
        }
    }

    let now_unix = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let manifest = PreMigrationSnapshotManifest {
        snapshot_id: spec.snapshot_id.to_string(),
        scope: spec.scope.clone(),
        reason: spec.reason.to_string(),
        created_at_unix: now_unix,
        agent_db_file: "agent.sqlite3".to_string(),
        billing_db_file: None,
        dns_zones_dir: "dns-zones".to_string(),
        db_dumps_dir: "db-dumps".to_string(),
        backed_up_dbs,
        backed_up_zones,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let mut mf = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(snap_dir.join("manifest.json"))?;
    mf.write_all(&manifest_bytes)?;
    mf.sync_all()?;
    Ok(manifest)
}

fn execute_mutation(
    state_dir: &Path,
    db: &Connection,
    snapshot: &StoreSnapshot,
    policy: &AgentPolicy,
    planned: &PlannedMutation,
    raw_req: &AgentRequest,
) -> Result<Option<serde_json::Value>> {
    if planned.is_idempotent_noop {
        return Ok(None);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let rec = &planned.next_record;
    let paths = AccountPaths::for_account(policy, rec);

    match &planned.kind {
        MutationKind::Create { ssh_keys, .. } => {
            let dev = verify_ext4_prjquota(deadline, &policy.volume_uuid, &policy.home_base)?;
            ensure_os_identity(deadline, rec, &paths)?;
            if let AgentRequest::CreateAccount {
                password_hash: Some(hash),
                ..
            } = raw_req
            {
                set_account_password(deadline, &rec.account, hash)?;
            }
            prepare_docroots_for_record(deadline, policy, &paths, rec, ssh_keys)?;
            set_project_quota(
                deadline,
                &dev,
                rec.project,
                planned.disk_mib,
                planned.inodes,
            )?;
            write_web_access_state(
                &policy.web_access_dir,
                rec.project,
                rec.generation,
                true,
                policy.panel_uid,
            )?;
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for create")?;
            apply_configs_tx(deadline, policy, rec, configs, true, None, &[])?;
        }

        MutationKind::Suspend => {
            write_web_access_state(
                &policy.web_access_dir,
                rec.project,
                rec.generation,
                false,
                policy.panel_uid,
            )?;
            run_timeout(
                deadline,
                "/usr/sbin/usermod",
                &["--lock", "--expiredate", "1", &rec.account],
                None,
            )?;
            stop_account_services(deadline, policy, &paths)?;
        }

        MutationKind::Resume => {
            let dev = verify_ext4_prjquota(deadline, &policy.volume_uuid, &policy.home_base)?;
            run_timeout(
                deadline,
                "/usr/sbin/usermod",
                &[
                    "--unlock",
                    "--expiredate",
                    "",
                    "--shell",
                    rec.shell.login_shell_path(),
                    &rec.account,
                ],
                None,
            )?;
            set_project_quota(
                deadline,
                &dev,
                rec.project,
                planned.disk_mib,
                planned.inodes,
            )?;
            write_web_access_state(
                &policy.web_access_dir,
                rec.project,
                rec.generation,
                true,
                policy.panel_uid,
            )?;
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for resume")?;
            apply_configs_tx(deadline, policy, rec, configs, true, None, &[])?;
        }

        MutationKind::ChangePlan => {
            let dev = verify_ext4_prjquota(deadline, &policy.volume_uuid, &policy.home_base)?;
            set_project_quota(
                deadline,
                &dev,
                rec.project,
                planned.disk_mib,
                planned.inodes,
            )?;
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for change-plan")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                &[],
            )?;
        }

        MutationKind::SetPassword => {
            let AgentRequest::SetPassword { password_hash, .. } = raw_req else {
                return Err("mismatched password request".into());
            };
            set_account_password(deadline, &rec.account, password_hash)?;
        }

        MutationKind::ConfigureWeb | MutationKind::AddDomain => {
            prepare_docroots_for_record(deadline, policy, &paths, rec, &[])?;
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for web mutation")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                &[],
            )?;
        }

        MutationKind::RemoveDomain { removed_domain } => {
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for remove-domain")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                &[],
            )?;
            remove_domain_tls_dir(&policy.tls_dir, removed_domain)?;
        }

        MutationKind::InstallTls { domain } => {
            let AgentRequest::InstallTlsCertificate {
                cert_pem, key_pem, ..
            } = raw_req
            else {
                return Err("mismatched TLS installation request".into());
            };
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for install-tls")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                Some((domain.as_str(), cert_pem.as_str(), key_pem.as_str())),
                &[],
            )?;
        }

        MutationKind::ProvisionDatabase { engine, sql }
        | MutationKind::DropDatabase { engine, sql } => {
            if policy.manage_databases {
                run_db_sql(deadline, *engine, sql)?;
            }
        }

        MutationKind::ConfigureCron { removed_units } => {
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for configure-cron")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                removed_units,
            )?;
        }

        MutationKind::ConfigureSsh {
            authorized_keys_body,
        } => {
            write_authorized_keys_body(&paths, rec.uid, authorized_keys_body)?;
            if rec.status == AccountStatus::Active {
                run_timeout(
                    deadline,
                    "/usr/sbin/usermod",
                    &["--shell", rec.shell.login_shell_path(), &rec.account],
                    None,
                )?;
            }
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for configure-ssh")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                &[],
            )?;
        }

        MutationKind::ApplyFirewall { ruleset } => {
            apply_firewall_tx(deadline, policy, ruleset)?;
        }

        MutationKind::ConfigureFtp { passwd_lines } => {
            if policy.manage_ftp {
                apply_ftp_passwd_tx(deadline, policy, rec.uid, passwd_lines)?;
            }
        }

        MutationKind::ConfigureMail {
            dovecot_lines,
            domains_map,
            vmailbox_map,
            valias_map,
        } => {
            if policy.manage_mail {
                apply_mail_tx(
                    deadline,
                    policy,
                    rec,
                    dovecot_lines,
                    domains_map,
                    vmailbox_map,
                    valias_map,
                )?;
            }
        }

        MutationKind::ConfigureDnsZone {
            domain,
            rendered_zone,
        } => {
            if policy.manage_dns {
                apply_dns_zone_tx(deadline, policy, domain, rendered_zone)?;
            }
        }

        MutationKind::CreateSnapshot {
            snapshot_id,
            scope,
            reason,
            include_databases,
            include_dns,
            ..
        } => {
            let _ = execute_pre_migration_snapshot(
                deadline,
                state_dir,
                db,
                snapshot,
                policy,
                &SnapshotSpec {
                    snapshot_id,
                    scope,
                    reason,
                    include_databases: *include_databases,
                    include_dns: *include_dns,
                },
            )?;
        }

        MutationKind::ConfigureContainers {
            units,
            removed_units,
        } => {
            if policy.manage_containers {
                apply_containers_tx(
                    deadline,
                    policy,
                    rec,
                    &paths,
                    units,
                    removed_units,
                    rec.status == AccountStatus::Active,
                )?;
            }
        }

        MutationKind::EnforceDbQuota { sql_ops } => {
            if policy.manage_databases {
                for (engine, sql) in sql_ops {
                    run_db_sql(deadline, *engine, sql)?;
                }
            }
        }

        MutationKind::ConfigureMailPolicy {
            rspamd_conf,
            postfix_hold_lines,
        } => {
            if policy.manage_mail {
                apply_mail_policy_tx(
                    deadline,
                    policy,
                    &rec.account,
                    rspamd_conf,
                    postfix_hold_lines,
                )?;
            }
        }

        MutationKind::ManageMailEntry {
            dovecot_upsert_addr,
            dovecot_upsert_line,
            dovecot_remove_addr,
            domains_map,
            vmailbox_map,
            valias_map,
        } => {
            if policy.manage_mail {
                apply_mail_entry_tx(
                    deadline,
                    policy,
                    &rec.account,
                    dovecot_upsert_addr.as_deref(),
                    dovecot_upsert_line.as_deref(),
                    dovecot_remove_addr.as_deref(),
                    domains_map.as_deref(),
                    vmailbox_map.as_deref(),
                    valias_map.as_deref(),
                )?;
            }
        }

        MutationKind::DiagnoseMail {
            domain,
            server_hostname,
            server_ipv4,
            server_ipv6,
            zone_text,
            ptr_hostname,
            scenario,
            dkim_selector,
            auto_fix_dns,
            outbound_held,
        } => {
            let details = execute_mail_diagnose(
                deadline,
                policy,
                domain,
                server_hostname,
                server_ipv4.as_deref(),
                server_ipv6.as_deref(),
                zone_text.as_deref(),
                ptr_hostname.as_deref(),
                scenario.as_deref(),
                dkim_selector,
                *auto_fix_dns,
                *outbound_held,
            )?;
            return Ok(Some(details));
        }

        MutationKind::MailQueueAction {
            mail_action,
            queue_id,
            domain,
            dkim_selector,
            postfix_hold_lines,
        } => {
            if let Some(details) = execute_mail_queue_action(
                deadline,
                policy,
                &rec.account,
                *mail_action,
                queue_id.as_deref(),
                domain.as_deref(),
                dkim_selector,
                postfix_hold_lines.as_deref(),
            )? {
                return Ok(Some(details));
            }
        }

        MutationKind::ApplyHostTuning {
            mariadb_cnf,
            postgres_cnf,
            sysctl_conf,
            host_slice_dropin,
            parent_slice_dropin,
        } => {
            apply_host_tuning_tx(
                deadline,
                policy,
                mariadb_cnf.as_deref(),
                postgres_cnf.as_deref(),
                sysctl_conf.as_deref(),
                host_slice_dropin,
                parent_slice_dropin,
            )?;
        }

        MutationKind::ConfigureWaf {
            rules,
            nginx_snippet,
        } => {
            apply_waf_tx(deadline, policy, rules, nginx_snippet)?;
        }

        MutationKind::ConfigureSpamFilter { rendered } => {
            if policy.manage_mail {
                apply_spam_filter_tx(deadline, policy, rendered)?;
            }
        }

        MutationKind::ConfigurePhpGuard => {
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for PHP protection")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                &[],
            )?;
            if policy.manage_services {
                return Ok(Some(php_guard_status(deadline, configs)));
            }
        }

        MutationKind::ScanMalware => {
            let details = run_tenant_guard(
                deadline,
                policy,
                rec,
                &paths,
                false,
                &["scan-tree", &paths.home_dir, "--budget-secs", "25"],
            )?;
            return Ok(Some(details));
        }

        MutationKind::MalwareFileAction {
            file_action,
            path,
            quarantine_id,
        } => {
            let (op, arg) = match (file_action, path, quarantine_id) {
                (MalwareFileOp::Quarantine, Some(p), None) => ("quarantine", p.as_str()),
                (MalwareFileOp::Clean, Some(p), None) => ("clean", p.as_str()),
                (MalwareFileOp::Restore, None, Some(id)) => ("restore", id.as_str()),
                _ => return Err("invalid malware file action".into()),
            };
            let details = run_tenant_guard(
                deadline,
                policy,
                rec,
                &paths,
                true,
                &["file-action", op, &paths.home_dir, arg],
            )?;
            return Ok(Some(details));
        }

        MutationKind::StartBackup { format } => {
            let d = crate::backupjob::start(
                policy,
                rec,
                crate::backupjob::JobKind::Backup(*format),
                None,
            )?;
            return Ok(Some(d));
        }

        MutationKind::StartRestore { backup_id, mode } => {
            let kind = match mode {
                RestoreMode::Inspect => crate::backupjob::JobKind::Inspect,
                RestoreMode::Unpack => crate::backupjob::JobKind::Restore,
            };
            let d = crate::backupjob::start(policy, rec, kind, Some(backup_id))?;
            return Ok(Some(d));
        }

        MutationKind::ListBackups { with_result } => {
            return Ok(Some(crate::backupjob::list(
                policy,
                rec,
                with_result.as_deref(),
            )?));
        }

        MutationKind::DeleteBackup { backup_id } => {
            return Ok(Some(crate::backupjob::delete(policy, rec, backup_id)?));
        }

        MutationKind::ImportBackupFile { file_name } => {
            return Ok(Some(crate::backupjob::import_file(policy, rec, file_name)?));
        }

        MutationKind::Terminate => {
            cleanup_terminated_account(deadline, policy, rec, &paths)?;
            let _ = fs::remove_file(&paths.php_guard_rules_path);
        }
    }
    Ok(None)
}

fn reconcile_one(policy: &AgentPolicy, rec: &AccountRecord) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let paths = AccountPaths::for_account(policy, rec);

    if rec.status == AccountStatus::Terminated {
        return cleanup_terminated_account(deadline, policy, rec, &paths);
    }

    let dev = verify_ext4_prjquota(deadline, &policy.volume_uuid, &policy.home_base)?;
    ensure_os_identity(deadline, rec, &paths)?;

    let active = rec.status == AccountStatus::Active;
    if active {
        run_timeout(
            deadline,
            "/usr/sbin/usermod",
            &[
                "--unlock",
                "--expiredate",
                "",
                "--shell",
                rec.shell.login_shell_path(),
                &rec.account,
            ],
            None,
        )?;
    } else {
        run_timeout(
            deadline,
            "/usr/sbin/usermod",
            &["--lock", "--expiredate", "1", &rec.account],
            None,
        )?;
    }

    prepare_docroots_for_record(deadline, policy, &paths, rec, &[])?;

    let plan_policy = policy
        .plans
        .get(&rec.plan)
        .ok_or("persisted account plan missing from policy")?;
    let configs = render_configs(policy, rec, plan_policy)?;
    set_project_quota(
        deadline,
        &dev,
        rec.project,
        plan_policy.disk_mib,
        plan_policy.inodes,
    )?;

    write_web_access_state(
        &policy.web_access_dir,
        rec.project,
        rec.generation,
        active,
        policy.panel_uid,
    )?;
    apply_configs_tx(deadline, policy, rec, &configs, active, None, &[])?;
    if !active {
        stop_account_services(deadline, policy, &paths)?;
    }
    Ok(())
}

fn apply_containers_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
    units: &[RenderedContainerUnit],
    removed: &[(String, String)],
    start_units: bool,
) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o711)
        .create(&paths.run_dir)?;
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        for u in units {
            let mut env_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&u.env_path)?;
            env_file.write_all(u.env_body.as_bytes())?;
            env_file.sync_all()?;
            drop(env_file);
            chown(
                Path::new(&u.env_path),
                Some(Uid::from_raw(rec.uid)),
                Some(Gid::from_raw(rec.uid)),
            )?;
            tx.write_atomic(&u.service_path, u.unit_body.as_bytes(), 0o644)?;
        }
        for (svc_name, svc_path) in removed {
            if policy.manage_services {
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["disable", "--now", svc_name],
                    None,
                );
            }
            tx.remove_if_exists(svc_path)?;
        }
        if policy.manage_services {
            run_timeout(deadline, "/usr/bin/systemctl", &["daemon-reload"], None)?;
            if start_units {
                run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["start", &paths.slice_name],
                    None,
                )?;
                for u in units {
                    run_timeout(
                        deadline,
                        "/usr/bin/systemctl",
                        &["enable", "--now", &u.service_name],
                        None,
                    )?;
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

fn apply_host_tuning_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    mariadb_cnf: Option<&str>,
    postgres_cnf: Option<&str>,
    sysctl_conf: Option<&str>,
    host_slice_dropin: &str,
    parent_slice_dropin: &str,
) -> Result<()> {
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        tx.write_atomic(
            Path::new(&policy.systemd_unit_dir).join("adios.slice.d/50-adios.conf"),
            parent_slice_dropin.as_bytes(),
            0o644,
        )?;
        tx.write_atomic(
            &policy.host_slice_dropin_path,
            host_slice_dropin.as_bytes(),
            0o644,
        )?;
        if let Some(m) = mariadb_cnf {
            tx.write_atomic(&policy.mariadb_tuning_path, m.as_bytes(), 0o644)?;
        }
        if let Some(p) = postgres_cnf {
            tx.write_atomic(&policy.postgres_tuning_path, p.as_bytes(), 0o644)?;
        }
        if let Some(s) = sysctl_conf {
            tx.write_atomic(&policy.sysctl_tuning_path, s.as_bytes(), 0o644)?;
            let _ = run_timeout(
                deadline,
                "/usr/sbin/sysctl",
                &["-p", &policy.sysctl_tuning_path],
                None,
            );
        }
        if policy.manage_services {
            run_timeout(deadline, "/usr/bin/systemctl", &["daemon-reload"], None)?;
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

fn measure_dir_bytes_bounded(root: &Path, max_entries: usize) -> u64 {
    if fs::symlink_metadata(root).is_err() {
        return 0;
    }
    let mut total: u64 = 0;
    let mut visited = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return total;
            }
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn read_cgroup_slice_usage(slice_name: &str) -> Option<CgroupSliceUsage> {
    let base = [
        Path::new("/sys/fs/cgroup").join(slice_name),
        Path::new("/sys/fs/cgroup/adios.slice").join(slice_name),
    ]
    .into_iter()
    .find(|p| p.is_dir())?;

    let read_opt = |name: &str| read_optional_regular_bounded(&base.join(name), 64 << 10).ok();
    let (cpu_usage_usec, cpu_nr_throttled) = read_opt("cpu.stat")
        .and_then(|b| parse_cgroup_cpu_stat(&b).ok())
        .unwrap_or((0, 0));
    let memory_current_bytes = read_opt("memory.current")
        .and_then(|b| parse_cgroup_u64(&b).ok())
        .unwrap_or(0);
    let memory_peak_bytes = read_opt("memory.peak")
        .and_then(|b| parse_cgroup_u64(&b).ok())
        .unwrap_or(0);
    let oom_kill_count = read_opt("memory.events")
        .and_then(|b| parse_cgroup_memory_events(&b).ok())
        .unwrap_or(0);
    let (io_read_bytes, io_write_bytes) = read_opt("io.stat")
        .and_then(|b| parse_cgroup_io_stat(&b).ok())
        .unwrap_or((0, 0));
    let pids_current = read_opt("pids.current")
        .and_then(|b| parse_cgroup_u64(&b).ok())
        .unwrap_or(0);

    Some(CgroupSliceUsage {
        cpu_usage_usec,
        cpu_nr_throttled,
        memory_current_bytes,
        memory_peak_bytes,
        oom_kill_count,
        io_read_bytes,
        io_write_bytes,
        pids_current,
    })
}

fn collect_db_sizes(deadline: Instant, policy: &AgentPolicy) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::new();
    if !policy.manage_databases {
        return totals;
    }
    if let Ok(out) = run_timeout(
        deadline,
        "/usr/bin/mariadb",
        &[
            "-N",
            "-B",
            "-e",
            render_db_usage_query_sql(DbEngine::MariaDb),
        ],
        None,
    ) {
        if let Ok(parsed) = parse_db_sizes_tsv(out.as_bytes()) {
            for (k, v) in parsed {
                *totals.entry(k).or_insert(0) += v;
            }
        }
    }
    if let Ok(out) = run_timeout(
        deadline,
        "/usr/sbin/runuser",
        &[
            "-u",
            "postgres",
            "--",
            "/usr/bin/psql",
            "-A",
            "-t",
            "-F",
            "\t",
            "-c",
            render_db_usage_query_sql(DbEngine::PostgreSql),
        ],
        None,
    ) {
        if let Ok(parsed) = parse_db_sizes_tsv(out.as_bytes()) {
            for (k, v) in parsed {
                *totals.entry(k).or_insert(0) += v;
            }
        }
    }
    totals
}

fn collect_usage(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
) -> Result<Vec<AccountUsageReport>> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let _dev = verify_ext4_prjquota(deadline, &policy.volume_uuid, &policy.home_base)?;
    let target = run_timeout(
        deadline,
        "/usr/bin/findmnt",
        &[
            "--kernel",
            "--first-only",
            "--noheadings",
            "--raw",
            "--source",
            &format!("UUID={}", policy.volume_uuid),
            "--types",
            "ext4",
            "--output",
            "TARGET",
        ],
        None,
    )?;
    let csv = run_timeout(
        deadline,
        "/usr/sbin/repquota",
        &["-P", "-O", "csv", &target],
        None,
    )?;
    let quotas = parse_repquota_csv(csv.as_bytes())?;
    let db_sizes = collect_db_sizes(deadline, policy);

    let mut accounts: Vec<_> = snapshot
        .accounts
        .values()
        .filter(|r| r.status != AccountStatus::Terminated)
        .collect();
    accounts.sort_by(|a, b| a.account.cmp(&b.account));

    let mut reports = Vec::with_capacity(accounts.len());
    for rec in accounts {
        let paths = AccountPaths::for_account(policy, rec);
        let plan_policy = policy
            .plans
            .get(&rec.plan)
            .ok_or("persisted account plan missing from policy")?;
        let quota = quotas.get(&rec.project).copied().unwrap_or_default();
        let log_bytes = read_optional_regular_bounded(
            &Path::new(&paths.logs_dir).join("nginx-access.log"),
            64 << 20,
        )?;
        let bw = sum_nginx_access_log_bytes(&log_bytes);
        let db_used_bytes = sum_account_db_bytes(&rec.account, &db_sizes);
        let cgroup = read_cgroup_slice_usage(&paths.slice_name);
        let container_storage_bytes = measure_dir_bytes_bounded(
            &Path::new(&paths.home_dir).join(".local/share/containers"),
            50_000,
        );
        reports.push(build_account_usage(AccountUsageInput {
            user: &rec.account,
            owner: &rec.owner,
            domain: &rec.domain,
            plan: &rec.plan,
            project: rec.project,
            quota,
            disk_limit_mib: plan_policy.disk_mib,
            inodes_limit: plan_policy.inodes,
            db_used_bytes,
            db_limit_mib: plan_policy.max_database_mib,
            monthly_bandwidth_bytes: bw,
            cgroup,
            container_count: rec.container_names.len() as u32,
            container_storage_bytes,
        }));
    }
    Ok(reports)
}

pub struct RunOutput {
    pub exit_code: i32,
    pub json: String,
}

pub fn run() -> Result<RunOutput> {
    let cfg = parse_args(std::env::args().skip(1))?;
    if let CliMode::Scan { root } = cfg.mode {
        let report = scan_document_root(&root);
        let exit_code = if report.requires_review { 1 } else { 0 };
        let json = serde_json::to_string_pretty(&report)?;
        return Ok(RunOutput { exit_code, json });
    }
    if !Uid::effective().is_root() {
        return Err("root privileges required".into());
    }

    let _ = crate::backupjob::JOB_CONTEXT.set((cfg.policy_path.clone(), cfg.state_dir.clone()));
    let request = match cfg.mode {
        CliMode::Serve => {
            let initial_bytes = load_root_file(&cfg.policy_path, 1 << 20)?;
            let panel_uid = AgentPolicy::from_json_bytes(&initial_bytes)?.panel_uid;
            Some((panel_uid, receive_request(panel_uid)?))
        }
        CliMode::Reconcile | CliMode::Usage | CliMode::Snapshot { .. } | CliMode::Job { .. } => {
            None
        }
        CliMode::Scan { .. } => unreachable!(),
    };

    let (_lock, mut db) = open_state(&cfg.state_dir)?;
    let policy_bytes = load_root_file(&cfg.policy_path, 1 << 20)?;
    let policy = AgentPolicy::from_json_bytes(&policy_bytes)?;

    if let CliMode::Job { ref spec } = cfg.mode {
        let (kind, account, id) = crate::backupjob::parse_job(spec)?;
        let snapshot = load_snapshot(&db)?;
        let rec = snapshot
            .accounts
            .get(&account)
            .filter(|r| r.status != AccountStatus::Terminated)
            .cloned()
            .ok_or("unknown account")?;
        // A job can run for hours; other requests must not wait on the state lock.
        drop(snapshot);
        drop(db);
        drop(_lock);
        crate::backupjob::run_job(&policy, &rec, kind, &id)?;
        return Ok(RunOutput {
            exit_code: 0,
            json: "{\"ok\":true}".to_string(),
        });
    }

    if let CliMode::Snapshot { ref id, ref reason } = cfg.mode {
        let snapshot = load_snapshot(&db)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        let manifest = execute_pre_migration_snapshot(
            deadline,
            &cfg.state_dir,
            &db,
            &snapshot,
            &policy,
            &SnapshotSpec {
                snapshot_id: id,
                scope: &SnapshotScope::SystemAndAllAccounts,
                reason,
                include_databases: true,
                include_dns: true,
            },
        )?;
        return Ok(RunOutput {
            exit_code: 0,
            json: serde_json::to_string_pretty(&manifest)?,
        });
    }

    if matches!(cfg.mode, CliMode::Usage) {
        let snapshot = load_snapshot(&db)?;
        let reports = collect_usage(&policy, &snapshot)?;
        return Ok(RunOutput {
            exit_code: 0,
            json: serde_json::to_string_pretty(&reports)?,
        });
    }

    if let Some((uid, req)) = request {
        if uid != policy.panel_uid {
            return Err("panel UID changed while waiting".into());
        }
        let snapshot = load_snapshot(&db)?;
        // Listing backups is read-only and polled, so it bypasses generations.
        if let AgentRequest::ListBackups {
            account,
            owner,
            with_result,
            ..
        } = &req
        {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let details = crate::backupjob::list(&policy, rec, with_result.as_deref())?;
            let resp = AgentResponse::ok_with_details(Some(rec.summary()), details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // The Mail Doctor only reads logs, so it bypasses generations too.
        if let AgentRequest::TraceMail {
            account,
            owner,
            address,
            peer,
            hours,
            ..
        } = &req
        {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let (address, peer) = adios_agent_core::mailtrace::validate_trace(
                &rec.mail_domains(),
                address,
                peer.as_deref(),
                *hours,
            )?;
            let details = crate::mailtrace::trace(&address, peer.as_deref(), *hours)?;
            let resp = AgentResponse::ok_with_details(Some(rec.summary()), details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        let planned = plan_mutation(&policy, &snapshot, &req)?;
        if planned.is_idempotent_noop {
            let account = Some(planned.next_record.summary());
            let response = if matches!(
                req,
                AgentRequest::MailQueueAction {
                    mail_action: MailControlAction::TrainHam | MailControlAction::TrainSpam,
                    ..
                }
            ) {
                AgentResponse::ok_with_details(account, serde_json::json!({"trained":true}))
            } else if matches!(
                req,
                AgentRequest::MailQueueAction {
                    mail_action: MailControlAction::ReleaseQueue,
                    ..
                }
            ) {
                AgentResponse::ok_with_details(account, serde_json::json!({"released":true}))
            } else {
                AgentResponse::ok(account)
            };
            let json = serde_json::to_string(&response)?;
            return Ok(RunOutput { exit_code: 0, json });
        }
        record_planned(&mut db, policy.panel_uid, &planned)?;
        match execute_mutation(&cfg.state_dir, &db, &snapshot, &policy, &planned, &req) {
            Ok(details) => {
                record_applied(&mut db, policy.panel_uid, &planned)?;
                if let Err(e) = refresh_sender_maps(&policy, &snapshot, Some(&planned.next_record))
                {
                    eprintln!("sender maps: {e}");
                }
                if let Err(e) = refresh_postfix_maps(&policy) {
                    eprintln!("postfix maps: {e}");
                }
                if let Err(e) =
                    crate::mailhost::refresh(&policy, &snapshot, Some(&planned.next_record))
                {
                    eprintln!("mail hosts: {e}");
                }
                let resp = match details {
                    Some(d) => {
                        AgentResponse::ok_with_details(Some(planned.next_record.summary()), d)
                    }
                    None => AgentResponse::ok(Some(planned.next_record.summary())),
                };
                let json = serde_json::to_string(&resp)?;
                return Ok(RunOutput { exit_code: 0, json });
            }
            Err(e) => {
                let _ = record_failed(&db, policy.panel_uid, &planned);
                return Err(e);
            }
        }
    }

    let snapshot = load_snapshot(&db)?;
    let mut accounts: Vec<_> = snapshot.accounts.values().collect();
    accounts.sort_by(|a, b| a.account.cmp(&b.account));
    let mut failed = false;
    for rec in accounts {
        if let Err(e) = reconcile_one(&policy, rec) {
            eprintln!("{}: {e}", rec.account);
            failed = true;
        }
    }
    if let Err(e) = refresh_sender_maps(&policy, &snapshot, None) {
        eprintln!("sender maps: {e}");
        failed = true;
    }
    if let Err(e) = refresh_postfix_maps(&policy) {
        eprintln!("postfix maps: {e}");
        failed = true;
    }
    if let Err(e) = crate::mailhost::refresh(&policy, &snapshot, None) {
        eprintln!("mail hosts: {e}");
        failed = true;
    }
    if let Some(ruleset) = load_firewall_ruleset(&db)? {
        if let Err(e) =
            apply_firewall_tx(Instant::now() + Duration::from_secs(15), &policy, &ruleset)
        {
            eprintln!("firewall: {e}");
            failed = true;
        }
    }
    if failed {
        return Err("reconciliation incomplete".into());
    }
    Ok(RunOutput {
        exit_code: 0,
        json: serde_json::to_string(&AgentResponse::ok(None))?,
    })
}
