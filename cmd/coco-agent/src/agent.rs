use crate::backupjob::random_hex;
use crate::cli::{parse_args, CliMode};
use crate::exec::{probe_nss, run_timeout, shown};
use crate::fs_ops::{
    ensure_owned_dir, ensure_run_base, explain_full, is_full, load_etc_file, load_root_file,
    prepare_account_storage, read_optional_regular_bounded, remove_account_storage,
    remove_domain_tls_dir, remove_web_access_state, verify_quota_volume,
    write_authorized_keys_body, write_sieve_script, write_web_access_state,
};
use crate::scanner::scan_document_root;
use crate::store::{
    backup_agent_db_to, load_mail_ledger, load_snapshot, load_traffic_ledger, open_state,
    record_applied, record_failed, record_planned, save_mail_ledger, save_traffic_ledger,
};
use crate::tx::ConfigTransaction;
use crate::units;
use coco_agent_core::account_backup::RestoreMode;
use coco_agent_core::db::{
    overdue_statements, parse_db_sizes_tsv, parse_running_statements, render_db_usage_query_sql,
    render_drop_sql, render_exact_grants_sql, render_running_statements_sql, render_sessions_sql,
    render_stop_statements_sql, DbEngine,
};
use coco_agent_core::mail::{
    diagnose_mail_deliverability, parse_postqueue_json_lines, render_combined_postfix_maps,
    render_sender_maps, AccountMailMaps, DeliverabilityInput, MailSecurityPolicy,
};
use coco_agent_core::mailsso;
use coco_agent_core::policy::{AgentPolicy, PlanPolicy, TrafficOver};
use coco_agent_core::protocol::{
    AgentRequest, AgentResponse, DomainKind, MailControlAction, MalwareFileOp, MAX_REQUEST_BYTES,
};
use coco_agent_core::render::{traffic_snippet, AccountPaths, CronUnitPaths, PhpPoolPaths};
use coco_agent_core::snapshot::{plan_snapshot_paths, PreMigrationSnapshotManifest, SnapshotScope};
use coco_agent_core::spamfilter::RenderedSpamFilter;
use coco_agent_core::sshscope::ACCOUNT_PAM_FILE;
use coco_agent_core::state::{
    plan_mutation, render_configs, AccountRecord, AccountStatus, MutationKind, PlannedMutation,
    RenderedConfigs, StoreSnapshot,
};
use coco_agent_core::usage::{
    accumulate_traffic, build_account_usage, parse_cgroup_cpu_stat, parse_cgroup_events,
    parse_cgroup_io_stat, parse_cgroup_pressure, parse_cgroup_u64, parse_repquota_csv,
    slice_cgroup_relpath, utc_year_month, AccountUsageInput, AccountUsageReport, CgroupSliceUsage,
    TrafficLedger,
};
use coco_agent_core::Result;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{chown, Uid};
use rusqlite::Connection;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::DirBuilder;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::SystemTime;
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

    let local = coco_agent_core::validate::check_local_identity_databases(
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

/// Runs a read-only query and returns its tab-separated rows.
fn query_db_rows(deadline: Instant, engine: DbEngine, sql: &str) -> Result<String> {
    match engine {
        DbEngine::MariaDb => {
            run_timeout(deadline, "/usr/bin/mariadb", &["-N", "-B", "-e", sql], None)
        }
        DbEngine::PostgreSql => run_timeout(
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
                sql,
            ],
            None,
        ),
    }
}

/// Stops statements (or whole sessions) by ID. One may have ended in the
/// meantime, so errors on single statements do not stop the rest.
fn stop_db_statements(deadline: Instant, engine: DbEngine, ids: &[u64], whole_session: bool) {
    if ids.is_empty() {
        return;
    }
    let sql = render_stop_statements_sql(engine, ids, whole_session);
    let res = match engine {
        DbEngine::MariaDb => run_timeout(
            deadline,
            "/usr/bin/mariadb",
            &["--force"],
            Some(sql.as_bytes()),
        ),
        DbEngine::PostgreSql => run_timeout(
            deadline,
            "/usr/sbin/runuser",
            &["-u", "postgres", "--", "/usr/bin/psql", "-q"],
            Some(sql.as_bytes()),
        ),
    };
    if let Err(e) = res {
        eprintln!("stopping {} statements: {e}", engine.as_str());
    }
}

/// Plan statement time limits of every active database user, per engine.
fn statement_limits(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    engine: DbEngine,
) -> BTreeMap<String, u32> {
    let mut limits = BTreeMap::new();
    for rec in snapshot.accounts.values() {
        if rec.status == AccountStatus::Terminated {
            continue;
        }
        let Some(plan) = policy.plans.get(&rec.plan) else {
            continue;
        };
        for b in rec.databases.iter().filter(|b| b.engine == engine) {
            limits.insert(b.db_user.clone(), plan.max_db_statement_secs);
        }
    }
    limits
}

/// Enforces each plan's statement time limit from outside the session.
/// MariaDB `MAX_STATEMENT_TIME` and PostgreSQL `statement_timeout` are only
/// session defaults that the account can raise with `SET`.
fn run_db_watchdog(policy: &AgentPolicy, snapshot: &StoreSnapshot) -> Result<()> {
    if !policy.manage_databases {
        return Ok(());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    for engine in [DbEngine::MariaDb, DbEngine::PostgreSql] {
        let limits = statement_limits(policy, snapshot, engine);
        if limits.is_empty() {
            continue;
        }
        let rows = match query_db_rows(deadline, engine, render_running_statements_sql(engine)) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("listing {} statements: {e}", engine.as_str());
                continue;
            }
        };
        let overdue = overdue_statements(&parse_running_statements(rows.as_bytes()), &limits);
        stop_db_statements(deadline, engine, &overdue, false);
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

/// Runs `coco-guard` as the account's own user, in the account's slice, with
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
        paths.tenant_users.run_property(),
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
        let present = run_timeout(deadline, &pool.paths.fpm_binary, &["-m"], None)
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

/// Writes a domain's protected-folder password files (readable by the front
/// web server's group only), applies the web configuration, and removes
/// files of folders that are no longer protected. A user sent without a new
/// password keeps the one it has.
fn write_htpasswd_files(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
    domain: &str,
    settings: &coco_agent_core::webprotect::DomainWebSettings,
    configs: &RenderedConfigs,
) -> Result<()> {
    use coco_agent_core::webprotect::{htpasswd_path, parse_htpasswd, render_htpasswd};
    use nix::unistd::{chown, Gid, Group, Uid};
    let gid: Gid = Group::from_name(&policy.customer_nginx_group)?
        .ok_or("the front web server's group is missing")?
        .gid;
    // The front web server's workers read these, so the modes are set after
    // the agent's umask (0077) took its part.
    let dir = Path::new(&paths.htpasswd_dir);
    for (path, mode) in [(Path::new(&policy.htpasswd_dir), 0o755), (dir, 0o750)] {
        DirBuilder::new().recursive(true).mode(mode).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    chown(dir, Some(Uid::from_raw(0)), Some(gid))?;
    let mut tx = ConfigTransaction::default();
    let mut keep = Vec::new();
    let res = (|| -> Result<()> {
        for d in &settings.protected_dirs {
            let file = htpasswd_path(&paths.htpasswd_dir, domain, &d.path);
            let old = fs::read_to_string(&file)
                .map(|t| parse_htpasswd(&t))
                .unwrap_or_default();
            let mut users = Vec::new();
            for u in &d.users {
                let hash = u
                    .password_hash
                    .clone()
                    .or_else(|| old.get(&u.name).cloned())
                    .ok_or_else(|| shown(format!("{} needs a password", u.name).into()))?;
                users.push((u.name.clone(), hash));
            }
            tx.write_atomic(&file, render_htpasswd(&users).as_bytes(), 0o640)?;
            chown(Path::new(&file), Some(Uid::from_raw(0)), Some(gid))?;
            keep.push(file);
        }
        apply_configs_tx(
            deadline,
            policy,
            rec,
            configs,
            rec.status == AccountStatus::Active,
            None,
            &[],
        )
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let path = e.path().to_string_lossy().into_owned();
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(&format!("{domain}_"))
                && name.ends_with(".htpasswd")
                && !keep.contains(&path)
            {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}

/// Writes the panel's plans file (root-only).
fn write_plans_file(policy: &AgentPolicy, plans: &BTreeMap<String, PlanPolicy>) -> Result<()> {
    let text = serde_json::to_string_pretty(plans)?;
    ConfigTransaction::default().write_atomic(&policy.plans_file, text.as_bytes(), 0o600)
}

/// Re-applies a changed plan to its accounts in the background
/// (`-apply-plan`), one account at a time.
fn start_apply_plan(policy: &AgentPolicy, plan: &str) -> Result<()> {
    start_background(
        policy,
        &format!("apply-plan-{plan}"),
        &format!("-apply-plan={plan}"),
    )
}

/// Starts the agent in the background with one mode flag, as a transient
/// unit named `coco-<name>-<time>`.
pub(crate) fn start_background(policy: &AgentPolicy, name: &str, flag: &str) -> Result<()> {
    if !policy.manage_services {
        return Ok(());
    }
    let (policy_path, state_dir) = crate::backupjob::JOB_CONTEXT
        .get()
        .ok_or("job context not set")?;
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().ok_or("non-UTF-8 agent path")?;
    let stamp = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    run_timeout(
        Instant::now() + Duration::from_secs(20),
        "/usr/bin/systemd-run",
        &[
            "--no-block",
            "--collect",
            "--quiet",
            &format!("--unit=coco-{name}-{stamp}"),
            "--property=RuntimeMaxSec=86400",
            "--property=Slice=coco-system.slice",
            "--",
            exe,
            &format!("-policy={}", policy_path.display()),
            &format!("-state={}", state_dir.display()),
            flag,
        ],
        None,
    )?;
    Ok(())
}

/// Copies the skeleton directory into a new home as the account's own user,
/// so nothing in it can make root write elsewhere. Existing files win. A
/// missing skeleton means none; one others can write is refused.
fn copy_skeleton(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    paths: &AccountPaths,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = fs::symlink_metadata(&policy.skel_dir) else {
        return Ok(());
    };
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(
            "the skeleton directory must be a root-owned folder others cannot write".into(),
        );
    }
    let src = format!("{}/.", policy.skel_dir);
    run_timeout(
        deadline,
        "/usr/sbin/runuser",
        &[
            "-u",
            &rec.account,
            "--",
            "/usr/bin/cp",
            "-rnP",
            "--preserve=mode",
            &src,
            &paths.home_dir,
        ],
        None,
    )?;
    Ok(())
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
    let mut changed_apps: Vec<String> = Vec::new();
    let mut new_namespace = false;
    let mut files_changed = false;
    // Services whose files stay the same keep running untouched, so one
    // change does not cut off the visitors of everything else.
    let same = |p: &str, want: &str| fs::read_to_string(p).is_ok_and(|have| have == want);
    let web_same = same(&cfg.paths.account_nginx_conf_path, &cfg.account_nginx_conf);
    let web_unit_same = same(&cfg.paths.web_service_path, &cfg.account_nginx_service);
    let front_same =
        tls_material.is_none() && same(&cfg.paths.customer_vhost_path, &cfg.customer_vhost);
    let guard_same = cfg
        .php_guard_rules
        .as_ref()
        .is_none_or(|r| same(&cfg.paths.php_guard_rules_path, r));
    // The web server's configuration carries the sites' PHP settings, which
    // workers keep: they are renewed when it changes.
    let pool_verbs: Vec<&str> = cfg
        .php_pools
        .iter()
        .map(|p| {
            if !same(&p.paths.service_path, &p.service_unit) {
                "restart"
            } else if web_same && guard_same && same(&p.paths.conf_path, &p.pool_conf) {
                "start"
            } else {
                "reload-or-restart"
            }
        })
        .collect();
    let result = (|| -> Result<()> {
        tx.write_atomic(&cfg.paths.slice_unit_path, cfg.slice_unit.as_bytes(), 0o644)?;
        tx.write_atomic(
            &cfg.paths.user_slice_dropin_path,
            cfg.user_slice_dropin.as_bytes(),
            0o644,
        )?;
        // The account's own systemd (`user@<uid>.service`) starts with every
        // login, or when a program of the account asks logind for it
        // ("linger"). It would run whatever units the home holds, outside
        // the jail, the account's slice and its namespace. An empty file
        // masks it, and logind then does without.
        tx.write_atomic(&cfg.paths.user_manager_path, b"", 0o644)?;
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
                test_tenant_config(
                    deadline,
                    rec.uid,
                    &pool.paths.fpm_binary,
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
        // The file manager: its socket listens, and the service behind it
        // starts with the first request.
        files_changed = crate::files::write_units(&mut tx, cfg)?;
        if let (Some((_, path)), Some(text)) = (&cfg.paths.containers_unit, &cfg.containers_service)
        {
            new_namespace = crate::containers::prepare(deadline, policy, rec, &mut tx)?;
            new_namespace |= !same(path, text);
            tx.write_atomic(path, text.as_bytes(), 0o644)?;
        }
        // Apps: restarted below only when their unit or settings changed.
        if !cfg.apps.is_empty() {
            crate::backupjob::traverse_dir(Path::new(&policy.apps_env_dir))?;
        }
        for app in &cfg.apps {
            if let Some((path, text)) = &app.slice {
                tx.write_atomic(path, text.as_bytes(), 0o644)?;
            }
            let mut changed_envs = Vec::new();
            for env in &app.envs {
                if !same(&env.path, &env.text) {
                    changed_envs.push(&env.path);
                }
                // Podman reads the variables as the account's user.
                if env.for_podman {
                    tx.write_for_group(&env.path, env.text.as_bytes(), 0o640, rec.uid)?;
                } else {
                    tx.write_atomic(&env.path, env.text.as_bytes(), 0o600)?;
                }
            }
            for unit in &app.units {
                let mut files = vec![(&unit.paths.service_path, &unit.service)];
                if let (Some((_, path)), Some(text)) = (&unit.paths.timer, &unit.timer) {
                    files.push((path, text));
                }
                if changed_envs.contains(&&unit.paths.env_path)
                    || files.iter().any(|(path, text)| !same(path, text))
                {
                    changed_apps.push(unit.paths.control_name().to_string());
                }
                for (path, text) in files {
                    tx.write_atomic(path, text.as_bytes(), 0o644)?;
                }
            }
        }
        if policy.manage_services {
            let timers: Vec<_> = removed_cron.iter().map(cron_timer).collect();
            let _ = units::switch_off(deadline, &timers);
        }
        for old in removed_cron {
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
            units::reload(deadline)?;
            stop_user_manager(deadline, &cfg.paths.user_manager_name);
            if policy.manage_ssh {
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &["reload-or-restart", &policy.ssh_unit],
                    None,
                );
            }
            if start_or_reload {
                start_slice(deadline, &cfg.paths.slice_name)?;
                for (pool, verb) in cfg.php_pools.iter().zip(&pool_verbs) {
                    run_timeout(
                        deadline,
                        "/usr/bin/systemctl",
                        &[verb, &pool.paths.service_name],
                        None,
                    )?;
                }
                let verb = match (web_unit_same, web_same) {
                    (false, _) => "restart",
                    (true, false) => "reload-or-restart",
                    (true, true) => "start",
                };
                run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &[verb, &cfg.paths.web_service_name],
                    None,
                )?;
                // Enabled, so the site starts again after a reboot without a
                // manual reconcile. Suspension disables them again.
                let mut on: Vec<&str> = vec![&cfg.paths.web_service_name];
                on.extend(cfg.php_pools.iter().map(|p| p.paths.service_name.as_str()));
                let mut linked = units::enable(deadline, &on)?;
                run_timeout(
                    deadline,
                    "/usr/bin/systemctl",
                    &[
                        if front_same {
                            "start"
                        } else {
                            "reload-or-restart"
                        },
                        &policy.customer_nginx_unit,
                    ],
                    None,
                )?;
                let timers: Vec<&str> = cfg
                    .cron_units
                    .iter()
                    .map(|(paths, _, _)| paths.timer_name.as_str())
                    .collect();
                linked |= units::enable(deadline, &timers)?;
                units::call(deadline, &["start"], &timers)?;
                // The panel asks again (`open-files`) when the file manager
                // does not answer, so a site's change does not fail with it.
                match crate::files::open(deadline, &cfg.paths, files_changed) {
                    Ok(new) => linked |= new,
                    Err(e) => eprintln!("{}: file manager: {e}", rec.account),
                }
                let holder = cfg.paths.containers_unit.as_ref();
                linked |= crate::apps::switch_units(
                    &cfg.apps,
                    &changed_apps,
                    holder.filter(|_| new_namespace).map(|(name, _)| &**name),
                );
                if linked {
                    learn_links(deadline, rec);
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

/// Name and path of the unit that runs a cron job.
fn cron_timer(job: &CronUnitPaths) -> (&str, &str) {
    (&job.timer_name, &job.timer_path)
}

fn pool_service(pool: &PhpPoolPaths) -> (&str, &str) {
    (&pool.service_name, &pool.service_path)
}

/// Tells the running systemd which units now start with the server. They run
/// or are stopped already, so the change does not fail over it.
fn learn_links(deadline: Instant, rec: &AccountRecord) {
    if let Err(e) = units::reload(deadline) {
        eprintln!("{}: {e}", rec.account);
    }
}

/// Stops an account's own systemd that ran before it was masked, as
/// `systemctl mask --now` does. It may take its time to end.
fn stop_user_manager(deadline: Instant, unit: &str) {
    let systemctl = |args: &[&str]| run_timeout(deadline, "/usr/bin/systemctl", args, None);
    if systemctl(&["is-active", "--quiet", "--", unit]).is_ok() {
        if let Err(e) = systemctl(&["stop", "--no-block", "--", unit]) {
            eprintln!("{unit} runs on: {e}");
        }
    }
}

/// Starts an account's slice unless it is there already. All services of the
/// account are ordered after it, so while one of them stops, which takes a
/// busy queue worker up to an hour, systemd makes even a needless start wait.
fn start_slice(deadline: Instant, slice: &str) -> Result<()> {
    let systemctl = |args: &[&str]| run_timeout(deadline, "/usr/bin/systemctl", args, None);
    if systemctl(&["is-active", "--quiet", "--", slice]).is_err() {
        systemctl(&["start", "--", slice])?;
    }
    Ok(())
}

/// Stops, disables and removes units of apps the account no longer has:
/// apps that were deleted or went with their domain, and workers or
/// schedulers taken out of an app.
fn remove_stale_apps(
    deadline: Instant,
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    rec: &AccountRecord,
) -> Result<()> {
    let Some(old) = snapshot.accounts.get(&rec.account) else {
        return Ok(());
    };
    let (now, before) = (
        AccountPaths::for_account(policy, rec),
        AccountPaths::for_account(policy, old),
    );
    let mut stale = before.app_units;
    stale.retain(|a| {
        !now.app_units
            .iter()
            .any(|c| c.service_name == a.service_name)
    });
    let mut slices = before.app_slices;
    slices.retain(|a| !now.app_slices.contains(a));
    let holder = before
        .containers_unit
        .filter(|_| now.containers_unit.is_none());
    let mut units: Vec<(&str, &str)> = stale.iter().map(|a| a.control()).collect();
    units.extend(slices.iter().map(|s| (&*s.name, &*s.path)));
    units.extend(holder.iter().map(|(name, path)| (&**name, &**path)));
    let mut names: Vec<&str> = units.iter().map(|(name, _)| *name).collect();
    let mut jobs = Vec::new();
    if policy.manage_services {
        crate::apps::stop_units(&units);
        jobs = crate::apps::stop_jobs(old, rec);
    }
    names.extend(jobs.iter().map(String::as_str));
    for unit in &stale {
        let _ = fs::remove_file(&unit.service_path);
        if let Some((_, timer_path)) = &unit.timer {
            let _ = fs::remove_file(timer_path);
        }
    }
    for path in slices
        .iter()
        .map(|s| &s.path)
        .chain(holder.iter().map(|(_, path)| path))
    {
        let _ = fs::remove_file(path);
    }
    for path in before.app_envs.iter().filter(|p| !now.app_envs.contains(p)) {
        let _ = fs::remove_file(path);
    }
    if policy.manage_services {
        let _ = run_timeout(deadline, "/usr/bin/systemctl", &["daemon-reload"], None);
        if let Err(e) = crate::containers::clean_up(policy, old, rec, &names) {
            eprintln!("{}: containers: {e}", rec.account);
        }
    }
    Ok(())
}

/// Stops, disables and removes PHP-FPM pools of PHP versions no domain of the
/// account uses any more. Pools are enabled to start at boot, so a leftover
/// pool would otherwise keep running after every reboot.
fn remove_stale_php_pools(
    deadline: Instant,
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    rec: &AccountRecord,
) -> Result<()> {
    let Some(old) = snapshot.accounts.get(&rec.account) else {
        return Ok(());
    };
    let current = AccountPaths::for_account(policy, rec);
    let stale: Vec<_> = AccountPaths::for_account(policy, old)
        .php_pools
        .into_iter()
        .filter(|p| {
            !current
                .php_pools
                .iter()
                .any(|c| c.service_name == p.service_name)
        })
        .collect();
    if stale.is_empty() {
        return Ok(());
    }
    if policy.manage_services {
        let services: Vec<_> = stale.iter().map(pool_service).collect();
        let _ = units::switch_off(deadline, &services);
        let names: Vec<&str> = services.iter().map(|(name, _)| *name).collect();
        units::wait_stopped(deadline, &names);
    }
    let mut tx = ConfigTransaction::default();
    for pool in &stale {
        tx.remove_if_exists(&pool.service_path)?;
        tx.remove_if_exists(&pool.conf_path)?;
    }
    if policy.manage_services {
        run_timeout(deadline, "/usr/bin/systemctl", &["daemon-reload"], None)?;
    }
    Ok(())
}

/// Stops every unit of the account and disables it, so nothing (cron jobs and
/// containers included) starts again at the next boot while it is suspended.
/// True when systemd has to `reload` to know. An error when systemd did not
/// take it on: an account that runs on must not count as suspended.
fn stop_account_services(
    deadline: Instant,
    policy: &AgentPolicy,
    paths: &AccountPaths,
) -> Result<bool> {
    if !policy.manage_services {
        return Ok(false);
    }
    let apps = crate::apps::halt_apps(paths);
    let mut units: Vec<(&str, &str)> = paths.cron_units.iter().map(cron_timer).collect();
    units.push((&paths.web_service_name, &paths.web_service_path));
    units.extend(paths.php_pools.iter().map(pool_service));
    // The socket first, or a request would start the service again.
    units.push((&paths.files_socket_name, &paths.files_socket_path));
    units.push((&paths.files_service_name, &paths.files_service_path));
    let rest = units::switch_off(deadline, &units);
    // With the slice goes whatever else the account runs. Some time is left
    // for ending its logins.
    let patience = Instant::now() + Duration::from_secs(15);
    units::wait_stopped(deadline.min(patience), &[&paths.slice_name]);
    let (apps, rest) = (apps?, rest?);
    Ok(apps || rest)
}

/// Ends everything still running as the account outside its slice: FTP
/// sessions, SSH and SFTP logins that logind placed (see
/// `coco_agent_core::sshscope`) and anything they left behind. Run after
/// the login is locked, so nothing new can start.
fn end_account_sessions(deadline: Instant, rec: &AccountRecord) {
    let _ = run_timeout(
        deadline,
        "/usr/bin/loginctl",
        &["terminate-user", &rec.account],
        None,
    );
    let uid = rec.uid.to_string();
    // Processes may fork while being killed; a few passes catch the children.
    for _ in 0..3 {
        if run_timeout(
            deadline,
            "/usr/bin/pkill",
            &["--signal", "KILL", "--euid", &uid],
            None,
        )
        .is_err()
        {
            break; // pkill exits 1 when nothing matched
        }
        std::thread::sleep(Duration::from_millis(200));
    }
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
    snapshot: &StoreSnapshot,
    rec: &AccountRecord,
    paths: &AccountPaths,
) -> Result<()> {
    let dev = verify_quota_volume(deadline, &policy.volume_uuid, &policy.home_base)?.dev;
    stop_account_services(deadline, policy, paths)?;

    let mut tx = ConfigTransaction::default();
    let cfg_res = (|| -> Result<()> {
        tx.remove_if_exists(&paths.customer_vhost_path)?;
        tx.remove_if_exists(&paths.sshd_dropin_path)?;
        tx.remove_if_exists(&paths.web_service_path)?;
        tx.remove_if_exists(&paths.account_nginx_conf_path)?;
        tx.remove_if_exists(&paths.sandbox_manifest_path)?;
        tx.remove_if_exists(&paths.files_socket_path)?;
        tx.remove_if_exists(&paths.files_service_path)?;
        for pool in &paths.php_pools {
            tx.remove_if_exists(&pool.service_path)?;
            tx.remove_if_exists(&pool.conf_path)?;
        }
        for app in &paths.app_units {
            tx.remove_if_exists(&app.service_path)?;
            if let Some((_, timer_path)) = &app.timer {
                tx.remove_if_exists(timer_path)?;
            }
        }
        for path in &paths.app_envs {
            tx.remove_if_exists(path)?;
        }
        for path in paths
            .app_slices
            .iter()
            .map(|s| &s.path)
            .chain(paths.containers_unit.iter().map(|(_, path)| path))
        {
            tx.remove_if_exists(path)?;
        }
        tx.remove_if_exists(crate::weblogs::history_path(policy, &rec.account))?;
        for cron in &paths.cron_units {
            tx.remove_if_exists(&cron.timer_path)?;
            tx.remove_if_exists(&cron.service_path)?;
        }
        tx.remove_if_exists(&paths.user_slice_dropin_path)?;
        tx.remove_if_exists(&paths.user_manager_path)?;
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
                    &["reload-or-restart", &policy.ssh_unit],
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
            let _ = crate::pdns::delete_zone(&dom.domain);
        }
    }
    if policy.manage_ftp {
        let _ = apply_ftp_passwd_tx(deadline, policy, rec.uid, "");
    }
    if policy.manage_mail {
        // The account's mailboxes: its lines in Dovecot's file, and those in
        // its record that have no line at all. An address another account
        // has now is that account's, calendars and all.
        let gone = match crate::dav::mailbox_owners(policy) {
            Ok(owners) => {
                let mut gone = coco_agent_core::dav::owned_by(&owners, rec.uid);
                gone.extend(
                    rec.mailbox_addresses
                        .iter()
                        .filter(|a| !owners.contains_key(a.as_str()))
                        .cloned(),
                );
                gone
            }
            Err(e) => {
                eprintln!("{}: mailboxes unknown, calendars kept: {e}", rec.account);
                Vec::new()
            }
        };
        let _ = replace_uid_scoped_passwd_lines(
            &policy.dovecot_passwd_file,
            rec.uid,
            "",
            0o640,
            Some(&policy.dovecot_group),
        );
        // The account's mailboxes lose their calendar and contact logins
        // with their Dovecot lines (Radicale asks Dovecot about every one),
        // and their calendars and address books.
        if let Err(e) = crate::dav::purge(policy, &gone, deadline) {
            eprintln!("{}: calendars of removed mailboxes: {e}", rec.account);
        }
        // Nothing is left to import into, and an unfinished import's
        // settings still hold another server's password.
        crate::mailimportjob::forget_account(policy, &rec.account);
        let vdir = Path::new(&policy.postfix_virtual_dir);
        for suffix in ["domains", "vmailbox", "valias"] {
            let _ = fs::remove_file(vdir.join(format!("{}.{suffix}", rec.account)));
            let _ = fs::remove_file(vdir.join(format!("{}.{suffix}.db", rec.account)));
        }
        let _ = fs::remove_file(
            Path::new(&policy.rspamd_local_dir).join(format!("coco_acct_{}.conf", rec.account)),
        );
        let _ = apply_postfix_sender_hold_tx(deadline, policy, &rec.account, "");
    }
    if policy.manage_databases {
        for db_binding in snapshot.abandoned_databases(rec) {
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

    if probe_nss(deadline, "passwd", &rec.account)? {
        // Lock the login first, then end open SSH/SFTP/FTP sessions: userdel
        // refuses an account that still has processes.
        let _ = run_timeout(
            deadline,
            "/usr/sbin/usermod",
            &["--lock", "--expiredate", "1", &rec.account],
            None,
        );
        end_account_sessions(deadline, rec);
        run_timeout(deadline, "/usr/sbin/userdel", &[&rec.account], None)?;
    }
    if probe_nss(deadline, "group", &rec.account)? {
        run_timeout(deadline, "/usr/sbin/groupdel", &[&rec.account], None)?;
    }
    remove_account_storage(&policy.home_base, &rec.account, rec.uid)?;
    // Only now lift the project quota: while files or processes remain, the
    // account must not be able to write without a limit.
    let _ = set_project_quota(deadline, &dev, rec.project, 0, 0);
    Ok(())
}

fn replace_scoped_lines<F>(path: &str, mode: u32, keep: F, new_lines: &str) -> Result<()>
where
    F: Fn(&str) -> bool,
{
    replace_scoped_lines_for_group(path, mode, None, keep, new_lines)
}

/// As [`replace_scoped_lines`], but also gives the file to `group`, for maps
/// a service reads as its own user rather than as root. A missing group
/// leaves the file root-owned instead of failing: the service is not
/// installed, so nothing reads the file anyway.
fn replace_scoped_lines_for_group<F>(
    path: &str,
    mode: u32,
    group: Option<&str>,
    keep: F,
    new_lines: &str,
) -> Result<()>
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
    if let Some(name) = group {
        if let Some(g) = nix::unistd::Group::from_name(name)? {
            chown(Path::new(path), Some(Uid::from_raw(0)), Some(g.gid))?;
        }
    }
    Ok(())
}

fn replace_uid_scoped_passwd_lines(
    path: &str,
    uid: u32,
    new_lines: &str,
    mode: u32,
    group: Option<&str>,
) -> Result<()> {
    let uid_needle = format!(":{uid}:{uid}:");
    replace_scoped_lines_for_group(
        path,
        mode,
        group,
        |line| !line.contains(&uid_needle),
        new_lines,
    )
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
/// Domains whose mail another server handles, from every account (with
/// `changed` in place of its stored record).
fn remote_mail_domains(
    snapshot: &StoreSnapshot,
    changed: Option<&AccountRecord>,
) -> BTreeSet<String> {
    let mut recs: BTreeMap<&str, &AccountRecord> = snapshot
        .accounts
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    if let Some(r) = changed {
        recs.insert(r.account.as_str(), r);
    }
    recs.values()
        .filter(|r| r.status != AccountStatus::Terminated)
        .flat_map(|r| r.remote_mail_domains.iter().cloned())
        .collect()
}

fn refresh_postfix_maps(policy: &AgentPolicy, remote: &BTreeSet<String>) -> Result<()> {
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
            || coco_agent_core::validate::validate_account_name(acct).is_err()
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
    let m = render_combined_postfix_maps(&all, remote);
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
    let rspamd_path = Path::new(&policy.rspamd_local_dir).join(format!("coco_acct_{account}.conf"));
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
    let key_path = dkim_dir.join(format!("{domain}.{selector}.key"));
    // Rspamd signs as a user of its own, and may read the keys but not
    // change them. Also for keys an earlier version kept for root alone.
    let readable = |path: &Path, mode: u32| -> Result<()> {
        if let Some(g) = nix::unistd::Group::from_name("_rspamd")? {
            std::os::unix::fs::lchown(path, Some(0), Some(g.gid.as_raw()))?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    };
    readable(dkim_dir, 0o750)?;
    if key_path.exists() {
        readable(&key_path, 0o640)?;
    }
    let pub_path = dkim_dir.join(format!("{domain}.{selector}.txt"));
    let existing = read_optional_regular_bounded(&pub_path, 8 << 10)?;
    if !existing.is_empty() {
        let s = String::from_utf8(existing).map_err(|_| "DKIM public record is not UTF-8")?;
        let trimmed = s.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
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
    readable(&key_path, 0o640)?;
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
    let qid = std::env::var("COCO_TEST_RELEASE_ID").unwrap();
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

/// The account's FTP logins, with their password hashes, from the FTP
/// server's password file.
fn ftp_logins(
    policy: &AgentPolicy,
    rec: &AccountRecord,
) -> Result<Vec<coco_agent_core::ftp::FtpAccountSpec>> {
    let raw = read_optional_regular_bounded(Path::new(&policy.pureftpd_passwd_file), 8 << 20)?;
    Ok(coco_agent_core::ftp::parse_pureftpd_logins(
        &String::from_utf8_lossy(&raw),
        &rec.account,
        rec.uid,
        &policy.home_base,
    ))
}

/// Writes the account's FTP logins again: its own one with a new password
/// when there is one, and all of them closed while it is suspended.
fn refresh_ftp_logins(
    deadline: Instant,
    policy: &AgentPolicy,
    rec: &AccountRecord,
    own_password: Option<&str>,
) -> Result<()> {
    if !policy.manage_ftp || !Path::new("/usr/bin/pure-pw").exists() {
        return Ok(());
    }
    let mut logins = ftp_logins(policy, rec)?;
    if let Some(hash) = own_password {
        coco_agent_core::ftp::set_own_login(&mut logins, &rec.account, hash);
    }
    if logins.is_empty() {
        return Ok(());
    }
    let lines = coco_agent_core::ftp::render_pureftpd_passwd(
        &rec.account,
        rec.uid,
        &policy.home_base,
        &logins,
        rec.status != AccountStatus::Active,
    )?;
    apply_ftp_passwd_tx(deadline, policy, rec.uid, &lines)
}

fn apply_ftp_passwd_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    uid: u32,
    passwd_lines: &str,
) -> Result<()> {
    // pure-ftpd reads its own file as root, so it stays root-only.
    replace_uid_scoped_passwd_lines(&policy.pureftpd_passwd_file, uid, passwd_lines, 0o600, None)?;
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
    // Each address keeps one line, this account's, as a single mailbox
    // change does: Dovecot reads only the first line of an address, and
    // Radicale keeps calendars by address. (The account owns the domains.)
    let addrs: std::collections::HashSet<String> =
        coco_agent_core::dav::line_addresses(dovecot_lines)
            .into_iter()
            .collect();
    let uid_needle = format!(":{}:{}:", rec.uid, rec.uid);
    replace_scoped_lines_for_group(
        &policy.dovecot_passwd_file,
        0o640,
        Some(&policy.dovecot_group),
        |line| {
            !line.contains(&uid_needle)
                && !line
                    .split_once(':')
                    .is_some_and(|(a, _)| addrs.contains(&a.trim().to_ascii_lowercase()))
        },
        dovecot_lines,
    )?;
    write_postfix_virtual_parts_tx(
        deadline,
        policy,
        &rec.account,
        Some(domains_map),
        Some(vmailbox_map),
        Some(valias_map),
    )
}

// Calendars and contacts have no password file of their own: Radicale asks
// Dovecot over its auth socket whether a mailbox's address and password
// belong together, so every mailbox has calendars as soon as it exists,
// whatever scheme its password is hashed with, and no hash is ever copied.

/// The master password webmail signs in with, made on first use.
///
/// It is kept as written rather than hashed: a ticket has to carry the
/// password itself, so the agent reads it back here. The file is Dovecot's
/// to read and no one else's, the same as the mailbox hashes beside it.
fn ensure_sso_master_password(policy: &AgentPolicy) -> Result<String> {
    let path = Path::new(&policy.dovecot_master_file);
    let existing = read_optional_regular_bounded(path, 64 << 10)?;
    if let Ok(text) = String::from_utf8(existing) {
        if let Some(pass) = mailsso::parse_master_password(&text) {
            return Ok(pass);
        }
    }
    let pass = random_hex(32)?;
    let group = nix::unistd::Group::from_name(&policy.dovecot_group)?
        .ok_or("Dovecot's group is missing, so webmail cannot sign in")?;
    ConfigTransaction::default().write_atomic(
        path,
        mailsso::render_master_passdb(&pass)?.as_bytes(),
        0o640,
    )?;
    chown(path, Some(Uid::from_raw(0)), Some(group.gid))?;
    Ok(pass)
}

/// Leaves the mailbox and the master password where webmail can pick them
/// up once, and answers with the ticket's name for the panel to hand to the
/// browser. The browser only ever sees the name.
fn mint_webmail_sso_ticket(policy: &AgentPolicy, address: &str) -> Result<serde_json::Value> {
    let pass = ensure_sso_master_password(policy)?;
    let group = nix::unistd::Group::from_name(&policy.webmail_group)?
        .ok_or("webmail is not installed on this server")?;
    let dir = Path::new(&policy.webmail_sso_dir);
    // Searchable and writable by webmail's group, so it can read one ticket
    // by name and delete it, but never list the tickets it was not given.
    if !dir.is_dir() {
        fs::DirBuilder::new()
            .mode(0o730)
            .recursive(true)
            .create(dir)?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o730))?;
    chown(dir, Some(Uid::from_raw(0)), Some(group.gid))?;
    sweep_webmail_sso_tickets(dir);
    let id = random_hex(32)?;
    mailsso::validate_ticket_id(&id)?;
    let path = dir.join(&id);
    ConfigTransaction::default().write_atomic(
        &path,
        mailsso::render_ticket(address, &pass)?.as_bytes(),
        0o640,
    )?;
    chown(&path, Some(Uid::from_raw(0)), Some(group.gid))?;
    Ok(serde_json::json!({
        "Ticket": id,
        "ExpiresInSeconds": mailsso::SSO_TICKET_TTL_SECS,
    }))
}

/// Drops tickets nobody redeemed. Webmail deletes the one it uses, so these
/// are the sign-ins that were never finished.
fn sweep_webmail_sso_tickets(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let ttl = Duration::from_secs(mailsso::SSO_TICKET_TTL_SECS);
    for entry in entries.flatten() {
        let stale = entry
            .metadata()
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| m.modified().ok())
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > ttl);
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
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
        replace_scoped_lines_for_group(
            &policy.dovecot_passwd_file,
            0o640,
            Some(&policy.dovecot_group),
            |l| !l.starts_with(&prefix),
            line,
        )?;
    } else if let Some(addr) = dovecot_remove_addr {
        let prefix = format!("{addr}:");
        replace_scoped_lines_for_group(
            &policy.dovecot_passwd_file,
            0o640,
            Some(&policy.dovecot_group),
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
    _deadline: Instant,
    policy: &AgentPolicy,
    domain: &str,
    rendered_zone: &str,
) -> Result<()> {
    use coco_agent_core::dnstransfer::{next_serial, soa_serial, with_soa_serial};
    let zone_path = Path::new(&policy.dns_zone_dir).join(format!("{domain}.zone"));
    // Every change gets a newer serial than the one in use, or secondaries
    // would keep the old zone.
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let zone = match soa_serial(rendered_zone) {
        Some(own) => {
            let next = next_serial(
                own,
                crate::pdns::zone_serial(domain),
                coco_agent_core::zonetemplate::zone_serial(now),
            );
            if next == own {
                rendered_zone.to_string()
            } else {
                with_soa_serial(rendered_zone, next)?
            }
        }
        None => rendered_zone.to_string(),
    };
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        tx.write_atomic(&zone_path, zone.as_bytes(), 0o644)?;
        let zp = zone_path.to_str().ok_or("non-UTF8 DNS zone path")?;
        crate::pdns::load_zone(policy, domain, zp)
    })();
    if let Err(e) = res {
        let _ = tx.rollback();
        return Err(e);
    }
    Ok(())
}

/// Whether the domain's zone file holds a zone. A file that cannot be read
/// counts as present, so the next safety snapshot reports it.
fn zone_file_present(policy: &AgentPolicy, domain: &str) -> bool {
    let path = Path::new(&policy.dns_zone_dir).join(format!("{domain}.zone"));
    !matches!(
        read_optional_regular_bounded(&path, 4 << 20),
        Ok(bytes) if bytes.iter().all(u8::is_ascii_whitespace)
    )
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

    // A deleted account's record still names its databases and zones, which
    // are gone with it.
    let targets: Vec<&AccountRecord> = match spec.scope {
        SnapshotScope::SingleAccount(acct) => snapshot.accounts.get(acct).into_iter().collect(),
        SnapshotScope::SystemAndAllAccounts => snapshot.accounts.values().collect(),
    };
    let targets: Vec<&AccountRecord> = targets
        .into_iter()
        .filter(|r| r.status != AccountStatus::Terminated)
        .collect();
    let mut backed_up_dbs = Vec::new();
    if spec.include_databases && policy.manage_databases {
        for rec in &targets {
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
        for rec in &targets {
            for zdom in &rec.dns_zones {
                let src = Path::new(&policy.dns_zone_dir).join(format!("{zdom}.zone"));
                let bytes = read_optional_regular_bounded(&src, (4 << 20) + 1)?;
                if bytes.len() > 4 << 20 {
                    return Err(format!("managed DNS zone {zdom} exceeds 4 MiB").into());
                }
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    return Err(format!("managed DNS zone {zdom} is missing or empty").into());
                }
                let dst = snap_dir.join("dns-zones").join(format!("{zdom}.zone"));
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dst)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                backed_up_zones.push(zdom.clone());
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

fn restore_job(mode: RestoreMode) -> crate::backupjob::JobKind {
    match mode {
        RestoreMode::Inspect => crate::backupjob::JobKind::Inspect,
        RestoreMode::Unpack => crate::backupjob::JobKind::Restore,
    }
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
            let dev = verify_quota_volume(deadline, &policy.volume_uuid, &policy.home_base)?.dev;
            // The name of a deleted account, used again: its backups stay the
            // deleted account's.
            if let Some(old) = snapshot
                .accounts
                .get(&rec.account)
                .filter(|r| r.status == AccountStatus::Terminated)
            {
                crate::backupjob::set_aside(policy, old)?;
            }
            // What the account may reach on this server, before it runs
            // anything.
            if policy.manage_services {
                crate::apps::refresh_port_rules(policy, snapshot, Some(rec))?;
            }
            ensure_os_identity(deadline, rec, &paths)?;
            if let AgentRequest::CreateAccount {
                password_hash: Some(hash),
                ..
            } = raw_req
            {
                set_account_password(deadline, &rec.account, hash)?;
                refresh_ftp_logins(deadline, policy, rec, Some(hash))?;
            }
            prepare_docroots_for_record(deadline, policy, &paths, rec, ssh_keys)?;
            copy_skeleton(deadline, policy, rec, &paths)?;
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
            refresh_ftp_logins(deadline, policy, rec, None)?;
            let stopped = stop_account_services(deadline, policy, &paths);
            // FTP sessions, and SSH logins on a server without the accounts'
            // PAM service, run outside the account slice and would otherwise
            // keep working while suspended.
            end_account_sessions(deadline, rec);
            if stopped? {
                learn_links(deadline, rec);
            }
        }

        MutationKind::Resume => {
            let dev = verify_quota_volume(deadline, &policy.volume_uuid, &policy.home_base)?.dev;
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
            refresh_ftp_logins(deadline, policy, rec, None)?;
        }

        MutationKind::ChangePlan { db_limits } => {
            let dev = verify_quota_volume(deadline, &policy.volume_uuid, &policy.home_base)?.dev;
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
            if policy.manage_databases {
                for (engine, sql) in db_limits {
                    run_db_sql(deadline, *engine, sql)?;
                }
            }
        }

        MutationKind::SetPassword => {
            let AgentRequest::SetPassword { password_hash, .. } = raw_req else {
                return Err("mismatched password request".into());
            };
            set_account_password(deadline, &rec.account, password_hash)?;
            refresh_ftp_logins(deadline, policy, rec, Some(password_hash))?;
        }

        MutationKind::ConfigureWeb | MutationKind::ConfigureSite | MutationKind::AddDomain => {
            prepare_docroots_for_record(deadline, policy, &paths, rec, &[])
                .map_err(explain_full)?;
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
            remove_stale_php_pools(deadline, policy, snapshot, rec)?;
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
            remove_stale_php_pools(deadline, policy, snapshot, rec)?;
            remove_stale_apps(deadline, policy, snapshot, rec)?;
            crate::apps::refresh_port_rules(policy, snapshot, Some(rec))?;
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
            if let Some(keys) = authorized_keys_body {
                write_authorized_keys_body(&paths, rec.uid, keys).map_err(explain_full)?;
            }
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

        MutationKind::ConfigureFtp { passwd_lines } => {
            if policy.manage_ftp {
                // The account's own login is not in the list, but stays.
                let mut own = ftp_logins(policy, rec)?;
                own.retain(|l| {
                    l.username == rec.account
                        && !passwd_lines
                            .lines()
                            .any(|n| n.split(':').next() == Some(l.username.as_str()))
                });
                let own = coco_agent_core::ftp::render_pureftpd_passwd(
                    &rec.account,
                    rec.uid,
                    &policy.home_base,
                    &own,
                    false,
                )?;
                apply_ftp_passwd_tx(deadline, policy, rec.uid, &format!("{own}{passwd_lines}"))?;
            }
        }

        MutationKind::ManageFtp { change } => {
            if !policy.manage_ftp {
                return Err(shown("this server has no FTP".into()));
            }
            let mut logins = ftp_logins(policy, rec)?;
            change.apply(&mut logins)?;
            let lines = coco_agent_core::ftp::render_pureftpd_passwd(
                &rec.account,
                rec.uid,
                &policy.home_base,
                &logins,
                false,
            )?;
            apply_ftp_passwd_tx(deadline, policy, rec.uid, &lines)?;
        }

        MutationKind::ConfigureMail {
            dovecot_lines,
            domains_map,
            vmailbox_map,
            valias_map,
        } => {
            if policy.manage_mail {
                // New mailboxes start without calendars; removed ones lose
                // theirs (should that fail, they go when the address is
                // next made a mailbox).
                let owners = crate::dav::mailbox_owners(policy)?;
                let wanted = coco_agent_core::dav::line_addresses(dovecot_lines);
                let fresh = coco_agent_core::dav::starting_over(&owners, rec.uid, &wanted);
                crate::dav::purge(policy, &fresh, deadline)?;
                apply_mail_tx(
                    deadline,
                    policy,
                    rec,
                    dovecot_lines,
                    domains_map,
                    vmailbox_map,
                    valias_map,
                )?;
                let dropped: Vec<String> = coco_agent_core::dav::owned_by(&owners, rec.uid)
                    .into_iter()
                    .filter(|a| !wanted.contains(a))
                    .collect();
                if let Err(e) = crate::dav::purge(policy, &dropped, deadline) {
                    eprintln!("{}: calendars of deleted mailboxes: {e}", rec.account);
                }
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

        MutationKind::EnforceDbQuota { sql_ops } => {
            if policy.manage_databases {
                for (engine, sql) in sql_ops {
                    run_db_sql(deadline, *engine, sql)?;
                }
                // Open MariaDB connections keep the privileges they had until
                // they reconnect, so end them. (The PostgreSQL lock SQL ends
                // its own sessions.)
                if rec.db_read_only {
                    let users: Vec<&str> = rec
                        .databases
                        .iter()
                        .filter(|b| b.engine == DbEngine::MariaDb)
                        .map(|b| b.db_user.as_str())
                        .collect();
                    if !users.is_empty() {
                        let rows = query_db_rows(
                            deadline,
                            DbEngine::MariaDb,
                            render_sessions_sql(DbEngine::MariaDb),
                        )?;
                        let ids: Vec<u64> = parse_running_statements(rows.as_bytes())
                            .into_iter()
                            .filter(|s| users.contains(&s.user.as_str()))
                            .map(|s| s.id)
                            .collect();
                        stop_db_statements(deadline, DbEngine::MariaDb, &ids, true);
                    }
                }
            }
        }

        MutationKind::ConfigureMailFilters { email, script } => {
            if policy.manage_mail {
                write_sieve_script(&paths.home_dir, rec.uid, email, script.as_deref())
                    .map_err(explain_full)?;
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
                // A new mailbox starts without calendars: what an earlier
                // mailbox of the same address left goes first, or nothing.
                if let (Some(addr), Some(_)) = (dovecot_upsert_addr, dovecot_upsert_line) {
                    let owners = crate::dav::mailbox_owners(policy)?;
                    let fresh = coco_agent_core::dav::starting_over(
                        &owners,
                        rec.uid,
                        std::slice::from_ref(addr),
                    );
                    crate::dav::purge(policy, &fresh, deadline)?;
                }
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
                // A deleted mailbox's calendars go with it. Should that
                // fail, they go when the address is next made a mailbox.
                if let (Some(addr), None) = (dovecot_remove_addr, dovecot_upsert_line) {
                    if let Err(e) = crate::dav::purge(policy, std::slice::from_ref(addr), deadline)
                    {
                        eprintln!("{}: calendars of a deleted mailbox: {e}", rec.account);
                    }
                }
            }
        }

        MutationKind::WebmailSsoTicket { email } => {
            return Ok(Some(mint_webmail_sso_ticket(policy, email)?));
        }

        MutationKind::ImportMail { email, spec, force } => {
            if !policy.manage_mail {
                return Err("mail is not managed on this server".into());
            }
            return Ok(Some(crate::mailimportjob::start(
                policy, rec, email, spec, *force,
            )?));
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
            tenant_slice_dropin,
            system_slice_dropin,
            io_scheduler_rule,
        } => {
            apply_host_tuning_tx(
                deadline,
                policy,
                &HostTuningFiles {
                    mariadb_cnf: mariadb_cnf.as_deref(),
                    postgres_cnf: postgres_cnf.as_deref(),
                    sysctl_conf: sysctl_conf.as_deref(),
                    host_slice_dropin,
                    parent_slice_dropin,
                    tenant_slice_dropin,
                    system_slice_dropin,
                    io_scheduler_rule: io_scheduler_rule.as_deref(),
                },
            )?;
        }

        MutationKind::ConfigureWaf {
            rules,
            nginx_snippet,
        } => {
            apply_waf_tx(deadline, policy, rules, nginx_snippet)?;
        }

        MutationKind::SetUnderAttackAll { on } => {
            // The switch itself is saved with the operation (record_applied).
            let mut next = policy.clone();
            next.under_attack_all = *on;
            return Ok(Some(crate::underattack::apply_all(
                deadline, &next, snapshot,
            )?));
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
            )
            .map_err(shown)?;
            return Ok(Some(d));
        }

        // precheck has refused restores without a current check, before the
        // request was recorded.
        MutationKind::StartRestore {
            backup_id, mode, ..
        } => {
            let d = crate::backupjob::start(policy, rec, restore_job(*mode), Some(backup_id))
                .map_err(shown)?;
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
            let d = crate::backupjob::delete(policy, rec, backup_id).map_err(shown)?;
            return Ok(Some(d));
        }

        MutationKind::ImportBackupFile { file_name } => {
            let d = crate::backupjob::import_file(policy, rec, file_name).map_err(shown)?;
            return Ok(Some(d));
        }

        MutationKind::ConfigureOffsite { spec } => {
            let d = crate::offsite::configure(policy, spec).map_err(shown)?;
            return Ok(Some(d));
        }

        MutationKind::RunOffsite => {
            return Ok(Some(crate::offsite::run_now(policy)?));
        }

        // The mail maps are rebuilt from the records after every mutation.
        MutationKind::ConfigureMailRouting => {}

        MutationKind::ConfigureAddresses => {
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for the account's addresses")?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                &[],
            )?;
            // Here and not only after the mutation, so that a failure is told.
            crate::mailsource::refresh(policy, snapshot, Some(rec), false)?;
        }

        MutationKind::ConfigureApps => {
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for apps")?;
            // Before any app opens its port.
            crate::apps::refresh_port_rules(policy, snapshot, Some(rec))?;
            apply_configs_tx(
                deadline,
                policy,
                rec,
                configs,
                rec.status == AccountStatus::Active,
                None,
                &[],
            )?;
            remove_stale_apps(deadline, policy, snapshot, rec)?;
            remove_stale_php_pools(deadline, policy, snapshot, rec)?;
        }

        MutationKind::ConfigureWebProtection { domain, settings } => {
            let configs = planned
                .configs
                .as_ref()
                .ok_or("missing rendered configs for web protection")?;
            write_htpasswd_files(deadline, policy, rec, &paths, domain, settings, configs)?;
        }

        MutationKind::SavePlan { name, plan } => {
            let mut plans: BTreeMap<String, PlanPolicy> =
                policy.plans.clone().into_iter().collect();
            plans.insert(name.clone(), plan.clone());
            write_plans_file(policy, &plans)?;
            let in_use = snapshot
                .accounts
                .values()
                .any(|r| &r.plan == name && r.status != AccountStatus::Terminated);
            if in_use {
                start_apply_plan(policy, name)?;
            }
            return Ok(Some(
                serde_json::json!({ "plan": name, "applying": in_use }),
            ));
        }

        MutationKind::DeletePlan { name } => {
            let mut plans: BTreeMap<String, PlanPolicy> =
                policy.plans.clone().into_iter().collect();
            plans.remove(name);
            write_plans_file(policy, &plans)?;
        }

        MutationKind::CreateDefaultZone { domain, template } => {
            if !policy.manage_dns {
                return Err("this server does not host DNS".into());
            }
            // The domain's DKIM key goes into the zone at once; a missing
            // key is made when mail is managed here.
            let selector = rec.mail_policy.dkim_selector.clone();
            let dkim = if policy.manage_mail {
                ensure_domain_dkim_key(deadline, domain, &selector).ok()
            } else {
                None
            };
            let now = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            let zone = coco_agent_core::zonetemplate::render_default_zone(
                domain,
                template,
                coco_agent_core::zonetemplate::zone_serial(now),
                dkim.as_deref().map(|t| (selector.as_str(), t)),
            )?;
            apply_dns_zone_tx(deadline, policy, domain, &zone)?;
        }

        MutationKind::ConfigureDnssec { domain, enabled } => {
            if !policy.manage_dns {
                return Err("this server does not host DNS".into());
            }
            if *enabled {
                let ds = crate::pdns::secure(policy, domain)?;
                return Ok(Some(serde_json::json!({ "domain": domain, "ds": ds })));
            }
            crate::pdns::unsecure(policy, domain)?;
        }

        MutationKind::ImportDnssecKeys { domain } => {
            if !policy.manage_dns {
                return Err("this server does not host DNS".into());
            }
            let AgentRequest::ImportDnssecKeys { keys, .. } = raw_req else {
                return Err("mismatched DNSSEC key request".into());
            };
            return Ok(Some(crate::pdns::import_keys(policy, domain, keys)?));
        }

        MutationKind::ConfigureDnsTransfers { spec } => {
            if !policy.manage_dns {
                return Err("this server does not host DNS".into());
            }
            let mut details = crate::pdns::configure_transfers(policy, spec)?;
            let zones = snapshot
                .accounts
                .values()
                .filter(|r| r.status != AccountStatus::Terminated)
                .map(|r| r.dns_zones.len())
                .sum::<usize>();
            start_background(policy, "dns-transfers", "-apply-dns-transfers=true")?;
            details["applying"] = serde_json::json!(zones);
            return Ok(Some(details));
        }

        MutationKind::InstallHostTls => {
            let AgentRequest::InstallHostCertificate {
                cert_pem, key_pem, ..
            } = raw_req
            else {
                return Err("mismatched server certificate request".into());
            };
            return Ok(Some(crate::hosttls::install(policy, cert_pem, key_pem)?));
        }

        MutationKind::FetchOffsite { snapshot_id } => {
            let d = crate::backupjob::start(
                policy,
                rec,
                crate::backupjob::JobKind::Fetch(snapshot_id.clone()),
                None,
            )?;
            return Ok(Some(d));
        }

        MutationKind::Terminate => {
            cleanup_terminated_account(deadline, policy, snapshot, rec, &paths)?;
            let _ = fs::remove_file(&paths.php_guard_rules_path);
            crate::apps::refresh_port_rules(policy, snapshot, Some(rec))?;
        }
    }
    Ok(None)
}

fn reconcile_one(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    rec: &AccountRecord,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let paths = AccountPaths::for_account(policy, rec);

    if rec.status == AccountStatus::Terminated {
        return cleanup_terminated_account(deadline, policy, snapshot, rec, &paths);
    }

    let dev = verify_quota_volume(deadline, &policy.volume_uuid, &policy.home_base)?.dev;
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

    let plan_policy = policy
        .plans
        .get(&rec.plan)
        .ok_or("persisted account plan missing from policy")?;
    let configs = render_configs(policy, rec, plan_policy)?;
    // The limits first: XFS holds root to them too, so in a full home a
    // missing folder may need the space of the account's new plan.
    set_project_quota(
        deadline,
        &dev,
        rec.project,
        plan_policy.disk_mib,
        plan_policy.inodes,
    )?;
    // A home that is still full does not hold up the account's settings.
    let folders = prepare_docroots_for_record(deadline, policy, &paths, rec, &[]);
    if folders.as_ref().is_err_and(|e| !is_full(e.as_ref())) {
        return folders;
    }

    write_web_access_state(
        &policy.web_access_dir,
        rec.project,
        rec.generation,
        active,
        policy.panel_uid,
    )?;
    apply_configs_tx(deadline, policy, rec, &configs, active, None, &[])?;
    if !active && stop_account_services(deadline, policy, &paths)? {
        learn_links(deadline, rec);
    }
    folders.map_err(explain_full)
}

/// Corrects the rights that earlier versions gave on databases.
fn exact_grants(policy: &AgentPolicy, snapshot: &StoreSnapshot) -> Result<()> {
    if !policy.manage_databases {
        return Ok(());
    }
    let sql = render_exact_grants_sql(
        snapshot
            .accounts
            .values()
            .filter(|r| r.status != AccountStatus::Terminated)
            .flat_map(|r| &r.databases)
            .filter(|d| d.engine == DbEngine::MariaDb)
            .map(|d| (&*d.db_name, &*d.db_user)),
    );
    if sql.is_empty() {
        return Ok(());
    }
    run_db_sql(
        Instant::now() + Duration::from_secs(60),
        DbEngine::MariaDb,
        &sql,
    )
}

struct HostTuningFiles<'a> {
    mariadb_cnf: Option<&'a str>,
    postgres_cnf: Option<&'a str>,
    sysctl_conf: Option<&'a str>,
    host_slice_dropin: &'a str,
    parent_slice_dropin: &'a str,
    tenant_slice_dropin: &'a str,
    system_slice_dropin: &'a str,
    io_scheduler_rule: Option<&'a str>,
}

fn apply_host_tuning_tx(
    deadline: Instant,
    policy: &AgentPolicy,
    f: &HostTuningFiles,
) -> Result<()> {
    let unit_dir = Path::new(&policy.systemd_unit_dir);
    let mut tx = ConfigTransaction::default();
    let res = (|| -> Result<()> {
        tx.write_atomic(
            unit_dir.join("coco.slice.d/50-coco.conf"),
            f.parent_slice_dropin.as_bytes(),
            0o644,
        )?;
        tx.write_atomic(
            &policy.host_slice_dropin_path,
            f.host_slice_dropin.as_bytes(),
            0o644,
        )?;
        // All customer accounts together, and the core services they must not starve.
        tx.write_atomic(
            unit_dir.join("coco-acct.slice.d/50-coco.conf"),
            f.tenant_slice_dropin.as_bytes(),
            0o644,
        )?;
        tx.write_atomic(
            unit_dir.join("system.slice.d/50-coco.conf"),
            f.system_slice_dropin.as_bytes(),
            0o644,
        )?;
        if let Some(m) = f.mariadb_cnf {
            tx.write_atomic(&policy.mariadb_tuning_path, m.as_bytes(), 0o644)?;
        }
        if let Some(p) = f.postgres_cnf {
            tx.write_atomic(&policy.postgres_tuning_path, p.as_bytes(), 0o644)?;
        }
        if let Some(s) = f.sysctl_conf {
            tx.write_atomic(&policy.sysctl_tuning_path, s.as_bytes(), 0o644)?;
            let _ = run_timeout(
                deadline,
                "/usr/sbin/sysctl",
                &["-p", &policy.sysctl_tuning_path],
                None,
            );
        }
        if let Some(rule) = f.io_scheduler_rule {
            tx.write_atomic(&policy.io_scheduler_rule_path, rule.as_bytes(), 0o644)?;
            if policy.manage_services {
                // Best effort: applies to rotational disks only.
                let _ = run_timeout(deadline, "/usr/bin/udevadm", &["control", "--reload"], None);
                let _ = run_timeout(
                    deadline,
                    "/usr/bin/udevadm",
                    &[
                        "trigger",
                        "--action=change",
                        "--subsystem-match=block",
                        "--attr-match=queue/rotational=1",
                    ],
                    None,
                );
            }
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

pub(crate) fn read_cgroup_slice_usage(slice_name: &str) -> Option<CgroupSliceUsage> {
    // systemd nests `coco-acct-<a>.slice` under `coco.slice/coco-acct.slice/`.
    read_cgroup_usage(&Path::new("/sys/fs/cgroup").join(slice_cgroup_relpath(slice_name)?))
}

fn read_cgroup_usage(base: &Path) -> Option<CgroupSliceUsage> {
    if !base.is_dir() {
        return None;
    }

    // A file this kernel does not have reads as empty.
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
        .and_then(|b| parse_cgroup_events(&b, "oom_kill").ok())
        .unwrap_or(0);
    let memory_stalled_usec =
        read_opt("memory.pressure").and_then(|b| parse_cgroup_pressure(&b).ok());
    // The kernels that count a slice's refused processes in `pids.events`
    // also have the `local` file; before, only the service that asked did.
    let pids_max_count = read_opt("pids.events.local")
        .filter(|local| !local.is_empty())
        .and_then(|_| read_opt("pids.events"))
        .and_then(|b| parse_cgroup_events(&b, "max").ok());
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
        memory_stalled_usec,
        pids_max_count,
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

/// Feeds complete lines of the traffic log `path`, from `offset`, into the
/// ledger and returns the offset after the last complete line. Reads at most
/// `budget` bytes, so one run stays short; the rest is read next time.
fn read_traffic_log(
    path: &Path,
    expect: (u64, u64),
    offset: u64,
    budget: &mut u64,
    ledger: &mut TrafficLedger,
    run_base: &str,
) -> Result<u64> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || (meta.dev(), meta.ino()) != expect {
        return Err("traffic log changed while opening".into());
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut pos = offset;
    let mut buf = vec![0u8; 1 << 20];
    let mut pending: Vec<u8> = Vec::new();
    while *budget > 0 {
        let want = buf
            .len()
            .min(usize::try_from(*budget).unwrap_or(usize::MAX));
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        *budget = budget.saturating_sub(n as u64);
        pending.extend_from_slice(&buf[..n]);
        let used = accumulate_traffic(ledger, &pending, run_base);
        pos += used as u64;
        pending.drain(..used);
        // nginx never writes lines this long; drop junk instead of buffering it.
        if pending.len() > 64 << 10 {
            pos += pending.len() as u64;
            pending.clear();
        }
    }
    Ok(pos)
}

/// Brings the monthly traffic counters up to date from the front web
/// server's log. logrotate keeps the previous file as `traffic.log.1`
/// (`delaycompress`), so lines written just before a rotation are not lost.
fn update_traffic_ledger(policy: &AgentPolicy, ledger: &mut TrafficLedger) -> Result<()> {
    let dir = Path::new(&policy.web_log_dir);
    let current = dir.join("traffic.log");
    let meta = match fs::symlink_metadata(&current) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Err("traffic log is not a regular file".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut budget: u64 = 512 << 20;
    let id = (meta.dev(), meta.ino());
    if id != (ledger.dev, ledger.ino) {
        if ledger.ino != 0 {
            let rotated = dir.join("traffic.log.1");
            if let Ok(old) = fs::symlink_metadata(&rotated) {
                let old_id = (old.dev(), old.ino());
                if old.is_file() && old_id == (ledger.dev, ledger.ino) {
                    let offset = ledger.offset;
                    let run_base = policy.run_base.clone();
                    let _ =
                        read_traffic_log(&rotated, old_id, offset, &mut budget, ledger, &run_base);
                }
            }
        }
        ledger.dev = id.0;
        ledger.ino = id.1;
        ledger.offset = 0;
    } else if meta.len() < ledger.offset {
        // Truncated in place: start again from the beginning.
        ledger.offset = 0;
    }
    let offset = ledger.offset;
    let run_base = policy.run_base.clone();
    ledger.offset = read_traffic_log(&current, id, offset, &mut budget, ledger, &run_base)?;
    Ok(())
}

fn collect_usage(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    db: &Connection,
) -> Result<Vec<AccountUsageReport>> {
    let live = |name: &str| {
        snapshot
            .accounts
            .get(name)
            .is_some_and(|r| r.status != AccountStatus::Terminated)
    };
    // Sent mail, on a server with Postfix. As with traffic below, a failure
    // must not hide the rest.
    let mail = match policy.postfix_uid {
        Some(uid) => {
            let mut mail = load_mail_ledger(db)?;
            if let Err(e) = crate::mailtrace::count_sent(&mut mail, uid, snapshot) {
                eprintln!("sent mail: {e}");
            }
            mail.accounts.retain(|name, _| live(name));
            save_mail_ledger(db, &mail)?;
            Some(mail.accounts)
        }
        None => None,
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    // Traffic: a failure here must not hide disk and cgroup usage, and no
    // account can influence it (the log is written by the front server).
    let mut ledger = load_traffic_ledger(db)?;
    if let Err(e) = update_traffic_ledger(policy, &mut ledger) {
        eprintln!("traffic log: {e}");
    }
    ledger.accounts.retain(|name, _| live(name));
    save_traffic_ledger(db, &ledger)?;
    let now_month = utc_year_month(
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );

    let volume = verify_quota_volume(deadline, &policy.volume_uuid, &policy.home_base)?;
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
            volume.fs_type,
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
    let db_bytes = snapshot.database_bytes(&db_sizes);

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
        let traffic = ledger
            .accounts
            .get(&rec.account)
            .copied()
            .unwrap_or_default();
        let db_used_bytes = db_bytes.get(&*rec.account).copied().unwrap_or(0);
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
            monthly_bandwidth_bytes: traffic.bytes_in_month(now_month),
            traffic_limit_mib: plan_policy.monthly_traffic_mib,
            limited_requests: traffic.limited,
            mail_sent: mail
                .as_ref()
                .map(|sent| sent.get(&rec.account).copied().unwrap_or(0)),
            cgroup,
            container_count: rec.apps.iter().map(|a| a.container_count() as u32).sum(),
            container_storage_bytes,
        }));
    }
    Ok(reports)
}

/// Writes each account's traffic snippet and reloads the front web server
/// when one changed: a site over its plan's monthly traffic is slowed down
/// or answered with 509, as the plan says, until the counters reset next
/// month. Snippets of accounts that are gone are removed.
fn apply_traffic_limits(
    policy: &AgentPolicy,
    snapshot: &StoreSnapshot,
    reports: &[AccountUsageReport],
) -> Result<()> {
    let dir = Path::new(&policy.traffic_dir);
    DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    let mut tx = ConfigTransaction::default();
    let mut changed = false;
    for r in reports {
        let Some(rec) = snapshot.accounts.get(&r.user) else {
            continue;
        };
        let over = policy
            .plans
            .get(&rec.plan)
            .filter(|_| r.traffic_exceeded)
            .map(|p| p.traffic_over)
            .filter(|o| *o != TrafficOver::Notify);
        let path = dir.join(format!("{}.conf", r.user));
        let current = fs::read_to_string(&path).ok();
        if current.is_none() && over.is_none() {
            continue; // no snippet means no limit
        }
        let text = traffic_snippet(over);
        if current.as_deref() == Some(text.as_str()) {
            continue;
        }
        tx.write_atomic(&path, text.as_bytes(), 0o644)?;
        changed = true;
    }
    if changed && policy.manage_services {
        let deadline = Instant::now() + Duration::from_secs(30);
        let checked = run_timeout(
            deadline,
            "/usr/sbin/nginx",
            &["-t", "-q", "-c", &policy.customer_nginx_conf],
            None,
        )
        .and_then(|_| {
            run_timeout(
                deadline,
                "/usr/bin/systemctl",
                &["reload-or-restart", &policy.customer_nginx_unit],
                None,
            )
        });
        if let Err(e) = checked {
            let _ = tx.rollback();
            return Err(e);
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(acct) = name.strip_suffix(".conf") {
                if !snapshot.accounts.contains_key(acct) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }
    Ok(())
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
    // Started by the agent as Radicale's user; it refuses root itself.
    if cfg.mode == CliMode::DavStore {
        return Ok(RunOutput {
            exit_code: 0,
            json: crate::dav::serve_store(),
        });
    }
    if !Uid::effective().is_root() {
        return Err("root privileges required".into());
    }
    // A login: it must not wait for the lock below.
    if matches!(cfg.mode, CliMode::PamSession) {
        crate::pamsession::open(&cfg.policy_path)?;
        return Ok(RunOutput {
            exit_code: 0,
            json: "{\"ok\":true}".to_string(),
        });
    }

    let _ = crate::backupjob::JOB_CONTEXT.set((cfg.policy_path.clone(), cfg.state_dir.clone()));
    let request = match cfg.mode {
        CliMode::Serve => {
            let initial_bytes = load_root_file(&cfg.policy_path, 1 << 20)?;
            let panel_uid = AgentPolicy::from_json_bytes(&initial_bytes)?.panel_uid;
            Some((panel_uid, receive_request(panel_uid)?))
        }
        CliMode::Reconcile
        | CliMode::Usage
        | CliMode::DbWatchdog
        | CliMode::Snapshot { .. }
        | CliMode::Job { .. }
        | CliMode::MailImport { .. }
        | CliMode::ApplyPlan { .. }
        | CliMode::ApplyDnsTransfers
        | CliMode::RotateLogs
        | CliMode::OffsiteRun
        | CliMode::FirewallUndo { .. }
        | CliMode::RestoreFirewall
        | CliMode::UpdateCountries { .. } => None,
        CliMode::Scan { .. } | CliMode::DavStore | CliMode::PamSession => unreachable!(),
    };

    let (_lock, mut db) = open_state(&cfg.state_dir)?;
    let policy_bytes = load_root_file(&cfg.policy_path, 1 << 20)?;
    let mut policy = AgentPolicy::from_json_bytes(&policy_bytes)?;
    policy.account_pam_installed = Path::new(ACCOUNT_PAM_FILE).is_file();
    if policy.postfix_uid.is_none() {
        // The firewall lets only root and Postfix send mail to other
        // servers. Without its user, turning it on would stop all of it.
        policy.postfix_uid = nix::unistd::User::from_name("postfix")?.map(|u| u.uid.as_raw());
    }

    // A firewall trial's timer, the rules at boot and the country data
    // need no plans: a broken plans file does not stand in an undo's way.
    if let CliMode::FirewallUndo { ref id } = cfg.mode {
        let out = crate::firewall::timer_undo(&cfg.state_dir, &db, &policy, id)?;
        return Ok(RunOutput {
            exit_code: 0,
            json: out.to_string(),
        });
    }
    if matches!(cfg.mode, CliMode::RestoreFirewall) {
        let out = crate::firewall::restore(&cfg.state_dir, &db, &policy)?;
        return Ok(RunOutput {
            exit_code: 0,
            json: out.to_string(),
        });
    }
    if let CliMode::UpdateCountries { forced } = cfg.mode {
        let in_use = crate::firewall::countries_in_use(&db)?;
        if !forced && in_use.is_empty() {
            return Ok(RunOutput {
                exit_code: 0,
                json: "{\"skipped\":\"no country is blocked\"}".to_string(),
            });
        }
        // The download takes a while; requests must not wait on the lock.
        drop(db);
        drop(_lock);
        let now = crate::firewall::now();
        let outcome = crate::countries::refresh(&policy, now);
        let (lock, db) = open_state(&cfg.state_dir)?;
        let json = match &outcome {
            Ok(crate::countries::Refreshed::Current(release)) => {
                crate::firewall::record_update(&db, now, Some(release), None)?;
                serde_json::json!({ "current": release })
            }
            Ok(crate::countries::Refreshed::New(h)) => {
                crate::firewall::record_update(&db, now, Some(&h.release), None)?;
                crate::firewall::after_update(&cfg.state_dir, &db, &policy)?;
                serde_json::json!({ "updated": h })
            }
            Err(e) => {
                // The kept data stays; the panel raises an alert.
                crate::firewall::record_update(&db, now, None, Some(e))?;
                eprintln!("country data: {e}");
                serde_json::json!({ "error": e })
            }
        };
        drop(db);
        drop(lock);
        return Ok(RunOutput {
            exit_code: i32::from(outcome.is_err()),
            json: json.to_string(),
        });
    }

    // Every front configuration is rendered with the host's switch for
    // under-attack mode (after the firewall's modes, which render none).
    policy.under_attack_all = crate::underattack::load(&db)?;

    // Plans managed from the panel replace the policy's own.
    match load_root_file(Path::new(&policy.plans_file), 1 << 20) {
        Ok(bytes) => policy.apply_plans_file(&bytes)?,
        Err(_) if !Path::new(&policy.plans_file).exists() => {}
        Err(e) => return Err(format!("plans file: {e}").into()),
    }

    if matches!(cfg.mode, CliMode::RotateLogs) {
        let accounts: Vec<AccountRecord> = load_snapshot(&db)?
            .accounts
            .values()
            .filter(|r| r.status != AccountStatus::Terminated)
            .cloned()
            .collect();
        drop(db);
        drop(_lock);
        let failed = crate::weblogs::rotate_all(&policy, &accounts);
        return Ok(RunOutput {
            exit_code: i32::from(!failed.is_empty()),
            json: serde_json::to_string(&serde_json::json!({
                "accounts": accounts.len(), "failed": failed
            }))?,
        });
    }

    if matches!(cfg.mode, CliMode::ApplyDnsTransfers) {
        let zones: Vec<String> = load_snapshot(&db)?
            .accounts
            .values()
            .filter(|r| r.status != AccountStatus::Terminated)
            .flat_map(|r| r.dns_zones.iter().cloned())
            .collect();
        // pdnsutil changes PowerDNS only; requests need not wait.
        drop(db);
        drop(_lock);
        let t = crate::pdns::transfers(&policy);
        let failed = crate::pdns::apply_transfers_all(&t, &zones);
        return Ok(RunOutput {
            exit_code: i32::from(!failed.is_empty()),
            json: serde_json::to_string(&serde_json::json!({
                "zones": zones.len(), "failed": failed
            }))?,
        });
    }

    if let CliMode::ApplyPlan { ref plan } = cfg.mode {
        let names: Vec<String> = load_snapshot(&db)?
            .accounts
            .values()
            .filter(|r| &r.plan == plan && r.status != AccountStatus::Terminated)
            .map(|r| r.account.clone())
            .collect();
        // One account at a time, so panel requests are not held up.
        drop(db);
        drop(_lock);
        let mut failed = Vec::new();
        for name in &names {
            let (lock, db) = open_state(&cfg.state_dir)?;
            // The switch may have changed while the lock was free.
            policy.under_attack_all = crate::underattack::load(&db)?;
            let snapshot = load_snapshot(&db)?;
            if let Some(rec) = snapshot
                .accounts
                .get(name)
                .filter(|r| &r.plan == plan && r.status != AccountStatus::Terminated)
            {
                if let Err(e) = reconcile_one(&policy, &snapshot, rec) {
                    eprintln!("{name}: {e}");
                    failed.push(name.clone());
                }
            }
            drop(db);
            drop(lock);
        }
        return Ok(RunOutput {
            exit_code: i32::from(!failed.is_empty()),
            json: serde_json::to_string(&serde_json::json!({
                "plan": plan, "accounts": names.len(), "failed": failed
            }))?,
        });
    }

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

    if let CliMode::MailImport {
        ref account,
        ref job,
    } = cfg.mode
    {
        let snapshot = load_snapshot(&db)?;
        let rec = snapshot
            .accounts
            .get(account)
            .filter(|r| r.status != AccountStatus::Terminated)
            .cloned()
            .ok_or("unknown account")?;
        // Copying a mailbox takes hours; nothing else may wait on the lock.
        drop(snapshot);
        drop(db);
        drop(_lock);
        crate::mailimportjob::run(&policy, &rec, job)?;
        return Ok(RunOutput {
            exit_code: 0,
            json: "{\"ok\":true}".to_string(),
        });
    }

    if matches!(cfg.mode, CliMode::OffsiteRun) {
        let snapshot = load_snapshot(&db)?;
        let mut accounts: Vec<AccountRecord> = snapshot
            .accounts
            .values()
            .filter(|r| r.status != AccountStatus::Terminated)
            .cloned()
            .collect();
        accounts.sort_by(|a, b| a.account.cmp(&b.account));
        // The run takes hours; requests must not wait on the state lock.
        drop(snapshot);
        drop(db);
        drop(_lock);
        let config_dir = cfg
            .policy_path
            .parent()
            .ok_or("the policy file has no folder")?;
        let server = crate::offsite::ServerFiles {
            state_dir: &cfg.state_dir,
            config_dir,
        };
        let summary = crate::offsite::nightly(&policy, &accounts, Some(&server))?;
        return Ok(RunOutput {
            exit_code: 0,
            json: serde_json::to_string(&summary)?,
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

    if matches!(cfg.mode, CliMode::DbWatchdog) {
        let snapshot = load_snapshot(&db)?;
        // Database queries do not need the state lock.
        drop(db);
        drop(_lock);
        run_db_watchdog(&policy, &snapshot)?;
        return Ok(RunOutput {
            exit_code: 0,
            json: serde_json::to_string(&AgentResponse::ok(None))?,
        });
    }

    if matches!(cfg.mode, CliMode::Usage) {
        let snapshot = load_snapshot(&db)?;
        let reports = collect_usage(&policy, &snapshot, &db)?;
        if let Err(e) = apply_traffic_limits(&policy, &snapshot, &reports) {
            eprintln!("traffic limits: {e}");
        }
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
        // Off-server backup status and lists only read, so they bypass
        // generations too.
        // Host health only reads, and an alert mail changes nothing.
        if let AgentRequest::HostHealth { .. } = &req {
            let resp = AgentResponse::ok_with_details(None, crate::health::host_health(&policy)?);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // Firewall changes run as trials with their own record
        // (crate::firewall), not as planned mutations.
        let state_dir = &cfg.state_dir;
        let firewall = match &req {
            AgentRequest::ApplyFirewall {
                spec,
                label,
                client_ip,
                client_port,
                dry_run,
                accept_lockout,
                ..
            } => Some(crate::firewall::apply(
                state_dir,
                &db,
                &policy,
                uid,
                &crate::firewall::ApplyArgs {
                    spec,
                    label: label.as_deref(),
                    client_ip: client_ip.as_deref(),
                    client_port: *client_port,
                    dry_run: *dry_run,
                    accept_lockout: *accept_lockout,
                },
            )),
            AgentRequest::ConfirmFirewall {
                trial,
                client_ip,
                client_port,
                ..
            } => Some(crate::firewall::confirm(
                state_dir,
                &db,
                &policy,
                uid,
                trial,
                client_ip,
                *client_port,
            )),
            AgentRequest::UndoFirewall { trial, .. } => {
                Some(crate::firewall::undo(state_dir, &db, &policy, uid, trial))
            }
            AgentRequest::FirewallStatus { .. } => {
                Some(crate::firewall::status(state_dir, &db, &policy))
            }
            AgentRequest::UpdateCountries { .. } => Some(
                start_background(&policy, "countries", "-update-countries")
                    .map(|()| serde_json::json!({ "started": policy.manage_services })),
            ),
            _ => None,
        };
        if let Some(details) = firewall {
            let resp = AgentResponse::ok_with_details(None, details?);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        if let AgentRequest::SendAlertMail {
            to,
            subject,
            body,
            from_name,
            ..
        } = &req
        {
            let details = crate::health::send_alert_mail(from_name, to, subject, body)?;
            let resp = AgentResponse::ok_with_details(None, details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        if let AgentRequest::OffsiteStatus { .. } = &req {
            let details = crate::offsite::status(&policy)?;
            let resp = AgentResponse::ok_with_details(None, details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        if let AgentRequest::ListOffsiteSnapshots { account, owner, .. } = &req {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let details = crate::offsite::list(&policy, rec)?;
            let resp = AgentResponse::ok_with_details(Some(rec.summary()), details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // How an account's mail imports are going. Read-only, and asked
        // again every few seconds while one runs, so it spends no generation.
        if let AgentRequest::MailImportStatus { account, owner, .. } = &req {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let details = crate::mailimportjob::list(&policy, rec)?;
            let resp = AgentResponse::ok_with_details(Some(rec.summary()), details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // A mailbox's calendars and address books are Radicale's files, not
        // agent state, so they spend no generation. The state lock is kept
        // meanwhile: no mailbox changes hands while its calendars change.
        if let AgentRequest::ManageDav {
            account,
            owner,
            email,
            op,
            kind,
            id,
            name,
            description,
            color,
            ..
        } = &req
        {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let store_op = coco_agent_core::dav::store_op(
                email,
                *op,
                *kind,
                id.as_deref(),
                name.as_deref(),
                description.as_deref(),
                color.as_deref(),
            )
            .map_err(shown)?;
            crate::dav::check_mailbox(&policy, rec, email, store_op.writes())?;
            let deadline = Instant::now() + Duration::from_secs(45);
            let details = crate::dav::run_store(&policy, &store_op, deadline)?;
            let resp = AgentResponse::ok_with_details(Some(rec.summary()), details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // Git operations run as the account's user for up to 50 seconds and
        // touch no agent state, so other requests need not wait on the state
        // lock meanwhile.
        if let AgentRequest::GitOp { account, owner, .. } = &req {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .cloned()
                .ok_or("unknown account")?;
            drop(snapshot);
            drop(db);
            drop(_lock);
            let details = match &req {
                AgentRequest::GitOp {
                    op,
                    path,
                    url,
                    branch,
                    target,
                    ..
                } => crate::git::git_op(
                    &policy,
                    &rec,
                    op,
                    path,
                    url.as_deref(),
                    branch.as_deref(),
                    target.as_deref(),
                )
                .map_err(shown)?,
                _ => unreachable!(),
            };
            let resp = AgentResponse::ok_with_details(None, details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // The administrator's script may wait for a provider's API for most
        // of a minute, and touches no agent state.
        if let AgentRequest::NullRoute { add, remove, .. } = &req {
            drop(snapshot);
            drop(db);
            drop(_lock);
            let details = crate::nullroute::run(&policy, add, remove)?;
            let resp = AgentResponse::ok_with_details(None, details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // The service manager and process list act on the running system,
        // not on account records, so they bypass generations too; the panel
        // records who did what.
        let host_scope =
            |account: &Option<String>, owner: &str| -> Result<Option<&AccountRecord>> {
                match account {
                    None => Ok(None),
                    Some(a) => snapshot
                        .accounts
                        .get(a)
                        .filter(|r| r.owner == owner && r.status != AccountStatus::Terminated)
                        .map(Some)
                        .ok_or_else(|| "unknown account".into()),
                }
            };
        let system =
            match &req {
                AgentRequest::ServiceStatus { .. } => Some(crate::system::status(&policy)),
                AgentRequest::ServiceAction { unit, verb, .. } => {
                    Some(crate::system::action(&policy, unit, *verb))
                }
                AgentRequest::ServiceLogs { unit, lines, .. } => {
                    Some(crate::system::logs(&policy, unit, *lines))
                }
                AgentRequest::OpenFiles { account, owner, .. } => Some(
                    host_scope(&Some(account.clone()), owner)
                        .and_then(|a| crate::files::reopen(&policy, a.ok_or("unknown account")?)),
                ),
                AgentRequest::AccountDetails { account, owner, .. } => {
                    Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                        let rec = a.ok_or("unknown account")?;
                        let ftp = if policy.manage_ftp {
                            ftp_logins(&policy, rec)?
                        } else {
                            Vec::new()
                        };
                        Ok(coco_agent_core::details::account_details(
                            &policy, rec, &ftp,
                        ))
                    }))
                }
                AgentRequest::CronAction {
                    account,
                    owner,
                    verb,
                    name,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    crate::cronjobs::cron_action(
                        &policy,
                        a.ok_or("unknown account")?,
                        verb,
                        name.as_deref(),
                    )
                    .map_err(shown)
                })),
                AgentRequest::DnsZoneRecords {
                    account,
                    owner,
                    domain,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    crate::pdns::zone_records(a.ok_or("unknown account")?, domain).map_err(shown)
                })),
                AgentRequest::TerminalKey {
                    account,
                    owner,
                    public_key,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    crate::terminal::authorize(a.ok_or("unknown account")?, public_key)
                })),
                AgentRequest::AppAction {
                    account,
                    owner,
                    name,
                    verb,
                    args,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    crate::apps::app_action(&policy, a.ok_or("unknown account")?, name, verb, args)
                        .map_err(shown)
                })),
                AgentRequest::WordpressAction {
                    account,
                    owner,
                    verb,
                    domain,
                    path,
                    task,
                    user,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    let (rec, site) = (a.ok_or("unknown account")?, (&**domain, &**path));
                    crate::wordpress::action(&policy, rec, verb, site, task.as_ref(), *user)
                        .map_err(shown)
                })),
                AgentRequest::RegistryLogin {
                    account,
                    owner,
                    registry,
                    username,
                    password,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    crate::containers::registry_login(
                        &policy,
                        a.ok_or("unknown account")?,
                        registry.as_deref(),
                        username.as_deref(),
                        password.as_deref(),
                    )
                    .map_err(shown)
                })),
                AgentRequest::AccountLogs {
                    account,
                    owner,
                    kind,
                    lines,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    crate::weblogs::logs(&policy, a.ok_or("unknown account")?, kind, *lines)
                })),
                AgentRequest::AccountStats {
                    account,
                    owner,
                    domain,
                    days,
                    ..
                } => Some(host_scope(&Some(account.clone()), owner).and_then(|a| {
                    crate::weblogs::stats(
                        &policy,
                        a.ok_or("unknown account")?,
                        domain.as_deref(),
                        *days,
                    )
                })),
                AgentRequest::ProcessList { account, owner, .. } => Some(
                    host_scope(account, owner).and_then(|a| crate::system::processes(&snapshot, a)),
                ),
                AgentRequest::KillProcess {
                    account,
                    owner,
                    pid,
                    ..
                } => Some(
                    host_scope(account, owner)
                        .and_then(|a| crate::system::kill_process(&snapshot, a, *pid)),
                ),
                _ => None,
            };
        if let Some(details) = system {
            let resp = AgentResponse::ok_with_details(None, details.map_err(shown)?);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // A signed zone's DS records only read PowerDNS.
        if let AgentRequest::DnssecDs {
            account,
            owner,
            domain,
            ..
        } = &req
        {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let domain = coco_agent_core::validate::normalize_domain(domain)?;
            if !rec.dnssec_zones.contains(&domain) {
                return Err("DNSSEC is off for this domain".into());
            }
            let ds = crate::pdns::ds_records(&domain)?;
            let resp = AgentResponse::ok_with_details(
                Some(rec.summary()),
                serde_json::json!({ "domain": domain, "ds": ds }),
            );
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // A signed zone's keys, and single key rollover steps: the keys live
        // only in PowerDNS and the record stays as it is, so these bypass
        // generations too. Only the account's own signed zones.
        if let AgentRequest::DnssecKeys {
            account,
            owner,
            domain,
            ..
        }
        | AgentRequest::DnssecKey {
            account,
            owner,
            domain,
            ..
        } = &req
        {
            if !policy.manage_dns {
                return Err("this server does not host DNS".into());
            }
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let domain = coco_agent_core::validate::normalize_domain(domain)?;
            if !rec.dns_zones.contains(&domain) {
                return Err("the domain's DNS zone is not hosted here".into());
            }
            if !rec.dnssec_zones.contains(&domain) {
                return Err("DNSSEC is off for this domain".into());
            }
            let details = match &req {
                AgentRequest::DnssecKey {
                    key_op,
                    key_id,
                    retire,
                    ..
                } => crate::pdns::key_step(&policy, &domain, *key_op, *key_id, *retire)?,
                _ => crate::pdns::key_info(&policy, &domain)?,
            };
            let resp = AgentResponse::ok_with_details(Some(rec.summary()), details);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // Usage reads counters (and brings the traffic ledger up to date).
        if let AgentRequest::AccountUsage { .. } = &req {
            let reports = collect_usage(&policy, &snapshot, &db)?;
            let resp = AgentResponse::ok_with_details(None, serde_json::to_value(&reports)?);
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // The plans only read the policy.
        if let AgentRequest::ListPlans { .. } = &req {
            let resp =
                AgentResponse::ok_with_details(None, serde_json::json!({ "plans": policy.plans }));
            return Ok(RunOutput {
                exit_code: 0,
                json: serde_json::to_string(&resp)?,
            });
        }
        // DNS-01 answers are temporary records in PowerDNS that change
        // nothing else, so they bypass generations too.
        if let AgentRequest::SetAcmeChallenge {
            account,
            owner,
            domain,
            values,
            ..
        } = &req
        {
            let rec = snapshot
                .accounts
                .get(account)
                .filter(|r| &r.owner == owner && r.status != AccountStatus::Terminated)
                .ok_or("unknown account")?;
            let details = crate::hosttls::set_challenge(&policy, rec, domain, values)?;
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
            let (address, peer) = coco_agent_core::mailtrace::validate_trace(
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
        if let AgentRequest::ConfigureApps { account, apps, .. } = &req {
            crate::apps::check_octane(snapshot.accounts.get(account), apps).map_err(shown)?;
        }
        // The planner checks what was asked for, so its answers are for the
        // person who asked.
        let mut planned = plan_mutation(&policy, &snapshot, &req).map_err(shown)?;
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
        // Refused here, a request leaves the account's generation unused, so
        // the panel's next request is not taken for a conflicting replay.
        if let MutationKind::StartRestore {
            backup_id,
            mode,
            skip_check,
        } = &planned.kind
        {
            crate::backupjob::precheck(
                &policy,
                &planned.next_record,
                &restore_job(*mode),
                backup_id,
                *skip_check,
            )
            .map_err(shown)?;
        }
        record_planned(&mut db, policy.panel_uid, &planned)?;
        match execute_mutation(&cfg.state_dir, &db, &snapshot, &policy, &planned, &req) {
            Ok(details) => {
                // Automatic DNS repair that found nothing to repair wrote no zone.
                if let Some(zone) = planned.zone_added_by_auto_fix(&snapshot) {
                    if !zone_file_present(&policy, &zone) {
                        planned.forget_zone(&zone);
                    }
                }
                record_applied(&mut db, policy.panel_uid, &planned)?;
                if let Err(e) = refresh_sender_maps(&policy, &snapshot, Some(&planned.next_record))
                {
                    eprintln!("sender maps: {e}");
                }
                let remote = remote_mail_domains(&snapshot, Some(&planned.next_record));
                if let Err(e) = refresh_postfix_maps(&policy, &remote) {
                    eprintln!("postfix maps: {e}");
                }
                if let Err(e) = crate::mailsource::refresh(
                    &policy,
                    &snapshot,
                    Some(&planned.next_record),
                    false,
                ) {
                    eprintln!("mail sources: {e}");
                }
                if let Err(e) =
                    crate::mailhost::refresh(&policy, &snapshot, Some(&planned.next_record))
                {
                    eprintln!("mail hosts: {e}");
                }
                if let Err(e) = crate::userdomains::refresh(&snapshot, Some(&planned.next_record)) {
                    eprintln!("domain lists: {e}");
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
        if let Err(e) = reconcile_one(&policy, &snapshot, rec) {
            eprintln!("{}: {e}", rec.account);
            failed = true;
        }
    }
    if let Err(e) = crate::apps::refresh_port_rules(&policy, &snapshot, None) {
        eprintln!("{e}");
        failed = true;
    }
    if let Err(e) = refresh_sender_maps(&policy, &snapshot, None) {
        eprintln!("sender maps: {e}");
        failed = true;
    }
    if let Err(e) = refresh_postfix_maps(&policy, &remote_mail_domains(&snapshot, None)) {
        eprintln!("postfix maps: {e}");
        failed = true;
    }
    if let Err(e) = crate::mailsource::refresh(&policy, &snapshot, None, true) {
        eprintln!("mail sources: {e}");
        failed = true;
    }
    if let Err(e) = crate::mailhost::refresh(&policy, &snapshot, None) {
        eprintln!("mail hosts: {e}");
        failed = true;
    }
    if let Err(e) = crate::userdomains::refresh(&snapshot, None) {
        eprintln!("domain lists: {e}");
        failed = true;
    }
    if let Err(e) = crate::firewall::reconcile(&cfg.state_dir, &db, &policy) {
        eprintln!("firewall: {e}");
        failed = true;
    }
    if let Err(e) = exact_grants(&policy, &snapshot) {
        eprintln!("rights on databases: {e}");
        failed = true;
    }
    if failed {
        return Err("reconciliation incomplete".into());
    }
    Ok(RunOutput {
        exit_code: 0,
        json: serde_json::to_string(&AgentResponse::ok(None))?,
    })
}

#[cfg(test)]
mod traffic_tests {
    use super::*;

    fn policy_with_log_dir(dir: &Path) -> AgentPolicy {
        AgentPolicy::from_json_bytes(
            serde_json::json!({
                "PanelUID": 10003,
                "VolumeUUID": "00000000-0000-4000-8000-000000000001",
                "WebLogDir": dir.to_str().unwrap(),
                "UIDRange": {"First": 40000, "Last": 49999},
                "ProjectRange": {"First": 100000, "Last": 109999},
                "Plans": {"starter": {
                    "DiskMiB": 1024, "Inodes": 50000, "MemoryMaxMiB": 512,
                    "MemoryHighMiB": 384, "CPUQuotaPercent": 100, "PhpBudgetMiB": 256,
                    "PhpReserveMiB": 64, "PhpWorkerMiB": 64, "PhpConcurrencyCap": 4
                }}
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap()
    }

    fn line(account: &str, req: u64, sent: u64) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        format!("{now}.000 unix:/run/coco-accounts/{account}/web.sock {req} {sent}\n")
    }

    #[test]
    fn a_kernel_that_does_not_count_a_limit_says_so() {
        let dir = std::env::temp_dir().join(format!("coco-cgroup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(read_cgroup_usage(&dir).is_none());
        fs::create_dir_all(&dir).unwrap();
        // Before Linux 6.11, without PSI: no `local` file and no pressure.
        fs::write(dir.join("cpu.stat"), "usage_usec 5\nnr_throttled 3\n").unwrap();
        fs::write(dir.join("memory.events"), "high 9\noom_kill 2\n").unwrap();
        fs::write(dir.join("pids.events"), "max 0\n").unwrap();
        let u = read_cgroup_usage(&dir).unwrap();
        assert_eq!((u.cpu_nr_throttled, u.oom_kill_count), (3, 2));
        assert_eq!((u.memory_stalled_usec, u.pids_max_count), (None, None));

        fs::write(dir.join("pids.events"), "max 4\n").unwrap();
        fs::write(dir.join("pids.events.local"), "max 0\n").unwrap();
        fs::write(
            dir.join("memory.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=70\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=60\n",
        )
        .unwrap();
        let u = read_cgroup_usage(&dir).unwrap();
        assert_eq!(
            (u.memory_stalled_usec, u.pids_max_count),
            (Some(70), Some(4))
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn traffic_survives_appends_rotation_and_truncation() {
        let dir = std::env::temp_dir().join(format!("coco-traffic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let policy = policy_with_log_dir(&dir);
        let log = dir.join("traffic.log");
        let mut ledger = TrafficLedger::default();
        let month = |l: &TrafficLedger, a: &str| l.accounts.get(a).map_or(0, |m| m.bytes);

        // No log yet: nothing to count, no error.
        update_traffic_ledger(&policy, &mut ledger).unwrap();
        assert!(ledger.accounts.is_empty());

        fs::write(&log, line("alice", 100, 900) + &line("bob", 1, 9)).unwrap();
        update_traffic_ledger(&policy, &mut ledger).unwrap();
        assert_eq!((month(&ledger, "alice"), month(&ledger, "bob")), (1000, 10));

        // Only appended lines count on the next run.
        let split = line("alice", 0, 40);
        let (head, rest) = split.split_at(5);
        let mut f = OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(line("alice", 5, 5).as_bytes()).unwrap();
        // A partial line waits for its newline.
        f.write_all(head.as_bytes()).unwrap();
        drop(f);
        update_traffic_ledger(&policy, &mut ledger).unwrap();
        assert_eq!(month(&ledger, "alice"), 1010);

        // Rotation: the tail of the old file (now traffic.log.1) is still counted.
        let mut f = OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(rest.as_bytes()).unwrap();
        drop(f);
        fs::rename(&log, dir.join("traffic.log.1")).unwrap();
        fs::write(&log, line("alice", 0, 60)).unwrap();
        update_traffic_ledger(&policy, &mut ledger).unwrap();
        assert_eq!(month(&ledger, "alice"), 1110);

        // Truncation in place (same file, now shorter than the read position)
        // starts over from the beginning.
        fs::write(&log, line("bob", 0, 5)).unwrap();
        update_traffic_ledger(&policy, &mut ledger).unwrap();
        assert_eq!(month(&ledger, "bob"), 15);

        // A symlink in place of the log is refused, not followed.
        fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &log).unwrap();
        assert!(update_traffic_ledger(&policy, &mut ledger).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
