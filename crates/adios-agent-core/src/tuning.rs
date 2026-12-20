use crate::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskMediaKind {
    Nvme,
    Ssd,
    Hdd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TuningPreset {
    SmallVps,
    MediumServer,
    LargeServer,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HostHardwareProfile {
    pub cpu_cores: u32,
    pub total_ram_mib: u64,
    pub disk_kind: DiskMediaKind,
    pub active_accounts: u32,
    pub enable_clamav: bool,
    pub host_databases: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PinnedOverrides {
    pub nginx_worker_processes: Option<u32>,
    pub mariadb_innodb_buffer_pool_mib: Option<u64>,
    pub postgres_shared_buffers_mib: Option<u64>,
    pub php_total_budget_mib: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct TunedParameters {
    pub preset: TuningPreset,
    pub nginx_worker_processes: u32,
    pub nginx_worker_connections: u32,
    pub mariadb_innodb_buffer_pool_mib: u64,
    pub mariadb_max_connections: u32,
    pub postgres_shared_buffers_mib: u64,
    pub postgres_effective_cache_mib: u64,
    pub php_total_budget_mib: u64,
    pub postfix_process_limit: u32,
    pub rspamd_workers: u32,
    pub pdns_cache_entries: u32,
    pub swappiness: u32,
    pub io_scheduler: &'static str,
    pub warnings: Vec<String>,
}

/// Computes deterministic §13 auto-tuned host parameters for Debian 13 (1-2 GiB SmallVps,
/// 4-16 GiB MediumServer, 32+ GiB LargeServer) while preserving explicit administrator pins.
pub fn compute_host_tuning(
    hw: &HostHardwareProfile,
    pins: Option<&PinnedOverrides>,
) -> Result<TunedParameters> {
    if hw.cpu_cores == 0 || hw.total_ram_mib < 512 {
        return Err("host profile requires at least 1 CPU core and 512 MiB RAM".into());
    }

    let mut warnings = Vec::new();
    let preset = if hw.total_ram_mib < 3072 {
        TuningPreset::SmallVps
    } else if hw.total_ram_mib < 24576 {
        TuningPreset::MediumServer
    } else {
        TuningPreset::LargeServer
    };

    if hw.total_ram_mib < 2048 && hw.enable_clamav {
        warnings.push(
            "ClamAV enabled on <2 GiB RAM host; risk of OOM unless swap/cgroup caps are set"
                .to_string(),
        );
    }

    let io_scheduler = match hw.disk_kind {
        DiskMediaKind::Nvme => "none",
        DiskMediaKind::Ssd => "mq-deadline",
        DiskMediaKind::Hdd => "bfq",
    };

    // Reserve RAM for OS, management nginx, root agent, mail, and security stack.
    let system_reserve_mib: u64 = match preset {
        TuningPreset::SmallVps => 384,
        TuningPreset::MediumServer => 768,
        TuningPreset::LargeServer => 1536,
    } + if hw.enable_clamav { 768 } else { 0 };

    let available_mib = hw.total_ram_mib.saturating_sub(system_reserve_mib).max(256);

    let default_nginx_workers = hw.cpu_cores.min(16);
    let nginx_worker_processes = pins
        .and_then(|p| p.nginx_worker_processes)
        .filter(|&v| v > 0)
        .unwrap_or(default_nginx_workers);
    let nginx_worker_connections = match preset {
        TuningPreset::SmallVps => 512,
        TuningPreset::MediumServer => 1024,
        TuningPreset::LargeServer => 4096,
    };

    let (default_maria_pool, maria_conns, default_pg_shared, pg_eff) = if hw.host_databases {
        let maria = ((available_mib * 30) / 100).clamp(128, 32768);
        let pg = ((available_mib * 15) / 100).clamp(64, 16384);
        let eff = ((available_mib * 40) / 100).clamp(128, 49152);
        let conns = (hw.active_accounts.max(10) * 4).clamp(50, 1000);
        (maria, conns, pg, eff)
    } else {
        (64, 32, 32, 64)
    };

    let mariadb_innodb_buffer_pool_mib = pins
        .and_then(|p| p.mariadb_innodb_buffer_pool_mib)
        .filter(|&v| v >= 64)
        .unwrap_or(default_maria_pool);
    let postgres_shared_buffers_mib = pins
        .and_then(|p| p.postgres_shared_buffers_mib)
        .filter(|&v| v >= 32)
        .unwrap_or(default_pg_shared);

    let default_php_budget = available_mib
        .saturating_sub(if hw.host_databases {
            mariadb_innodb_buffer_pool_mib + postgres_shared_buffers_mib
        } else {
            0
        })
        .max(192);
    let php_total_budget_mib = pins
        .and_then(|p| p.php_total_budget_mib)
        .filter(|&v| v >= 128)
        .unwrap_or(default_php_budget);

    if mariadb_innodb_buffer_pool_mib + php_total_budget_mib > hw.total_ram_mib {
        warnings.push(
            "pinned MariaDB and PHP memory budgets exceed physical RAM; rely on cgroup swap or lower pins"
                .to_string(),
        );
    }

    let postfix_process_limit = match preset {
        TuningPreset::SmallVps => 30,
        TuningPreset::MediumServer => 100,
        TuningPreset::LargeServer => 250,
    };
    let rspamd_workers = hw.cpu_cores.clamp(1, 8);
    let pdns_cache_entries = match preset {
        TuningPreset::SmallVps => 10_000,
        TuningPreset::MediumServer => 50_000,
        TuningPreset::LargeServer => 250_000,
    };
    let swappiness = match preset {
        TuningPreset::SmallVps => 15,
        TuningPreset::MediumServer => 10,
        TuningPreset::LargeServer => 1,
    };

    Ok(TunedParameters {
        preset,
        nginx_worker_processes,
        nginx_worker_connections,
        mariadb_innodb_buffer_pool_mib,
        mariadb_max_connections: maria_conns,
        postgres_shared_buffers_mib,
        postgres_effective_cache_mib: pg_eff,
        php_total_budget_mib,
        postfix_process_limit,
        rspamd_workers,
        pdns_cache_entries,
        swappiness,
        io_scheduler,
        warnings,
    })
}

/// Renders Debian sysctl hardening + network/memory defaults cleanly without shell calls.
/// Drop-in for `adios-acct.slice`, the parent of every account slice.
///
/// Plans usually promise more memory in total than the host has. Without a
/// cap on all accounts together, a few busy accounts push the host into a
/// global out-of-memory kill, which picks the largest process, usually
/// MariaDB. With this cap, memory pressure and OOM kills stay inside the
/// accounts' own subtree.
pub fn render_tenant_parent_slice_dropin(tenant_max_mib: u64) -> String {
    let max = tenant_max_mib.max(256);
    let high = max.saturating_mul(9) / 10;
    format!(
        "# Generated by AdiosPanel auto-tuning: all customer accounts together.\n\
[Slice]\n\
MemoryAccounting=yes\n\
MemoryHigh={high}M\n\
MemoryMax={max}M\n\
CPUWeight=100\n\
IOWeight=100\n"
    )
}

/// Drop-in for `system.slice`, where sshd, the front nginx, Postfix, Dovecot,
/// DNS and the databases run. Reclaim prefers unprotected memory, so customer
/// load cannot squeeze these services out of RAM, and they get a larger CPU
/// and disk share than customer accounts under contention.
pub fn render_system_slice_protection_dropin(memory_low_mib: u64) -> String {
    format!(
        "# Generated by AdiosPanel auto-tuning: core host services.\n\
[Slice]\n\
MemoryAccounting=yes\n\
MemoryLow={low}M\n\
CPUWeight=200\n\
IOWeight=200\n",
        low = memory_low_mib.max(128),
    )
}

/// Memory reserved for core services: everything not given to customer
/// accounts or to the panel's own reservation.
pub fn system_memory_low_mib(total_ram_mib: u64, tenant_max_mib: u64, panel_min_mib: u64) -> u64 {
    total_ram_mib
        .saturating_sub(tenant_max_mib.max(256))
        .saturating_sub(panel_min_mib)
        .max(128)
}

/// udev rule applying the tuned disk scheduler. Per-account `IOWeight` only
/// works with BFQ (or `io.cost`), so rotational disks get BFQ. SSDs and NVMe
/// keep the kernel default (`mq-deadline`/`none`); there the hard `IO*Max`
/// limits of each plan do the isolation.
pub fn render_io_scheduler_udev_rule(tuned: &TunedParameters) -> String {
    format!(
        "# Generated by AdiosPanel auto-tuning (this host: {sched}).\n\
ACTION==\"add|change\", SUBSYSTEM==\"block\", KERNEL!=\"loop*|ram*|zram*|dm-*|md*\", ATTR{{queue/rotational}}==\"1\", ATTR{{queue/scheduler}}=\"bfq\"\n",
        sched = tuned.io_scheduler,
    )
}

/// `app_ports` are kept out of the ports the kernel hands to outgoing
/// connections, so an app always finds its own port free.
pub fn render_tuned_sysctl_conf(
    tuned: &TunedParameters,
    app_ports: crate::policy::IdRange,
) -> String {
    format!(
        "# Generated by AdiosPanel auto-tuning ({preset:?})\n\
vm.swappiness = {swap}\n\
net.ipv4.tcp_syncookies = 1\n\
net.core.somaxconn = {somax}\n\
net.ipv4.ip_local_port_range = 10240 65535\n\
net.ipv4.ip_local_reserved_ports = {first}-{last}\n\
fs.inotify.max_user_watches = 262144\n",
        preset = tuned.preset,
        swap = tuned.swappiness,
        first = app_ports.first,
        last = app_ports.last,
        somax = if tuned.preset == TuningPreset::LargeServer {
            16384
        } else {
            4096
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_small_medium_large_presets_and_honors_admin_pins() {
        let small = compute_host_tuning(
            &HostHardwareProfile {
                cpu_cores: 1,
                total_ram_mib: 1024,
                disk_kind: DiskMediaKind::Nvme,
                active_accounts: 5,
                enable_clamav: true,
                host_databases: true,
            },
            None,
        )
        .unwrap();
        assert_eq!(small.preset, TuningPreset::SmallVps);
        assert_eq!(small.io_scheduler, "none");
        assert!(small.warnings.iter().any(|w| w.contains("ClamAV")));

        let large = compute_host_tuning(
            &HostHardwareProfile {
                cpu_cores: 8,
                total_ram_mib: 32768,
                disk_kind: DiskMediaKind::Ssd,
                active_accounts: 120,
                enable_clamav: true,
                host_databases: true,
            },
            Some(&PinnedOverrides {
                nginx_worker_processes: Some(4),
                mariadb_innodb_buffer_pool_mib: Some(8192),
                postgres_shared_buffers_mib: None,
                php_total_budget_mib: None,
            }),
        )
        .unwrap();
        assert_eq!(large.preset, TuningPreset::LargeServer);
        assert_eq!(large.nginx_worker_processes, 4);
        assert_eq!(large.mariadb_innodb_buffer_pool_mib, 8192);
        assert_eq!(large.io_scheduler, "mq-deadline");
        let app_ports = crate::policy::IdRange {
            first: 12000,
            last: 14999,
        };
        let sysctl = render_tuned_sysctl_conf(&large, app_ports);
        assert!(sysctl.contains("net.core.somaxconn = 16384"));
        assert!(sysctl.contains("net.ipv4.ip_local_reserved_ports = 12000-14999\n"));

        let rule = render_io_scheduler_udev_rule(&large);
        assert!(rule.contains("ATTR{queue/rotational}==\"1\", ATTR{queue/scheduler}=\"bfq\""));
        assert!(rule.contains("KERNEL!=\"loop*|ram*|zram*|dm-*|md*\""));
    }

    #[test]
    fn caps_all_accounts_and_protects_core_services() {
        let hw = HostHardwareProfile {
            cpu_cores: 2,
            total_ram_mib: 2048,
            disk_kind: DiskMediaKind::Ssd,
            active_accounts: 10,
            enable_clamav: false,
            host_databases: true,
        };
        let tuned = compute_host_tuning(&hw, None).unwrap();
        // 2048 - 384 reserved = 1664; MariaDB 30% (499) and PostgreSQL 15% (249) leave 916.
        assert_eq!(tuned.php_total_budget_mib, 916);
        let tenants = render_tenant_parent_slice_dropin(tuned.php_total_budget_mib);
        assert!(tenants.contains("MemoryMax=916M\n"));
        assert!(tenants.contains("MemoryHigh=824M\n"));
        let low = system_memory_low_mib(2048, 916, 256);
        assert_eq!(low, 876);
        let system = render_system_slice_protection_dropin(low);
        assert!(system.contains("MemoryLow=876M\n"));
        assert!(system.contains("CPUWeight=200\n"));
        // Tiny or exhausted budgets keep sane floors.
        assert!(render_tenant_parent_slice_dropin(10).contains("MemoryMax=256M\n"));
        assert_eq!(system_memory_low_mib(512, 4096, 256), 128);
    }
}
