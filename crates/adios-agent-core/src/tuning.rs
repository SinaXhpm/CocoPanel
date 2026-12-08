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
pub fn render_tuned_sysctl_conf(tuned: &TunedParameters) -> String {
    format!(
        "# Generated by AdiosPanel auto-tuning ({preset:?})\n\
vm.swappiness = {swap}\n\
net.ipv4.tcp_syncookies = 1\n\
net.core.somaxconn = {somax}\n\
net.ipv4.ip_local_port_range = 10240 65535\n\
fs.inotify.max_user_watches = 262144\n",
        preset = tuned.preset,
        swap = tuned.swappiness,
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
        assert!(render_tuned_sysctl_conf(&large).contains("net.core.somaxconn = 16384"));
    }
}
