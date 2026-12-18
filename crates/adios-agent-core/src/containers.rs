use crate::policy::PlanPolicy;
use crate::validate::{validate_account_name, validate_rel_clean_path};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

const RESERVED_CONTAINER_HOST_PORTS: &[u16] = &[
    2082, 2083, 2086, 2087, 2095, 2096, 2222, 3306, 5432, 6379, 11211, 27017,
];

const FORBIDDEN_CONTAINER_TARGETS: &[&str] = &[
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/run/docker.sock",
    "/run/podman",
];

const fn default_log_max_bytes() -> u64 {
    10 * 1024 * 1024
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ContainerRestartPolicy {
    No,
    #[default]
    OnFailure,
    Always,
}

impl ContainerRestartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            ContainerRestartPolicy::No => "no",
            ContainerRestartPolicy::OnFailure => "on-failure",
            ContainerRestartPolicy::Always => "always",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct ContainerMountSpec {
    pub source_rel: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct ContainerPortSpec {
    pub host_port: u16,
    pub container_port: u16,
    #[serde(default)]
    pub udp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
pub struct ContainerWorkloadSpec {
    pub name: String,
    pub image: String,
    #[serde(rename = "MemoryMaxMiB")]
    pub memory_max_mib: u32,
    #[serde(rename = "CPUQuotaPercent")]
    pub cpu_quota_percent: u32,
    pub pids_limit: u32,
    #[serde(rename = "StorageMiB")]
    pub storage_mib: u32,
    #[serde(default = "default_log_max_bytes")]
    pub log_max_bytes: u64,
    #[serde(default = "default_true")]
    pub read_only_root: bool,
    #[serde(default)]
    pub restart: ContainerRestartPolicy,
    #[serde(default)]
    pub mounts: Vec<ContainerMountSpec>,
    #[serde(default)]
    pub ports: Vec<ContainerPortSpec>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

pub fn validate_container_name(name: &str) -> Result<()> {
    if !(1..=32).contains(&name.len())
        || !name.as_bytes()[0].is_ascii_alphanumeric()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err("container name must match [a-z0-9][a-z0-9_-]{0,31}".into());
    }
    Ok(())
}

pub fn validate_oci_image_ref(image: &str) -> Result<()> {
    if !(3..=256).contains(&image.len())
        || image.starts_with('-')
        || image.contains("..")
        || !image
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./_:-@".contains(&b))
    {
        return Err("invalid OCI/Docker image reference".into());
    }
    if !image.contains(':') && !image.contains("@sha256:") {
        return Err("container image reference must pin a tag or @sha256 digest".into());
    }
    Ok(())
}

fn validate_container_mount(m: &ContainerMountSpec) -> Result<()> {
    validate_rel_clean_path(&m.source_rel)?;
    if !m.target.starts_with('/')
        || m.target.len() > 256
        || m.target.contains("..")
        || m.target
            .bytes()
            .any(|b| !(0x21..0x7f).contains(&b) || b":,\n\r".contains(&b))
    {
        return Err("container mount target must be a clean absolute path".into());
    }
    if FORBIDDEN_CONTAINER_TARGETS.contains(&m.target.as_str()) {
        return Err("container target path conflicts with protected runtime path".into());
    }
    Ok(())
}

/// Validates rootless container workloads against account slice & plan limits so containers
/// cannot share a root Docker daemon, expose host sockets, or exceed CPU/RAM/PID/storage ceilings.
pub fn validate_container_workloads(
    specs: &[ContainerWorkloadSpec],
    plan: &PlanPolicy,
) -> Result<()> {
    if specs.len() > plan.max_containers as usize {
        return Err("container workload count exceeds plan MaxContainers".into());
    }
    let mut seen_names = HashSet::new();
    let mut seen_ports = HashSet::new();
    let mut total_mem_mib = 0u64;
    let mut total_pids = 0u64;
    let mut total_storage_mib = 0u64;

    for spec in specs {
        validate_container_name(&spec.name)?;
        if !seen_names.insert(spec.name.as_str()) {
            return Err("duplicate container workload name".into());
        }
        validate_oci_image_ref(&spec.image)?;
        if spec.memory_max_mib < 32
            || spec.cpu_quota_percent == 0
            || spec.cpu_quota_percent > plan.cpu_quota_percent
            || spec.pids_limit < 8
            || spec.storage_mib < 64
        {
            return Err("container resource limits out of safe bounds".into());
        }
        if !(1024..=50 * 1024 * 1024).contains(&spec.log_max_bytes) {
            return Err("container log_max_bytes must be within 1 KiB..=50 MiB".into());
        }
        total_mem_mib += u64::from(spec.memory_max_mib);
        total_pids += u64::from(spec.pids_limit);
        total_storage_mib += u64::from(spec.storage_mib);

        if spec.mounts.len() > 16 {
            return Err("too many mounts on container".into());
        }
        for m in &spec.mounts {
            validate_container_mount(m)?;
        }

        if !spec.ports.is_empty() && !plan.allow_container_ports {
            return Err("plan does not allow container port publishing".into());
        }
        if spec.ports.len() > 8 {
            return Err("too many published container ports".into());
        }
        for p in &spec.ports {
            if p.host_port < 1024
                || p.container_port == 0
                || RESERVED_CONTAINER_HOST_PORTS.contains(&p.host_port)
            {
                return Err("container host port reserved or unprivileged range required".into());
            }
            if !seen_ports.insert((p.host_port, p.udp)) {
                return Err("duplicate container published host port".into());
            }
        }

        if spec.env.len() > 64 {
            return Err("too many container environment variables".into());
        }
        for (k, v) in &spec.env {
            if k.is_empty()
                || k.len() > 64
                || !k
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err("invalid container environment variable key".into());
            }
            if v.len() > 4096 || v.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
                return Err(
                    "container environment value contains unsafe control characters".into(),
                );
            }
        }
    }

    if total_mem_mib > u64::from(plan.memory_max_mib) {
        return Err("total container MemoryMaxMiB exceeds account slice MemoryMaxMiB".into());
    }
    if total_pids > u64::from(plan.tasks_max) {
        return Err("total container PidsLimit exceeds account slice TasksMax".into());
    }
    if total_storage_mib > u64::from(plan.max_container_storage_mib) {
        return Err("total container StorageMiB exceeds plan MaxContainerStorageMiB".into());
    }
    Ok(())
}

/// Renders an environment file body (`0o600`, account-owned) so secrets stay out of systemd units & argv.
pub fn render_container_env_file(env: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (k, v) in env {
        out.push_str(&format!("{k}={v}\n"));
    }
    out
}

/// Renders a hardened rootless Podman systemd service unit pinned directly inside `adios-acct-<account>.slice`.
/// Never touches any shared root Docker daemon socket; binds published ports strictly to `127.0.0.1`.
/// `tmp_line` gives the unit its own `/tmp` ([`crate::render::TenantTmp::tmp_line`]).
pub fn render_rootless_container_service(
    account: &str,
    home_dir: &str,
    run_dir: &str,
    slice_name: &str,
    tmp_line: &str,
    spec: &ContainerWorkloadSpec,
) -> Result<(String, String)> {
    validate_account_name(account)?;
    validate_container_name(&spec.name)?;
    validate_oci_image_ref(&spec.image)?;

    let env_path = format!("{run_dir}/ctr-{}.env", spec.name);
    let cpus = format!("{:.2}", f64::from(spec.cpu_quota_percent) / 100.0);
    let net_mode = if spec.ports.is_empty() {
        "none"
    } else {
        "slirp4netns:allow_host_loopback=false"
    };

    // `--cgroups=split` keeps conmon and the container in sub-cgroups of this
    // unit (delegated below), so they stay inside the account slice and the
    // --memory/--cpus/--pids-limit values apply. The cgroupfs manager is used
    // because the account has no systemd user session.
    //
    // No `--userns=keep-id`: it needs /etc/subuid ranges and the setuid
    // `newuidmap`, which NoNewPrivileges blocks. Without subordinate IDs,
    // rootless Podman maps container root to the account's own UID.
    let mut podman_args = vec![
        "/usr/bin/podman".to_string(),
        "--cgroup-manager=cgroupfs".to_string(),
        "run".to_string(),
        "--rm".to_string(),
        "--replace".to_string(),
        "--name".to_string(),
        format!("adios-{account}-{}", spec.name),
        "--cgroups=split".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        format!("--memory={}m", spec.memory_max_mib),
        format!("--memory-swap={}m", spec.memory_max_mib),
        format!("--cpus={cpus}"),
        format!("--pids-limit={}", spec.pids_limit),
        "--log-driver=k8s-file".to_string(),
        format!("--log-opt=max-size={}", spec.log_max_bytes),
        format!("--network={net_mode}"),
        format!("--env-file={env_path}"),
    ];
    if spec.read_only_root {
        podman_args.push("--read-only".to_string());
    }
    for m in &spec.mounts {
        validate_container_mount(m)?;
        let ro_opt = if m.read_only { ":ro" } else { ":rw" };
        podman_args.push("-v".to_string());
        podman_args.push(format!("{home_dir}/{}:{}{ro_opt}", m.source_rel, m.target));
    }
    for p in &spec.ports {
        let proto = if p.udp { "/udp" } else { "/tcp" };
        podman_args.push("-p".to_string());
        podman_args.push(format!(
            "127.0.0.1:{}:{}{proto}",
            p.host_port, p.container_port
        ));
    }
    podman_args.push(spec.image.clone());

    let restart_str = spec.restart.as_str();
    let unit = format!(
        "[Unit]\n\
Description=AdiosPanel rootless container {name} for {account}\n\
After={slice_name}\n\
Requires={slice_name}\n\
RequiresMountsFor={home_dir}\n\
\n\
[Service]\n\
Type=simple\n\
Slice={slice_name}\n\
User={account}\n\
Group={account}\n\
WorkingDirectory={home_dir}\n\
Delegate=yes\n\
Environment=XDG_RUNTIME_DIR={run_dir}/podman\n\
Environment=TMPDIR={home_dir}/tmp\n\
{tmp_line}\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={home_dir}\n\
ReadWritePaths={home_dir} {run_dir}\n\
ProtectProc=invisible\n\
ProcSubset=pid\n\
NoNewPrivileges=yes\n\
CapabilityBoundingSet=\n\
LockPersonality=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
RestrictSUIDSGID=yes\n\
ExecStartPre=/usr/bin/mkdir -p -m 0700 {run_dir}/podman\n\
ExecStop=/usr/bin/podman --cgroup-manager=cgroupfs stop -t 10 adios-{account}-{name}\n\
ExecStart={exec_cmd}\n\
Restart={restart_str}\n\
RestartSec=3s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        name = spec.name,
        exec_cmd = podman_args.join(" "),
    );
    Ok((unit, render_container_env_file(&spec.env)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{tests::sample_policy_json, AgentPolicy};

    #[test]
    fn validates_and_renders_isolated_rootless_container_units() {
        let mut policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let starter = policy.plans.get_mut("starter").unwrap();
        starter.max_containers = 2;
        starter.max_container_storage_mib = 1024;
        starter.allow_container_ports = true;

        let spec = ContainerWorkloadSpec {
            name: "redis_cache".to_string(),
            image: "docker.io/library/redis:7.4-alpine".to_string(),
            memory_max_mib: 128,
            cpu_quota_percent: 50,
            pids_limit: 32,
            storage_mib: 256,
            log_max_bytes: 5 * 1024 * 1024,
            read_only_root: true,
            restart: ContainerRestartPolicy::OnFailure,
            mounts: vec![ContainerMountSpec {
                source_rel: "data/redis".to_string(),
                target: "/data".to_string(),
                read_only: false,
            }],
            ports: vec![ContainerPortSpec {
                host_port: 18080,
                container_port: 6379,
                udp: false,
            }],
            env: BTreeMap::from([("REDIS_PORT".to_string(), "6379".to_string())]),
        };

        validate_container_workloads(std::slice::from_ref(&spec), starter).unwrap();
        let (unit, env_body) = render_rootless_container_service(
            "alice",
            "/home/alice",
            "/run/adios-accounts/alice",
            "adios-acct-alice.slice",
            "PrivateTmp=disconnected\n",
            &spec,
        )
        .unwrap();
        assert!(unit.contains("Slice=adios-acct-alice.slice"));
        // The container's cgroups live under this unit, inside the account slice.
        assert!(unit.contains("Delegate=yes\n"));
        assert!(unit.contains("--cgroups=split"));
        assert!(unit.contains("/usr/bin/podman --cgroup-manager=cgroupfs run "));
        assert!(!unit.contains("ProtectControlGroups=yes"));
        assert!(!unit.contains("--userns=keep-id"));
        assert!(unit.contains("Environment=XDG_RUNTIME_DIR=/run/adios-accounts/alice/podman\n"));
        assert!(unit.contains("--cap-drop=ALL"));
        assert!(unit.contains("--security-opt=no-new-privileges:true"));
        assert!(unit.contains("--memory=128m"));
        assert!(unit.contains("--pids-limit=32"));
        assert!(unit.contains("-p 127.0.0.1:18080:6379/tcp"));
        assert!(!unit.contains("docker.sock"));
        assert_eq!(env_body, "REDIS_PORT=6379\n");

        // Reject Docker socket escape attempt, reserved port, and memory overcommit.
        let mut escape = spec.clone();
        escape.mounts.push(ContainerMountSpec {
            source_rel: "tmp".to_string(),
            target: "/var/run/docker.sock".to_string(),
            read_only: false,
        });
        assert!(validate_container_workloads(&[escape], starter).is_err());

        let mut reserved_port = spec.clone();
        reserved_port.ports[0].host_port = 2087;
        assert!(validate_container_workloads(&[reserved_port], starter).is_err());

        let mut oom = spec;
        oom.memory_max_mib = 1024; // > starter's 512 MiB
        assert!(validate_container_workloads(&[oom], starter).is_err());
    }
}
