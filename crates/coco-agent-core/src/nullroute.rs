//! The administrator's null-route script: `/etc/coco/hooks/null-route`.
//!
//! A flood larger than the server's link can only be stopped before it, by
//! the provider, and every provider takes such requests its own way. So the
//! administrator writes the script, and the agent runs it for the long bans
//! of the guard:
//!
//! ```text
//! null-route add 203.0.113.5
//! null-route remove 2001:db8:1:2::/64
//! ```
//!
//! It must accept to add an address again and to remove one that is not
//! there. The panel decides which addresses, notes each before it is added,
//! and asks for the removal when the ban ends. The agent checks them again:
//! never one of this server's private networks, and never Cloudflare's,
//! which stand for every visitor behind it.

use crate::Result;
use coco_guard_core::net::IpKey;
use coco_guard_core::proxy;
use std::net::IpAddr;

pub const SCRIPT: &str = "/etc/coco/hooks/null-route";
/// The script and every folder on its way: whoever may change one of them
/// has root.
pub const PARTS: [&str; 4] = ["/etc", "/etc/coco", "/etc/coco/hooks", SCRIPT];
/// Addresses in one request.
pub const MAX_TARGETS: usize = 20;
/// How long the script may take for one address.
pub const RUN_SECS: u64 = 10;
/// No address is begun later than this into a request, whose time is 60 s.
pub const BEGIN_SECS: u64 = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Add,
    Remove,
}

impl Verb {
    pub fn as_str(self) -> &'static str {
        match self {
            Verb::Add => "add",
            Verb::Remove => "remove",
        }
    }
}

/// An IPv4 address or an IPv6 /64 in the form the guard writes it.
fn target(raw: &str) -> Result<IpKey> {
    let key: IpKey = raw
        .parse()
        .ok()
        .filter(|k: &IpKey| k.to_string() == raw)
        .ok_or("the null-route script takes IPv4 addresses and IPv6 /64 networks only")?;
    let ip = key.addr();
    let inside = match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_link_local()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && o[1] & 0xc0 == 64)
        }
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local() || a.is_unspecified(),
    };
    if inside || ip.is_loopback() || ip.is_multicast() {
        return Err(format!("{raw} is not a public address").into());
    }
    if proxy::cloudflare().contains(ip) {
        return Err(format!("{raw} is Cloudflare's, and many visitors come through it").into());
    }
    Ok(key)
}

/// What to run, removals first.
pub fn plan(add: &[String], remove: &[String]) -> Result<Vec<(Verb, IpKey)>> {
    if add.len() + remove.len() > MAX_TARGETS {
        return Err(format!("at most {MAX_TARGETS} addresses at once").into());
    }
    let mut out: Vec<(Verb, IpKey)> = Vec::new();
    for (verb, list) in [(Verb::Remove, remove), (Verb::Add, add)] {
        for raw in list {
            let key = target(raw)?;
            if out.iter().any(|(_, k)| *k == key) {
                return Err(format!("{raw} is listed twice").into());
            }
            out.push((verb, key));
        }
    }
    Ok(out)
}

/// What is wrong with one of [`PARTS`], given what `lstat` says: root runs
/// the script, so nobody else may be able to change it or put another file
/// in its place.
pub fn part_problem(path: &str, uid: u32, mode: u32) -> Option<String> {
    let script = path == SCRIPT;
    let (kind, name) = if script {
        (0o100_000, "file")
    } else {
        (0o040_000, "folder")
    };
    if mode & 0o170_000 != kind {
        Some(format!(
            "{path} must be a {name}, not a link or anything else"
        ))
    } else if uid != 0 {
        Some(format!("{path} must belong to root"))
    } else if mode & 0o022 != 0 {
        Some(format!("{path} may be changed by others than root"))
    } else if script && mode & 0o100 == 0 {
        Some(format!("{path} is not executable (chmod 700)"))
    } else {
        None
    }
}

/// `systemd-run` arguments for one address. The script runs as root but may
/// only change the network: the system is read-only for it, homes are out
/// of sight, and it keeps files of its own in `/var/lib/coco-null-route`.
pub fn unit_args(verb: Verb, key: IpKey) -> Vec<String> {
    let mut args: Vec<String> = ["--quiet", "--wait", "--pipe", "--collect"]
        .map(String::from)
        .into();
    args.push("--slice=coco-system.slice".into());
    args.extend(
        [
            &format!("RuntimeMaxSec={RUN_SECS}"),
            "TimeoutStopSec=1",
            "StateDirectory=coco-null-route",
            "StateDirectoryMode=0700",
            "UMask=0077",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=CAP_NET_ADMIN",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "RestrictSUIDSGID=yes",
            "MemoryMax=256M",
            "TasksMax=64",
        ]
        .map(|p| format!("--property={p}")),
    );
    args.extend([
        "--".into(),
        SCRIPT.into(),
        verb.as_str().into(),
        key.to_string(),
    ]);
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plans_public_addresses_only() {
        let work = plan(
            &list(&["203.0.113.5"]),
            &list(&["198.51.100.7", "2001:db8:1:2::/64"]),
        )
        .unwrap();
        let text: Vec<String> = work
            .iter()
            .map(|(v, k)| format!("{} {k}", v.as_str()))
            .collect();
        assert_eq!(
            text,
            [
                "remove 198.51.100.7",
                "remove 2001:db8:1:2::/64",
                "add 203.0.113.5"
            ]
        );
        assert!(plan(&[], &[]).unwrap().is_empty());
        for bad in [
            "",
            "-h",
            "203.0.113.5 ",
            "203.0.113.5;id",
            "203.0.113.0/24",
            "203.0.113.5/32",
            "2001:db8::1",
            "2001:DB8::/64",
            "2001:db8::/48",
            "::ffff:203.0.113.5",
            "0.0.0.0",
            "10.0.0.1",
            "100.64.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::/64",
            "fe80::/64",
            "fd00::/64",
            "ff02::/64",
            "172.68.1.2",
            "2606:4700:1:2::/64",
        ] {
            assert!(plan(&list(&[bad]), &[]).is_err(), "{bad:?}");
            assert!(plan(&[], &list(&[bad])).is_err(), "{bad:?}");
        }
        let same = list(&["203.0.113.5"]);
        assert!(plan(&same, &same).is_err());
        let many: Vec<String> = (1..=21).map(|i| format!("203.0.113.{i}")).collect();
        assert!(plan(&many, &[]).is_err() && plan(&many[..20], &[]).is_ok());
    }

    #[test]
    fn only_roots_own_script_runs() {
        for dir in &PARTS[..3] {
            assert_eq!(part_problem(dir, 0, 0o040_755), None);
            assert!(part_problem(dir, 0, 0o040_775).is_some());
            assert!(part_problem(dir, 0, 0o040_757).is_some());
            assert!(part_problem(dir, 1000, 0o040_755).is_some());
            assert!(part_problem(dir, 0, 0o120_777).is_some());
        }
        assert_eq!(part_problem(SCRIPT, 0, 0o100_700), None);
        assert_eq!(part_problem(SCRIPT, 0, 0o100_755), None);
        for (uid, mode) in [
            (0, 0o100_600),
            (0, 0o100_720),
            (0, 0o100_702),
            (33, 0o100_700),
            (0, 0o120_777),
            (0, 0o040_700),
            (0, 0o010_700),
        ] {
            assert!(part_problem(SCRIPT, uid, mode).is_some(), "{uid} {mode:o}");
        }
    }

    #[test]
    fn the_script_gets_two_plain_arguments() {
        let (verb, key) = plan(&list(&["203.0.113.5"]), &[]).unwrap()[0];
        let args = unit_args(verb, key);
        let end = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(args[end + 1..], [SCRIPT, "add", "203.0.113.5"]);
        for p in [
            "--property=RuntimeMaxSec=10",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
            "--property=ProtectSystem=strict",
            "--property=NoNewPrivileges=yes",
        ] {
            assert!(args[..end].iter().any(|a| a == p), "{p}");
        }
        // The last address begun ends before the agent's own time does.
        const { assert!(BEGIN_SECS + RUN_SECS + 5 < 60) };
    }
}
