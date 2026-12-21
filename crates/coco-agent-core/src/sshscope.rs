//! SSH and SFTP logins of hosting accounts run in the account's own slice,
//! under its plan limits, beside everything else the account runs.
//!
//! sshd uses the PAM service `coco-account` for accounts: `PAMServiceName`
//! in each account's `Match User` block (see `ssh.rs`), where OpenSSH
//! allows it and the installer put the service's file in place
//! (`deploy/pam`). Its session part leaves out pam_systemd, which would
//! register the login with systemd-logind and so put it in
//! `user-<uid>.slice`. Instead, pam_exec runs `coco-agent -pam-session`.
//! That asks systemd to start a scope in the account's slice holding sshd's
//! process for the login, and waits until the process is inside. sshd
//! starts the login's shell or SFTP server only after that, so they and
//! everything they start begin inside the slice.
//!
//! When the scope cannot be made, the PAM session fails, and sshd then
//! runs nothing for the login: no shell, no command, no SFTP.

use crate::dbus;
use crate::render::account_slice_name;
use crate::validate::validate_account_name;
use crate::Result;

/// The PAM service of accounts' SSH logins.
pub const ACCOUNT_PAM_SERVICE: &str = "coco-account";
/// Its file. The agent names the service in accounts' sshd settings only
/// while this file exists.
pub const ACCOUNT_PAM_FILE: &str = "/etc/pam.d/coco-account";

/// The account whose login PAM is opening, from pam_exec's environment.
/// Anything other than the opening of a `coco-account` session is refused.
pub fn pam_account(var: impl Fn(&str) -> Option<String>) -> Result<String> {
    if var("PAM_TYPE").as_deref() != Some("open_session") {
        return Err("run only when PAM opens a session".into());
    }
    if var("PAM_SERVICE").as_deref() != Some(ACCOUNT_PAM_SERVICE) {
        return Err(format!("run only for the PAM service {ACCOUNT_PAM_SERVICE}").into());
    }
    let user = var("PAM_USER").ok_or("PAM named no user")?;
    validate_account_name(&user)?;
    Ok(user)
}

/// The scope of one login: sshd's process `pid` for it, and `nonce`, 16
/// random lowercase hex digits, so that no two logins share a name.
pub fn scope_name(account: &str, pid: u32, nonce: &str) -> Result<String> {
    validate_account_name(account)?;
    if nonce.len() != 16
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid scope nonce".into());
    }
    if pid <= 1 {
        return Err("invalid sshd process".into());
    }
    Ok(format!("coco-ssh-{account}-{pid}-{nonce}.scope"))
}

/// How long a login's processes get to end when its scope is stopped,
/// before systemd kills them. Suspending or removing an account stops its
/// slice and waits for that, inside the time the request has.
const STOP_SECS: u64 = 5;

/// The D-Bus call that starts `scope` in the account's slice with sshd's
/// process `pid` in it. The scope is removed when its processes are gone,
/// even after a failure. When it is stopped, they get SIGHUP beside
/// SIGTERM, as in logind's sessions, so that shells end at once.
pub fn start_scope_call(serial: u32, scope: &str, account: &str, pid: u32) -> Result<Vec<u8>> {
    let slice = account_slice_name(account);
    dbus::manager_call(serial, "StartTransientUnit", "ssa(sv)a(sa(sv))", |w| {
        w.str(scope)?;
        w.str("fail")?;
        w.array(8, |w| {
            w.property("Slice", "s", |w| w.str(&slice))?;
            w.property("Description", "s", |w| {
                w.str(&format!("SSH login of {account}"))
            })?;
            w.property("PIDs", "au", |w| {
                w.array(4, |w| {
                    w.u32(pid);
                    Ok(())
                })
            })?;
            w.property("CollectMode", "s", |w| w.str("inactive-or-failed"))?;
            w.property("SendSIGHUP", "b", |w| {
                w.bool(true);
                Ok(())
            })?;
            w.property("TimeoutStopUSec", "t", |w| {
                w.u64(STOP_SECS * 1_000_000);
                Ok(())
            })
        })?;
        // No auxiliary units.
        w.array(8, |_| Ok(()))
    })
}

/// Whether `/proc/<pid>/cgroup` shows the process in `scope` inside the
/// account's slice (cgroup v2).
pub fn in_scope(proc_cgroup: &str, account: &str, scope: &str) -> bool {
    let tail = format!("/{}/{scope}", account_slice_name(account));
    proc_cgroup
        .lines()
        .filter_map(|l| l.strip_prefix("0::"))
        .any(|path| path.ends_with(&tail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::tests::{server_message, Duplex};
    use crate::dbus::{call, Reply};
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn takes_only_account_session_openings() {
        let good = [
            ("PAM_TYPE", "open_session"),
            ("PAM_SERVICE", "coco-account"),
            ("PAM_USER", "alice"),
            ("PAM_RHOST", "192.0.2.7"),
        ];
        assert_eq!(pam_account(env(&good)).unwrap(), "alice");
        let swap = |key: &str, value: Option<&str>| {
            let mut pairs: Vec<(&str, &str)> =
                good.iter().copied().filter(|(k, _)| *k != key).collect();
            if let Some(v) = value {
                pairs.push((key, v));
            }
            pam_account(env(&pairs))
        };
        for (key, value) in [
            ("PAM_TYPE", Some("close_session")),
            ("PAM_TYPE", Some("auth")),
            ("PAM_TYPE", None),
            ("PAM_SERVICE", Some("sshd")),
            ("PAM_SERVICE", None),
            ("PAM_USER", None),
            ("PAM_USER", Some("")),
            ("PAM_USER", Some("root")),
            ("PAM_USER", Some("../alice")),
            ("PAM_USER", Some("alice bob")),
            ("PAM_USER", Some("9lives")),
        ] {
            assert!(swap(key, value).is_err(), "{key}={value:?}");
        }
    }

    #[test]
    fn names_scopes() {
        assert_eq!(
            scope_name("alice", 4242, "0123456789abcdef").unwrap(),
            "coco-ssh-alice-4242-0123456789abcdef.scope"
        );
        for (account, pid, nonce) in [
            ("alice", 4242, "0123456789ABCDEF"),
            ("alice", 4242, "0123456789abcde"),
            ("alice", 4242, "0123456789abcdeg"),
            ("alice", 1, "0123456789abcdef"),
            ("alice", 0, "0123456789abcdef"),
            ("a.b", 4242, "0123456789abcdef"),
            ("root", 4242, "0123456789abcdef"),
        ] {
            assert!(
                scope_name(account, pid, nonce).is_err(),
                "{account} {pid} {nonce}"
            );
        }
    }

    #[test]
    fn starts_the_scope_in_the_account_slice() {
        let scope = "coco-ssh-alice-4242-0123456789abcdef.scope";
        let msg = start_scope_call(1, scope, "alice", 4242).unwrap();
        let text = String::from_utf8_lossy(&msg);
        for part in [
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            scope,
            "fail",
            "Slice",
            "coco-acct-alice.slice",
            "SSH login of alice",
            "PIDs",
            "inactive-or-failed",
            "SendSIGHUP",
        ] {
            assert!(text.contains(part), "{part}");
        }
        // The body, laid out by hand from the D-Bus specification. It
        // starts at the 8-byte boundary after the header fields.
        let fields_len = u32::from_le_bytes(msg[12..16].try_into().unwrap()) as usize;
        let start = (16 + fields_len + 7) & !7;
        let body = &msg[start..];
        assert_eq!(
            u32::from_le_bytes(msg[4..8].try_into().unwrap()) as usize,
            body.len()
        );
        let mut want = Vec::new();
        let pad = |v: &mut Vec<u8>, n: usize| {
            while v.len() % n != 0 {
                v.push(0)
            }
        };
        let string = |v: &mut Vec<u8>, s: &str| {
            pad(v, 4);
            v.extend((s.len() as u32).to_le_bytes());
            v.extend(s.as_bytes());
            v.push(0);
        };
        let sig = |v: &mut Vec<u8>, s: &str| {
            v.push(s.len() as u8);
            v.extend(s.as_bytes());
            v.push(0);
        };
        string(&mut want, scope);
        string(&mut want, "fail");
        pad(&mut want, 4);
        let props_len_at = want.len();
        want.extend([0; 4]);
        pad(&mut want, 8);
        let props_start = want.len();
        for (name, t, value) in [
            ("Slice", "s", "coco-acct-alice.slice"),
            ("Description", "s", "SSH login of alice"),
            ("PIDs", "au", ""),
            ("CollectMode", "s", "inactive-or-failed"),
            ("SendSIGHUP", "b", ""),
            ("TimeoutStopUSec", "t", ""),
        ] {
            pad(&mut want, 8);
            string(&mut want, name);
            sig(&mut want, t);
            match t {
                "s" => string(&mut want, value),
                "au" => {
                    pad(&mut want, 4);
                    want.extend(4u32.to_le_bytes());
                    want.extend(4242u32.to_le_bytes());
                }
                "t" => {
                    pad(&mut want, 8);
                    want.extend(5_000_000u64.to_le_bytes());
                }
                _ => {
                    pad(&mut want, 4);
                    want.extend(1u32.to_le_bytes());
                }
            }
        }
        let props_len = (want.len() - props_start) as u32;
        want[props_len_at..props_len_at + 4].copy_from_slice(&props_len.to_le_bytes());
        pad(&mut want, 4);
        want.extend([0; 4]);
        pad(&mut want, 8);
        assert_eq!(body, &want[..]);

        // A whole exchange: systemd answers with the job.
        let mut server = b"OK 0123456789abcdef0123456789abcdef\r\n".to_vec();
        let mut job = crate::dbus::Writer::new();
        job.str("/org/freedesktop/systemd1/job/1234").unwrap();
        server.extend(server_message(
            2,
            40,
            &[(5, "u", "1"), (8, "g", "o")],
            &job.into_bytes(),
        ));
        let mut s = Duplex::new(server);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(call(&mut s, 0, &msg, deadline).unwrap(), Reply::Return);
    }

    #[test]
    fn sees_the_process_in_its_scope() {
        let scope = "coco-ssh-alice-4242-0123456789abcdef.scope";
        assert!(in_scope(
            "0::/coco.slice/coco-acct.slice/coco-acct-alice.slice/coco-ssh-alice-4242-0123456789abcdef.scope\n",
            "alice",
            scope
        ));
        for content in [
            "0::/system.slice/ssh.service\n",
            "0::/user.slice/user-40000.slice/session-3.scope\n",
            // Another account's slice.
            "0::/coco.slice/coco-acct.slice/coco-acct-bob.slice/coco-ssh-alice-4242-0123456789abcdef.scope\n",
            // A cgroup v1 line, which says nothing about the unified tree.
            "1:name=systemd:/coco.slice/coco-acct.slice/coco-acct-alice.slice/coco-ssh-alice-4242-0123456789abcdef.scope\n",
            "",
        ] {
            assert!(!in_scope(content, "alice", scope), "{content}");
        }
    }
}
