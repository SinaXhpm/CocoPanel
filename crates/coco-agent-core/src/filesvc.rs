//! The file manager's service: for every account one socket that only the
//! panel can connect to, and behind it `coco-files serve`, run as the
//! account's own user in the account's slice. systemd starts the service
//! with the first request, and it ends by itself when nobody needs it, so
//! an account that does not use its files costs no memory. Root only writes
//! these two units; no file operation passes through the root agent.

use crate::render::AccountPaths;
use crate::state::AccountRecord;

/// The socket, in a folder only root can write: the account cannot put a
/// socket of its own in its place.
pub fn render_files_socket(paths: &AccountPaths, rec: &AccountRecord, panel_uid: u32) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel file manager socket for {account}\n\
\n\
[Socket]\n\
ListenStream={socket}\n\
SocketUser={panel_uid}\n\
SocketMode=0600\n\
DirectoryMode=0755\n\
RemoveOnStop=yes\n\
TriggerLimitIntervalSec=10s\n\
TriggerLimitBurst=50\n\
\n\
[Install]\n\
WantedBy=sockets.target\n",
        account = rec.account,
        socket = paths.files_socket,
    )
}

pub fn render_files_service(paths: &AccountPaths, rec: &AccountRecord, files_bin: &str) -> String {
    format!(
        "[Unit]\n\
Description=CocoPanel file manager for {account}\n\
After={slice}\n\
Requires={slice}\n\
RequiresMountsFor={home_dir}\n\
StartLimitIntervalSec=0\n\
\n\
[Service]\n\
Type=simple\n\
Slice={slice}\n\
User={account}\n\
Group={account}\n\
WorkingDirectory={home_dir}\n\
UMask=0022\n\
Environment=GOMAXPROCS=2\n\
{private_tmp}\
{private_users}\
ProtectSystem=strict\n\
ProtectHome=tmpfs\n\
BindPaths={home_dir}\n\
ReadWritePaths={home_dir}\n\
ProtectProc=invisible\n\
ProcSubset=pid\n\
PrivateDevices=yes\n\
PrivateNetwork=yes\n\
RestrictAddressFamilies=AF_UNIX\n\
NoNewPrivileges=yes\n\
CapabilityBoundingSet=\n\
LockPersonality=yes\n\
MemoryDenyWriteExecute=yes\n\
ProtectKernelTunables=yes\n\
ProtectControlGroups=yes\n\
ProtectKernelModules=yes\n\
RestrictNamespaces=yes\n\
RestrictRealtime=yes\n\
RestrictSUIDSGID=yes\n\
SystemCallArchitectures=native\n\
SystemCallFilter=@system-service\n\
StandardOutput=null\n\
TimeoutStopSec=20s\n\
ExecStart={files_bin} serve --home {home_dir}\n",
        account = rec.account,
        slice = paths.slice_name,
        home_dir = paths.home_dir,
        private_tmp = paths.tenant_tmp.unit_lines(),
        private_users = paths.tenant_users.unit_line(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::sample_policy_json;
    use crate::policy::AgentPolicy;

    #[test]
    fn only_the_panel_reaches_a_sandboxed_service_of_the_account() {
        let policy = AgentPolicy::from_json_bytes(&sample_policy_json()).unwrap();
        let rec: AccountRecord = serde_json::from_value(serde_json::json!({
            "account": "alice", "owner": "seller", "uid": 40000, "project": 100000,
            "domain": "alice.example", "docroot_rel": "public_html", "plan": "starter",
            "shell": "sftp", "php_version": null, "htaccess": null, "status": "active",
            "suspend_reason": "", "keep_dns": false, "generation": 1
        }))
        .unwrap();
        let paths = AccountPaths::for_account(&policy, &rec);
        assert_eq!(paths.files_socket_name, "coco-files-alice.socket");
        assert_eq!(
            paths.files_service_path,
            "/etc/systemd/system/coco-files-alice.service"
        );
        let socket = render_files_socket(&paths, &rec, policy.panel_uid);
        assert!(socket.contains("ListenStream=/run/coco-files/alice.sock\n"));
        assert!(socket.contains("SocketUser=10003\nSocketMode=0600\n"));
        let service = render_files_service(&paths, &rec, &policy.files_bin);
        for line in [
            "User=alice\n",
            "Slice=coco-acct-alice.slice\n",
            "ProtectSystem=strict\n",
            "ProtectHome=tmpfs\nBindPaths=/home/alice\n",
            "PrivateNetwork=yes\n",
            "NoNewPrivileges=yes\nCapabilityBoundingSet=\n",
            "PrivateTmp=disconnected\n",
            "ExecStart=/usr/local/bin/coco-files serve --home /home/alice\n",
        ] {
            assert!(service.contains(line), "{line}");
        }
        // It starts on demand only.
        assert!(!service.contains("[Install]"));
    }
}
