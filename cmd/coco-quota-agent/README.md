# Tenant project quotas on Debian

The privileged agent is Rust and shares `crates/coco-agent-core` with [`coco-agent`](../coco-agent/README.md). Build from the workspace root on Linux with Rust 1.85 or newer, `pkg-config`, a C linker and the SQLite development library. Run `cargo build --workspace --release --locked` (or `cargo build --release --locked` in this directory) and install the root-owned `target/release/coco-quota-agent` at `/usr/local/sbin/coco-quota-agent`. The Debian runtime uses `libsqlite3-0`, `coreutils`, `quota` and `util-linux`. The agent targets one mounted ext4 or XFS volume with project quotas enabled. Each tenant tree must already have its own project ID, with project inheritance on directories and matching IDs on existing files.

The Go billing service and CLI use the same Unix socket, policy and JSON protocol as before. Upgrades reuse the existing quota SQLite database, including desired generations and audit records. After replacing the executable, run `coco-quota-agent -reconcile` once the tenant filesystem is mounted.

The Debian lab exercises an upgrade when `COCO_PRE_UPGRADE_AGENT` points to the previous executable. As root in a disposable Debian guest, run `COCO_PRE_UPGRADE_AGENT=/path/to/old-agent python3 lab/quota_agent_live.py /path/to/new-agent /path/to/coco-billing`. Set `COCO_LAB_FS=xfs` to run it on XFS. The test writes a quota with the old executable, reconciles and retries it with Rust, then changes the package through the Go billing endpoints.

Create `/etc/coco/quota.json` as root. Keep the policy and its parent directories writable only by root. Substitute the actual panel service UID, filesystem UUID, tenant project IDs and package limits.

```json
{
  "PanelUID": 10003,
  "VolumeUUID": "00000000-0000-4000-8000-000000000001",
  "Accounts": {"alice": 701},
  "Plans": {"starter": {"DiskMiB": 1024, "Inodes": 50000}}
}
```

Both limits are hard ceilings. An explicit zero removes that ceiling. Keep project IDs dedicated to their tenant for the lifetime of the data. Use a new generation when changing plan limits.

For systemd socket activation, install these two units in `/etc/systemd/system`. Replace `coco-panel` with the service account whose UID appears in the policy.

```ini
# coco-quota.socket
[Socket]
ListenStream=/run/coco-quota.sock
SocketUser=coco-panel
SocketMode=0600
Accept=yes

[Install]
WantedBy=sockets.target
```

```ini
# coco-quota@.service
[Service]
ExecStart=/usr/local/sbin/coco-quota-agent
StandardInput=socket
StandardOutput=socket
StandardError=journal
StateDirectory=coco-quota-agent
StateDirectoryMode=0700
UMask=0077
RuntimeMaxSec=60
```

Run `systemctl daemon-reload` and `systemctl enable --now coco-quota.socket`. A panel process using the configured UID connects to the Unix socket, sends one JSON object and shuts down its write half before reading the reply.

```json
{"Account":"alice","Plan":"starter","Generation":1}
```

From the panel service account, submit that request with `coco-billing apply-quota -account alice -plan starter -generation 1`. The command exits successfully after the agent confirms application.

Treat only `{"ok":true}` as confirmation. On a lost reply, retry the same generation and plan. Generations increase independently for each account. The agent rejects older generations and conflicting uses of the same generation. It records desired limits in `/var/lib/coco-quota-agent/quota.sqlite3` before applying them, so a failed application can be retried.

Run `/usr/local/sbin/coco-quota-agent -reconcile` as root after mounting the tenant filesystem to reapply saved limits. Reconciliation checks the saved filesystem, project ID and limits against the current policy. The SQLite audit table records application attempts and outcomes. Service errors go to the journal.
