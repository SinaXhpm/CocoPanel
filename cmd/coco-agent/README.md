# Unified privileged Linux provisioning agent (`coco-agent`)

`coco-agent` is the Rust root provisioning agent for CocoPanel. It shares pure policy, validation, `.htaccess` translation, state-machine planning, and configuration rendering logic in `crates/coco-agent-core` with `coco-quota-agent`.

## Building and testing

On Windows or Linux, pure policy, validation, protocol, state-transition, CLI, and config-rendering unit tests run via:

```sh
cargo test --workspace --locked
```

On Debian 13 (with Rust 1.85+, `pkg-config`, a C linker, and `libsqlite3-dev`), build both privileged binaries:

```sh
cargo build --workspace --release --locked
install -m 0755 target/release/coco-agent /usr/local/sbin/coco-agent
```

## Policy (`/etc/coco/agent.json`)

Keep `/etc/coco/agent.json` owned by `root:root` and writable only by root (`0600`). The agent verifies `SO_PEERCRED` against `PanelUID`, restricts UIDs and project IDs to configured inclusive ranges, checks `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, and `/usr/bin/getent` at creation time, verifies `HomeBase` lives on the `prjquota`-enabled ext4 `VolumeUUID`, assigns `chattr -p <project> +P` before populating tenant directories, enforces per-account cgroup v2 systemd slices and sandboxed per-account nginx/PHP-FPM services, and retires UIDs/project IDs permanently on termination.

```json
{
  "PanelUID": 10003,
  "VolumeUUID": "00000000-0000-4000-8000-000000000001",
  "UIDRange": {"First": 40000, "Last": 49999},
  "ProjectRange": {"First": 100000, "Last": 109999},
  "PhpVersions": ["8.4"],
  "Plans": {
    "starter": {
      "DiskMiB": 1024,
      "Inodes": 50000,
      "MemoryMaxMiB": 512,
      "MemoryHighMiB": 384,
      "SwapMaxMiB": 0,
      "CPUQuotaPercent": 100,
      "TasksMax": 128,
      "PhpBudgetMiB": 256,
      "PhpReserveMiB": 64,
      "PhpWorkerMiB": 64,
      "PhpConcurrencyCap": 4,
      "MaxShell": "sftp"
    }
  }
}
```

## Supported socket actions

Connect over a root-managed, socket-activated Unix stream socket (`Accept=yes`, `SocketUser=coco-panel`, `SocketMode=0600`), send one JSON request, shut down the write half, and wait for `{"ok":true,...}`:

- `create-account`: reserves/verifies OS identity (`groupadd`, `useradd`), sets optional pre-hashed password (`chpasswd -e` via stdin only, never persisted in SQLite), prepares home directory with `chattr -p <project> +P`, applies `setquota -P`, writes web-access marker (`0711`), and transactionally renders/validates slice, PHP-FPM, account nginx, and customer frontend vhost configs.
- `suspend-account` / `resume-account`: atomically toggles web-access state (`0600`/`0711`), locks/unlocks the OS account (`usermod`), and stops or restarts the tenant slice and services.
- `change-plan`: updates `setquota -P`, systemd slice cgroup limits, and PHP-FPM `pm.max_children` atomically with rollback on validator failure.
- `set-password`: updates OS shadow credentials via `chpasswd -e` without persisting hashes or secret digests in `agent.sqlite3`.
- `configure-web`: updates domain, relative document root, PHP version, and supported `.htaccess` directives transactionally with subdomain takeover checks.
- `add-domain` / `remove-domain`: adds/removes `addon`, `subdomain`, `alias`, or `redirect` domains with plan `MaxDomains` and cross-account takeover enforcement.
- `install-tls-certificate`: validates PEM certificate chains and private keys (never stored in SQLite or logs), installs root-owned `fullchain.pem`/`privkey.pem` (`0600`), and enables HTTPS on port `443` (plus optional `ForceHttps` redirect preserving `/.well-known/acme-challenge/`).
- `provision-database` / `drop-database` / `enforce-db-quota`: enforces `<account>_` naming, host constraints, and `MaxDatabases` / `MaxDbConnections` limits for MariaDB and PostgreSQL. `MaxDbConnections` is the whole account's budget, split evenly across its database users per engine. Over quota, MariaDB users keep only reads and DELETE (open connections are ended); PostgreSQL roles are refused logins, because a role cannot be made read-only in a way it cannot undo.
- `configure-cron`: renders and manages sandboxed per-account systemd `.service` and `.timer` units inside `coco-acct-<account>.slice` (`MaxCronJobs`).
- `configure-apps`: replaces an account's apps: Node.js, Python, Rust, Laravel, static sites and containers. Each part of an app (web service, workers, scheduler, WebSocket server, services beside a container) is a sandboxed systemd unit in the app's own slice (`coco-acct-<account>-<app>.slice`), which holds its memory, CPU and process limits inside the account's. Apps that listen on TCP get a port of their own from `AppPortRange` (12000 to 14999), kept to the account by nftables (`coco-app-ports.service`); before it starts, an app ends a process of another account that occupies its port. `app-action` starts and stops them, and runs `install`, single commands and `fix-ownership` as background jobs of the account's user.
- The same nftables table (`coco_apps`, loaded with the first account) keeps hosting accounts off services of the server that trust `127.0.0.1`: Redis, Rspamd, Radicale and webmail's own port.
- Containers run with rootless Podman. `coco-containers-<account>.service` makes the account's user namespace with `newuidmap` and holds it; it is the only unit of an account without `NoNewPrivileges`, and runs one fixed command. All other units join it. Podman's settings are in `ContainersDir` (`/etc/coco/containers`) and replace what an account has in `~/.config/containers`; `RegistryMirrors` names other places to get images from. Images are in the home (`~/.local/share/containers`), inside the disk quota. Backups and restores work inside that namespace, so they reach the files of a container's own users.
- `registry-login`: lists, keeps or forgets the account's logins to image registries (`~/.config/coco/registries.json`, written as the account's user).
- `configure-ssh`: manages per-account `/etc/ssh/sshd_config.d/50-coco-<account>.conf` drop-ins (`sshd -t`), shell mode (`none`, `sftp`, `jailed`), key-only authentication, and restricted `authorized_keys`. `sftp` and `jailed` sessions run in the bubblewrap account jail ([deploy/jail](../../deploy/jail/coco-jail)): only the account's own home, processes and name are visible.
- `configure-ftp`: renders chrooted per-account Pure-FTPd virtual user entries and syncs account FTP state without persisting plaintext credentials. The account's own login (its name, with its system password, for its home) is made with the account, follows `set-password` and is not part of the list. A suspended account's logins are kept but refuse every password.
- `manage-ftp`: adds, changes or deletes one FTP login; the others keep their passwords, which only the FTP server's file knows.
- `configure-site`: changes what an owner can set for one domain: folder, PHP version and settings, HTTPS and `www` redirects, rewriting, start pages, listings, upload size, run time, browser cache and compression. What is left out stays as it is (`crates/coco-agent-core/src/sitesettings.rs`).
- `account-details`: everything the owner can see and set, in one answer: domains with their settings, databases, cron jobs, FTP logins and the plan's limits. Read-only, without passwords, hashes or keys.
- `cron-action`: `status` (when each job last ran, how it ended, when it runs next), `run` (one now) and `log` (what it printed). Changes no settings.
- `dns-zone-records`: the records of one of the account's zones, as PowerDNS has them now. Read-only.
- `open-files`: writes the units of the account's file service again and opens its socket (`/run/coco-files/<account>.sock`, for the panel's user only). The panel asks for it when the service does not answer.
- `configure-mail`: renders isolated per-account Dovecot/Postfix mailbox and forwarder mappings with strict tenant ownership checks.
- `manage-mail-entry`: incrementally adds, removes, or updates individual mailboxes (`upsert-mailbox`, `delete-mailbox`) and forwarders (`sync-forwarders`) while keeping unrelated mailbox password hashes intact on disk and never persisting hashes in SQLite.
- `configure-mail-policy`: renders per-account Rspamd spam threshold presets (`relaxed`/`balanced`/`strict`), greylisting, allow/block lists (`rspamd_local_dir`), and Postfix sender-access hold maps (`postfix_sender_access_file`).
- `diagnose-mail`: inspects BIND/PowerDNS zones, DKIM/DMARC/SPF/MX/MTA-STS/TLS-RPT/PTR records and `postqueue -j`/hold state, returning plain-English health diagnostics (`deliverability` JSON inside `details`) and optional transactional DNS auto-fix (`AutoFixDns`).
- `mail-queue-action`: executes tenant-scoped queue holds/unholds, Postfix queue releases/deletes/flushes (`postsuper`/`postqueue`), Rspamd DKIM key provisioning (`ensure-dkim-key` via `rspamadm dkim_keygen`), and Rspamd training actions without unsafe shell interpolation.
- `webmail-sso-ticket`: mints a one-time, seconds-long ticket that lets webmail open a mailbox without its password. The ticket file holds the address and one server-wide Dovecot master password, readable by the webmail user alone; webmail logs in as `<address>*coco-sso`. The master password is made once (`ensure_sso_master_password`), kept in Dovecot's root-only master passdb, and never leaves the server.
- After every change the agent writes `/etc/userdomains`, `/etc/trueuserdomains`, `/etc/trueuserowners` and `/etc/domainusers` (root only) for administrators and scripts that know them from cPanel. Nothing reads them back.
- Every site includes `/etc/nginx/coco-panel-paths.conf` (`/cpanel`, `/whm`, `/webmail`), and `cpanel.<domain>` and `whm.<domain>` include `/etc/nginx/coco-panel-names.conf`; both files may be missing or empty. A site with a password-protected folder of one of these names, or a domain of the account named like that, keeps its own.
- Calendars and contacts need nothing from the agent: Radicale checks a mailbox's password by logging in to Dovecot's IMAP on loopback, like any mail client, so a mailbox has calendars as soon as it exists, whatever scheme its password is hashed with, and no password hash is ever copied out of Dovecot's file.
- `import-mail` / `mail-import-status`: copies a mailbox from another provider with Dovecot's `imapc` backend and `doveadm backup`, as a background transient unit (`coco-mail-import-<job>`, idle IO, `RuntimeMaxSec=12h`). The old server's password never goes on a command line: it is written to a root-only settings file on tmpfs (`MailImportDir`, `0600`) that includes the server's own `dovecot.conf`, which `doveadm -c` is pointed at, and the file is deleted the moment the transfer ends. Plain IMAP is refused unless the old server is this one; an unauthenticated certificate has to be chosen (`AllowUntrusted`). Because `backup` makes the local mailbox a copy of the old one, an import into a mailbox that already holds mail needs `Force`. `mail-import-status` is read-only and answered without planning, so watching a transfer spends no generation.
- `configure-dns-zone`: validates and renders PowerDNS zone files (supporting BIND/cPanel/DirectAdmin records, service subdomains, and deterministic IP cutover rewrites).
- `create-snapshot`: creates atomic pre-migration snapshots (`VACUUM INTO` SQLite state plus optional database and DNS zone captures).
- `apply-firewall`: renders default-drop `nftables` rulesets with optional admin CIDR allow-lists and outbound port-25 UID restriction (`nft -c -f` validation before apply). Port 25 stays open for root and Postfix (`PostfixUID`, or the user `postfix`). The panel opens the ports of the server's services when a request names none.
- `apply-host-tuning`: applies deterministic §13 hardware-profile tuning transactionally across system-slice `MemoryMin`, a memory cap for all accounts together (`coco-acct.slice.d`), `MemoryLow` and CPU weight for core services (`system.slice.d`), MariaDB (`mariadb_tuning_path`), PostgreSQL (`postgres_tuning_path`), `sysctl` (`sysctl_tuning_path`) and a BFQ udev rule for rotational disks (`io_scheduler_rule_path`). Database `max_connections` never drops below twice the largest plan budget plus 10.
- `terminate-account`: stops and disables slice/services/timers, removes configs/TLS/databases/SSH drop-in and the web-access marker, ends remaining SSH/SFTP/FTP sessions so `userdel` succeeds, removes OS user/group and verified tenant home, lifts the project quota only after the home is gone, and permanently retires `(uid, project)`.

Run `/usr/local/sbin/coco-agent -reconcile` as root after mounting the tenant volume to converge persisted non-terminated accounts and clean up any interrupted terminations, or `/usr/local/sbin/coco-agent -snapshot <id>` to trigger a standalone CLI snapshot.

Additional read-only / inspection modes:
- `coco-agent scan /absolute/document/root`: descriptor-pinned (`O_PATH | O_NOFOLLOW` + `/proc/self/fdinfo` mount check) document-root inventory for `.htaccess`, symlinks, and migration holds (usable without root).
- `coco-agent -usage`: reports per-account ext4 project quota usage (`repquota -P -O csv`), warning/exceeded thresholds, this month's web traffic, cgroup v2 CPU/RAM/IO/PID telemetry, database byte sizes, and bounded container overlay storage usage. Traffic comes from the front server's log (`WebLogDir/traffic.log`, see `deploy/nginx/coco-customer-routes.conf`), which accounts cannot touch; each run reads only new lines. `coco-usage.timer` runs it every 15 minutes so log rotation never drops uncounted traffic.
- `coco-agent -db-watchdog`: stops MariaDB and PostgreSQL statements of account users that ran longer than the plan's `MaxDbStatementSecs`. Both engines let a session raise its own time limit, so `coco-db-watchdog.timer` runs this every 15 seconds.

## Lab verification

In a disposable Debian 13 guest, run:

```sh
python3 lab/agent_live.py /path/to/coco-agent
python3 lab/agent_systemd_live.py /path/to/coco-agent
```

Sites and the file service through the real agent; then everything an account's
owner does, from the management web server down to MariaDB, PostgreSQL,
Pure-FTPd, sshd and systemd timers; and, on a server `deploy/install.sh` has
just set up, every service used once:

```sh
python3 lab/sites_files_live.py /path/to/coco-agent /path/to/coco-files
python3 lab/owner_panel_live.py /path/to/coco-agent /path/to/coco-files /path/to/coco-panel /path/to/coco-account-id
python3 lab/installed_smoke.py ADMIN_PASSWORD
```

Apps: Node.js, static sites, Rust and Laravel, then containers (offline, with a small registry of
their own), and real projects and images from the Internet:

```sh
python3 lab/apps_live.py /path/to/coco-agent --backup=/path/to/coco-backup
python3 lab/containers_live.py /path/to/coco-agent --backup=/path/to/coco-backup
python3 lab/containers_live.py /path/to/coco-agent --online --disk=/var/tmp
```

The systemd test runs a CPU-bound tenant on the same core as a neighboring
nginx worker for 60 seconds. It checks both the neighboring site and the
management listener during CPU contention and tenant memory throttling.
It also reads the kernel memory reservation from the management slice and
its parent after the agent applies host tuning.
