# Unified privileged Linux provisioning agent (`adios-agent`)

`adios-agent` is the Rust root provisioning agent for AdiosPanel. It shares pure policy, validation, `.htaccess` translation, state-machine planning, and configuration rendering logic in `crates/adios-agent-core` with `adios-quota-agent`.

## Building and testing

On Windows or Linux, pure policy, validation, protocol, state-transition, CLI, and config-rendering unit tests run via:

```sh
cargo test --workspace --locked
```

On Debian 13 (with Rust 1.85+, `pkg-config`, a C linker, and `libsqlite3-dev`), build both privileged binaries:

```sh
cargo build --workspace --release --locked
install -m 0755 target/release/adios-agent /usr/local/sbin/adios-agent
```

## Policy (`/etc/adios/agent.json`)

Keep `/etc/adios/agent.json` owned by `root:root` and writable only by root (`0600`). The agent verifies `SO_PEERCRED` against `PanelUID`, restricts UIDs and project IDs to configured inclusive ranges, checks `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, and `/usr/bin/getent` at creation time, verifies `HomeBase` lives on the `prjquota`-enabled ext4 `VolumeUUID`, assigns `chattr -p <project> +P` before populating tenant directories, enforces per-account cgroup v2 systemd slices and sandboxed per-account nginx/PHP-FPM services, and retires UIDs/project IDs permanently on termination.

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

Connect over a root-managed, socket-activated Unix stream socket (`Accept=yes`, `SocketUser=adios-panel`, `SocketMode=0600`), send one JSON request, shut down the write half, and wait for `{"ok":true,...}`:

- `create-account`: reserves/verifies OS identity (`groupadd`, `useradd`), sets optional pre-hashed password (`chpasswd -e` via stdin only, never persisted in SQLite), prepares home directory with `chattr -p <project> +P`, applies `setquota -P`, writes web-access marker (`0711`), and transactionally renders/validates slice, PHP-FPM, account nginx, and customer frontend vhost configs.
- `suspend-account` / `resume-account`: atomically toggles web-access state (`0600`/`0711`), locks/unlocks the OS account (`usermod`), and stops or restarts the tenant slice and services.
- `change-plan`: updates `setquota -P`, systemd slice cgroup limits, and PHP-FPM `pm.max_children` atomically with rollback on validator failure.
- `set-password`: updates OS shadow credentials via `chpasswd -e` without persisting hashes or secret digests in `agent.sqlite3`.
- `configure-web`: updates domain, relative document root, PHP version, and supported `.htaccess` directives transactionally with subdomain takeover checks.
- `add-domain` / `remove-domain`: adds/removes `addon`, `subdomain`, `alias`, or `redirect` domains with plan `MaxDomains` and cross-account takeover enforcement.
- `install-tls-certificate`: validates PEM certificate chains and private keys (never stored in SQLite or logs), installs root-owned `fullchain.pem`/`privkey.pem` (`0600`), and enables HTTPS on port `443` (plus optional `ForceHttps` redirect preserving `/.well-known/acme-challenge/`).
- `provision-database` / `drop-database` / `enforce-db-quota`: enforces `<account>_` naming, host constraints, and `MaxDatabases` / `MaxDbConnections` limits for MariaDB and PostgreSQL. `MaxDbConnections` is the whole account's budget, split evenly across its database users per engine. Over quota, MariaDB users keep only reads and DELETE (open connections are ended); PostgreSQL roles are refused logins, because a role cannot be made read-only in a way it cannot undo.
- `configure-cron`: renders and manages sandboxed per-account systemd `.service` and `.timer` units inside `adios-acct-<account>.slice` (`MaxCronJobs`).
- `configure-ssh`: manages per-account `/etc/ssh/sshd_config.d/50-adios-<account>.conf` drop-ins (`sshd -t`), shell mode (`none`, `sftp`, `jailed`), key-only authentication, and restricted `authorized_keys`. `sftp` and `jailed` sessions run in the bubblewrap account jail ([deploy/jail](../../deploy/jail/adios-jail)): only the account's own home, processes and name are visible.
- `configure-ftp`: renders chrooted per-account Pure-FTPd virtual user entries and syncs account FTP state without persisting plaintext credentials.
- `manage-ftp-entry`: adds (`add`), deletes (`delete`) or sets the password of (`set-password`) one FTP account, changing only that line of the Pure-FTPd list and refusing a line another account's UID holds; `pure-pw mkdb` failing puts the file back. A new login is `name@domain` on one of the account's mail domains, unknown to every other account, within the plan's `MaxFtpAccounts`; its folder is a clean path in the home (`RelHome`, `.` for all of it). Generation fingerprints carry no hashes.
- `list-ftp`: an account's FTP accounts as `{"ftp":[{login, folder, quota_mib}]}`, read from the Pure-FTPd list without hashes (`folder` is empty when the list lacks the login); like other reads it bypasses generations.
- `file-op`: one file manager step through `adios-files` as the account's user. With `FtpLogin`, the step works inside that FTP account's folder, looked up in the Pure-FTPd list on each call (`adios-files --root`); `usage` adds up the sizes of the files under a path (a mailbox's mail, for example).
- `configure-mail`: renders isolated per-account Dovecot/Postfix mailbox and forwarder mappings with strict tenant ownership checks.
- `manage-mail-entry`: incrementally adds, removes, or updates individual mailboxes (`upsert-mailbox`, `delete-mailbox`) and forwarders (`sync-forwarders`) while keeping unrelated mailbox password hashes intact on disk and never persisting hashes in SQLite.
- `configure-mail-policy`: renders per-account Rspamd spam threshold presets (`relaxed`/`balanced`/`strict`), greylisting, allow/block lists (`rspamd_local_dir`), and Postfix sender-access hold maps (`postfix_sender_access_file`).
- `diagnose-mail`: inspects BIND/PowerDNS zones, DKIM/DMARC/SPF/MX/MTA-STS/TLS-RPT/PTR records and `postqueue -j`/hold state, returning plain-English health diagnostics (`deliverability` JSON inside `details`) and optional transactional DNS auto-fix (`AutoFixDns`).
- `mail-queue-action`: executes tenant-scoped queue holds/unholds, Postfix queue releases/deletes/flushes (`postsuper`/`postqueue`), Rspamd DKIM key provisioning (`ensure-dkim-key` via `rspamadm dkim_keygen`), and Rspamd training actions without unsafe shell interpolation.
- `configure-dns-zone`: validates and renders PowerDNS zone files (supporting BIND/cPanel/DirectAdmin records, service subdomains, and deterministic IP cutover rewrites).
- `configure-dnssec` / `dnssec-ds`: signs one of the account's zones (`pdnsutil secure-zone`, then an active ZSK beside its key with the SEP flag, so later rollovers change the ZSK alone) or stops signing it, and reads the DS records of its active keys with the SEP flag, without pdnsutil's comments.
- `dnssec-keys`: a signed zone's keys (`pdnsutil show-zone`: id, type, flags, tag, algorithm, bits, state and DS records) and what a rollover waits for: the SOA minimum and refresh, the longest TTL (`pdnsutil list-zone`) and whether secondaries copy the zone. Only the account's own signed zones; a key PowerDNS cannot use, or output it cannot read, is an error.
- `dnssec-key`: one rollover step on the account's own signed zone (`KeyOp`: `add-zsk`, `add-ksk`, `activate` with an optional `Retire`, `deactivate`, `unpublish` or `remove`; `KeyId`). Every id must be one of the zone's keys; a new key is published and inactive (each choice spelled out, as `add-zone-key`'s defaults differ between versions), only published keys start signing, active keys are never unpublished or removed, and the zone always keeps an active key with the SEP flag. A key PowerDNS adds in another state is removed again. Then a new serial and a NOTIFY when secondaries copy the zone, and a purge of PowerDNS's caches, which also hold its keys. Answers the keys afterwards and a new key's `id`. Like `dnssec-ds` and `dnssec-keys`, it bypasses generations, as the keys live only in PowerDNS.
- `import-dnssec-keys`: signs one of the account's zones with keys from a backup (`Keys`: `Flags`, `Algorithm`, `Active`, `Published` and `Private`, the key in BIND's format as `pdnsutil export-zone-key` writes it), when the zone has no keys here; a zone signed here keeps its own keys and answers `kept` unless they are the same. Each key is checked (only its algorithm's fields, each once and of the right size; HSM fields such as `Engine` refused) and reaches `pdnsutil import-zone-key` as a file in a new folder in `/run` that only PowerDNS's user can open, never on a command line, removed right after. If PowerDNS does not take every key as it was, all of them are removed and the zone stays unsigned. The generation fingerprint holds a digest of the keys, never the keys. Account backups carry a signed zone's keys (`export-zone-key`); keys this action would refuse are left out with a warning.

The pdnsutil commands and output these use are the same in PowerDNS 4.5, 4.8, 4.9 and 5.0 (`pdnsutil.cc` on the `rel/auth-4.5.x` to `rel/auth-5.0.x` branches of github.com/PowerDNS/pdns; 5.0 still takes the older command names), which covers Ubuntu 22.04 (4.5.3), Ubuntu 24.04 (4.8.3), Debian 13 (4.9.18), Ubuntu 26.04 (5.0.2) and EPEL 10 (5.0.7). That the purge also drops cached keys is in `dynhandler.cc` (`DLPurgeHandler`). These DNSSEC actions are unit-tested against pdnsutil's output, not yet run against a real PowerDNS.
- `configure-containers`: configures rootless Podman systemd workload units confined inside the tenant slice (`user-<uid>.slice.d` / `adios-acct-<account>.slice`), blocking privileged flags, Docker socket/host mounts, and reserved ports, with `0600` environment files.
- `create-snapshot`: creates atomic pre-migration snapshots (`VACUUM INTO` SQLite state plus optional database and DNS zone captures).
- `apply-firewall`: renders default-drop `nftables` rulesets with optional admin CIDR allow-lists and outbound port-25 UID restriction (`nft -c -f` validation before apply).
- `apply-host-tuning`: applies deterministic §13 hardware-profile tuning transactionally across system-slice `MemoryMin`, a memory cap for all accounts together (`adios-acct.slice.d`), `MemoryLow` and CPU weight for core services (`system.slice.d`), MariaDB (`mariadb_tuning_path`), PostgreSQL (`postgres_tuning_path`), `sysctl` (`sysctl_tuning_path`) and a BFQ udev rule for rotational disks (`io_scheduler_rule_path`). Database `max_connections` never drops below twice the largest plan budget plus 10.
- `terminate-account`: stops and disables slice/services/timers, removes configs/TLS/databases/SSH drop-in and the web-access marker, ends remaining SSH/SFTP/FTP sessions so `userdel` succeeds, removes OS user/group and verified tenant home, lifts the project quota only after the home is gone, and permanently retires `(uid, project)`.

Run `/usr/local/sbin/adios-agent -reconcile` as root after mounting the tenant volume to converge persisted non-terminated accounts and clean up any interrupted terminations, or `/usr/local/sbin/adios-agent -snapshot <id>` to trigger a standalone CLI snapshot.

Additional read-only / inspection modes:
- `adios-agent scan /absolute/document/root`: descriptor-pinned (`O_PATH | O_NOFOLLOW` + `/proc/self/fdinfo` mount check) document-root inventory for `.htaccess`, symlinks, and migration holds (usable without root).
- `adios-agent -usage`: reports per-account ext4 project quota usage (`repquota -P -O csv`), warning/exceeded thresholds, this month's web traffic, cgroup v2 CPU/RAM/IO/PID telemetry, database byte sizes, and bounded container overlay storage usage. Traffic comes from the front server's log (`WebLogDir/traffic.log`, see `deploy/nginx/adios-customer-routes.conf`), which accounts cannot touch; each run reads only new lines. `adios-usage.timer` runs it every 15 minutes so log rotation never drops uncounted traffic.
- `adios-agent -db-watchdog`: stops MariaDB and PostgreSQL statements of account users that ran longer than the plan's `MaxDbStatementSecs`. Both engines let a session raise its own time limit, so `adios-db-watchdog.timer` runs this every 15 seconds.

## Lab verification

In a disposable Debian 13 guest, run:

```sh
python3 lab/agent_live.py /path/to/adios-agent
python3 lab/agent_systemd_live.py /path/to/adios-agent
```

The systemd test runs a CPU-bound tenant on the same core as a neighboring
nginx worker for 60 seconds. It checks both the neighboring site and the
management listener during CPU contention and tenant memory throttling.
It also reads the kernel memory reservation from the management slice and
its parent after the agent applies host tuning.
