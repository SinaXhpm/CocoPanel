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

Connect over a root-managed, socket-activated Unix stream socket (`Accept=yes`, `SocketUser=adios-panel`, `SocketMode=0600`), send one JSON request, shut down the write half, and wait for `{"ok":true,...}`.

Changes carry a `Generation` per key that never goes back, and a completed change sent again is answered from the record. The key is the account, or for a server-wide change one starting with `__host_` (`__host_waf__`, `__host_plans__`, …), kept in the operations log only: such keys are no accounts. Older releases also kept a placeholder account for each, which made the second kind of server-wide change fail; opening the state database removes them.

Actions:

- `create-account`: reserves/verifies OS identity (`groupadd`, `useradd`), sets optional pre-hashed password (`chpasswd -e` via stdin only, never persisted in SQLite), prepares home directory with `chattr -p <project> +P`, applies `setquota -P`, writes web-access marker (`0711`), and transactionally renders/validates slice, PHP-FPM, account nginx, and customer frontend vhost configs.
- `suspend-account` / `resume-account`: atomically toggles web-access state (`0600`/`0711`), locks/unlocks the OS account (`usermod`), and stops or restarts the tenant slice and services.
- `change-plan`: updates `setquota -P`, systemd slice cgroup limits, and PHP-FPM `pm.max_children` atomically with rollback on validator failure.
- `set-password`: updates OS shadow credentials via `chpasswd -e` without persisting hashes or secret digests in `agent.sqlite3`.
- `configure-web`: updates domain, relative document root, PHP version, and supported `.htaccess` directives transactionally with subdomain takeover checks.
- `add-domain` / `remove-domain`: adds/removes `addon`, `subdomain`, `alias`, or `redirect` domains with plan `MaxDomains` and cross-account takeover enforcement.
- `install-tls-certificate`: validates PEM certificate chains and private keys (never stored in SQLite or logs), installs root-owned `fullchain.pem`/`privkey.pem` (`0600`), and enables HTTPS on port `443` (plus optional `ForceHttps` redirect preserving `/.well-known/acme-challenge/`).
- `configure-web-protection`: a domain's protected folders, hotlink protection, blocked addresses, error pages and under-attack mode (`UnderAttack`: `On`, `ExemptPaths`), rendered into the account's front vhost. In under-attack mode every location that passes requests on asks the guard's gate first (`auth_request`), except `^~ /.well-known/` and each exempt path (`= /p` and `/p/`), where login URLs and hotlink rules still match first; a site the gate cannot answer for gets 503. At most 10 exempt paths, never `/`, `/.well-known`, `/__adios…`, a login URL or a path in a protected folder. Turning it on without `GuardGateSocket` in the policy is refused (`UNDER_ATTACK_NEEDS_GATE`); off always works. Redirect domains are refused.
- `set-under-attack-all`: under-attack mode for every site of the server (`On`), each site keeping its own exempt paths. A host change with generations (`__host_under_attack__`); the switch is the agent's `host_config` `under-attack-all` (`on`/`off`), written in the same transaction that completes the operation and read into the policy before each request is planned. Every live account's front vhost is written again in one transaction, the front server's configuration tested once and reloaded, or nothing changes. An account whose plan is missing keeps its file and is listed in `failed` (`details`: `on`, `accounts`, `failed`); its next change writes the file with the switch.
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
- `apply-firewall`: puts a firewall spec in force on trial: the default-drop `inet adios` table (open ports, the admin panel's allow list, outgoing port 25 for root and Postfix only) and, for country blocks, an `inet adios_geo` table (priority `filter - 5`: loopback, established connections and the allowed networks pass first, then new connections from the blocked countries' IPv4 and IPv6 ranges are dropped, or only those to other ports than 25, 53, 80 and 443 with `CountryScope` `logins`; outgoing traffic is never touched). Both tables change in one `nft -f` transaction; the guard's `inet adios_guard` is left alone. Before the rules change, the agent records the trial and starts a transient systemd timer (`adios-firewall-undo-<id>`, 120 s) that runs `adios-agent -firewall-undo=<id>`, so the change is undone unless it is confirmed, whatever happens to the panel or the browser. With `ClientIp` and `ClientPort` (the admin's address and panel port) a change that would stop that address from opening a new connection to the panel is refused unless `AcceptLockout`; `DryRun` only checks. Answers `refused` (with `lockout`, `warnings`, `pending`) for anything the admin can fix: a bad spec, no country data, more than 250,000 ranges, another change on trial.
- `confirm-firewall` / `undo-firewall`: keeps the trial when its rules let `ClientIp` open a new connection to `ClientPort` (the agent applies them once more and writes a copy to `FirewallPath`), or takes it back now. `firewall-status` is the record: the confirmed rules, a trial and its deadline, the last undo and why, the country data's release and range counts, the last update. A trial still pending 30 seconds after its deadline (its timer did not run) is undone by the next firewall request. The record is the agent's state database (`host_config` `firewall-state`); rules saved by an older release stay in force until a spec replaces them. Apply, confirm and undo are in the agent's audit table (`__host_firewall__`).
- `update-countries`: starts a download of the country data (`-update-countries` in the background). The data is DB-IP's IP to Country Lite ([CC BY 4.0](https://db-ip.com/db/download/ip-to-country-lite); the panel credits DB-IP where it shows country blocks): this month's file, or last month's while this month's is not out, fetched by `curl` over HTTPS only (TLS 1.2 or later, at most 64 MiB and 2 minutes) and unpacked by `gzip`, whose length and CRC checks refuse a damaged or cut file. DB-IP publishes no checksum, so the file must also parse in full: contiguous ranges covering every IPv4 and then every IPv6 address once, two capital letters per country, lines of at most 100 bytes, at least 200 countries and 100,000 ranges, and at least 60% of the ranges of the data it replaces. Only then is it swapped in (`CountryDataDir/dbip-country-lite.csv`, root's, mode 0644, written beside the old file and renamed); otherwise the kept data stays and the panel raises an alert. New data reloads the confirmed rules, unless a change is on trial.
- `apply-host-tuning`: applies deterministic §13 hardware-profile tuning transactionally across system-slice `MemoryMin`, a memory cap for all accounts together (`adios-acct.slice.d`), `MemoryLow` and CPU weight for core services (`system.slice.d`), MariaDB (`mariadb_tuning_path`), PostgreSQL (`postgres_tuning_path`), `sysctl` (`sysctl_tuning_path`) and a BFQ udev rule for rotational disks (`io_scheduler_rule_path`). Database `max_connections` never drops below twice the largest plan budget plus 10.
- `terminate-account`: stops and disables slice/services/timers, removes configs/TLS/databases/SSH drop-in and the web-access marker, ends remaining SSH/SFTP/FTP sessions so `userdel` succeeds, removes OS user/group and verified tenant home, lifts the project quota only after the home is gone, and permanently retires `(uid, project)`.

Run `/usr/local/sbin/adios-agent -reconcile` as root after mounting the tenant volume to converge persisted non-terminated accounts and clean up any interrupted terminations, or `/usr/local/sbin/adios-agent -snapshot <id>` to trigger a standalone CLI snapshot.

Additional read-only / inspection modes:
- `adios-agent scan /absolute/document/root`: descriptor-pinned (`O_PATH | O_NOFOLLOW` + `/proc/self/fdinfo` mount check) document-root inventory for `.htaccess`, symlinks, and migration holds (usable without root).
- `adios-agent -usage`: reports per-account ext4 project quota usage (`repquota -P -O csv`), warning/exceeded thresholds, this month's web traffic, cgroup v2 CPU/RAM/IO/PID telemetry, database byte sizes, and bounded container overlay storage usage. Traffic comes from the front server's log (`WebLogDir/traffic.log`, see `deploy/nginx/adios-customer-routes.conf`), which accounts cannot touch; each run reads only new lines. `adios-usage.timer` runs it every 15 minutes so log rotation never drops uncounted traffic.
- `adios-agent -db-watchdog`: stops MariaDB and PostgreSQL statements of account users that ran longer than the plan's `MaxDbStatementSecs`. Both engines let a session raise its own time limit, so `adios-db-watchdog.timer` runs this every 15 seconds.
- `adios-agent -restore-firewall`: puts the confirmed firewall rules back in force and undoes a change still on trial; `adios-firewall.service` runs it at boot, before the network, after nftables.service or firewalld.service (which empty every table when they start), and again whenever nftables.service restarts. Without usable country data the rules go back without their country blocks, and the record says why. `-firewall-undo=<id>` is a trial's timer. `-update-countries=if-used` is `adios-countries.timer` (weekly): it does nothing while no country is blocked.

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
