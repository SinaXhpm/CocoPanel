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

## Account code and the server's user namespace

Everything that runs an account's own code does so in a user namespace of its own: PHP-FPM, the account's web server, cron jobs, apps, the file service and the agent's jobs in the home (git, builds, malware scans, PostgreSQL restores). The units say `PrivateUsers=identity`, or `PrivateUsers=yes` with systemd before 257, where the account's web server goes without it: it runs no account code and has to name the front server's group. SSH and SFTP logins get theirs from bubblewrap.

The reason is the disk quota. The owner of a file may change the project its blocks are charged to (`chattr -p`), but only in the server's first user namespace. There, a site's code could charge its files to nobody or to another account.

Two things follow for changes to the agent:

- **A new unit or job that runs account code needs the namespace** (`TenantUsers` in [render.rs](../../crates/coco-agent-core/src/render.rs)). A test checks every unit the agent writes.
- **Units that call Podman cannot have it,** because they enter the account's container namespace, and backup jobs cannot either. So they must run nothing from the home before that. Their `PATH` has only the system's folders.

The account's own systemd is switched off: an empty `/etc/systemd/system/user@<uid>.service` masks it. logind would otherwise start it with every login, and any program of the account can ask logind to keep it running. It would run whatever units lie in `~/.config/systemd/user`, outside the jail and the account's slice.

Processes in different units of an account no longer see each other in `/proc`, so `pgrep` in a cron job does not find a site's PHP. Signals still reach them.

## Policy (`/etc/coco/agent.json`)

Keep `/etc/coco/agent.json` owned by `root:root` and writable only by root (`0600`). The agent verifies `SO_PEERCRED` against `PanelUID`, restricts UIDs and project IDs to configured inclusive ranges, checks `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, and `/usr/bin/getent` at creation time, verifies `HomeBase` lives on the `prjquota`-enabled ext4 or XFS `VolumeUUID`, assigns `chattr -p <project> +P` before populating tenant directories, enforces per-account cgroup v2 systemd slices and sandboxed per-account nginx/PHP-FPM services, and retires UIDs/project IDs permanently on termination.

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

Connect over a root-managed, socket-activated Unix stream socket (`Accept=yes`, `SocketUser=coco-panel`, `SocketMode=0600`), send one JSON request, shut down the write half, and wait for `{"ok":true,...}`.

Changes carry a `Generation` per key that never goes back, and a completed change sent again is answered from the record. The key is the account, or for a server-wide change one starting with `__host_` (`__host_waf__`, `__host_plans__`, …), kept in the operations log only: such keys are no accounts. Older releases also kept a placeholder account for each, which made the second kind of server-wide change fail; opening the state database removes them.

Actions:

- `create-account`: reserves/verifies OS identity (`groupadd`, `useradd`), sets optional pre-hashed password (`chpasswd -e` via stdin only, never persisted in SQLite), prepares home directory with `chattr -p <project> +P`, applies `setquota -P`, writes web-access marker (`0711`), and transactionally renders/validates slice, PHP-FPM, account nginx, and customer frontend vhost configs.
- `suspend-account` / `resume-account`: atomically toggles web-access state (`0600`/`0711`), locks/unlocks the OS account (`usermod`), and stops or restarts the tenant slice and services. When systemd is too busy to stop them, the suspension fails and can be repeated: an account that still runs never counts as suspended.
- `change-plan`: updates `setquota -P`, systemd slice cgroup limits, and PHP-FPM `pm.max_children` atomically with rollback on validator failure.
- `set-password`: updates OS shadow credentials via `chpasswd -e` without persisting hashes or secret digests in `agent.sqlite3`.
- `configure-web`: updates domain, relative document root, PHP version, and supported `.htaccess` directives transactionally with subdomain takeover checks.
- `add-domain` / `remove-domain`: adds/removes `addon`, `subdomain`, `alias`, or `redirect` domains with plan `MaxDomains` and cross-account takeover enforcement.
- `install-tls-certificate`: validates PEM certificate chains and private keys (never stored in SQLite or logs), installs root-owned `fullchain.pem`/`privkey.pem` (`0600`), and enables HTTPS on port `443` (plus optional `ForceHttps` redirect preserving `/.well-known/acme-challenge/`).
- `configure-web-protection`: a domain's protected folders, hotlink protection, blocked addresses, error pages and under-attack mode (`UnderAttack`: `On`, `ExemptPaths`), rendered into the account's front vhost. In under-attack mode every location that passes requests on asks the guard's gate first (`auth_request`), except `^~ /.well-known/` and each exempt path (`= /p` and `/p/`), where login URLs and hotlink rules still match first; a site the gate cannot answer for gets 503. At most 10 exempt paths, never `/`, `/.well-known`, `/__coco…`, a login URL or a path in a protected folder. Turning it on without `GuardGateSocket` in the policy is refused (`UNDER_ATTACK_NEEDS_GATE`); off always works. Redirect domains are refused.
- `set-under-attack-all`: under-attack mode for every site of the server (`On`), each site keeping its own exempt paths. A host change with generations (`__host_under_attack__`); the switch is the agent's `host_config` `under-attack-all` (`on`/`off`), written in the same transaction that completes the operation and read into the policy before each request is planned. Every live account's front vhost is written again in one transaction, the front server's configuration tested once and reloaded, or nothing changes. An account whose plan is missing keeps its file and is listed in `failed` (`details`: `on`, `accounts`, `failed`); its next change writes the file with the switch.
- `provision-database` / `drop-database` / `enforce-db-quota`: enforces `<account>_` naming, host constraints, and `MaxDatabases` / `MaxDbConnections` limits for MariaDB and PostgreSQL. `MaxDbConnections` is the whole account's budget, split evenly across its database users per engine. Over quota, MariaDB users keep only reads and DELETE (open connections are ended); PostgreSQL roles are refused logins, because a role cannot be made read-only in a way it cannot undo.
- `configure-cron`: renders and manages sandboxed per-account systemd `.service` and `.timer` units inside `coco-acct-<account>.slice` (`MaxCronJobs`).
- `configure-apps`: replaces an account's apps: Node.js, Python, Rust, Laravel, static sites and containers. Each part of an app (web service, workers, scheduler, WebSocket server, services beside a container) is a sandboxed systemd unit in the app's own slice (`coco-acct-<account>-<app>.slice`), which holds its memory, CPU and process limits inside the account's. Apps that listen on TCP get a port of their own from `AppPortRange` (12000 to 14999), kept to the account by nftables (`coco-app-ports.service`); before it starts, an app ends a process of another account that occupies its port. `app-action` starts and stops them, and runs `install`, single commands and `fix-ownership` as background jobs of the account's user.
- `wordpress-action`: finds the WordPress sites in the folders of an account's domains (`find`), reads one (`info`), gives one of its users a new password (`password`), and runs an install, update or other task as a background job (`task`, `task-status`). WP-CLI (`/usr/local/lib/coco/wp-cli.phar`, used only while root owns it and nobody else can change it) runs as the account's user in its slice, because it loads the site's own code. Whatever a site prints is taken over field by field, never as it is.
- A Laravel project with `Octane` has a web service of its own, FrankenPHP (`/usr/local/lib/coco/frankenphp`, installed by [frankenphp.sh](../../deploy/frankenphp/frankenphp.sh)), on a socket in the account's run folder. All of them start with one [Caddyfile](../../deploy/frankenphp/Caddyfile) that root owns; what differs comes from the unit. The agent turns `Octane` on only when both files are there and nobody but root can change them.
- The same nftables table (`coco_apps`, loaded with the first account) keeps hosting accounts off services of the server that trust `127.0.0.1`: Redis, Rspamd, Radicale and webmail's own port.
- Containers run with rootless Podman. `coco-containers-<account>.service` makes the account's user namespace with `newuidmap` and holds it; it is the only unit of an account without `NoNewPrivileges`, and runs one fixed command. All other units join it. Podman's settings are in `ContainersDir` (`/etc/coco/containers`) and replace what an account has in `~/.config/containers`; `RegistryMirrors` names other places to get images from. Images are in the home (`~/.local/share/containers`), inside the disk quota. An app's own `coco-build.sh` runs inside the namespace too (`podman unshare`). Backups and restores work inside that namespace, so they reach the files of a container's own users.
- `registry-login`: lists, keeps or forgets the account's logins to image registries (`~/.config/coco/registries.json`, written as the account's user).
- `configure-ssh`: manages per-account `/etc/ssh/sshd_config.d/50-coco-<account>.conf` drop-ins (`sshd -t`), shell mode (`none`, `sftp`, `jailed`), key-only authentication, and restricted `authorized_keys`. `sftp` and `jailed` sessions run in the bubblewrap account jail ([deploy/jail](../../deploy/jail/coco-jail)): only the account's own home, processes and name are visible.
- `configure-ftp`: renders chrooted per-account Pure-FTPd virtual user entries and syncs account FTP state without persisting plaintext credentials. The account's own login (its name, with its system password, for its home) is made with the account, follows `set-password` and is not part of the list. A suspended account's logins are kept but refuse every password.
- `manage-ftp`: adds, changes or deletes one FTP login; the others keep their passwords, which only the FTP server's file knows.
- `configure-site`: changes what an owner can set for one domain: folder, PHP version and settings, HTTPS and `www` redirects, rewriting, start pages, listings, upload size, run time, browser cache and compression. What is left out stays as it is (`crates/coco-agent-core/src/sitesettings.rs`).
- `configure-addresses`: IP addresses of the account's own (`Addresses`: `Ipv4`, `Ipv6`, `MailDomains`, `Helo`; empty takes them away), as the server's interfaces have them. The account's front server blocks also listen there, its main site as the default, with what `coco-default.conf` answers on the shared address beside them; no other account may have the same address. Mail of `MailDomains` leaves through a Postfix service of the account's own in `master.cf` (`coco-out-<account>`, Postfix's SMTP client with `smtp_bind_address` and `smtp_helo_name`), which `/etc/postfix/coco/_all.transports` names in `sender_dependent_default_transport_maps`, ahead of tables that were there. Neither is touched on a server where no account sends from its own address; `-reconcile` puts them back after edits by hand. The panel decides which domains are ready.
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
- Calendar logins need nothing from the agent: Radicale checks a mailbox's password by logging in to Dovecot's IMAP on loopback, like any mail client, so a mailbox has calendars as soon as it exists, whatever scheme its password is hashed with, and no password hash is ever copied out of Dovecot's file.
- `manage-dav`: lists a mailbox's calendars and address books, or makes, changes or removes one (`Op`: `list`, `create` with `Kind` and a new lowercase UUID as `Id`, `update`, `delete`), in Radicale's storage (`DavStorageDir`, `/var/lib/radicale/collections`). Only for an address in the account's record whose line in Dovecot's file has the account's UID; changes need an active account. Root never touches those files: the agent runs `coco-agent -dav-store` as Radicale's user (`DavUser`, `radicale`; no other groups, and it refuses root), which takes Radicale's own lock (`flock` on `.Radicale.lock`, shared to read, exclusive to change, waiting up to 10 seconds), does one thing and answers on stdout. A new collection is a folder with Radicale's settings file (`.Radicale.props`), made under `.Radicale.tmp-…` and renamed into place; a change writes a new settings file and renames it over the old; a removal renames the folder away before deleting it. Links are neither followed nor listed. Answered without planning, so it spends no generation; the state lock is held meanwhile.
- A mailbox's calendars go with it. Radicale keeps them by login, which is the address, so they would otherwise pass to the next mailbox of that address. `manage-mail-entry` removes them before an address becomes a mailbox that Dovecot's file does not already give the account (by its UID), and after a mailbox is deleted; `configure-mail` does both for the addresses it adds and drops, and also replaces another account's line for an address it sets, so Dovecot never reads an old owner's line first; ending an account removes those of its addresses, and of addresses in its record that have no line at all, but never of an address Dovecot gives another account. Removing before a mailbox is made has to work, or the change is refused; removing afterwards is retried the next time the address becomes a mailbox. Without Radicale's folder or user on the server, nothing is removed.
- `import-mail` / `mail-import-status`: copies a mailbox from another provider with Dovecot's `imapc` backend and `doveadm backup`, as a background transient unit (`coco-mail-import-<job>`, idle IO, `RuntimeMaxSec=12h`). The old server's password never goes on a command line: it is written to a root-only settings file on tmpfs (`MailImportDir`, `0600`) that includes the server's own `dovecot.conf`, which `doveadm -c` is pointed at, and the file is deleted the moment the transfer ends. Plain IMAP is refused unless the old server is this one; an unauthenticated certificate has to be chosen (`AllowUntrusted`). Because `backup` makes the local mailbox a copy of the old one, an import into a mailbox that already holds mail needs `Force`. `mail-import-status` is read-only and answered without planning, so watching a transfer spends no generation.
- `configure-dns-zone`: validates and renders PowerDNS zone files (supporting BIND/cPanel/DirectAdmin records, service subdomains, and deterministic IP cutover rewrites).
- `configure-dnssec` / `dnssec-ds`: signs one of the account's zones (`pdnsutil secure-zone`, then an active ZSK beside its key with the SEP flag, so later rollovers change the ZSK alone) or stops signing it, and reads the DS records of its active keys with the SEP flag, without pdnsutil's comments.
- `dnssec-keys`: a signed zone's keys (`pdnsutil show-zone`: id, type, flags, tag, algorithm, bits, state and DS records) and what a rollover waits for: the SOA minimum and refresh, the longest TTL (`pdnsutil list-zone`) and whether secondaries copy the zone. Only the account's own signed zones; a key PowerDNS cannot use, or output it cannot read, is an error.
- `dnssec-key`: one rollover step on the account's own signed zone (`KeyOp`: `add-zsk`, `add-ksk`, `activate` with an optional `Retire`, `deactivate`, `unpublish` or `remove`; `KeyId`). Every id must be one of the zone's keys; a new key is published and inactive (each choice spelled out, as `add-zone-key`'s defaults differ between versions), only published keys start signing, active keys are never unpublished or removed, and the zone always keeps an active key with the SEP flag. A key PowerDNS adds in another state is removed again. Then a new serial and a NOTIFY when secondaries copy the zone, and a purge of PowerDNS's caches, which also hold its keys. Answers the keys afterwards and a new key's `id`. Like `dnssec-ds` and `dnssec-keys`, it bypasses generations, as the keys live only in PowerDNS.
- `import-dnssec-keys`: signs one of the account's zones with keys from a backup (`Keys`: `Flags`, `Algorithm`, `Active`, `Published` and `Private`, the key in BIND's format as `pdnsutil export-zone-key` writes it), when the zone has no keys here; a zone signed here keeps its own keys and answers `kept` unless they are the same. Each key is checked (only its algorithm's fields, each once and of the right size; HSM fields such as `Engine` refused) and reaches `pdnsutil import-zone-key` as a file in a new folder in `/run` that only PowerDNS's user can open, never on a command line, removed right after. If PowerDNS does not take every key as it was, all of them are removed and the zone stays unsigned. The generation fingerprint holds a digest of the keys, never the keys. Account backups carry a signed zone's keys (`export-zone-key`); keys this action would refuse are left out with a warning.

The pdnsutil commands and output these use are the same in PowerDNS 4.5, 4.8, 4.9 and 5.0 (`pdnsutil.cc` on the `rel/auth-4.5.x` to `rel/auth-5.0.x` branches of github.com/PowerDNS/pdns; 5.0 still takes the older command names), which covers Ubuntu 22.04 (4.5.3), Ubuntu 24.04 (4.8.3), Debian 13 (4.9.18), Ubuntu 26.04 (5.0.2) and EPEL 10 (5.0.7). That the purge also drops cached keys is in `dynhandler.cc` (`DLPurgeHandler`). These DNSSEC actions are unit-tested against pdnsutil's output, not yet run against a real PowerDNS.
- `create-snapshot`: creates atomic pre-migration snapshots (`VACUUM INTO` SQLite state plus optional database and DNS zone captures).
- `apply-firewall`: puts a firewall spec in force on trial: the default-drop `inet coco` table (open ports, the admin panel's allow list, outgoing port 25 for root and Postfix only) and, for country blocks, an `inet coco_geo` table (priority `filter - 5`: loopback, established connections and the allowed networks pass first, then new connections from the blocked countries' IPv4 and IPv6 ranges are dropped, or only those to other ports than 25, 53, 80 and 443 with `CountryScope` `logins`; outgoing traffic is never touched; a second chain drops new TCP connections of these countries before connection tracking, at `prerouting` priority `raw - 5`). Both tables change in one `nft -f` transaction; the guard's `inet coco_guard` is left alone. Before the rules change, the agent records the trial and starts a transient systemd timer (`coco-firewall-undo-<id>`, 120 s) that runs `coco-agent -firewall-undo=<id>`, so the change is undone unless it is confirmed, whatever happens to the panel or the browser. With `ClientIp` and `ClientPort` (the admin's address and panel port) a change that would stop that address from opening a new connection to the panel is refused unless `AcceptLockout`; `DryRun` only checks. Answers `refused` (with `lockout`, `warnings`, `pending`) for anything the admin can fix: a bad spec, no country data, more than 250,000 ranges, another change on trial. Outgoing port 25 stays open for root and Postfix (`PostfixUID`, or the user `postfix`), and hosting accounts are refused the loopback-only ports of Radicale and webmail. The panel opens the ports of the server's services when a request names none.
- `confirm-firewall` / `undo-firewall`: keeps the trial when its rules let `ClientIp` open a new connection to `ClientPort` (the agent applies them once more and writes a copy to `FirewallPath`), or takes it back now. `firewall-status` is the record: the confirmed rules, a trial and its deadline, the last undo and why, the country data's release and range counts, the last update. A trial still pending 30 seconds after its deadline (its timer did not run) is undone by the next firewall request. The record is the agent's state database (`host_config` `firewall-state`); rules saved by an older release stay in force until a spec replaces them. Apply, confirm and undo are in the agent's audit table (`__host_firewall__`).
- `null-route`: runs the administrator's [null-route script](#the-null-route-script) for up to 20 addresses (`Remove`, then `Add`), or only checks that it can run (no addresses). Answers `{script, reason, done, failed}`; an address in neither list was not begun for lack of time. It writes no state: the panel notes which addresses it asked for
- `update-countries`: starts a download of the country data (`-update-countries` in the background). The data is DB-IP's IP to Country Lite ([CC BY 4.0](https://db-ip.com/db/download/ip-to-country-lite); the panel credits DB-IP where it shows country blocks): this month's file, or last month's while this month's is not out, fetched by `curl` over HTTPS only (TLS 1.2 or later, at most 64 MiB and 2 minutes) and unpacked by `gzip`, whose length and CRC checks refuse a damaged or cut file. DB-IP publishes no checksum, so the file must also parse in full: contiguous ranges covering every IPv4 and then every IPv6 address once, two capital letters per country, lines of at most 100 bytes, at least 200 countries and 100,000 ranges, and at least 60% of the ranges of the data it replaces. Only then is it swapped in (`CountryDataDir/dbip-country-lite.csv`, root's, mode 0644, written beside the old file and renamed); otherwise the kept data stays and the panel raises an alert. New data reloads the confirmed rules, unless a change is on trial.
- `apply-host-tuning`: applies deterministic §13 hardware-profile tuning transactionally across system-slice `MemoryMin`, a memory cap for all accounts together (`coco-acct.slice.d`), `MemoryLow` and CPU weight for core services (`system.slice.d`), MariaDB (`mariadb_tuning_path`), PostgreSQL (`postgres_tuning_path`), `sysctl` (`sysctl_tuning_path`) and a BFQ udev rule for rotational disks (`io_scheduler_rule_path`). Database `max_connections` never drops below twice the largest plan budget plus 10.
- `terminate-account`: stops and disables slice/services/timers, removes configs/TLS/databases/SSH drop-in and the web-access marker, ends remaining SSH/SFTP/FTP sessions so `userdel` succeeds, removes OS user/group and verified tenant home, lifts the project quota only after the home is gone, and permanently retires `(uid, project)`. The name is free again: `create-account` takes it with a new pair, numbered on from the deleted account's last operation. The old pair is refused for it with "the UID and project ID belong to the deleted account of this name; reserve new ones". The deleted account's local backups first move to `<backup_dir>/<account>.<old uid>/`. Its off-server copies stay, but the new account lists only its own (see `cmd/coco-backup/README.md`).

Run `/usr/local/sbin/coco-agent -reconcile` as root after mounting the tenant volume to converge persisted non-terminated accounts and clean up any interrupted terminations, or `/usr/local/sbin/coco-agent -snapshot <id>` to trigger a standalone CLI snapshot.

Additional read-only / inspection modes:
- `coco-agent scan /absolute/document/root`: descriptor-pinned (`O_PATH | O_NOFOLLOW` + `/proc/self/fdinfo` mount check) document-root inventory for `.htaccess`, symlinks, and migration holds (usable without root).
- `coco-agent -usage`: reports per-account project quota usage (`repquota -P -O csv`), warning/exceeded thresholds, this month's web traffic, cgroup v2 CPU/RAM/IO/PID telemetry, database byte sizes, and bounded container overlay storage usage. Traffic comes from the front server's log (`WebLogDir/traffic.log`, see `deploy/nginx/coco-customer-routes.conf`), which accounts cannot touch; each run reads only new lines. `limited_requests` counts the 508 answers in it. `mail_sent` is a running total of the messages the account handed to Postfix: from mail apps and webmail by the login, from websites by the user. It is read from the journal, each run from where the last one ended, and only from entries that the kernel says are from Postfix's own user, since accounts can write to the journal too. It is left out on a server without Postfix. The cgroup part also has the running totals of the plan's limits: `cpu_nr_throttled` (100 ms periods without CPU time left), `memory_stalled_usec`, `oom_kill_count` and `pids_max_count` (refused processes). `memory_stalled_usec` is left out on a kernel without PSI, and `pids_max_count` before Linux 6.11, which does not count for a whole account. `coco-usage.timer` runs it every 15 minutes so log rotation never drops uncounted traffic.
- `coco-agent -db-watchdog`: stops MariaDB and PostgreSQL statements of account users that ran longer than the plan's `MaxDbStatementSecs`. Both engines let a session raise its own time limit, so `coco-db-watchdog.timer` runs this every 15 seconds.
- `coco-agent -restore-firewall`: puts the confirmed firewall rules back in force and undoes a change still on trial; `coco-firewall.service` runs it at boot, before the network, after nftables.service or firewalld.service (which empty every table when they start), and again whenever nftables.service restarts. Without usable country data the rules go back without their country blocks, and the record says why. `-firewall-undo=<id>` is a trial's timer. `-update-countries=if-used` is `coco-countries.timer` (weekly): it does nothing while no country is blocked.

## The null-route script

A flood larger than the server's link can only be stopped by the provider, and each takes such requests its own way. `/etc/coco/hooks/null-route` is the administrator's own program for that, in any language; there is none by default. The panel passes long bans on to it once an admin turns that on ([which ones](../coco-panel/README.md#blocks-outside-the-server)). The agent runs it once per address:

```text
/etc/coco/hooks/null-route add 203.0.113.5
/etc/coco/hooks/null-route remove 2001:db8:1:2::/64
```

- The address is an IPv4 address or an IPv6 /64. The agent checks it again: never a private or reserved one, and never one of Cloudflare's.
- Exit status 0 means done. Anything else is a failure: the panel shows the last words of the error output to admins and tries again later. So adding an address twice, and removing one that is not there, must both succeed.
- It has 10 seconds per address.
- It runs as root in a unit of its own that can change the network (`CAP_NET_ADMIN`) and nothing else: the file system is read-only except `/var/lib/coco-null-route`, homes are hidden, and there are no other capabilities.
- The agent runs it only when the file and the folders `/etc`, `/etc/coco` and `/etc/coco/hooks` belong to root, nobody else can write to them, and none is a link.

An example for a provider with an HTTP API; the address, the paths and the answers are your provider's. The file with the header (`Authorization: Bearer …`) keeps the key off the command line, where other users could read it:

```sh
#!/bin/sh
set -eu
api=https://api.provider.example/v1/blackhole
key=@/etc/coco/hooks/null-route.header
case "$1" in
  add)    curl -fsS -m 8 -H "$key" --data-urlencode "address=$2" "$api" ;;
  remove) curl -fsS -m 8 -H "$key" -X DELETE -G --data-urlencode "address=$2" "$api" ;;
  *)      echo "unknown action $1" >&2; exit 2 ;;
esac
```

```sh
install -m 0700 -o root -g root null-route /etc/coco/hooks/null-route
install -m 0600 -o root -g root null-route.header /etc/coco/hooks/null-route.header
```

```

## SSH logins

An account's SSH and SFTP logins, and the panel's web terminal, run in the
account's slice (`coco-acct-<account>.slice`) and share the plan's CPU, memory,
process and disk limits with its sites and apps.

1. The account's sshd settings name the PAM service `coco-account`
   (`PAMServiceName`). The installer puts it in `/etc/pam.d` from
   [deploy/pam](../../deploy/pam). Authentication and account checks are those
   of `/etc/pam.d/sshd`; the session leaves out pam_systemd, so logind does not
   move the login to `user-<uid>.slice`.
2. When PAM opens the session, it runs `coco-agent -pam-session` as root. That
   asks systemd, on its private socket, for a scope in the account's slice with
   sshd's process for the login in it, and waits until the process is there.
   It takes no lock, so logins never wait for the panel's requests.
3. sshd starts the shell, command or SFTP server only after that.

If a login cannot be placed, it runs nothing: sshd ends it with status 254, and
`journalctl -t coco-agent` gives the reason.

What to expect:

- An account that has all its processes in use cannot log in until some end.
  Its owner can stop apps in the panel.
- Suspending or removing an account stops its slice and so ends its logins.
  Processes that ignore the signals are killed after 5 seconds.
- logind does not know these logins: `loginctl` does not list them, and there is
  no `systemctl --user` or `/run/user/<uid>` for them.

The agent names the PAM service only while `/etc/pam.d/coco-account` exists.
OpenSSH accepts the setting since 9.8, except 10.4 and possibly 10.5; on other
versions the installer leaves the file out. logind then places logins in
`user-<uid>.slice` with the plan's limits, separately from the rest of the
account. To go back to that by hand, for example before installing an OpenSSH or
a `coco-agent` that does not know the setting:

```sh
rm /etc/pam.d/coco-account
coco-agent -reconcile
```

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

Mail that leaves from an account's own IP address, with a Postfix and a mail server of the test's own:

```sh
cargo run --locked -q -p coco-agent-core --example mail-fixture > maps.json
python3 lab/mail_source_live.py maps.json
```

```

SSH and SFTP logins in the account's slice, through sshd, PAM and systemd, in a
guest without CocoPanel (not yet run):

```sh
python3 lab/ssh_slice_live.py /path/to/coco-agent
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
