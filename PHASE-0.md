# Phase 0 design for review

## Implementation languages

Rust owns the privileged Linux provisioning agent (`coco-agent` and `coco-quota-agent`, backed by `crates/coco-agent-core`). Go owns the unprivileged panel, billing API, inventory store and CLI. Each privileged operation has a typed Unix-socket request and an independent policy check in the Rust agent. Quota changes were the first implemented operation (`coco-quota-agent`); [`coco-agent`](cmd/coco-agent/README.md) extends the Rust root agent to full account creation, project inheritance, systemd cgroup v2 slices, sandboxed per-account nginx/PHP-FPM config transactions, password updates, suspension, resumption, termination and reconciliation. The Debian lab exercises both languages together, including retries, rejected requests and recovery from persisted state.

## Provisioning dependencies still open

1. **Go-to-`coco-agent` lifecycle bridge & VM verification.** `coco-account-id` reserves UIDs and project IDs and `coco-agent` provisions OS users, `chattr -p +P` storage, cgroup v2 slices, quotas, sandboxed nginx/PHP-FPM units, multi-domain/TLS configs, SSH/SFTP drop-ins, cron timers, `nftables` rules, MariaDB/PostgreSQL SQL, FTP/mail/DNS configs, pre-migration snapshots (`-snapshot`), usage metering (`-usage`), document-root scanning (`scan`), and hostile-archive manifest/export checks (`coco-agent-core::{backup,migrate,export}`). In Go, `internal/agentclient` provides the typed Unix-socket client, `identities.sqlite3` reservation helper, and pure-stdlib SHA-512 crypt (`$6$`), and `internal/billingstore` + `coco-billing serve -agent-socket -identity-dir` wire full `create`, `suspend`, `resume`, `terminate`, `change-plan`, and `password` provisioning across WHM/DirectAdmin alongside legacy `-quota-socket` package changes. CI execution of `go test ./...`, `lab/agent_live.py`, and `lab/agent_systemd_live.py` on Debian 13 remains open.
2. **Complete account lifecycle and billing.** Live traffic metering, SSO, reseller pools, mail/database/DNS provisioning, and stock WHMCS validation with licensed source-panel fixtures remain open. [Compatibility and acceptance](MIGRATION.md)
3. **Prove isolation and recovery.** Run two independently sandboxed tenants, verify direct panel login and repair with customer nginx down, and measure aggregate idle memory, cold starts, throughput and recovery under load.
4. **Build the operator and hosting services.** The remaining phases include the role-based UI, DNS and certificates, database and mail management, file access, monitoring, backup and restore, migration round trips, installer, upgrades and release hardening. [Full phase definitions](PROMPT.md)

## Web and management traffic

The admin recovery address is the server hostname on HTTPS port 2087. Its DNS record and certificate must be usable independently of the website frontend. A dedicated management nginx instance terminates TLS there and proxies to the unprivileged Go panel over a private socket. It also owns the direct user panel listener on 2083. Management and website nginx use separate systemd units, configuration roots, PID files, logs, sockets and reload actions. Each configuration transaction validates only the affected instance. Neither unit requires the other. The panel and management proxy run in reserved system slices.

On a shared IP, the customer frontend owns ports 80 and 443. A friendly panel hostname routed through that frontend can go offline with it. Show the direct recovery address on the service settings screen before applying changes.

The [website access command](cmd/coco-web-access/README.md) suspends or resumes new requests at customer nginx ingress for a single project. The unprivileged Go command persists the decision and generation together. The management listener continues to serve during a website suspension.

For websites, the customer frontend selects a root-managed route by domain and forwards to an account socket. It has no access to customer homes. An account nginx process reads static files inside the account sandbox and routes PHP requests to that account's PHP-FPM socket. Node.js and Python use the same boundary when enabled. The on-demand activation mechanism and its cold-start cost need a VM prototype.

## Initial threat model and acceptance checks

The [Phase 0 threat model](THREAT-MODEL.md) records principals, trust boundaries, recovery assumptions and the tests required before customer access.

| Failure or abuse | Design control | Required evidence |
|---|---|---|
| Customer nginx stops or receives invalid configuration | Independent management listener, config validation and service controls | Stop customer nginx, then sign in on 2087, inspect logs, restore the last valid configuration and recover a test site from the panel |
| A tenant supplies a domain, socket path or file path belonging to another account | Check domain ownership, generate routes from internal account IDs, restrict sockets and file access by OS identity | Two synthetic accounts can serve their own static and dynamic content and cannot retrieve each other's content |
| A compromised web process requests a privileged change | Restrict the root agent socket and validate typed actions, target identities and arguments in the agent | Requests from a website process are denied and unauthorized service targets cannot be changed |
| An imported access rule is lost | Inventory rules, including nested directory rules, and verify equivalent behavior before publishing the site | A protected test resource remains inaccessible after migration. An unknown rule holds cutover |
| Both servers accept writes during migration | Pause source writers, verify the final sync and record when destination writes begin | Verify a queued job and a last-minute order survive cutover. Reconcile new orders and mail before reverting DNS |

## Web configuration previews

The Phase 0 command `python3 lab/web_plan.py htaccess < .htaccess` previews a single document-root file. It converts simple relative filenames in `DirectoryIndex`, `Options -Indexes` and the standard single-site WordPress rewrite block for `RewriteBase /`. Repeated index lists preserve search order. For WordPress, use the default output in the customer server block and the output of `htaccess --context php` in its PHP location. Unsupported rules stop conversion and report the line. Multisite and subdirectory installs, custom rewrites, access controls, nested files and inherited settings still require review. The importer must inventory all applicable files and verify HTTP behavior before cutover.

On Linux, run `python3 lab/web_plan.py inventory /absolute/document/root` with the migration reader's permissions to inventory the tree. The JSON report lists discovered controls and paths that need review. An incomplete scan, nested control, symbolic link or unsupported root directive holds migration. Source-server inheritance and the behavior of imported applications still need separate verification.

## PHP-FPM tuning

Start quiet accounts with on-demand workers. Assign separate pool budgets for each active PHP version within the account's limit, after reserving memory for nginx and other account processes. Cap aggregate pool allocations against host capacity after reserving memory for management, databases, mail and the operating system. Within each pool, reserve memory for the master, shared allocations such as OPcache, and a safety margin. Use representative busy-worker measurements with headroom. The account cgroup enforces the hard limit.

The [Go PHP-FPM planner](cmd/coco-fpm-plan/README.md) checks host, account and pool budgets together and emits on-demand settings for each account and PHP version. Worker memory measurements and concurrency caps are inputs. Feasible administrator pins are preserved. Live measurement, rollout, rollback and stopping an entirely idle account's master still require implementation.

Benchmark cold starts, throughput, p95 response latency, queue depth, peak cgroup memory, OOM events and neighboring-site latency on the same workload before accepting a tuning change. Repeat with multiple active PHP versions and simultaneous tenants. For consistently busy sites, compare a warm dynamic pool if memory permits. Retain administrator-pinned values and roll back regressions. [PHP-FPM process manager reference](https://www.php.net/manual/en/install.fpm.configuration.php)

## Disposable test environment

Use synthetic accounts on a disposable Debian 13 VM. Take a clean snapshot before configuring the two nginx services. Test service independence first, including recovery after a reboot, then exercise account boundaries and measure idle RAM and first-request latency. Real cPanel and DirectAdmin round trips require separate licensed test instances and synthetic source backups. Record the source versions with each result.

### Web lab results, December 3, 2026

A disposable Debian 13 guest ran all three converter and sizing tests and the live HTTP test successfully. The image was Debian genericcloud amd64 build 20261130-2678. The guest installed Debian nginx 1.26.3-3+deb13u12 and PHP-FPM 8.4.28-1~deb13u1.

The customer listener served the preferred static index, executed a PHP script over a Unix socket, denied directory listing, and returned 404 for the access file and a missing PHP script. After the customer nginx master exited, the customer port refused connections while the separate management listener still returned its expected HTTPS response on 2087 with certificate verification enabled. Restarting customer nginx restored the PHP response.

The test uses a management health endpoint and synthetic files. Admin login, service controls in the UI, systemd recovery after reboot, per-account isolation and production tuning measurements still need independent tests. The GitHub workflow in `.github/workflows/web-lab.yml` defines a repeat run on a disposable VM. Its hosted execution is pending.

### WP-CLI decision, December 21, 2026

The WordPress manager works with WP-CLI, which Debian does not package. The owner approved it as a new source: one fixed release, downloaded from its makers' [releases at GitHub](https://github.com/wp-cli/wp-cli/releases) and used only when it matches a checksum in this repository.

- **What:** `wp-cli-3.0.1.phar`, released on December 1, 2026, one file of 5.8 MB under the MIT license. It needs PHP 7.2.24 or later.
- **Checksum:** the SHA-512 in [wp-cli.sh](deploy/wordpress/wp-cli.sh). The same value was published next to the download and computed from the file on December 21, 2026. The release also has a signature; it was not checked, and the checksum here is what counts from now on.
- **Where:** `/usr/local/lib/coco/wp-cli.phar`, owned by root and writable by nobody else. The installer and `update.sh` put it there. When that fails the rest of the panel works without it.
- **Who runs it:** only an account's own user, never root. The agent has a fixed list of tasks for it.
- **Newer releases:** WP-CLI does not update itself here. A new release is a change of the two lines in `wp-cli.sh`, after reading its notes and trying it, and comes with the next `update.sh`. Somebody has to watch its releases for security fixes.
- **Instead of:** a plugin of our own inside every site, which would have to be kept safe there, or our own code against WordPress's database, which would break with its versions.

### Storage decision, December 4, 2026

Use ext4 project quotas for newly provisioned tenant storage on Debian 13. Both candidates enforced the tested limits. Ext4 returned a distinct quota error to the writer, which helps the panel distinguish an exceeded account allowance from a full host volume. The test guest also used ext4 for its root filesystem. This decision applies to a fresh account-data filesystem. An installer encountering an existing volume must inspect its capabilities and preserve its contents. [ext4 filesystem features](https://man7.org/linux/man-pages/man5/ext4.5.html)

The [quota test](lab/quota_smoke.py) ran on Debian kernel 6.12.118+deb13-cloud-amd64 with e2fsprogs 1.47.2-3+b12, quota 4.09-1+b1 and xfsprogs 6.13.0-2+deb13u1. Each filesystem used a fresh 512 MiB image. Two directories with different OS owners shared one project, capped at 4 MiB and eight inodes. A second project on the same filesystem represented a neighbor.

| Guest check | ext4 | XFS |
|---|---|---|
| An 8 MiB allocation exceeded the first project's limit | EDQUOT | ENOSPC |
| The two owners exhausted their shared inode allowance | EDQUOT | ENOSPC |
| Neighbor allocated 8 MiB and wrote data | Passed | Passed |
| Both limits remained effective after unmount and mount | Passed | Passed |
| Releasing one inode in the mail directory allowed one replacement in the home directory | Passed | Passed |

Since December 21, 2026 a server that has its homes on XFS already may keep them there: the agents take a volume on either file system, through the same tools. New home volumes stay ext4, for the reason above. XFS also holds root to a project's limits, as the kernel's source shows, so the agent must not need new space in a full home. The quota test now uses the agents' own commands on both file systems; that version has not run yet.

Use a persistent project ID per account and assign it to each account-owned storage tree before populating it. Project counters apply per filesystem. A combined home and mail hard limit therefore requires both trees on the same filesystem. The experiment used ordinary files. Charging MariaDB and PostgreSQL storage, deferring mail during quota exhaustion, reseller pool allocation, restore-time project assignment and warning thresholds require separate service-level tests.

The [migration compatibility map](MIGRATION.md) covers the documented cPanel archive members, DirectAdmin backup selections, pre-migration snapshot planning, DNS/FTP/mail/DB compatibility engines, host auto-tuning presets (`tuning.rs`), unprivileged panel API/UI ([`coco-panel`](cmd/coco-panel/README.md)), and extended WHMCS billing operations. Full Rust unit verification passed on Windows; Debian 13 runtime tests, `go test ./...` verification of the Go packages/endpoints (`agentclient`, `billingstore`, `panelauth`, `panelapi`, `coco-panel`, `coco-billing`), and live source-panel round trips remain open.

### FrankenPHP decision, December 21, 2026

Laravel Octane keeps a project in memory between requests and needs a server that does so. The owner chose [FrankenPHP](https://github.com/php/frankenphp) over Swoole and RoadRunner, and approved it as a new source: one fixed release, downloaded from its makers' releases at GitHub and used only when it matches a checksum in this repository.

- **What:** version 1.14.2, released on December 17, 2026 with security fixes, under the MIT license. One static program of 188 MB (x86_64) or 182 MB (aarch64) with Caddy 2.11.9 and PHP 8.6.1 in it. We take the builds for glibc, which its documentation recommends; they need glibc 2.28.
- **Checksum:** the SHA-256 of each file in [frankenphp.sh](deploy/frankenphp/frankenphp.sh). They are the values GitHub shows for the release, and were computed again from the downloads on December 21, 2026.
- **Not by default:** the administrator installs it. It is large, and its PHP gets security fixes only with a new FrankenPHP, not from Debian. Somebody has to watch its [releases](https://github.com/php/frankenphp/releases). A newer one is a change of the version and both checksums in `frankenphp.sh`, and reaches a server with the next `update.sh`.
- **Its PHP version cannot be chosen.** The alternative, building it from source against the server's PHP, needs a thread-safe PHP that Debian does not package. So a project's pages run on another PHP than its `artisan` commands. `install` starts the project on FrankenPHP's PHP before the new version takes over.
- **Not through `artisan octane:start`:** that adds a second PHP process and opens Caddy's admin interface on a TCP port of the loopback address, without a login. All accounts share that address. Here systemd starts FrankenPHP itself, its admin interface is off, and it listens on a socket only the account can open.
- **Tried on December 21, 2026:** the makers' Windows build of the same version, with the [Caddyfile](deploy/frankenphp/Caddyfile) and the install steps of this repository, a new Laravel 13.48.0 project with Octane 2.28.0, and nginx 1.26.3 with the configuration the agent writes, on TCP ports of the loopback address where a server has sockets. Pages, uploads, sessions, the visitor's address and HTTPS were right, and PHP errors, `exit` and running out of memory ended one worker and not the server. Nothing has run on Linux or under systemd yet; [apps_live.py](lab/apps_live.py) does that where FrankenPHP is installed.
