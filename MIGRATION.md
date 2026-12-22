# Migration compatibility map

CocoPanel can move accounts from a live cPanel or DirectAdmin server, import backup files, inspect account archives and export selected account metadata. The acceptance checks below track the work required for a complete restore. What administrators and customers find in its old place afterwards is in [FAMILIAR.md](FAMILIAR.md).

## Prepare the destination

On a clean Debian 13 host, set a fully qualified hostname and enable `prjquota` on the ext4 or XFS volume containing `/home` ([how](deploy/README.md#2-prepare-home)). Run these commands from the repository root with your own server IPs.

```sh
sudo bash deploy/install.sh --check --public-ip 203.0.113.8,2001:db8::8
sudo bash deploy/install.sh --public-ip 203.0.113.8,2001:db8::8
```

The check inspects host prerequisites and tool availability without installing packages. Source builds require Go, Cargo, Rust and a C compiler on root's PATH. To skip compilation, add `--bin-dir /path/to/trusted/linux/binaries` to both commands. Use a verified build for this host and release. The installer checks file presence and execute permissions only. Keep the default full profile for migrations with local DNS, mail or databases.

Ubuntu 22.04, 24.04 and 26.04 LTS, AlmaLinux 10 and Rocky Linux 10 are untested candidates for `--profile web-only` only: sites, PHP, cron jobs and SSH/SFTP accounts, with mail, DNS and databases on other servers. [PLATFORMS.md](deploy/PLATFORMS.md) lists what differs and what to check first. Their PHP is not 8.4, and the agent accepts only the server's version. Migrations assume 8.4 when the old server does not name one, so pass the server's version, for example `coco-panel migrate -php 8.3`. The panel's forms and restore previews use the server's version by themselves. The source server's distribution does not matter: cPanel and DirectAdmin backups from older releases, such as CentOS 7 or AlmaLinux 8 and 9, can be imported on any destination.

Save the printed management URL and SHA-256 certificate fingerprint securely. If hostname resolution fails, use the direct IP on port 2087, for example `https://[2001:db8::8]:2087/`. The management nginx runs separately from customer nginx. Verify the initial self-signed certificate against the saved fingerprint before entering credentials. From the server itself, use `https://127.0.0.1:2087/`.

## Moving accounts from a live server

Migration runs side by side: CocoPanel, on a new Debian 13 server, copies accounts from the old cPanel or DirectAdmin server over SSH. The old server keeps serving and is not changed. You switch DNS only after checking each site. Converting a running cPanel or DirectAdmin server in place is not supported.

Each account keeps its username. On CocoPanel it is its own Linux user with its home at `/home/<user>`, the same place cPanel and DirectAdmin use. SSH, SFTP and the web terminal open that home, inside the account's sandbox. If the old home was elsewhere (for example `/home2/<user>`), the report says so, because settings files that name the old path must be updated.

**One-time setup on the new server**

```sh
sudo -u coco-panel ssh-keygen -t ed25519 -N '' -f /var/lib/coco-panel/migrate_key
# Add migrate_key.pub to /root/.ssh/authorized_keys on the old server.
# On the old server, read its host key fingerprint:
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

**Commands** (run on the new server; `OLD` is the old server, `FP` its `SHA256:...` fingerprint)

```sh
M="sudo -u coco-panel coco-panel migrate -from cpanel -host OLD -key /var/lib/coco-panel/migrate_key -host-key FP"
$M -list                      # accounts on the old server
$M -source-ip 192.0.2.10 -preview-ip 203.0.113.8   # dry run with site checks
$M -execute                   # create and restore the accounts
$M -execute -resync           # just before switching DNS: copy recent changes again
```

Use `-from directadmin` for DirectAdmin and `-accounts alice,bob` to move a few accounts at a time. For backup files that are already on the new server (cPanel, DirectAdmin, HestiaCP/VestaCP, CyberPanel, Plesk, aaPanel, CWP or CocoPanel), use `-from local -dir FOLDER`. The original files stay where they are. Plesk, aaPanel and CWP backups have their own rules (one Plesk subscription per file, an aaPanel site packed with its databases); see [the backup formats](cmd/coco-backup/README.md#plesk-aapanel-and-cwp-backups).

The two optional IP flags print source and destination `curl --resolve` commands for each planned site. Run them after restore to compare HTTPS responses while keeping the original hostname and certificate checks. These flags leave DNS unchanged. Use `-new-ipv4` or `-new-ipv6` separately to rewrite imported zones.

On execution the CLI saves the source domain mapping and available DNS zones before provisioning or importing a fresh copy. The report gives the private JSON path under `/var/lib/coco-panel/migrate/<run>/`. Copy it to secure off-host storage alongside the full account backups. Changed records get a separate file on resync. Compare versions before cutover because resync does not reapply domain settings. Export any externally managed zones separately. For rollback, keep the old server online and restore the previous records at the authoritative DNS provider.

**What runs on the old server**

| Step | cPanel | DirectAdmin |
|---|---|---|
| Identify the panel | `cat /usr/local/cpanel/version` | `directadmin v` |
| List accounts | `whmapi1 listaccts` (read-only) | reads `data/users/*/user.conf` |
| Check free space | `df -Pm` before writing anything | `df -Pm` before writing anything |
| Settings and databases | `pkgacct --skiphomedir` into a new private folder | DirectAdmin's own backup task into a new private folder |
| Home folder | streamed with `tar`, never copied on the old disk | part of DirectAdmin's backup |
| Clean-up | `rm -f` of the named files, then `rmdir` of the folder | same |

Heavy commands run with `nice -n 19 ionice -c3`, so visitors are served first. Nothing is deleted on the old server except the files the migration created there.

**Safety rules**
- **Dry run by default.** Without `-execute`, nothing changes on either server.
- **Verified server.** The old server's host key must be given (`-host-key` or `-known-hosts`); an unknown key is refused and its fingerprint shown.
- **Disk space.** The old server needs room for the account's settings and databases (cPanel) or about 1.1 times the account (DirectAdmin), plus 1 GiB. The new server needs about twice the account plus 1 GiB.
- **No overwrites.** An account that already exists on CocoPanel is held, never replaced. Planner holds also stop an account.
- **Logins.** Each new account gets its panel login with its password from the old server, and its mailboxes and FTP accounts keep theirs for their own panel sign-in (off until the account turns it on). This works only for SHA-512 crypt hashes (`$6$`). An account whose hash is of another kind (MD5, bcrypt) gets no panel login until a reseller or admin sets one, and the run's log says so; such a mailbox or FTP account needs its password set in the panel before its sign-in can be turned on.
- **Settings.** The site settings, folder passwords, mail filters, Git repositories, Web Disk logins, file manager preferences and apps (Node.js, Python, Rust, Laravel, static sites and containers) of an CocoPanel backup are put back once the files are there, one time only, so a later sync keeps what you changed here. The report counts them and names each one that does not fit this server and why. Container apps are set up before the files, so that files of their containers' own users keep their owners. A backup holds no images: the move fetches those of each app that runs in containers, waits for them, and says for each app whether they came.
- **Safety snapshot.** Before the first new account, the agent snapshots CocoPanel's own state, databases and DNS.
- **Resumable.** Progress is saved per account under `/var/lib/coco-panel/migrate/<run>/`. Running the same command again continues; a second copy of the same run is refused while one is active.
- **Restore sandbox.** Copies are restored by the same backup job as the Backups tab: files and mail as the account's own user, databases only into that account's databases.

**Mail**
- **Kept:** every folder, read and answered flags, IMAP UIDs and UIDVALIDITY, so mail apps keep their copies. Folder names stay as on cPanel and DirectAdmin (`INBOX.Sent`).
- **Dropped:** Dovecot's index, cache and quota files. Dovecot rebuilds them on first login.
- **Spam folder:** cPanel's `spam`, DirectAdmin's `INBOX.spam` or Hestia's `Spam` becomes `Junk`, where CocoPanel files spam, unless the mailbox already has a `Junk`.
- **Spam settings:** SpamAssassin's allowed and blocked senders become the account's allow and block lists. Wildcard patterns such as `*.example.com` are listed in the report instead.
- **Stops the account:** mailboxes in Dovecot's mdbox format. Convert them to Maildir on the old server first (WHM: Mailbox Conversion).
- **Reported:** messages in a cPanel account's own mailbox (`~/mail/cur`), which has no address on CocoPanel. The files are kept in the home.

**Before switching DNS**
1. Check each site on the new server, for example with a hosts-file entry.
2. Run `-execute -resync` to copy recent changes. Files deleted on the old server since the first copy are not deleted on the new one.
3. Lower the DNS TTL a day before, then point DNS at the new server. Use `-new-ipv4`/`-new-ipv6` to rewrite the old IP in copied zones.
4. Keep the old server running for at least 48 hours.

**Not verified yet:** runs against real cPanel and DirectAdmin servers (tests use a simulated cPanel server over real SSH), and the exact DirectAdmin backup task options. PostgreSQL databases are copied, but cPanel's PostgreSQL users are not read yet, so those databases are not created: add each one and its user to the account, then restore the copy again from the Backups tab to import it.

## Checking an archive before migration

Database inspection places a hold when it finds native database dumps or grant files that require a separate restore. This covers cPanel MySQL and PostgreSQL backup members and DirectAdmin database SQL, account-prefixed configuration and dump-log files. Inspection uses member names and never executes the SQL. For normalized `mysql_grants.txt` records it checks the database name, user, client host and credential format before planning a MariaDB provisioning operation. [cPanel database archive members](https://docs.cpanel.net/knowledge-base/backup/backup-tarball-contents/) · [DirectAdmin database backup members](https://docs.directadmin.com/other-hosting-services/mariadb-mysql/troubleshooting.html)

For the main account password, inspection accepts a standalone supported hash or a shadow record matching the source username. DirectAdmin's `backup/user.passwd` can contain an `x` placeholder when `backup/shadow` supplies the credential. A locked credential, conflicting values, or a credential file containing only other users places the migration on hold. When both credential files are omitted, the report records `account_hash_preserved: false`.

FTP inspection reads cPanel account logins and both account-wide and per-domain DirectAdmin records. It preserves supported credentials and each validated home directory. Missing or unrecognized directories, disabled credentials and conflicting records for one login require operator review. Identical records for the same login count once.

For cPanel mailbox shadow files and DirectAdmin `email.passwd` files, a disabled login, an unsupported credential or a malformed mailbox entry places the metadata plan on hold. Review the source mailbox's intended login state before resolving the hold. The report counts accepted mailboxes and omits credential values.

Run `coco-panel inspect-migration -archive PATH` on a copy of the account archive. The command reads the archive locally and prints a JSON metadata report. An unreadable archive or an explicit migration hold returns a nonzero exit status. The command can run without a panel database. The reported snapshot ID is a proposed name. Inspection creates no snapshot.

Regression tests cover plain tar, gzip and zstd against three synthetic layouts: cPanel with a `cpmove-USER` wrapper and `etc/DOMAIN` mail metadata, cPanel with a `USER` wrapper and `homedir/etc/DOMAIN` mail metadata, and DirectAdmin with `backup/user.conf` and per-domain mail metadata. cPanel documents mailbox data beneath the account home. DirectAdmin documents both gzip and zstd backup compression. [cPanel mailbox restore guide](https://support.cpanel.net/hc/en-us/articles/360053348274-Restoring-backups-of-a-domains-shadow-and-passwd-files) · [DirectAdmin backup formats](https://docs.directadmin.com/directadmin/backup-restore-migration/index.html)

Inspection currently accepts up to 24 MiB of input, 128 MiB of decoded tar data, 50,000 entries and 512 KiB per metadata file. Within the report, `ready_to_execute` refers only to the generated metadata plan. A production migration also requires verifying website contents, database rows and grants, mailbox messages and service logins on the destination. Release-specific restore validation remains open for both panels.

## What counts as a complete backup

Record the source product, build, archive format revision, account, owner, backup options and capture time. Give each data category a separate status for present, explicitly empty, omitted or unknown. A missing database dump in a partial backup must hold a database migration. Reimporting a partial backup must preserve existing target data outside its scope.

cPanel documents its archive members and warns that their layout can change. DirectAdmin exposes selectable data categories at all three backup levels. An administrator can omit website files, mail or databases from an otherwise valid archive. Use the embedded account metadata and the authorized migration scope when assigning ownership. A filename alone cannot grant reseller or admin rights. [cPanel archive reference](https://docs.cpanel.net/knowledge-base/backup/backup-tarball-contents/) · [DirectAdmin backup options](https://docs.directadmin.com/directadmin/backup-restore-migration/) · [DirectAdmin restore behavior](https://docs.directadmin.com/directadmin/backup-restore-migration/restore.html)

## Account data and verification

The cPanel column uses archive-relative names. The DirectAdmin column identifies logical backup categories or documented source settings. DirectAdmin member paths and encodings require confirmation against versioned test archives. [DirectAdmin account fields](https://docs.directadmin.com/developer/config_files/) · [DirectAdmin service configuration locations](https://docs.directadmin.com/directadmin/general-usage/directories-and-locations.html)

| Target data | cPanel input | DirectAdmin input | Acceptance check |
|---|---|---|---|
| Account name, parent, role, enabled state and reason | `cp`, `suspended`, `suspendinfo`, `resellerconfig` | `username`, `creator`, `usertype`, `suspended`, `suspended_reason` | Resolve the parent first. Verify both effective access and reseller ownership after restore. |
| Plan, reseller limits, feature grants, overrides | `resellerpackages`, `resellerfeatures`, `quota`, account settings | Package name, account limits, reseller settings | Preserve units and distinguish unlimited, inherited and explicit zero. Check tenant overrides and reseller pools. Collect CloudLinux limits separately if absent. |
| Account password, shell mode, SSH public keys | `shadow`, `shell`, account home | Account credentials, SSH setting and selected home data | Verify a synthetic credential and key within the target jail. Hold unsupported hash schemes and shell permissions for review. |
| Home tree, ownership and document roots | `homedir`, `homedir_paths`, `nobodyfiles`, `userconfig`, `userdata` | Domains Directory selection and per-domain root settings | Compare relative paths, types, safe link targets, checksums and effective ownership. Verify both public and private roots. |
| Main, addon, alias and child domains | `addons`, `pds`, `sds`, `sds2`, `userdata` | Default domain, domains list, subdomain lists and pointers | Verify domain type, destination root and redirect behavior. Reject cross-account collisions before writing. |
| PHP runtime and web behavior | Domain metadata, `.htaccess`, per-directory ini, `httpfiles` | Domain PHP selector, per-directory settings, custom vhost rules | Resolve version and extensions. Check redirects, access restrictions, index order and PHP execution for each affected directory. Hold unsupported rules. |
| Mailboxes, credentials, quotas and message state | Account home mail tree and mailbox metadata | E-mail Accounts, E-mail Data and E-mail Settings | Compare folders, message counts, flags, UIDVALIDITY, UIDs and quotas. Authenticate an existing synthetic mailbox after restore. |
| Mail routing, filtering and signing | `va`, `vad`, `vf`, `domainkeys`, account spam preferences | Forwarders, filters, catch-all, autoresponders, vacation settings and domain keys where available | Exercise alias, discard, reject, vacation and sandboxed pipe behavior separately. Check translated spam preferences and verify a DKIM signature. |
| DNS records, TTLs and signing keys | `dnszones`, `dnssec_keys`, `ips` | Source authoritative zones and signing material if included | Compare canonical record sets after approved address changes. Confirm DNSSEC validation against the existing delegation before cutover. |
| Database objects, accounts, host grants and credentials | `mysql`, `mysql.sql`, `psql`, `psql_users.sql`, `psql_grants.sql`, `mysql_host_notes.json` | Database Settings and Database Data | Test both selections independently. Compare schema, rows and privileges. Exercise login from an allowed host. Flag incompatible authentication plugins, collations, routines and unsupported engines. |
| TLS certificate, private key, chain and renewal policy | `apache_tls`, `ssl`, `sslcerts`, `sslkeys`, `has_sslstorage`, `autossl.json` | Per-domain certificate material | Match key and certificate, validate names and chain, and probe the site and mail listeners by hostname. Keep private values out of the report. |
| Scheduled jobs and FTP identities | `cron`, `proftpdpasswd`, account home | Cron configuration, FTP Accounts and FTP Settings | Compare schedules, commands and runtime paths. Verify FTP login and directory confinement independently of the main account. |
| Webmail address books and sender identities | Locate Roundcube data in the source build | Webmail data included in selected mail backup | Compare contact fields, groups and sender identities using synthetic records. Record absence separately from an empty address book. |

### Remaining documented cPanel members

Classify these before reporting archive coverage. Keep the original backup available through verification. [cPanel archive reference](https://docs.cpanel.net/knowledge-base/backup/backup-tarball-contents/)

| Members | Proposed treatment |
|---|---|
| `version` | Select a supported reader and bind its version to the migration report. |
| `bandwidth`, `bandwidth_db`, `bandwidth_db.json`, `bandwidth_db.data.json` | Reconcile historical usage with the current billing period. Import a given period once. |
| `logs`, `mysql-timestamps` | Inventory retained history and metadata separately from active service settings. |
| `customizations`, `locale` | Review supported reseller branding and language preferences. Report unmapped settings. |
| `ccs`, `authnlinks`, `digestshadow`, `webcalls.json` | Report calendar/contact service data, external identity links, Web Disk credentials and web calls individually. Require a supported target feature before claiming equivalence. |
| `counters`, `mm`, `mma`, `mms` | Report legacy counters and mailing list content as unsupported with affected accounts and sizes. |

## Billing API contracts

Use the native account model behind both adapters. Preserve reseller scoping, input names, response encoding, error indicators and retry behavior. An HTTP success code can carry an application error. Repeat create, plan-change and termination requests against synthetic accounts to check for duplicate work or effects on neighboring accounts. [WHM ACL and function reference](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-acl-reference-chart) · [WHM account list response](https://api.docs.cpanel.net/specifications/whm.openapi/account-management/accounts-listaccts) · [DirectAdmin legacy API](https://docs.directadmin.com/developer/api/legacy-api.html)

| Operation | WHM API 1 candidate | DirectAdmin legacy candidate |
|---|---|---|
| Create account | `createacct` | `CMD_API_ACCOUNT_USER` or the appropriate reseller operation |
| Suspend, resume, terminate | `suspendacct`, `unsuspendacct`, `removeacct` | `CMD_API_SELECT_USERS` with the explicit operation and selected account |
| Change plan or password | `changepackage`, `passwd` | `CMD_API_MODIFY_USER`, `CMD_API_USER_PASSWD` |
| List accounts and plans | `listaccts`, `listpkgs` | `CMD_API_SHOW_USERS`, `CMD_API_PACKAGES_USER` |
| Account login handoff | `create_user_session` | `CMD_API_LOGIN_KEYS` plus the login URL flow used by the client |

The FOSSBilling DirectAdmin adapter also checks connectivity, queries reseller IPs, and fetches individual user configuration. Its package-list and user-config requests use GET. The adapter parses URL-encoded responses and checks the application error field. A JSON-only implementation would fail this client. This is a source review of one pinned adapter. [FOSSBilling DirectAdmin adapter](https://github.com/FOSSBilling/FOSSBilling/blob/e487aea9d7fdab52088a8a888886754a00a68ef6/src/library/Server/Manager/Directadmin.php)

## Evidence required to enable migration

### WHMCS adapter implementation

The Go package in `billing/` provides separate HTTP handlers for WHM API 1 and DirectAdmin legacy requests. The implemented subset accepts named-plan creation, explicit suspend and resume, a plan or password change, single-account termination, package names, account names and basic account details. WHM termination carries the keep-DNS flag to the account service. DirectAdmin deletion requires confirmation. Unsupported options fail before dispatch.

The standalone Go billing service checks credential expiry, source address and operation grants. It serves SQLite-backed inventory (hardened with WAL, `synchronous=NORMAL`, `cache_size=-8192`, `secure_delete=ON`, and `VACUUM INTO` backups) through opt-in listeners. Extended compatibility handlers cover `version`, `resellerstats`, `domainuserdata`, `listzones`, `dumpzone`, and `create_user_session` for WHM plus `API_SYSTEM_INFO`, `API_DOMAIN`, and `API_DNS_CONTROL` for DirectAdmin. `WHMCSConnector` (`whmcs-connect` CLI) issues least-privilege tokens and synchronizes `GetServers`/`UpdateServer`/`AddServer` over HTTPS using official WHMCS External API credentials, while `migrate.rs` flags docroot WHMCS installs without reading PHP secrets.

The pure-Rust migration engine (`coco-agent-core::{migrate,export,db,dns,ftp,mail,snapshot,backup}`) supports cPanel (`version`, `cp/`, `shadow`, `shell`, `addons`, `pds`, `sds`, `sds2`, `userdata/`, `proftpdpasswd`, `etc/<domain>/{shadow,quota}`, `va/`, `dnszones/`, `mysql_grants.txt`, `sslcerts/`, `cron/`) and DirectAdmin (`user.conf`, `user.passwd`, `domains.list`, `domain.conf`, `subdomains.list`, `pointers.list`, `email.passwd`, `ftp.passwd`, `domain.db`, `crontab.conf`) imports and secret-free round-trip exports (`export_account_layout`), compiles validated migration plans into generation-ordered `AgentRequest` sequences (`MigratedAccountPlan::to_agent_requests`), preserves strong and legacy password hashes (emitting upgrade warnings for `$1$`/`$5$` and holds for incompatible MySQL 8 `caching_sha2_password` hashes), rewrites BIND DNS zones & cutover TTLs, sanitizes MySQL 8 collations for MariaDB 11.8, and captures `CreateSnapshot`/`-snapshot` pre-migration backups before applying changes. Debian tests exercise the base lifecycle protocols; Go compilation/tests of `internal/agentclient`, `internal/billingstore` lifecycle orchestration, and the WHMCS extensions—plus live licensed source-panel/WHMCS round trips—remain open. [Running the billing service](billing/README.md)

The current reference target is WHMCS 9.1. Its stock cPanel module checks for a licensed cPanel & WHM server with the Standard profile. WHMCS also documents operations beyond the initial adapter, including usage updates, sessions, reseller products and configurable packages. Additional DirectAdmin inventory and usage fields, system info, DNS, FTP, reseller operations, modern JSON variants and exact client handling of selection responses still need coverage. Validation requires the actual target WHMCS module version and redacted request/response pairs from a licensed test setup. [WHMCS cPanel module](https://docs.whmcs.com/9-1/servers/server-modules/cpanel/) · [WHMCS DirectAdmin module](https://docs.whmcs.com/9-1/servers/server-modules/directadmin/)

WHM account listings now support selected fields, exact matches and the Go regular-expression subset of the documented search syntax. Disk usage is emitted when measured. The bandwidth adapter accepts a requested month and year, filters scoped accounts, and returns account and domain byte counts. The DirectAdmin adapter lists resellers, filters users by owner and returns current disk and bandwidth usage. Missing measurements cause the usage request to fail. Synthetic Debian tests cover these representations and the original lifecycle calls. Production metering, complete field coverage and live WHMCS validation remain open. [WHM bandwidth reference](https://api.docs.cpanel.net/specifications/whm.openapi/bandwidth-and-disk-quotas/bandwidth-showbw) · [DirectAdmin legacy API](https://docs.directadmin.com/developer/api/legacy-api.html)

### Source-panel and billing-module acceptance

1. Capture full and deliberately partial synthetic backups from each supported source build. Include a reseller with two users, overlapping local names under different accounts, nested web rules, a suspended account and a mailbox with stable IMAP identifiers.
2. Record archive members and field types alongside the source version and backup selections. Compare the observed manifest with this map. An unknown member needs a reported disposition. Keep passwords, private keys and message bodies out of manifests.
3. Import twice, export, restore through the source panel and compare the results at the service level. Test a partial reimport against an existing target account with mail and a database.
4. Run WHMCS, Blesta, HostBill, Paymenter and FOSSBilling modules against their original panel and CocoPanel. Record redacted request and response shapes, including UAPI and modern DirectAdmin JSON calls actually used by each version. Record the authenticated role, resulting state, error cases and retry results.

No licensed source-panel round trip or live billing-module run has been recorded. The member inventory establishes documentation coverage. Nested fields, build-specific extensions and module compatibility remain open until exercised.
