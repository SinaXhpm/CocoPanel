# Unprivileged Panel Server (`coco-panel`)

`coco-panel` is the unprivileged Go web API and single-page UI server for CocoPanel. It never runs as root and submits privileged mutations over the root agent's Unix socket (`coco-agent`).

## Features

- **Role-based authentication (`internal/panelauth`):** Argon2id passwords (19 MiB, 2 passes; at most 4 hashed at once). Older PBKDF2 hashes are checked with the standard library and upgraded at the next login. TOTP secrets are sealed with AES-256-GCM (key in `<state>/secrets.key`, or the `panel-secrets.key` systemd credential). Admins and resellers must turn on TOTP before they can do anything else. Each TOTP code works only once. An unknown username takes as long as a wrong password. RFC 6238 TOTP 2FA enrollment/verification, login rate limits with exponential backoff, per-user CIDR allowlists, strict `SameSite=Strict` + `HttpOnly` sessions, constant-time CSRF tokens, and a SHA-256 hash-chained tamper-evident audit log.
- **API & UI (`internal/panelapi` + embedded `web/`):** CSP-strict (`script-src 'self'`), zero-external-dependency UI (~15 KB JS+CSS) supporting cPanel/DirectAdmin terminology search (`Addon Domains`, `Domain Pointers`, `MultiPHP`, `Zone Editor`, `WHMCS`), pre-migration snapshots, domain/DNS management, WHMCS server pairing, and audit verification.
- **Isolation:** Can serve directly over TLS (`MinVersion: TLSv1.2`) on port `2087`/`2083` or behind management nginx via `-systemd-socket` (`X-Coco-Client-IP`).

## Bootstrapping and running

```sh
go build -o coco-panel ./cmd/coco-panel
COCO_PANEL_PASSWORD='StrongAdminPassword!1' ./coco-panel bootstrap \
  -state /var/lib/coco-panel -username admin -role admin -owner root
./coco-panel serve -state /var/lib/coco-panel \
  -listen 127.0.0.1:2087 -cert /etc/coco/panel-chain.pem -key /etc/coco/panel-key.pem \
  -agent-socket /run/coco-agent.sock -identity-dir /var/lib/coco-account-id \
  -acme-webroot /var/lib/coco-acme
```

`-acme-webroot` turns automatic certificates on. The panel writes HTTP-01 answers to `<webroot>/.well-known/acme-challenge/`; the front nginx serves that folder for every domain (agent policy `acme_webroot`, the same path).

## Export account metadata

Run the command as the panel state owner. It writes a gzip-compressed tar archive
to standard output. Choose `cpanel` or `directadmin` for the target layout.

```sh
coco-panel export-metadata -account alice -format cpanel > cpmove-alice.tar.gz
coco-panel export-metadata -account alice -format directadmin > user.seller.alice.tar.gz
```

The archive contains account identity, owner, plan, suspension status, primary
and additional domain names, and mail forwarding rules. Additional domains are
exported as addon domains. Website files, mailbox contents, databases, and
credentials require separate backups.

## SMTP aggregate report delivery

The `ingest-mail-report` subcommand reads one MIME message from standard input.
Configure a Postfix pipe transport in `master.cf` under the unprivileged panel
service user that owns the panel state directory.

```text
coco-report unix - n n - 2 pipe
  user=coco-panel argv=/usr/local/bin/coco-panel ingest-mail-report -account=${nexthop} -recipient=${recipient}
```

Set `coco-report_destination_recipient_limit = 1` in `main.cf`. Add both
addresses to the hosted domain's accepted recipients and route them through
the site's existing Postfix transport map. For account `alice`, the map entries
look like this.

```text
dmarc@example.test   coco-report:alice
tlsrpt@example.test  coco-report:alice
```

Rebuild any indexed maps and reload Postfix after changing its configuration.
The collector checks the envelope address against the managed account and the
domain in the report. It accepts a single XML or JSON report, including gzip
or single-file ZIP attachments, with limits of 2 MiB per message and 1 MiB per
expanded report. Permanent input errors exit with code 65 and storage failures
exit with code 75 for deferred delivery.

## Logins and API tokens

Every account is a login with the account's name and password (also its SSH, SFTP and FTP password). API tokens go in `Authorization: Bearer coco_...` and need no CSRF token.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/users` | any | Admins: every login (`?owner=` filters); resellers: their own and their accounts' logins; users: their own |
| `POST /api/v1/users` | admin, reseller | `{username, role, password, allow_cidr}`. Admins make `admin`, `reseller` or `user` logins; resellers make `user` logins for their own accounts. A `user` login needs an account with its name and sets that account's password |
| `POST /api/v1/users/password` | any | `{username, current_password, new_password}`. Your own needs the current password; admins and resellers set those they manage without it |
| `POST /api/v1/users/action` | admin, reseller | `{username, action, allow_cidr}`: `delete`, `reset-2fa`, `unlock`, `logout`, `revoke-tokens`, `allow-cidr`. Anyone may `logout` their own other sessions |
| `POST /api/v1/users/email` | any | `{username, email, current_password}`: the login's contact address (for resets and notices); your own needs your current password |
| `POST /api/v1/auth/reset/request` | public | `{username}` mails a reset link when the login has an address; the answer is the same either way |
| `POST /api/v1/auth/reset` | public | `{token, new_password}`: the link works once, within 30 minutes; every session ends |
| `POST /api/v1/users/login-link` | admin, reseller | `{username}` returns a `path` that signs in as that login once, within a minute ("log in as"); never for admins |
| `GET /api/v1/auth/link?t=` | public | Spends a login link, sets the session cookie and redirects to the panel |
| `GET /api/v1/tokens` | session | Your API tokens (never the token itself) |
| `POST /api/v1/tokens` | session | `{name, read_only, allow_cidr, expires_days}` (1 to 365, default 90); the token is shown once |
| `POST /api/v1/tokens/revoke` | session | `{name}` |

Tokens cannot call `/api/v1/auth/*`, `/api/v1/tokens*` or `/api/v1/users/password`. Read-only tokens may only use `GET`.

## Billing systems (WHMCS, Blesta, HostBill, Paymenter, FOSSBilling)

The panel serves the WHM API 1 calls billing modules use at `/json-api/` (port 2087) and the DirectAdmin calls at `/CMD_` (port 2222), through the same code as its own API. Accounts made this way appear in the panel and get their login; `create_user_session` returns a one-time login link (single sign-on).

- **Credential:** an admin's or reseller's API token. WHM modules send `Authorization: whm <login>:<token>` (put the token in WHMCS's "API Token" or "Access Hash"); DirectAdmin modules use the login and the token as the password. Read-only tokens may only read.
- **One step:** `POST /api/v1/whmcs/connect {endpoint, identifier, secret, hostname, ip_address, protocol, billing_ip}` adds or updates this server in WHMCS with a new token named `whmcs` (valid a year, limited to `billing_ip` when given).
- **Commands:** WHM `version`, `listpkgs`, `listaccts`, `accountsummary`, `resellerstats`, `domainuserdata`, `listzones`, `dumpzone`, `showbw`, `createacct`, `suspendacct`, `unsuspendacct`, `removeacct`, `changepackage`, `passwd`, `create_user_session`; DirectAdmin `API_LOGIN_TEST`, `API_SHOW_USERS`, `API_ACCOUNT_USER`, `API_SELECT_USERS`, `API_MODIFY_USER`, `API_USER_PASSWD`, `API_PACKAGES_USER` and the other reads. Packages are the agent's plans.

## cPanel's, WHM's and DirectAdmin's addresses and commands

For administrators and scripts that come from those panels; [FAMILIAR.md](../../FAMILIAR.md) is the guide for them.

- **UAPI (`/execute/Module/function`, port 2083):** `Authorization: cpanel <account>:<token>` with a token of the account's own login. Each function is a few calls of the panel's own API with that token, so scope, read-only tokens, feature lists, limits and the audit log apply unchanged (`internal/panelapi/uapi.go`). An unknown function is an error.
- **More of the WHM API (`/json-api/`, port 2087):** `applist`, `gethostname`, `getdomainowner`, `list_users`, `listresellers`, `listsuspended`, `restartservice`, `servicestatus`, `start_autossl_check_for_one_user`, `systemloadavg`, `uapi_cpanel`, and `cpanel` with `cpanel_jsonapi_apiversion=3`. Those about the server are for admins only.
- **Commands:** `whmapi1`, `uapi`, `whmlogin`, `da` and the scripts in `/scripts` are links to `coco-panel`, which goes by the name it was started with (`coco-panel whmapi1 ...` is the same). `coco-panel scripts` lists the scripts. The installer makes the links and replaces nothing.
- **Root on the server:** the commands talk to `/run/coco-panel.sock`. The panel asks the kernel who is at the other end (`SO_PEERCRED`); UID 0 without the `X-Coco-Client-IP` header, which the management web server always adds, acts as an admin named `root` in the audit log, or with `X-Coco-User` as one account. Only such a request can make a login link for an admin.
- **Old addresses:** `/login`, `/cpsess<digits>/...`, `/frontend/...`, `/CMD_LOGIN` and the like redirect to `/`. A password sent there is not read.

`lab/familiar_live.py` checks all of it with the shipped nginx configuration.

## Security endpoints

Every login result goes to stderr as `auth-failure ip=… user=…` or `auth-success …`, and systemd sends it to the journal. [`coco-guard`](../coco-guard/README.md) counts these lines toward bans. Usernames are reduced to `[A-Za-z0-9._@+-]`, so they cannot add fields or lines.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/security/my-ip` | anyone signed in | The block on the caller's own address, if any |
| `POST /api/v1/security/lift` | anyone signed in | Lift an automatic service block on the caller's own address (3 a day). Admins may lift any address. |
| `GET /api/v1/security/overview` | admin | Guard counters, active blocks, sites and logins under attack |
| `GET /api/v1/security/incidents` | admin | Login, WAF and PHP protection events |
| `GET /api/v1/security/overview?account=` | account in scope | One account's incidents, a tally by reason, its names under attack, and the block on the caller's address |
| `GET /api/v1/security/incidents?account=` | account in scope | One account's own events (`since`, `limit`) |
| `GET /api/v1/security/blocklist` | admin | Whether the server's own addresses are on a public mail blocklist (`recheck=1` looks again) |
| `POST /api/v1/security/ban` | admin | Block an address (not the caller's own) |
| `POST /api/v1/security/waf` | admin | ModSecurity/CRS settings through the agent |
| `POST /api/v1/security/php-guard` | admin, reseller | Snuffleupagus policy for an account in scope |
| `POST /api/v1/security/malware/scan` | account in scope | Scan the account's files |
| `POST /api/v1/security/malware/action` | account in scope | `quarantine`, `clean` or `restore` one file |

`serve -guard-socket` sets the guard control socket (default `/run/coco-guard/control.sock`). Every change is written to the audit log.

The guard watches the whole server, so the two listing endpoints answer by role. Without `account=` an admin sees everything; a user sees their own account, and a reseller has to name one of theirs. With `account=` everyone gets the same per-account view, so an admin can see exactly what a customer sees. An event counts for the account whose login, sub-login (`<account>_…`), domain, subdomain or mailbox it names; a mailbox reached through a Dovecot master login (`<address>*<master>`) counts for the address in front of the separator. An event that names no account at all — a brute-force run against `root`, say — is admin-only, as are the server's counters and its ban list, because those name other tenants' logins and sites.

Every six hours the panel asks Spamhaus, SpamCop and PSBL whether the server's own public addresses are listed, and raises an alert while one is (a warning only for Spamhaus' policy list, which is about dynamic ranges rather than spam). Private and loopback addresses are never asked about. The lists answer the spam filter's own resolver (`127.0.0.1:5335`) and refuse shared public ones; a refused or failed query leaves that list unchecked instead of counting as "not listed".

## Account backups

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/backups?account=` | account in scope | Backups and the state of their jobs |
| `POST /api/v1/backups` | account in scope | Start a backup: `format` is `coco`, `cpanel` or `directadmin` |
| `POST /api/v1/backups/restore` | account in scope | `mode` `inspect` checks a backup; `unpack` restores its files, mail and databases into the account ([apps](#apps-nodejs-python-rust-laravel-static-sites-and-containers) afterwards) |
| `GET /api/v1/backups/plan?account=&backup_id=` | account in scope | What a checked backup holds, as the restore planner's report (no hashes or keys, and apps without their variables) |
| `POST /api/v1/backups/settings` | account in scope | `{account, backup_id, parts}` puts the settings of a checked backup back ([below](#settings-in-backups)) |
| `GET /api/v1/backups/settings?account=` | account in scope | The last restore of settings: `running`, and the result of each one |
| `POST /api/v1/backups/delete` | account in scope | Delete a backup |

Backups run in the background on the server; see [coco-backup](../coco-backup/README.md).

### Settings in backups

A restore brings back files, mail and databases. Everything else an CocoPanel backup holds comes back with a second call, after the backup was checked (`inspect`) and its files restored: `POST /api/v1/backups/settings`. Without `parts` it takes all of them:

| Part | What |
|---|---|
| `sites` | The settings of `/api/v1/settings` for each domain (limits, PHP, `www`, rewriting, start pages), and the kind of a redirect |
| `protection` | Protected folders with their users and passwords, hotlink protection, blocked addresses, error pages |
| `senders` | The spam filter's allow and block lists |
| `filters` | Filters and autoreplies of mailboxes; the mailboxes must exist |
| `apps` | Apps of every kind, as [`/api/v1/apps/restore`](#apps-nodejs-python-rust-laravel-static-sites-and-containers) does; then those that run in containers get the images that are not on this server (the action `images`), and each one's `note` says so |
| `git` | Repositories of the Git deployment, with their branch, target folder and webhook; the repository must be among the restored files |

Each setting goes through the same checks as a change in the panel. The answer lists every one with `restored` and, if it did not fit, `error`; one refusal does not stop the others. What the account has and the backup does not name stays as it is. With many sites this takes longer than a request may: the answer then says `running: true`, and `GET` has the result. An account's own login gets back only what its plan lets it change; the rest is in `skipped`.

Only CocoPanel's own format holds these settings. Making a cPanel or DirectAdmin backup lists what it leaves out.

### Uploading a backup

| Endpoint | Who | What |
|---|---|---|
| `POST /api/v1/backups/uploads` | account in scope | `{account, name, size}` starts an upload, or continues the caller's unfinished upload of the same file; replies with `id`, `received` and `chunk_size` |
| `PUT /api/v1/backups/uploads/{id}?offset=N` | the uploader or an admin | The next chunk (at most 16 MiB) as raw bytes; `offset` must equal `received`, otherwise 409 says where to continue |
| `POST /api/v1/backups/uploads/{id}/finish` | the uploader or an admin | Hands the complete file to the agent, which makes it a new backup of the account |
| `DELETE /api/v1/backups/uploads/{id}` | the uploader or an admin | Cancels and removes the file |
| `GET /api/v1/backups/uploads?account=` | account in scope | Unfinished uploads |
| `GET /api/v1/backups/upload-settings` | signed in | `{settings, may_upload, max_bytes, chunk_size}` |
| `POST /api/v1/backups/upload-settings` | admin | `{users_may_upload, user_max_gib, max_gib}` |

`serve -incoming /var/backups/coco-incoming` turns uploads on; the folder belongs to the panel's user and is on the same filesystem as the agent's backup folder. Behind the management nginx, chunks use their own location with a 17 MiB body limit.

### Nightly off-server backups

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/backups/offsite` | admin | Settings (no secrets: `secret_key_set`, `password_set`), the server's SSH key for SFTP, and the last nightly run |
| `POST /api/v1/backups/offsite` | admin | `{enabled, kind: "s3"/"sftp"/"local"/"", path, host, port, user, endpoint, bucket, region, access_key, secret_key, password, server_name, time, keep_daily, keep_weekly, keep_monthly, cpu_percent}`; the agent tests the target first. Empty `secret_key` and `password` keep the saved ones; without a password one is made |
| `POST /api/v1/backups/offsite/run` | admin | Start the nightly run now |
| `POST /api/v1/backups/offsite/recovery` | admin | The repository password and location, for recovery (audited) |
| `GET /api/v1/backups/offsite/snapshots?account=` | account in scope | The account's off-server copies and its last nightly result |
| `POST /api/v1/backups/offsite/fetch` | account in scope | `{account, snapshot_id}` copies one back as a local backup (a `fetch` job) |

To restore after losing the server: install CocoPanel on the new one, enter the same target and password with the old server's name as the server name, and create the accounts again with the same names. Each account's copies then show up, ready to bring back and restore.

## Mail Doctor

`POST /api/v1/email/doctor` `{address, problem: "send" or "receive", other?, hours?}` checks one address on the caller's own domains and returns:
- `verdict`: a headline and the fix;
- `checks`: plain-words results, each with an optional `action` (`unblock-sender`, `allow-sender`, `lift-ban`, `fix-dns`, `mailbox-settings`);
- `messages`: what happened to recent mail, from the mail logs over the last `hours` (24 by default, at most 72).

Recent mail comes from the agent's read-only `trace-mail` action. Without the agent only the quick checks run. Behind NAT, give the server's public addresses with `serve -public-ip=203.0.113.5,2001:db8::5` (the unit reads `COCO_PUBLIC_IPS` from `/etc/coco/panel.env`), so the MX check can tell whether mail is routed here.

## Spam filter lists

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/email/senders?account=` | account in scope | The account's blocked and allowed senders |
| `POST /api/v1/email/senders` | account in scope | `{account, list: "block" or "allow", add: [...], remove: [...]}`; adding to one list removes from the other |
| `GET /api/v1/email/spam-filter` | admin | Server-wide blocklist settings (the Spamhaus key is never returned) |
| `POST /api/v1/email/spam-filter` | admin | `{spamhaus_dqs_key, extra_blocklists, global_allow, global_block}`; omit the key to keep it |

A sender is an address, `@domain` or `domain`; a domain also covers its subdomains. `POST /api/v1/email/policy` keeps the lists when they are left out.

## What an account's owner can do

Owners manage these parts of their account themselves; admins and resellers can do the same for the accounts they manage. Every endpoint takes `account`. Nothing has to be set before an account works: each setting has a default that suits most sites. An error says in plain words what is wrong, and an agent's refusal is passed on as it is.

| Part | Endpoints |
|---|---|
| [Files](#file-manager) | `/api/v1/files`, with trash, search, archives, uploads of any size |
| [Files as a network drive](#web-disk) | `/api/v1/webdisk`, and port 2078 |
| [All settings of a site and of the account](#settings) | `/api/v1/settings` |
| [Cron jobs](#cron-jobs) | `/api/v1/cron` |
| [Databases](#databases) | `/api/v1/databases` |
| [FTP logins](#ftp-logins) | `/api/v1/ftp` |
| [SSH keys](#ssh-keys) | `/api/v1/ssh-keys` |
| [DNS records](#dns-records) | `/api/v1/dns/records` |

Passwords the panel makes are shown once, in the answer that made them. Nobody can look them up later, but a new one takes one request.

## File manager

Every account has a file service of its own (`coco-files`). systemd starts it with the first request and it ends after 90 seconds without one, so an account that does not use its files costs no memory. It runs as the account's user in the account's slice, sees no other home and has no network. Uploads count against the account's disk space from their first byte.

Paths are relative to the home. A name that is not valid UTF-8 also comes as `raw_b64`, which goes back as `path_b64`.

| Endpoint | What |
|---|---|
| `GET /api/v1/files?path=&hidden=&folders=&sort=&desc=&offset=&limit=` | A folder's entries with type, size, permissions and time |
| `GET /api/v1/files/info?path=` | One entry, with its `etag` |
| `GET /api/v1/files/content?path=` | A file as it is, for an editor or a preview. HTML and scripts come as plain text |
| `PUT /api/v1/files/content?path=&conflict=&mode=&mtime=&parents=1` | Saves the request's body as a file of any size. With `If-Match: <etag>` only over the version you read, so two people do not undo each other's work |
| `GET /api/v1/files/download?path=` | A file to save, of any size; an interrupted download continues. A folder, or several `path=`, comes as one zip, made while it is sent |
| `GET /api/v1/files/read`, `POST /api/v1/files/write` | Small pieces as base64, for programs that only speak JSON |
| `POST /api/v1/files/action` | `{op, path or paths, to, ...}`: every change, see below |
| `GET /api/v1/files/search?path=&name=&content=&type=&min_size=&max_size=&after=&before=` | Looks for names (`*.php`) and for text in files |
| `GET /api/v1/files/usage?path=` | What takes the space in a folder, the largest first |
| `GET /api/v1/files/space` | Used and free space and file count of the plan |
| `GET /api/v1/files/archive?path=` | What an archive holds, without unpacking it |
| `GET /api/v1/files/checksum?path=&algorithm=` | `sha256` (default), `sha1` or `md5` |
| `GET /api/v1/files/trash` | Deleted files, with the `id` that restores them |
| `GET /api/v1/files/jobs`, `GET` and `DELETE /api/v1/files/jobs/<id>` | What is still running, its progress and result; `DELETE` stops it |
| `GET` and `POST /api/v1/files/settings` | The owner's preferences (also in [settings](#settings)) |

`op` of `POST /api/v1/files/action`:

| `op` | Fields |
|---|---|
| `mkdir`, `new-file` | `path`, `mode` |
| `rename` | `path`, `name` |
| `copy`, `move` | `paths`, `to`, `into` (`to` is a folder they go into), `conflict` |
| `delete` | `paths`, `permanent`. Goes to the trash unless the owner turned that off |
| `restore`, `empty-trash` | `ids`; `empty-trash` without them empties all of it |
| `chmod` | `paths`, `mode`, or with `recursive` also `file_mode` and `dir_mode` |
| `fix-permissions` | `paths`: files 0644 and folders 0755, all the way down |
| `compress` | `paths`, `to`, `format` (`zip`, `tar`, `tar.gz`, `tar.zst`), `exclude` |
| `extract` | `path`, `to`, `conflict`. Takes the same formats, and tar.bz2. Nothing of an archive lands outside `to` |
| `link` | `path`, `to`: a symbolic link inside the home |

`conflict` says what happens when something is in the way: `fail`, `overwrite`, `skip` or `rename` (keep both). Left out, the owner's preference counts.

An operation that takes longer than 20 seconds (`wait`, at most 50) goes on as a job: the answer is `202` with `job`. Refusals carry a `code`: `not-found`, `exists`, `denied`, `invalid`, `too-large`, `no-space`, `changed`, `busy`, `cancelled`, `unsupported` or `failed`.

Large files also upload in pieces that survive a dropped connection: `POST /api/v1/files/uploads` `{account, dest, size}` answers an `id`, or the unfinished upload of the same file; `PUT /api/v1/files/uploads/<id>?offset=N` sends up to 16 MiB (a wrong offset answers where to continue); `POST .../finish` `{conflict, mode, parents, mtime}` puts the file in its place in one step. `GET` lists unfinished uploads, `DELETE` cancels one. They are forgotten after two days.

## Web Disk

An account's files as a network drive in Windows, macOS, Linux and phones, over WebDAV on port 2078 with the server's certificate, as on cPanel. Each device or person gets a login of its own, for the whole home or one folder, for reading only if wanted.

- `GET /api/v1/webdisk?account=`: the logins, when each was last used, the address, and the steps to connect per system.
- `POST /api/v1/webdisk` `{account, op, login, folder, read_only}`: `op` is `add`, `change`, `password` or `delete`. `laptop` becomes the login `alice_laptop`. A folder that does not exist is made.

Systems refuse a password to a server whose certificate they do not trust, so let the panel get a certificate for its hostname first (`/api/v1/ssl/host`). Windows itself opens files of up to 50 MB this way; WinSCP and Cyberduck have no such limit. The `web-disk` feature of a plan turns it off. Firewalls need port 2078 open; the panel's own does that by itself.

## Settings

`GET /api/v1/settings?account=&domain=` lists every setting of a domain (the main one if left out) and of the account in groups, each with `title`, `help`, `type`, the values it may have, its `default` and its `value`. A program can show them without knowing any of them. `more` names the parts of the panel with settings of their own.

`POST /api/v1/settings` `{account, domain, set: {name: value}, reset: [names]}` changes the named ones and answers with all of them. `"domain": "*"` means every domain that has the setting. Everything is checked before anything changes.

| Group | Settings |
|---|---|
| Address | `www` (both, www or bare), `force_https`; for redirect domains `redirect_target`, `redirect_status` |
| Website | `docroot`, `rewrite` (auto, single-page, off), `index_files`, `directory_listing`, `max_upload_mib`, `max_seconds`, `cache_days`, `compress` |
| PHP | `php_version` and `php.*`: `memory_limit`, `max_input_vars`, `max_file_uploads`, `display_errors`, `error_reporting`, `date.timezone`, `session.gc_maxlifetime`, `allow_url_fopen`, `short_open_tag` |
| File manager | `files.*`: start folder, hidden files, order, trash and how long it keeps files, what happens on conflicts, permissions of new files, folders to leave out of searches |
| SSH and SFTP | `access.shell` (none, sftp, jailed; at most what the plan allows), `access.ssh_keys_only` |

## Cron jobs

- `GET /api/v1/cron?account=`: the jobs, the schedule in words, when each last ran and how it ended, and when it runs next.
- `POST /api/v1/cron` `{account, op, name, schedule, command, rename}`: `op` is `add`, `change`, `delete` or `run` (now).
- `GET /api/v1/cron/log?account=&name=`: what a job printed lately.

`schedule` is written as in crontab (`*/5 * * * *`, `@daily`) or as systemd does (`Mon *-*-* 03:00`). `command` is a command line: `php` is the account's PHP, also under the names other panels use (`/usr/local/bin/ea-php81`), `~` the home, and `> /dev/null 2>&1` is dropped because the output is kept. A line with pipes, `&&` or `$NAMES` runs in a shell, so lines from another server's crontab work as they are.

## Databases

- `GET /api/v1/databases?account=`: the databases, how many the plan allows, how programs connect, and whether this server has databases at all (`available`).
- `POST /api/v1/databases` `{account, op, name, engine, password, host}`: `op` is `add`, `password` (a new one) or `delete`.

`add` makes the database, a user of the same name and a password. `shop` becomes `alice_shop`; `engine` is `mariadb` (default) or `postgresql`.

## FTP logins

The account's own name and password open its home over FTP, and change with the account. Further logins have a password of their own and are locked into one folder.

- `GET /api/v1/ftp?account=`: the logins, how to connect, and whether this server has FTP (`available`).
- `POST /api/v1/ftp` `{account, op, login, folder, quota_mib, password}`: `op` is `add`, `change`, `password` or `delete`. `designer` becomes `designer@<main domain>`, with `public_html` as its folder unless another is named.

Connections have to be encrypted (FTP over TLS). Suspending an account closes all its logins.

## SSH keys

- `GET /api/v1/ssh-keys?account=`: the keys in `~/.ssh/authorized_keys`, and what the account may do over SSH.
- `POST /api/v1/ssh-keys` `{account, op, key, name, fingerprint}`: `op` is `add` (a public key), `generate` (a new pair; the private key is shown once and not kept) or `delete`. Lines the panel does not understand stay as they are.

## DNS records

- `GET /api/v1/dns/records?account=&domain=`: the domain's records as the name server has them now, each with an `id`, and the types with an example.
- `POST /api/v1/dns/records` `{account, domain, op, id, name, type, ttl, value, priority}`: `op` is `add`, `change` (what is left out stays) or `delete`.

`name` is below the domain, such as `www`; `@` is the domain itself. Types are A, AAAA, CNAME, MX, TXT, SRV, CAA, NS and TLSA; a long TXT value is split as DNS needs it. A value that cannot work is refused with the reason, such as a CNAME beside other records. Records that are not touched stay exactly as they are, the serial grows, secondaries are told, and signed zones are signed again. The `dns` feature of a plan turns it off.

## Terminal

For accounts whose plan has a shell (`jailed`), the panel opens the account's shell in the browser:

1. `POST /api/v1/terminal` `{account, cols, rows}` (signed in; API tokens cannot) answers a `ticket` and a `path`. The ticket works once, from the same address, within 30 seconds.
2. Open a WebSocket to `path` from a page of the panel itself: another site's origin is refused. Send JSON text: `{"i": "keys typed"}` or `{"r": [cols, rows]}`. The output comes back as binary frames.

The panel logs in to this server's sshd as the account, with an ed25519 key it makes for the session and the server's own host key pinned. The agent writes that key to `/etc/coco/terminal-keys/<account>` (root only) with `restrict,pty`, `from="127.0.0.1,::1"` and an `expiry-time` three minutes ahead. So the account's SSH rules and jail apply as for any SSH login. Sessions close after 30 minutes without activity and after 8 hours. Opening and closing are audited. Accounts made before this release get the sshd setting at their next change, or at once with `coco-agent -reconcile`. The `terminal` feature of a plan turns it off.

## Apps: Node.js, Python, Rust, Laravel, static sites and containers

| Endpoint | What |
|---|---|
| `GET /api/v1/apps?account=` | The account's apps (at most 10) with their `state`, the `reason` when one does not run, `usage`, `address`, `restarts` and `parts` (workers, scheduler, WebSockets, services) |
| `POST /api/v1/apps` | `{account, op: "save", app}` adds or changes an app (by name); `{account, op: "delete", name}` removes one |
| `POST /api/v1/apps/action` | `{account, name, action}`: `start`, `stop`, `restart`, `install`, `images`, `run` with a command in `args`, or `fix-ownership` |
| `POST /api/v1/apps/compose` | `{account, name, domain, path, service, port, file, variables}` reads a Docker Compose file and answers with the `app` it makes and `notes` on what it leaves out. Save that app as usual. |
| `GET` and `POST /api/v1/apps/registries` | Logins for private images: `{account, op: "save", registry, username, password}`, or `op: "delete"`. Passwords are never shown. |
| `POST /api/v1/apps/restore` | `{account, backup_id, names}` sets up the apps of a checked backup again: all of them, or those in `names` |
| `GET /api/v1/apps/install?account=&name=` | `running`, `exit` and the end of the install log; `exit` is null when time or memory ran out before it could be written |
| `GET /api/v1/apps/run?account=&name=` | The same for the last `run` or `fix-ownership` |
| `GET /api/v1/apps/logs?account=&name=` | The last 200 log `lines` of the app's services and, for Laravel, the end of the project's own log (`laravel`) |

A Next.js project takes this much:

```json
{"account": "alice", "op": "save",
 "app": {"name": "shop", "kind": "node", "root": "apps/shop", "domain": "shop.example.com", "enabled": true}}
```

Then `install`. For a framework that needs a newer Node.js than the server's, add `"version": "24"`.

An app is `{name, kind, root, startup, domain, path, env, enabled}`, and as needed `listen`, `args`, `workers` and `limits`:

- `root` is the app's folder in the home. The account's web server passes `path` (`/`, or for example `/api` with everything below `/api/`) of `domain` to the app, WebSockets included, with `X-Forwarded-Proto`.
- Without a `domain` only the account's own programs reach the app, at its `address`: a bot, or a Redis for the account.
- `PORT` tells the app where to listen. `listen: "socket"` gives the path of a Unix socket (by default for a Node.js startup file and for Python); `listen: "port"` gives a TCP port of the app's own on `127.0.0.1` (by default for Node.js frameworks, Rust and containers). An app keeps its port, and no other account can connect to it or answer on it. A socket is the stronger choice when your framework can use one: a port can still be occupied by another account's program for a moment while the app restarts.
- `env` holds extra variables. They are kept in files other accounts cannot read, never in the unit.
- `workers` are background programs, kept running: `[{name: "queue", run: ["queue:work", "--tries=3"], processes: 2}]`, at most 20 processes per account.
- `install` fetches the dependencies, builds the app and, when that went well, restarts it. A project with a file `coco-build.sh` runs that instead of the usual steps (not for static sites).
- `run` and `workers` start, by kind: an artisan command; a `.js` file or an npm script; a `.py` file or a program of the virtual environment; a Rust program; any command of the image.

**Limits.** Every app has its own inside the account's plan: `limits: {memory_mib, cpu_percent, processes}` for all its parts together (100 is one CPU). What is not set is the memory at which the kernel starts to slow down the whole account (the plan's `MemoryHighMiB`), the plan's CPU and three quarters of its processes. So an app that leaks memory, starts processes without end or writes logs without end is stopped and started again by itself, and the account's other apps and sites go on. `usage` shows what an app uses, how often it ran out of memory (`out_of_memory`) and how often it was slowed down (`cpu_throttled`). Builds have the whole plan, but step back behind running sites. When the whole account runs out of memory, the kernel ends builds before apps, and apps before the sites' PHP and web server.

Each part of an app is a service of the account's user in the app's slice, sandboxed like the account's PHP, and restarted when it fails. Apps stop while the account is suspended and go away with their domain. Jobs run as the account's user and write `.coco-install.log` and `.coco-run.log` in the app's folder. The installer's full profile adds Node.js, gunicorn, Composer, Cargo and Podman. The `apps` feature of a plan turns all of this off for the account's own login.

**Backups.** A backup in CocoPanel's own format keeps the apps: their files are in the home, their settings (with `env`, as you set it) in `account.json`. A restore brings back the files and starts running apps again with them. To get the settings back too, check the backup (`mode: "inspect"`), restore its files, then call `/api/v1/apps/restore` (with containers, call it first: some files belong to users that only a container app has). Every app is checked against this server again and the answer has one entry for each: `{name, restored, replaced, error}`. One that does not fit (a domain the account does not have, a PHP version that is not installed) does not hold back the others, and an app with the same name gets the settings of the backup. A backup holds no images: on another server, apps that run in containers need the action `images` once their files are back. [`/api/v1/backups/settings`](#settings-in-backups) does that by itself for the apps it puts back. Moving an account with `coco-panel migrate -from local` does all of this by itself, and its report says for each app whether its images came. On a server with another Debian version, or under another account name, run `install` again: compiled programs and Python environments belong to the place where they were made. cPanel and DirectAdmin backups have no place for apps; making one with apps in the account says so.

**Node.js** (`kind: "node"`) starts, by `startup`:

- nothing: what the framework built. Next.js (also with `output: "standalone"`), Nuxt, Nitro, TanStack Start, SolidStart, Analog, SvelteKit (`adapter-node`), Astro (`@astrojs/node`, standalone), React Router, Remix, Angular SSR and NestJS are found by their output; otherwise the `start` script, unless it is a development server, or `server.js`, `index.js` or `app.js`. The log says what was started. Angular answers only the names it is told: it gets the app's domain, and others go into `NG_ALLOWED_HOSTS` in `env`.
- a script of `package.json`, such as `start:prod`.
- a `.js` file under `root`, with `args`. Node's `listen()` takes the path of a socket in `PORT` as it is.

`install` uses npm, pnpm, yarn or bun, by `packageManager` in `package.json` or the lock file, then runs the `build` script. It fetches them itself, npm 10 included: Debian's npm 9 fails on some current projects. The variables in `env` are there for the build (`NEXT_PUBLIC_...`). While it builds, the old version runs on, though a page may miss a file; when the build fails, everything goes back to how it was. A small Next.js project builds in a plan of 512 MiB; a large one takes more. When the memory runs out the log says so: then build elsewhere and upload the result, or use an image.

`version` (`"24"`, `"22.12"`) runs the project in the official image `node:<version>-slim`. Debian's own Node.js is 20, which is enough for Next.js 16 and NestJS, while current Nuxt, Astro, SvelteKit, React Router and Angular want 22 or newer. Such an app sees only its own folder and its `volumes`, not the whole home. The image has no compilers: a project that has to compile a package puts `apt-get update && apt-get install -y python3 make g++` and its usual steps into `coco-build.sh`.

**Static sites** (`kind: "static"`) are files that the account's web server answers with; nothing runs for them. `install` builds the project (Vite, Docusaurus, VitePress, Angular, Gatsby, a Next.js export) and publishes the folder in `startup`, or `dist`, `build`, `out` and the like, all at once: until a build succeeds, visitors get the last one. An address that is no file gets the site's `404.html`, or `index.html` for a single-page app. Hidden files are never sent.

**Containers** (`kind: "container"`) run any image of Docker Hub or another registry with rootless Podman, or one that `install` builds from the `Dockerfile` in `root`:

```json
{"name": "blog", "kind": "container", "root": "apps/blog", "domain": "blog.example.com", "enabled": true,
 "image": "ghost:5", "port": 2368, "env": {"url": "https://blog.example.com", "database__connection__host": "db"},
 "volumes": [{"from": "content", "to": "/var/lib/ghost/content"}],
 "services": [{"name": "db", "image": "mysql:8.4", "env": {"MYSQL_ROOT_PASSWORD": "..."},
               "volumes": [{"from": "db", "to": "/var/lib/mysql"}], "limits": {"memory_mib": 512}}]}
```

- `port` is where the program in the image listens; it is in `PORT` too. Nobody reaches it but the account's web server and the account's own programs.
- `args` run instead of the image's command and `entrypoint` instead of its entry point; `user` and `workdir` change what the image says.
- `volumes` are folders or files of the app (`content`, or `.` for all of it) or of the home (`~/uploads`); nothing else of the server can be given to a container. One that is not there yet starts with what the image has in its place. Everything that is not in a volume is gone after a restart.
- `services` run beside the app, at most 5, and have the names they are reached by. An app's containers share one address, so two of them cannot listen on the same port.
- `host.docker.internal` is the server: the account's databases at `127.0.0.1` are `host.docker.internal` in a container.
- `install` gets the images again, or builds, and restarts the app; a service such as its database starts again only when its image is new. A tag such as `ghost:5` gives you its newest version then, and not before.
- `images` gets only the images that are not on this server, as after a restore on another one, and then starts the app. Nothing is built again but an image of the app's own Dockerfile, so the app runs what it ran before. It works for a Node.js or Python app with a `version` too, and its log is the install log.
- Root in a container is the account's own user. Programs with another user, such as a database, own the files they write; `fix-ownership` gives those in the app's folders to the account, so that the file manager can change or delete them. Deleting the app does the same.
- `run` gives a command a container of its own, with the app's image, variables, folders and network.

A plan says how many containers an account may have (`MaxContainers`; an app, each of its services and each of its worker processes is one, and 0 means none) and how much space its images may take before no more are fetched (`MaxContainerStorageMiB`). Images count against the disk space and the number of files as well, and are not in backups. The plans that come with the panel allow 2 and 8 containers; plans saved before this version have none until you set it. `"RegistryMirrors": {"docker.io": ["mirror.example.com"]}` in `/etc/coco/agent.json` names other places to get images from, for servers that reach Docker Hub slowly, too often or not at all; `coco-agent -reconcile` gives a change to accounts that have containers already. A server moved to does not have those of the old one, so name them before the move.

A backup copies the files of containers while they run. A database in a container may not survive that: have it write a dump of its own before the backup, or use the account's MariaDB or PostgreSQL. A restore stops the account's containers while it replaces their files.

**Docker Compose.** Most software that comes as containers comes with a `compose.yaml`. Send its text in `file`, with the values it leaves open in `variables` (`${DB_PASSWORD}`), and `service` and `port` if it is not clear which one answers visitors and where. Named volumes become folders in the app's folder (`volumes/<name>`). Privileges, devices, the server's own files and its network are left out, and `notes` says so.

**Python** (`kind: "python"`) runs gunicorn with `startup` as `module:callable` (for example `app:app`), from the app's `.venv` when there is one. `args` are further options of gunicorn, such as `["-k", "uvicorn.workers.UvicornWorker"]` for FastAPI. `version` (`"3.14"`) runs the project in the official image of that version, as for Node.js.

**Rust** (`kind: "rust"`) runs `startup` with `args`. `startup` is the program Cargo builds (`shop`) or the path of one built elsewhere (`bin/shop`); a folder without `Cargo.toml` needs no build.

- `install` runs `cargo build --release`, for up to an hour, with one compiler process for each GiB of the plan's memory. Large projects need more memory than small plans have: build those elsewhere and upload the program.
- A Rust toolchain in the account's home (rustup) is used before the server's, which is Debian's.
- Axum, Actix Web, Warp, Poem and Salvo listen where your code says: `127.0.0.1` and the port in `PORT`.
- Rocket, Leptos and Dioxus find their address by themselves (`ROCKET_ADDRESS`, `ROCKET_PORT`, `LEPTOS_SITE_ADDR`, `IP`). Leptos also needs `LEPTOS_OUTPUT_NAME` in `env`, and `cargo leptos build --release` in `coco-build.sh`.
- Loco: `args: ["start"]`, `LOCO_ENV=production` in `env`, and `port: {{ get_env(name="PORT", default="5150") }}` in `config/production.yaml`.

**Laravel** (`kind: "laravel"`) answers a whole domain or subdomain from the project's `public` folder, through PHP-FPM with the domain's PHP version or the app's own `php`. There is no `startup`, and settings belong in the project's `.env`.

- `install` runs `composer install`, makes `.env` and the key when they are missing (set up for production), links the storage folder, builds the assets when `package.json` has a `build` script, and caches settings and routes. In an empty folder it makes a new Laravel project first.
- After a change in `.env`, run `["optimize"]` (or install again): Laravel reads its cached settings.
- `migrate: true` runs database migrations on every install. Without it, use `run` with `["migrate", "--force"]`.
- `scheduler: true` runs the scheduled tasks every minute; `workers` run the queue.
- `stop` ends the workers, scheduler and WebSockets; the pages stay. As with every app, it lasts until the account's settings change, the panel is updated or the server restarts; `enabled: false` keeps an app off. `run` with `["down"]` puts the site in maintenance mode.
- `websockets: true` runs Reverb (`laravel/reverb` must be installed) at `/app/` and `/apps/` of the domain; browsers and `.env` use the domain itself (`REVERB_HOST`, `REVERB_PORT=443`, `REVERB_SCHEME=https`).
- `run` takes any artisan command: `["up"]`, `["queue:retry", "all"]`, `["migrate:status"]`.

## Git deployment

`GET /api/v1/git?account=` lists an account's repositories (at most 20): `id`, `path`, `url`, `branch`, `target`, `auto_deploy`, `app`, `webhook`, `commit`, `subject`, `date`, `deployed`, `last_error`.

`POST /api/v1/git` takes `{account, op, ...}`:

| `op` | Fields | What |
|---|---|---|
| `key` | | The account's SSH deploy key (made once). Add it to the repository as a read-only deploy key. |
| `clone` | `url`, `path`, `branch` | Clones into a folder of the home. `https://...`, `ssh://...` or `git@host:path` only; no password in the address. |
| `pull` | `id` | Fetches and fast-forwards; then deploys when `auto_deploy` is on. |
| `deploy` | `id` | Puts the files of `branch` (or the checked-out one) into `target`. Files gone from the branch stay. |
| `status` | `id` | Reads the current commit again. |
| `settings` | `id`, `branch`, `target`, `auto_deploy`, `app` | `target` is a folder outside the repository, such as `public_html`. `app` names one of the account's apps: it is installed and restarted when a pull or deploy brings new files. For that, clone the repository into the app's folder. |
| `webhook` | `id`, `off` | A new webhook address, shown only once; `off: true` removes it. |
| `remove` | `id` | Forgets the repository; its files stay. |

The webhook address (`POST /api/v1/git/hook/<account>/<id>/<key>`) answers at once and pulls (and deploys) in the background. Every step runs as the account's user and must finish within 50 seconds.

## Logs and visitor statistics

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/logs?account=&kind=&lines=` | account in scope | The last lines (at most 1000) of the `access`, `error` or `php` log |
| `GET /api/v1/stats?account=&domain=&days=` | account in scope | `days` (requests, visitors, bytes), `top_pages`, `top_referrers`, `statuses`: from the last two access logs, or with `days` (1 to 400) from the history and today's log |

Each night, just before an account's logs are rotated, the agent sums the day's access log per domain and day into a history kept by root (`/var/lib/coco/web-stats`, 400 days). It reads the log as the account's user. Visitors are distinct addresses per day's log.

`GET /api/v1/stats/resources?account=&range=day|week|month` gives the account's history in 5-minute, 1-hour or 6-hour points: `cpu_percent` (of one core), `mem_bytes`, `io_read_bps`, `io_write_bps`, `pids`, `disk_bytes`, `traffic_bytes`.

`GET /api/v1/stats/server?range=day|week|month` (admin) gives the server's own: `load1`, `cpu_percent` (of all `cpus`), `mem_used_bytes` and `mem_total_bytes`, `swap_used_bytes`, `net_rx_bps` and `net_tx_bps` (real interfaces only), `tasks`, `mail_queue` and `disk_percent` (the fullest filesystem). Both are kept for a month.

## Web settings per domain

`GET /api/v1/web/settings?account=&domain=` and `POST /api/v1/web/settings` (replaces them):

```json
{"account": "alice", "domain": "shop.example",
 "protected_dirs": [{"path": "/admin", "realm": "Staff only",
                     "users": [{"name": "ana", "password": "..."}, {"name": "ben"}]}],
 "hotlink": {"extensions": ["jpg", "png"], "allowed_sites": ["*.cdn.example"], "allow_direct": true},
 "deny_ips": ["198.51.100.7", "2001:db8::/32"],
 "error_pages": [{"code": 404, "path": "/404.html"}]}
```

A user without `password` keeps its current one. `path` `/` protects the whole site. Passwords are never returned or stored by the panel. On a site with an `index.php`, missing pages go to that file, so a page for 404 is shown only after the site's setting `rewrite` is `off`.

## Plans and reseller limits

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/plans` | admin, reseller | Every plan with all its fields (resellers: the plans they may use) |
| `POST /api/v1/plans` | admin | `{name, plan}`: adds or changes a plan; `plan` holds the agent's field names (`DiskMiB`, `MemoryMaxMiB`, `MaxMailboxes`, `MonthlyTrafficMiB`, `TrafficOver`, ...). Accounts on it get the change in the background (`applying`) |
| `POST /api/v1/plans/delete` | admin | `{name}`: only a plan no account uses, never the last |
| `GET /api/v1/resellers/limits?reseller=` | admin, reseller | `{limits: {max_accounts, max_disk_mib, plans}, used: {accounts, disk_mib}}` |
| `POST /api/v1/resellers/limits` | admin | `{reseller, max_accounts, max_disk_mib, plans}`; 0 or an empty list means no limit. Checked when the reseller (or its billing system) creates an account or changes a plan |
| `GET /api/v1/plans/features` | anyone signed in | The features a plan can leave out: `files`, `web-disk`, `git`, `apps`, `backups`, `logs`, `web-settings`, `dns`, `processes`, `terminal`, `api-tokens`, `ai` |

A plan's `DisabledFeatures` (cPanel's feature lists) keep its accounts' own logins from those parts of the panel; `api-tokens` also stops the account's existing tokens. Admins and resellers still manage them for the account. `GET /api/v1/auth/me` lists them as `disabled_features`. Mail, databases, cron jobs, domains and SSH have their own limits in the plan (`MaxMailboxes`, `MaxDatabases`, `MaxCronJobs`, `MaxDomains`, `MaxShell`).

## Services and processes

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/system/services` | admin | State of each hosting service: `unit`, `load`, `active`, `sub`, `since`, `memory_bytes`, `restarts` |
| `POST /api/v1/system/services` | admin | `{unit, action}`: `start`, `stop`, `restart` or `reload`. nginx configurations are checked first; the management web server and SSH cannot be stopped |
| `GET /api/v1/system/services/logs?unit=&lines=` | admin | The last lines of the service's log (at most 500) |
| `GET /api/v1/system/processes?account=` | any | The busiest processes: all (admins, without `account`) or one account's |
| `POST /api/v1/system/processes/kill` | any | `{pid, account}` stops a process of a hosting account; users and resellers only their own accounts' |

## DNS

| Endpoint | Who | What |
|---|---|---|
| `GET/POST /api/v1/dns/settings` | admin, reseller | `{nameservers}`: the server's (admin) or a reseller's own (an empty list removes them); at least two |
| `POST /api/v1/dns/zone/default` | account in scope | `{account, domain}` makes the domain's zone from the template when it has none |
| `GET /api/v1/dns/dnssec?account=&domain=` | account in scope | The DS records to give the registrar, and `registrar`: `status` (`published`, `missing`, `mismatch`, `none` or `unknown`) and the `parent_ds` it publishes |
| `POST /api/v1/dns/dnssec` | account in scope | `{account, domain, enabled}` signs the zone or stops; answers the DS records |
| `GET/POST /api/v1/dns/transfers` | admin | `{secondaries, catalog, tsig}`: zone transfers to secondary name servers (see below) |

New accounts and addon domains get their zone automatically once name servers are set: SOA, NS, CAA (the authorities the panel uses), A/AAAA, MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, `www` and the mail service names.

Every zone change gets a newer SOA serial than the one in use (RFC 1982 order, today's `YYYYMMDD01` at least), so secondaries never miss one.

The alerts check signed zones, and zones whose DNSSEC was turned off, against the DS records their registrar publishes (with `dig`, through the server's resolver, each zone every six hours). Two cases make a domain unreachable for validating resolvers and raise a critical alert, also mailed to the account's owner: a DS that matches none of the zone's keys (as after a restore, which makes new keys), and a DS left at the registrar after DNSSEC was turned off.

### Secondary name servers

`POST /api/v1/dns/transfers` with `secondaries` (up to 10 addresses) makes PowerDNS a primary: those servers may copy every zone (AXFR) and are told of each change at once (NOTIFY). PowerDNS restarts only when that list changes; the zones follow in the background (`applying`).

- `catalog`, such as `catalog.invalid`, lists every zone in a catalog zone (RFC 9432). A secondary that consumes it (PowerDNS 4.7+, BIND 9.18+, Knot) adds and drops zones by itself; otherwise add each zone on the secondary by hand.
- `tsig: true` makes a TSIG key (`coco-transfer`, `hmac-sha256`) and answers it as `tsig_key`; send the same settings again to see it again. Secondaries with the key may transfer from any address. Each secondary needs it, because change notices are signed with it and a secondary without the key ignores them.
- Signed zones get PowerDNS's `SOA-EDIT` `INCEPTION-INCREMENT`, so the served serial moves with each week's signatures and secondaries copy them before the old ones expire.

Checked with two PowerDNS 4.9 servers: zones added and dropped through the catalog, changes copied within seconds, TSIG transfers from an address outside the list.

## Email routing

`GET /api/v1/email/routing?account=` lists each domain's route; `POST /api/v1/email/routing {account, domain, mode}` sets it. `mode` is `auto` (the default: follow the domain's MX, checked every 6 hours), `local` or `remote`. A remote domain (for example on Google Workspace) is not a local mail domain, so mail sent from this server follows its MX instead of landing in an unused local mailbox. `auto` picks local when the domain's best MX points to this server or it has no MX, remote when it points elsewhere or is a null MX, and changes nothing while DNS cannot answer.

Forwarded mail keeps passing SPF: postsrsd rewrites foreign envelope senders to this host (SRS) and maps bounces back; hosted domains keep their senders.

## Mail filters and autoreply

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/email/filters?email=` | mailbox's account in scope | The mailbox's rules and autoreply |
| `POST /api/v1/email/filters` | mailbox's account in scope | `{email, filters: {Rules: [...], Autoreply?}}` replaces them; empty rules and no autoreply removes the script |

A rule is `{Field: from, to, subject or body, Op: contains or is, Value, Action: move, copy, forward, forward-copy, discard or mark-read, Target}`; `Target` is a folder or an address. At most 50 rules. The autoreply is `{Enabled, Subject, Message, Days, Start?, End?}` with dates as `YYYY-MM-DD`. Deleting a mailbox removes its filters.

## Webmail and mail import

| Endpoint | Who | What |
|---|---|---|
| `POST /api/v1/email/webmail-sso` | mailbox's account in scope | `{account, email}` returns `{url, expires_in}`: webmail on the same host, opened for that mailbox without its password |
| `POST /api/v1/email/import` | mailbox's account in scope | `{account, email, host, port?, security?, user, password, folder?, allow_untrusted?, force?}` starts a copy from another provider and returns `{job, state}` |
| `GET /api/v1/email/import?account=` | account in scope | The account's imports, running and finished in the last week |

The panel keeps only Dovecot's hash of a mailbox password, so it cannot log a mailbox in itself. `webmail-sso` asks the agent for a one-time ticket instead: the browser carries the ticket's name, it works once, and it expires in seconds. The link keeps the host the browser is already talking to, so the certificate it has accepted stays the right one.

An import logs in to the old server as an ordinary mail client and reads it; nothing is written there. `security` is `imaps` (the default, port 993), `starttls` (143), or `plain`, which is refused unless the old server is this one — it would hand the mailbox's password to anyone on the way. `allow_untrusted` accepts a certificate no authority vouches for; the login still travels encrypted, but it is no longer proof of which server answered. `folder` copies one folder and what is below it instead of the whole mailbox. The copy makes the local mailbox a copy of the old one, so an import into a mailbox that already holds mail is refused until `force` is set.

The password goes to the agent for that one request. It is not stored, not logged, and not audited: the audit entry says which mailbox was filled from which server, nothing more. An import of a large mailbox takes hours; `GET` reports `state` (`queued`, `running`, `done`, `failed`), when it started and finished, how many messages the mailbox holds, and a plain reason when it failed.

## Certificates

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/ssl?account=` | account in scope | Each domain's certificate: `state` (`none`, `issuing`, `ok`, `failed`), CA, names, expiry, next renewal, last error |
| `POST /api/v1/ssl/issue` | account in scope | `{account, domain, wildcard}` gets a certificate in the background (202); at most 10 requests an hour per user, not again within a day of a successful one. `wildcard` adds `*.<domain>`, checked over DNS: the domain's zone must be hosted here and its name servers must be this server's. Renewals keep the choice |
| `GET /api/v1/ssl/host` | admin | The server certificate: `{hostname, auto, certificate: {extra_names, names, skipped, state, ca, not_after, renew_at, last_error}}` |
| `POST /api/v1/ssl/host` | admin | `{extra_names: [...]}`: up to 10 more names, such as the panel's address |
| `POST /api/v1/ssl/host/issue` | admin | Gets the server certificate now (202); it also comes by itself and renews |
| `GET /api/v1/ssl/settings` | admin | `{enabled, order, cas: [{id, name, needs_eab, www_only, steps, eab_set}], available}` |
| `POST /api/v1/ssl/settings` | admin | `{enabled, order: [ca ids], eab: {ca: {kid, hmac_key}}, clear_eab: [ca ids]}`; EAB keys are never returned |

Adding a domain or an account starts a request by itself. Every 6 hours the panel renews what is due, warns in the audit log 14 days before a certificate expires, and forgets domains that are gone. Uploaded certificates (`POST /api/v1/domains` with `action: "tls"`) are not renewed. Pebble tests: set `COCO_PEBBLE_BIN` and `COCO_PEBBLE_SRC` (see `internal/acmeissue/acmetest`) and run `go test -p 1 ./internal/acmeissue/... ./internal/panelapi`.

## Usage and bandwidth

The panel reads each account's disk, database and traffic use from the agent (`account-usage`, cached 4 minutes) for monitoring, alerts and billing systems. A plan's `MonthlyTrafficMiB` and `TrafficOver` (`notify`, `throttle` or `block`) decide what happens when an account uses its month's traffic: the agent's usage timer slows the site down or shows "509 Bandwidth Limit Exceeded" until the counters reset next month.

## Alerts

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/alerts` | admin | Open problems (most severe first), those solved in the last week, and how the last report was delivered |
| `GET /api/v1/alerts?account=` | account in scope | That account's own problems, open and solved in the last week |
| `POST /api/v1/alerts/check` | admin | Check now instead of waiting for the next 5-minute round |
| `POST /api/v1/alerts/test` | admin | A test message on every channel; replies with each channel's result |
| `GET /api/v1/alerts/settings` | admin | Settings; secrets only as `*_set` flags |
| `POST /api/v1/alerts/settings` | admin | `{enabled, emails, mail_via: "server"/"smtp", smtp_host, smtp_port, smtp_security: "starttls"/"tls"/"none", smtp_user, smtp_password, smtp_from, telegram_token, telegram_chat, webhook_url, webhook_secret, daily_summary, summary_hour, disk_warn, disk_high, disk_critical, mail_queue_max, reminder_hours}`; empty secrets keep the saved ones |

Webhooks receive `{"server", "kind": "alerts"/"summary"/"test", "opened", "worse", "reminders", "resolved", "open", "subject", "text"}`; with a secret, `X-Coco-Signature: sha256=<hex HMAC-SHA256 of the body>`. Disk, service and mail-queue data come from the agent's read-only `host-health` action; mail through this server uses its `send-alert-mail` action.

The guard adds an alert for every login or site many addresses are attacking at once, and one if the guard itself stops answering. A problem that belongs to an account — its traffic, its quota, one of its certificates, DNSSEC for one of its domains, or an attack on one of its logins — is mailed to that account and to its reseller, each addressed on its own so neither sees the other's address. The server's own problems (disk, services, the mail queue, the backup, the agent, the guard) and the delivery record stay with the admin, and `?account=` never shows them.

## AI assistant

Admins, resellers and account owners can ask an AI assistant (Claude, by Anthropic) about their hosting and let it make routine changes. It has no powers of its own: each of its tools is one fixed call to this API, made in-process as the person who chats, so the usual checks decide what it may see and do (the account's scope, the plan's features, the role). An account's owner never names an account: the tools work on their own. Every change waits for that person's approval, with a line the panel writes from the change itself (never the model's words) and, for files, a diff. Tools that read run at once. Passwords, logins, API tokens, the terminal, restoring or deleting backups, creating or terminating accounts, plans and the server's own security settings are not tools at all.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/ai` | any | Whether this login may use the assistant (`enabled`, `access`, `reason` if not), the model, this month's `usage` and `limit`, and a `notice` to show before the first message |
| `GET /api/v1/ai/settings` | admin | Settings; the key only as `api_key_set` |
| `POST /api/v1/ai/settings` | admin | `{enabled, api_key, clear_api_key, model, effort, base_url, proxy_url, access: {admin, reseller, user: off/read/change}, monthly_units: {admin, reseller, user}, server_monthly_units, retention_days}`; fields left out stay; an empty `api_key` keeps the saved one |
| `POST /api/v1/ai/settings/check` | admin | Asks the provider about the model with the saved key (free); a wrong key or model is explained |
| `GET /api/v1/ai/usage?month=YYYY-MM` | any | Requests, tokens and units of the month: one's own, or every login's and the total (admin) |
| `GET /api/v1/ai/conversations` | signed in | This login's conversations, newest first |
| `POST /api/v1/ai/conversations` | signed in | `{text}`: a new conversation; with text the assistant starts at once (202) |
| `GET /api/v1/ai/conversations/{id}?after=SEQ&wait=SECONDS` | owner | `conversation` (`status`: idle, running or waiting; `note`: why a turn ended early), `items` to show (`text`, `progress` notes between tool calls, `tool` calls), every tool call in `actions`, the changes waiting in `pending` (with `summary` and `preview`). `wait` (at most 25) waits for a running turn first |
| `POST /api/v1/ai/conversations/{id}/messages` | owner | `{text}`: the next message (202). Changes still waiting are declined; approved ones run first |
| `POST /api/v1/ai/conversations/{id}/actions/{action}` | owner | `{approve: true/false}`. When no change of that answer waits any more, the approved ones run and the assistant goes on (202). An approval expires after an hour |
| `POST /api/v1/ai/conversations/{id}/stop` | owner | Ends a running turn |
| `DELETE /api/v1/ai/conversations/{id}` | owner | Deletes it |

Conversation endpoints need a signed-in session: API tokens and root's command line cannot chat, since nobody would approve changes. Conversations belong to their login only; admins do not see customers' conversations. A login runs one turn at a time, the server six, and a login may send 20 messages in 10 minutes. A turn ends after 25 answers of the model.

- **Settings.** Off until an admin adds an Anthropic API key (sealed with the panel's secret key, never returned or logged). The model is `claude-opus-5-5` unless changed, at `medium` effort. `base_url` may point to a gateway (HTTPS, or plain HTTP on this machine); `proxy_url` takes `http`, `https`, `socks5` and `socks5h` proxies, and without it the service's `HTTPS_PROXY` counts. Every role may ask for changes by default; `read` lets a role only look things up, `off` hides the assistant. A plan's `ai` feature turns it off for its accounts' own logins.
- **Limits.** Use is counted per login and calendar month (UTC) in units of one uncached input token: output tokens count 5, cache writes 1.25 and cache reads 0.1, as Claude's prices are set. The defaults are 2,000,000 units for an account's login and 5,000,000 for a reseller's (about 8 and 20 USD a month at Claude Opus 5.5's price), no limit for admins, and 50,000,000 for the server; 0 is no limit. A turn stops when a limit is reached.
- **What goes to the provider.** The person's messages and what the tools return: files, logs, mail log lines, DNS records and so on, at most 32 KiB per tool call. Passwords, keys and tokens are masked as `[redacted]` first (assignments such as `DB_PASSWORD=…` or `define('AUTH_KEY', …)`, passwords in URLs, private keys and well-known token formats), and files that hold mainly secrets (`.htpasswd`, `.my.cnf`, private keys, SSH and registry logins) are not shown at all. `edit_file` and `write_file` refuse text with the mask in it, so a masked file is never written back over its secrets. The provider gets an opaque id per login, never the login's name. Declined requests are retried on the provider's fallback model.
- **Changes.** An edit names text that must occur exactly once; the approval shows the diff, and the write fails if the file changed after it was proposed. Deleting moves files to the trash. Approved changes run through the same handlers as the panel's forms and leave their usual audit entries, plus `ai-change` (and `ai-decline` for a declined one).
- **Storage.** Conversations and tool calls are kept sealed in the panel's database, deleted after `retention_days` (30 by default) without use, with at most 50 per login, and with the login. A turn that was running when the panel stopped is marked as such and can go on.

## Migrating accounts

`coco-panel migrate` moves accounts from a live cPanel or DirectAdmin server over SSH, or imports backup files already on this server. Run it as the panel user. It is a dry run unless `-execute` is given; `-help` lists the flags. See the [migration guide](../../MIGRATION.md#moving-accounts-from-a-live-server).
