# Unprivileged Panel Server (`adios-panel`)

`adios-panel` is the unprivileged Go web API and single-page UI server for AdiosPanel. It never runs as root and submits privileged mutations over the root agent's Unix socket (`adios-agent`).

## Features

- **Role-based authentication (`internal/panelauth`):** Argon2id passwords (19 MiB, 2 passes; at most 4 hashed at once). Older PBKDF2 hashes are checked with the standard library and upgraded at the next login. TOTP secrets are sealed with AES-256-GCM (key in `<state>/secrets.key`, or the `panel-secrets.key` systemd credential). Admins and resellers must turn on TOTP before they can do anything else. Each TOTP code works only once. An unknown username takes as long as a wrong password. RFC 6238 TOTP 2FA enrollment/verification, login rate limits with exponential backoff, per-user CIDR allowlists, strict `SameSite=Strict` + `HttpOnly` sessions, constant-time CSRF tokens, and a SHA-256 hash-chained tamper-evident audit log.
- **API & UI (`internal/panelapi` + embedded `web/`):** CSP-strict (`script-src 'self'`), zero-external-dependency UI (~15 KB JS+CSS) supporting cPanel/DirectAdmin terminology search (`Addon Domains`, `Domain Pointers`, `MultiPHP`, `Zone Editor`, `WHMCS`), pre-migration snapshots, domain/DNS management, WHMCS server pairing, and audit verification.
- **Isolation:** Can serve directly over TLS (`MinVersion: TLSv1.2`) on port `2087`/`2083` or behind management nginx via `-systemd-socket` (`X-Adios-Client-IP`).

## Bootstrapping and running

```sh
go build -o adios-panel ./cmd/adios-panel
ADIOS_PANEL_PASSWORD='StrongAdminPassword!1' ./adios-panel bootstrap \
  -state /var/lib/adios-panel -username admin -role admin -owner root
./adios-panel serve -state /var/lib/adios-panel \
  -listen 127.0.0.1:2087 -cert /etc/adios/panel-chain.pem -key /etc/adios/panel-key.pem \
  -agent-socket /run/adios-agent.sock -identity-dir /var/lib/adios-account-id \
  -acme-webroot /var/lib/adios-acme
```

`-acme-webroot` turns automatic certificates on. The panel writes HTTP-01 answers to `<webroot>/.well-known/acme-challenge/`; the front nginx serves that folder for every domain (agent policy `acme_webroot`, the same path).

## Export account metadata

Run the command as the panel state owner. It writes a gzip-compressed tar archive
to standard output. Choose `cpanel` or `directadmin` for the target layout.

```sh
adios-panel export-metadata -account alice -format cpanel > cpmove-alice.tar.gz
adios-panel export-metadata -account alice -format directadmin > user.seller.alice.tar.gz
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
adios-report unix - n n - 2 pipe
  user=adios-panel argv=/usr/local/bin/adios-panel ingest-mail-report -account=${nexthop} -recipient=${recipient}
```

Set `adios-report_destination_recipient_limit = 1` in `main.cf`. Add both
addresses to the hosted domain's accepted recipients and route them through
the site's existing Postfix transport map. For account `alice`, the map entries
look like this.

```text
dmarc@example.test   adios-report:alice
tlsrpt@example.test  adios-report:alice
```

Rebuild any indexed maps and reload Postfix after changing its configuration.
The collector checks the envelope address against the managed account and the
domain in the report. It accepts a single XML or JSON report, including gzip
or single-file ZIP attachments, with limits of 2 MiB per message and 1 MiB per
expanded report. Permanent input errors exit with code 65 and storage failures
exit with code 75 for deferred delivery.

## Logins and API tokens

Every account is a login with the account's name and password (also its SSH, SFTP and FTP password). API tokens go in `Authorization: Bearer adios_...` and need no CSRF token.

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

**Login alerts.** After a sign-in with the password (`POST /api/v1/auth/login`) from a network the login has not used in the last 90 days (an IPv4 /24 or an IPv6 /64), the panel mails the login's contact address, also when alerts are off. The mail says when (UTC) and from which address, and what to do if it was not them: change the password, which ends every other session, or ask the hosting provider. It has no links. A login's first sign-in only records its network; logins that signed in before this version start fresh the same way. Each login keeps its 50 most recent networks, and at most 3 notices go out per login per hour (more new networks are only recorded). Login links ("log in as", billing single sign-on) and API tokens neither send a notice nor record a network. Each notice is in the audit log as `login-alert` (`sent` or `failed`).

## Mailbox and FTP logins

As cPanel's webmail and FTP sub-accounts, a mailbox or an FTP account can sign in to the panel with its whole address (`info@example.com`, `deploy@example.com`) and its own password, once the account's login, its reseller or an admin turns that on. It is off for every new mailbox and FTP account. Ordinary logins cannot have `@` in their names, so the two never meet.

- **A mailbox** manages its own password (also for mail and webmail), forwarding (up to 10 addresses, with or without a copy kept), filters and autoreply, and sees how much mail it holds and the account's spam settings, with a link to webmail on port 2096 (no single sign-on).
- **An FTP account** gets the file manager inside its folder (list, read, download, write, folders, rename, delete, permissions, archives; not the large-file uploads) and changes its own password (also for FTP). The agent looks the folder up in the FTP server's list on each call and `adios-files` opens it as its root, so nothing outside it can be reached, also not through links. A folder that is part of a website lets it change, and so run, the site's code as the account, as over FTP.
- **Everything else answers 403**: `subLoginRoutes` lists the only endpoints such a login may call, checked before any handler runs, and a test calls every other route with both kinds of session. Such a login is never its account's login: it has no account to manage, no API tokens, no terminal, alerts, lists, billing, "log in as" or plan features.
- **Passwords.** The panel keeps an Argon2id copy of the password whenever it sets the mailbox's or FTP account's password itself (8 to 512 characters); the login can be turned on only then. Mailboxes and FTP accounts that came with a migration, or with a whole new list (`/api/v1/services`, kinds `mail` and `ftp`), have no copy until their password is set in the panel once. No agent action checks passwords.
- **Sign-in** goes through `POST /api/v1/auth/login` with the same lockouts (5 wrong passwords, then 30 seconds doubling up to 8 minutes), timing, guard log lines and CSRF tokens as other logins, and needs no 2FA code: mail and FTP take the same password without one. There are no password resets by mail and no login alerts for these logins, since the only address they surely read is the mailbox itself; the account's owner sets a new password instead. A reset request with such a name answers as for any name.
- **It ends at once** (the next request answers 401 and the login's sessions are deleted) when the mailbox or FTP account is deleted, the login is turned off, the account is suspended or terminated, the address's domain leaves the account, or, for FTP logins, the plan leaves out the file manager. A new password ends the login's other sessions. Terminating an account forgets its logins, so a later account of the same name starts without them.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/sublogins[?account=]` | session | The mailbox and FTP logins of one account, or of all you manage: `kind`, `name`, `account`, `enabled`, `has_password`, `locked` |
| `POST /api/v1/sublogins` | session | `{account, kind, name, enabled}`; `kind` is `mailbox` or `ftp`. 409 when the panel has no copy of the password, another login of that name is on, or (for `ftp`) the plan leaves out the file manager |
| `GET /api/v1/ftp?account=` | session | The account's FTP accounts (`login`, `folder`, `quota_mib`; `folder` is `.` for the whole home and empty when the FTP server lacks the line) and `max`, the plan's `MaxFtpAccounts` |
| `POST /api/v1/ftp` | session | `{account, action, login, password, folder, quota_mib}`: `add` (login `name@domain` on one of the account's domains, folder in its home, at most the plan's number), `password` or `delete` one FTP account; the others stay as they are |
| `GET /api/v1/sub/mailbox` | mailbox | `email`, `quota_mib`, `forward_to`, `keep_copy`, `filters`, `spam` |
| `GET /api/v1/sub/mailbox/usage` | mailbox | `bytes` and `messages` in the mailbox, and `quota_mib` |
| `POST /api/v1/sub/mailbox/forwarders` | mailbox | `{forward_to, keep_copy}`; an empty list stops forwarding |
| `POST /api/v1/sub/mailbox/filters` | mailbox | `{filters}`, as `POST /api/v1/email/filters` |
| `GET /api/v1/sub/ftp` | ftp | `login`, `folder`, `quota_mib` |
| `POST /api/v1/sub/password` | mailbox, ftp | `{current_password, new_password}`; the session that asks stays. After 5 wrong current passwords in 15 minutes it answers 429 |

FTP logins also use `GET /api/v1/files`, `/files/read`, `/files/download`, `POST /api/v1/files/write` and `/files/action`, where `account` is ignored and paths are relative to their folder. Both kinds use `GET /api/v1/auth/me` (with an empty `owner`) and `POST /api/v1/auth/logout`.

## Billing systems (WHMCS, Blesta, HostBill, Paymenter, FOSSBilling)

The panel serves the WHM API 1 calls billing modules use at `/json-api/` (port 2087) and the DirectAdmin calls at `/CMD_` (port 2222), through the same code as its own API. Accounts made this way appear in the panel and get their login; `create_user_session` returns a one-time login link (single sign-on).

- **Credential:** an admin's or reseller's API token. WHM modules send `Authorization: whm <login>:<token>` (put the token in WHMCS's "API Token" or "Access Hash"); DirectAdmin modules use the login and the token as the password. Read-only tokens may only read.
- **One step:** `POST /api/v1/whmcs/connect {endpoint, identifier, secret, hostname, ip_address, protocol, billing_ip}` adds or updates this server in WHMCS with a new token named `whmcs` (valid a year, limited to `billing_ip` when given).
- **Commands:** WHM `version`, `listpkgs`, `listaccts`, `accountsummary`, `resellerstats`, `domainuserdata`, `listzones`, `dumpzone`, `showbw`, `createacct`, `suspendacct`, `unsuspendacct`, `removeacct`, `changepackage`, `passwd`, `create_user_session`; DirectAdmin `API_LOGIN_TEST`, `API_SHOW_USERS`, `API_ACCOUNT_USER`, `API_SELECT_USERS`, `API_MODIFY_USER`, `API_USER_PASSWD`, `API_PACKAGES_USER` and the other reads. Packages are the agent's plans.

## Security endpoints

Every login result goes to stderr as `auth-failure ip=… user=…` or `auth-success …`, and systemd sends it to the journal. [`adios-guard`](../adios-guard/README.md) counts these lines toward bans. Usernames are reduced to `[A-Za-z0-9._@+-]`, so they cannot add fields or lines.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/security/my-ip` | anyone signed in | The block on the caller's own address, if any |
| `POST /api/v1/security/lift` | anyone signed in | Lift an automatic service block on the caller's own address (3 a day). Admins may lift any address. |
| `GET /api/v1/security/overview` | anyone signed in | Admins: guard counters, every active block, sites and logins under attack. Resellers and users (and admins with `?account=`): only the blocks and targets of their own accounts, each with its `account`, and no counters |
| `GET /api/v1/security/incidents` | anyone signed in | Login, WAF and PHP protection events, oldest first. `?since=` (Unix seconds) and `?limit=` (1 to 2000, default 200). Admins get every event; resellers and users (and admins with `?account=`) the newest `limit` of those aimed at their own accounts, each with its `account` |
| `POST /api/v1/security/ban` | admin | Block an address (not the caller's own) |
| `POST /api/v1/security/waf` | admin | ModSecurity/CRS settings through the agent |
| `POST /api/v1/security/php-guard` | admin, reseller | Snuffleupagus policy for an account in scope |
| `POST /api/v1/security/malware/scan` | account in scope | Scan the account's files |
| `POST /api/v1/security/malware/action` | account in scope | `quarantine`, `clean` or `restore` one file |

`serve -guard-socket` sets the guard control socket (default `/run/adios-guard/control.sock`). Every change is written to the audit log.

The guard knows addresses, login names and site names, not accounts, so the panel matches each event to the account it is aimed at when it reads them:

- a login name that is an account, for SSH, FTP and the panel (exact case);
- a mail, webmail or FTP address (`name@domain`) whose domain belongs to one account;
- a website: the account's domains, addon domains, aliases and subdomains, with or without `www.`;
- for PHP events, the account the guard names.

Events with no target, with a name the guard cut at 64 characters, or matching no account or two accounts stay admin-only. A block is shown when an event in the guard's newest 2000 set it (same address, service, reason and step, ending at the same time). The guard forgets its events when it restarts, so blocks from before then stay admin-only. Resellers and users read only the guard's newest 2000 events (fewer when WAF records are large), so a quiet account's older events may be missing on a busy server. `?account=` must be a valid account name (else 400) that exists (404) and that the caller manages (403). A bad `since` or `limit` is a 400 for every role. The Security tab shows these views to resellers and users, read-only: only admins lift blocks on other addresses.

## Host firewall

Admins only, signed in: API tokens get 403 here, and for `kind: "firewall"` on `/api/v1/services`. Every change runs on trial: the agent records it, starts a systemd timer and puts the new rules in force; unless an admin keeps them within 2 minutes, the timer puts the previous rules back. The trial lives in the agent, so closing the browser or restarting the panel changes nothing, and a reboot undoes it ([agent](../adios-agent/README.md)).

| Endpoint | What |
|---|---|
| `GET /api/v1/firewall` | The agent's record (`status`: confirmed rules with their profile name and range counts, a trial and its deadline, the last undo and why, the country data and its last update), the saved `profiles`, and the caller's address (`client_ip`) |
| `POST /api/v1/firewall` | `{spec, port, dry_run, accept_lockout}`: checks the rules (`dry_run`), or puts them on trial. `port` is the panel port the browser uses (nginx passes no port, so the page sends `location.port`, else 443). Rules that would stop the caller's address from opening a new connection to it are a 409 with `lockout: true` and `warnings` until sent again with `accept_lockout` |
| `POST /api/v1/firewall/confirm` | `{trial, port}`: keeps the trial when its rules let the caller's address open a new connection to `port`; from an address they shut out it is a 409, and the trial runs out |
| `POST /api/v1/firewall/undo` | `{trial}`: puts the previous rules back now |
| `POST /api/v1/firewall/profiles` | `{name, spec}`: saves a profile (1 to 64 characters, no control characters, at most 32 profiles) after the agent checked its rules; the same name replaces it |
| `POST /api/v1/firewall/profiles/apply` | `{name, port, accept_lockout}`: switches to a profile, on trial like any change |
| `POST /api/v1/firewall/profiles/delete` | `{name}`; the rules in force do not change |
| `POST /api/v1/firewall/countries/update` | Starts a download of the country data in the background |

A spec has `SshPort`, `UserPanelPort`, `AdminPanelPort`, `WebmailPort` (0 or left out: 22, 2083, 2087, 2096), `TcpPorts` and `UdpPorts` (open to everyone), `AdminAllowCidrs` (who reaches the admin panel port; empty is anyone), `EnableFtpPassive`, `RestrictOutboundSmtp` (left out: on), `BlockedCountries` (ISO 3166-1 codes), `CountryScope` (`all`, the default, or `logins`: websites, incoming mail and DNS stay open to the blocked countries) and `CountryAllowCidrs` (networks country blocks never touch; the admin allow list never is either). Country blocks need the country data first: DB-IP's IP to Country Lite under CC BY 4.0, credited as "IP Geolocation by DB-IP" where the panel shows them, downloaded weekly while a country is blocked. A failed or suspicious update keeps the data in use and raises the `firewall:countries` alert, as do rules running without their country blocks and missing data. Applies, confirms, undos and profile changes are in the audit log; an undo the agent made by itself (timer, restart) is copied there by the next status read or alert round, once.

The Security tab shows the trial with a countdown and "Keep these rules" and "Undo now", the profiles, the blocked countries with their range counts, and the country data's release and last update.

## Account backups

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/backups?account=` | account in scope | Backups and the state of their jobs; `restorable`, or `restore_refused` with a `code` (`incomplete`, `check-needed`, `check-running` or `held`) |
| `POST /api/v1/backups` | account in scope | Start a backup: `format` is `adios`, `cpanel` or `directadmin` |
| `POST /api/v1/backups/restore` | account in scope | `mode` `inspect` checks a backup; `unpack` restores it into the account, only after a check made for it since the backup found no holds. Otherwise 409 with the `code` and, for `held`, `hold_count` and up to 20 `holds` |
| `GET /api/v1/backups/plan?account=&backup_id=` | account in scope | What a checked backup holds, as the restore planner's report (no hashes or keys) |
| `POST /api/v1/backups/delete` | account in scope | Delete a backup |

Backups run in the background on the server; see [adios-backup](../adios-backup/README.md).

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

`serve -incoming /var/backups/adios-incoming` turns uploads on; the folder belongs to the panel's user and is on the same filesystem as the agent's backup folder. Behind the management nginx, chunks use their own location with a 17 MiB body limit.

### Nightly off-server backups

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/backups/offsite` | admin | Settings (no secrets: `secret_key_set`, `password_set`), the server's SSH key for SFTP, the last nightly run, and `status.unavailable`: why restic cannot run here (missing, broken or older than 0.17), or null |
| `POST /api/v1/backups/offsite` | admin | `{enabled, kind: "s3"/"sftp"/"local"/"", path, host, port, user, endpoint, bucket, region, access_key, secret_key, password, server_name, time, keep_daily, keep_weekly, keep_monthly, cpu_percent}`; the agent tests the target first. Empty `secret_key` and `password` keep the saved ones; without a password one is made. `enabled: true` without a usable restic is 409 with the reason |
| `POST /api/v1/backups/offsite/run` | admin | Start the nightly run now; 409 with the reason without a usable restic |
| `POST /api/v1/backups/offsite/recovery` | admin | The repository password and location, for recovery (audited) |
| `GET /api/v1/backups/offsite/snapshots?account=` | account in scope | The account's off-server copies and its last nightly result; `unavailable` says why there are none to list when restic cannot run |
| `POST /api/v1/backups/offsite/fetch` | account in scope | `{account, snapshot_id}` copies one back as a local backup (a `fetch` job) |

To restore after losing the server: install AdiosPanel on the new one, enter the same target and password with the old server's name as the server name, and create the accounts again with the same names. Each account's copies then show up, ready to bring back and restore.

## Mail Doctor

`POST /api/v1/email/doctor` `{address, problem: "send" or "receive", other?, hours?}` checks one address on the caller's own domains and returns:
- `verdict`: a headline and the fix;
- `checks`: plain-words results, each with an optional `action` (`unblock-sender`, `allow-sender`, `lift-ban`, `fix-dns`, `mailbox-settings`);
- `messages`: what happened to recent mail, from the mail logs over the last `hours` (24 by default, at most 72).

Recent mail comes from the agent's read-only `trace-mail` action. Without the agent only the quick checks run. The check of this server's IPv4 addresses on Spamhaus ZEN asks the way the hourly blocklist checks do, through DQS when the spam filter has a key (see Alerts below), and reads the answers the same way; when it could not check, only admins are told why. Behind NAT, give the server's public addresses with `serve -public-ip=203.0.113.5,2001:db8::5` (the unit reads `ADIOS_PUBLIC_IPS` from `/etc/adios/panel.env`), so the MX check can tell whether mail is routed here.

## Spam filter lists

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/email/senders?account=` | account in scope | The account's blocked and allowed senders |
| `POST /api/v1/email/senders` | account in scope | `{account, list: "block" or "allow", add: [...], remove: [...]}`; adding to one list removes from the other |
| `GET /api/v1/email/spam-filter` | admin | Server-wide blocklist settings (the Spamhaus key is never returned) |
| `POST /api/v1/email/spam-filter` | admin | `{spamhaus_dqs_key, extra_blocklists, global_allow, global_block}`; omit the key to keep it, send `""` to remove it. A key must be 16 to 63 letters and digits (63 is the longest DNS name label) |

A sender is an address, `@domain` or `domain`; a domain also covers its subdomains. `POST /api/v1/email/policy` keeps the lists when they are left out.

## File manager

| Endpoint | What |
|---|---|
| `GET /api/v1/files?account=&path=` | A folder's entries: `name`, `type` (file, dir, link), `size`, `mode`, `mtime` |
| `GET /api/v1/files/read?account=&path=&offset=` | 512 KiB of a file as `content_b64`, with `size` and `eof` |
| `GET /api/v1/files/download?account=&path=` | The file itself, at most 64 MiB |
| `POST /api/v1/files/write` | `{account, path, content_b64, append, mode}`: at most 256 KiB a call; `append` adds to the file |
| `POST /api/v1/files/action` | `{account, op, path, to, mode}`: `mkdir`, `rename`, `delete`, `chmod`, `extract` (zip, tar, tar.gz), `compress` (to a .zip) |

Whole files up to 1 GiB upload in 16 MiB chunks that survive a dropped connection, like backups: `POST /api/v1/files/uploads` `{account, dest, size}` answers an `id`; `PUT /api/v1/files/uploads/<id>?offset=N` sends each chunk (a wrong offset answers where to continue); `POST /api/v1/files/uploads/<id>/finish` saves the file at `dest`, replacing any file there whole. `GET` lists unfinished uploads and `DELETE` cancels one.

Paths are relative to the account's home. Every step runs as the account's own user, so uploads count against the account's disk space and cannot land where the account cannot write.

## Terminal

For accounts whose plan has a shell (`jailed`), the panel opens the account's shell in the browser:

1. `POST /api/v1/terminal` `{account, cols, rows}` (signed in; API tokens cannot) answers a `ticket` and a `path`. The ticket works once, from the same address, within 30 seconds.
2. Open a WebSocket to `path` from a page of the panel itself: another site's origin is refused. Send JSON text: `{"i": "keys typed"}` or `{"r": [cols, rows]}`. The output comes back as binary frames.

The panel logs in to this server's sshd as the account, with an ed25519 key it makes for the session and the server's own host key pinned. The agent writes that key to `/etc/adios/terminal-keys/<account>` (root only) with `restrict,pty`, `from="127.0.0.1,::1"` and an `expiry-time` three minutes ahead. So the account's SSH rules and jail apply as for any SSH login. Sessions close after 30 minutes without activity and after 8 hours. Opening and closing are audited. Accounts made before this release get the sshd setting at their next change, or at once with `adios-agent -reconcile`. The `terminal` feature of a plan turns it off.

## Node.js and Python apps

| Endpoint | What |
|---|---|
| `GET /api/v1/apps?account=` | The account's apps (at most 10) and each one's `state` and `restarts` |
| `POST /api/v1/apps` | `{account, op: "save", app}` adds or changes an app (by name); `{account, op: "delete", name}` removes one |
| `POST /api/v1/apps/action` | `{account, name, action}`: `start`, `stop`, `restart`, or `install` (dependencies, in the background) |
| `GET /api/v1/apps/install?account=&name=` | `running`, `exit` and the end of the install log |
| `GET /api/v1/apps/logs?account=&name=` | The app's last 200 log lines |

An app is `{name, kind, root, startup, domain, path, env, enabled}`:

- `kind: "node"` runs `/usr/bin/node <root>/<startup>`. The app listens on `process.env.PORT`, which is a Unix socket path; Node's `listen()` takes it as it is.
- `kind: "python"` runs gunicorn with `startup` as `module:callable` (for example `app:app`), from the app's `.venv` when there is one.
- The account's web server passes `path` (`/`, or for example `/api` with everything below `/api/`) of `domain` to the app, WebSockets included, with `X-Forwarded-Proto`.
- `env` holds extra variables. They are kept in a root-only file that systemd reads, never in the unit, so other users cannot see them.

Each app is a service of the account's user in the account's slice, sandboxed like its PHP, and restarted when it fails. Apps stop while the account is suspended and go away with their domain. `install` runs `npm ci` (`npm install` without a lock file), or makes `.venv` (seeing the system's gunicorn) and installs `requirements.txt`, as the account's user for up to 15 minutes, writing `.adios-install.log` in the app's folder. The installer's full profile adds `nodejs`, `npm`, `gunicorn` and `python3-venv`. The `apps` feature of a plan turns this off for the account's own login.

## Git deployment

`GET /api/v1/git?account=` lists an account's repositories (at most 20): `id`, `path`, `url`, `branch`, `target`, `auto_deploy`, `webhook`, `commit`, `subject`, `date`, `deployed`, `last_error`.

`POST /api/v1/git` takes `{account, op, ...}`:

| `op` | Fields | What |
|---|---|---|
| `key` | | The account's SSH deploy key (made once). Add it to the repository as a read-only deploy key. |
| `clone` | `url`, `path`, `branch` | Clones into a folder of the home. `https://...`, `ssh://...` or `git@host:path` only; no password in the address. |
| `pull` | `id` | Fetches and fast-forwards; then deploys when `auto_deploy` is on. |
| `deploy` | `id` | Puts the files of `branch` (or the checked-out one) into `target`. Files gone from the branch stay. |
| `status` | `id` | Reads the current commit again. |
| `settings` | `id`, `branch`, `target`, `auto_deploy` | `target` is a folder outside the repository, such as `public_html`. |
| `webhook` | `id`, `off` | A new webhook address, shown only once; `off: true` removes it. |
| `remove` | `id` | Forgets the repository; its files stay. |

The webhook address (`POST /api/v1/git/hook/<account>/<id>/<key>`) answers at once and pulls (and deploys) in the background. Every step runs as the account's user and must finish within 50 seconds.

## Logs and visitor statistics

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/logs?account=&kind=&lines=` | account in scope | The last lines (at most 1000) of the `access`, `error` or `php` log |
| `GET /api/v1/stats?account=&domain=&days=` | account in scope | `days` (requests, visitors, bytes), `top_pages`, `top_referrers`, `statuses`: from the last two access logs, or with `days` (1 to 400) from the history and today's log |

Each night, just before an account's logs are rotated, the agent sums the day's access log per domain and day into a history kept by root (`/var/lib/adios/web-stats`, 400 days). It reads the log as the account's user. Visitors are distinct addresses per day's log.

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

A user without `password` keeps its current one. `path` `/` protects the whole site. Passwords are never returned or stored by the panel.

`GET` also returns `under_attack` (`{on, exempt_paths}`, left out while the mode is off with no paths). `POST` keeps it as it is: sent back unchanged it is accepted, sent changed it is refused (400); it changes only under [under-attack mode](#under-attack-mode). A new protected folder that would hold one of its paths is refused until the path is taken out.

## Under-attack mode

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/web/under-attack[?account=]` | anyone signed in | The sites of the accounts in scope (`account`, `domain`, `on`, `exempt_paths`), `all_sites`, `guard` (`ok`, `down`, or `off` when the panel has no guard) and `max_exempt_paths` |
| `POST /api/v1/web/under-attack` | account in scope | `{account, domain, on, exempt_paths}`: one site's switch and the paths that skip the check. Answers the `site` |
| `POST /api/v1/web/under-attack/all` | admin | `{on}`: every site of the server, each with its own paths. Answers `accounts` (how many were written again) and `failed` (accounts left as they were because their plan is missing) |

A site in under-attack mode shows every visitor the guard's browser check before the site sees a request: a page that waits a few seconds in JavaScript, then gets a pass cookie (`adios_pass`, `HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS) that works for an hour, on that site only, from the same IPv4 address or IPv6 /64. Use it while a site is flooded with requests. The page answers 503 with `Retry-After: 300`, so search engines and feed readers come back later rather than drop the page. Visitors without JavaScript, feed readers, apps, other servers' webhooks and monitoring cannot pass, except on the site's exempt paths. The guard's allow list and the server itself always pass. The mode does not turn on by itself; the login check does, on login pages, when the guard sees attacks on them.

- `/.well-known/` always skips the check, so certificates still renew (also over HTTP), as do MTA-STS policies, `security.txt` and app links. `robots.txt` does not.
- Exempt paths: at most 10 per site, such as `/api` or `/webhooks/stripe`. Each one covers itself and everything below it. Letters, digits, `.`, `_`, `~` and `-` only, between single `/`s. Not `/`, `/.well-known`, the guard's `/__adios` paths, a login page (`wp-login.php`, `xmlrpc.php`, `administrator/index.php`, `user/login`, which keep their own check) or a path in a protected folder (whose password it would skip); a password on the whole site still applies on them. The paths are kept while the mode is off.
- Banned addresses get the guard's block page. A protected folder's password prompt still reaches the browser after the check.
- While the guard does not answer, sites in the mode are closed: every visitor gets 503 "Temporarily unavailable" with `Retry-After: 60`, rather than the attack getting through. nginx waits at most 1 second to reach the guard and 3 seconds for its answer. The `guard` alert is then critical and names those sites. Turning the mode on is refused (503) while the guard does not answer or the panel has none; turning it off always works.
- The switch for every site is the agent's (`set-under-attack-all`); a site's own switch counts again once that one is off.
- Changes are in the audit log as `under-attack`, for the domain or `all sites`, with `ok on`, `ok off` or `failed`.
- It belongs to the plan feature `web-settings`. API tokens may use it within their login's scope; read-only tokens only read. Mailbox and FTP logins cannot.
- Redirect domains have no site to protect; the agent refuses them (400).
- Removing a domain or terminating its account forgets its web settings, the mode included.

## Plans and reseller limits

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/plans` | admin, reseller | Every plan with all its fields (resellers: the plans they may use) |
| `POST /api/v1/plans` | admin | `{name, plan}`: adds or changes a plan; `plan` holds the agent's field names (`DiskMiB`, `MemoryMaxMiB`, `MaxMailboxes`, `MonthlyTrafficMiB`, `TrafficOver`, ...). Accounts on it get the change in the background (`applying`) |
| `POST /api/v1/plans/delete` | admin | `{name}`: only a plan no account uses, never the last |
| `GET /api/v1/resellers/limits?reseller=` | admin, reseller | `{limits: {max_accounts, max_disk_mib, plans}, used: {accounts, disk_mib}}` |
| `POST /api/v1/resellers/limits` | admin | `{reseller, max_accounts, max_disk_mib, plans}`; 0 or an empty list means no limit. Checked when the reseller (or its billing system) creates an account or changes a plan |
| `GET /api/v1/plans/features` | anyone signed in | The features a plan can leave out: `files`, `git`, `backups`, `logs`, `web-settings`, `dns`, `processes`, `api-tokens` |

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
| `GET /api/v1/dns/dnssec?account=&domain=` | account in scope | The DS records to give the registrar, and `registrar`: `status` (`published`, `missing`, `mismatch`, `none` or `unknown`) and the `parent_ds` it publishes. A signed zone also has `rollover` (see below) |
| `POST /api/v1/dns/dnssec` | account in scope | `{account, domain, enabled}` signs the zone or stops; answers the DS records |
| `POST /api/v1/dns/dnssec/ksk` | account in scope | `{account, domain}` replaces the zone's key with the SEP flag (KSK or CSK); `queued` when a ZSK rollover goes first |
| `GET/POST /api/v1/dns/dnssec/rollover` | admin | `{enabled, zsk_days}` (30 to 365): whether ZSKs are replaced on their own, and how often; answers them and every signed zone's rollover (`zones`) |
| `GET/POST /api/v1/dns/transfers` | admin | `{secondaries, catalog, tsig}`: zone transfers to secondary name servers (see below) |

New accounts and addon domains get their zone automatically once name servers are set: SOA, NS, CAA (the authorities the panel uses), A/AAAA, MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, `www` and the mail service names.

Every zone change gets a newer SOA serial than the one in use (RFC 1982 order, today's `YYYYMMDD01` at least), so secondaries never miss one.

The alerts check signed zones, and zones whose DNSSEC was turned off, against the DS records their registrar publishes (with `dig`, through the server's resolver, each zone every six hours). Two cases make a domain unreachable for validating resolvers and raise a critical alert, which the account's owner and reseller also see and get by mail ([Alerts](#alerts)): a DS that matches none of the zone's keys (as after a move to a server that made new keys), and a DS left at the registrar after DNSSEC was turned off.

A zone signed here gets two keys: one with the SEP flag, whose DS the registrar publishes, and a ZSK that signs the rest. Zones signed before that have one key (a CSK); their first ZSK rollover adds a ZSK beside it. For a few hours that new ZSK also shows in the zone's CDS records, which registries reading them (RFC 8078) may take as a DS record; nothing breaks, as the DS of the key with the SEP flag stays.

### DNSSEC key rollovers

The panel replaces keys step by step (RFC 6781, section 4.1, with the waits of RFC 7583), every ten minutes looking at the zones that are due, at most 20 at a time. Each step is one key change, saved before and after it is made, so a restart or a failed step is picked up where it stopped; the agent refuses any single change that would break the zone, and each change gets a new serial and a NOTIFY when secondaries copy the zone.

- **ZSK**, on its own every `zsk_days` (90 by default): the new key is published, signs once caches can have it (the SOA minimum, which PowerDNS gives DNSKEY records, plus the SOA refresh with secondaries, plus an hour), and the old one is removed once nothing it signed can be in a cache (the zone's longest TTL, but at least the two weeks PowerDNS's signatures last, plus the refresh with secondaries, plus an hour). With rollovers off, none starts; those under way finish.
- **KSK**, only when the owner asks (`POST /api/v1/dns/dnssec/ksk`), since the registrar must publish the new key's DS: the new key is published, then signs beside the old one, and the owner gets a warning (`dnssec:<domain>:newds`, by mail too) with its DS record until the parent serves it. Two days after the parent first serves it (registries' DS records have a TTL of a day or less), and only while it still does, the old key stops signing; if the parent never gets it, both keys go on signing. Once nothing the old key signed can be cached, it leaves the DNSKEY records, and it is removed two days after the parent stopped serving its DS: a key whose DS the parent still has stays. Should the parent go back to the old DS alone, the old key signs again.

Someone changing the keys by hand (with pdnsutil) stops a rollover, leaving the keys as they are, with the reason in `last_error`. `rollover` in `GET /api/v1/dns/dnssec` shows `kind` (`zsk`, `ksk` or none), `phase` (`publish`, `published`, `active`, `retired`), `ksk_wanted`, `zsk_since` and `zsk_due`, and during a KSK rollover `new_ds` and whether the parent serves it (`new_ds_published`); admins also see `last_error`, others `failing`.

**Backups.** AdiosPanel backups carry a signed zone's private keys (`dns/<domain>.dnssec.json`, mode 0600 like `ssl/<domain>.key`; who can read them is in [THREAT-MODEL.md](../../THREAT-MODEL.md)), so a migration to another server signs the zone with the same keys and the registrar's DS stays valid; a zone already signed there keeps its own keys (the dry run says so). Restoring a backup into its own account leaves the zones as they are. Keys the agent would not take (an HSM's, an unknown field, a wrong size) are left out with a warning, and the zone is restored unsigned. The other panels' formats carry no keys: cPanel's backups list theirs (`dnssec_keys/<domain>/<keytag>_<keytype>.key`), but cPanel documents neither their format nor their state ([Backup Tarball Contents](https://docs.cpanel.net/knowledge-base/backup/backup-tarball-contents/)), so they are not read and the dry run names the zones that come back unsigned. Writing a cPanel, DirectAdmin or other panel's backup warns that the keys stay behind.

### Secondary name servers

`POST /api/v1/dns/transfers` with `secondaries` (up to 10 addresses) makes PowerDNS a primary: those servers may copy every zone (AXFR) and are told of each change at once (NOTIFY). PowerDNS restarts only when that list changes; the zones follow in the background (`applying`).

- `catalog`, such as `catalog.invalid`, lists every zone in a catalog zone (RFC 9432). A secondary that consumes it (PowerDNS 4.7+, BIND 9.18+, Knot) adds and drops zones by itself; otherwise add each zone on the secondary by hand.
- `tsig: true` makes a TSIG key (`adios-transfer`, `hmac-sha256`) and answers it as `tsig_key`; send the same settings again to see it again. Secondaries with the key may transfer from any address. Each secondary needs it, because change notices are signed with it and a secondary without the key ignores them.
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

## Certificates

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/ssl?account=` | account in scope | Each domain's certificate: `state` (`none`, `issuing`, `ok`, `failed`), CA, names, expiry, next renewal, last error |
| `POST /api/v1/ssl/issue` | account in scope | `{account, domain, wildcard}` gets a certificate in the background (202); at most 10 requests an hour per user, not again within a day of a successful one. `wildcard` adds `*.<domain>`, checked over DNS: the domain's zone must be hosted here and its name servers must be this server's, or the zone must be at Cloudflare and reached by the account's token (below). Renewals keep the choice |
| `GET /api/v1/ssl/cloudflare?account=` | account in scope | `{set, zones, domains, updated_at}`: whether the account has a Cloudflare API token, and the Cloudflare zones and account domains it reached when saved. The token is never returned |
| `POST /api/v1/ssl/cloudflare` | account in scope | `{account, token}` checks the token with Cloudflare and saves it, sealed; refused when it reaches none of the account's domains, and for the Global API Key. At most 10 checks an hour per user. `{account, remove: true}` removes it. Both answer `left_behind`: check records that could not be removed |
| `GET /api/v1/ssl/host` | admin | The server certificate: `{hostname, auto, certificate: {extra_names, names, skipped, state, ca, not_after, renew_at, last_error}}` |
| `POST /api/v1/ssl/host` | admin | `{extra_names: [...]}`: up to 10 more names, such as the panel's address |
| `POST /api/v1/ssl/host/issue` | admin | Gets the server certificate now (202); it also comes by itself and renews |
| `GET /api/v1/ssl/settings` | admin | `{enabled, order, cas: [{id, name, needs_eab, www_only, steps, eab_set}], available}` |
| `POST /api/v1/ssl/settings` | admin | `{enabled, order: [ca ids], eab: {ca: {kid, hmac_key}}, clear_eab: [ca ids]}`; EAB keys are never returned |

DNS at Cloudflare: with a token saved, a wildcard, or a domain that does not point here (for example behind Cloudflare's proxy), is checked over DNS at Cloudflare when the token reaches an active, fully set-up zone holding the domain (the longest matching name). Without a wildcard, the domain's `www` and `mail` names come along when they point here or to the same addresses as the domain. The token needs Zone > DNS > Edit for those zones (Zone > Zone > Read as well if the check fails). The panel adds `_acme-challenge` TXT records next to any that exist, waits until public DNS shows them, and afterwards removes only the records it added, whether the check passed or failed. Each record is noted before it is added, so records left by a crash or a restart are removed at the account's next request or within 6 hours (or forgotten after a week if they cannot be removed). Other domains go on as before; if Cloudflare does not answer, a domain the token reached when saved fails with Cloudflare's reason. Removing the token or terminating the account removes leftover records first.

Adding a domain or an account starts a request by itself. Every 6 hours the panel renews what is due, warns in the audit log 14 days before a certificate expires, and forgets domains that are gone. Uploaded certificates (`POST /api/v1/domains` with `action: "tls"`) are not renewed. Pebble tests: set `ADIOS_PEBBLE_BIN` and `ADIOS_PEBBLE_SRC` (see `internal/acmeissue/acmetest`) and run `go test -p 1 ./internal/acmeissue/... ./internal/panelapi`.

## Usage and bandwidth

The panel reads each account's disk, database and traffic use from the agent (`account-usage`, cached 4 minutes) for monitoring, alerts and billing systems. A plan's `MonthlyTrafficMiB` and `TrafficOver` (`notify`, `throttle` or `block`) decide what happens when an account uses its month's traffic: the agent's usage timer slows the site down or shows "509 Bandwidth Limit Exceeded" until the counters reset next month.

## Alerts

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/alerts` | admin | Open problems (most severe first), those solved in the last week, and how the last report was delivered |
| `GET /api/v1/alerts[?account=]` | reseller, user; admin with `?account=` | Only the problems of the caller's accounts (one with `?account=`): `{open, resolved, mail, checking, reminder_hours}`. Each is `{id, key, account, severity, title, detail, opened_at, resolved_at}`; an account's own login reads it in its own words. `resolved` covers the last week; `mail` is `{enabled, email}` for the caller's own login, `checking` is false while the admins have alerts off, and `reminder_hours` is how often an open problem is told again (0: never); the last three are not sent to admins. An account outside the caller's scope answers 403, one that does not exist 404 |
| `POST /api/v1/alerts/mail` | reseller, user | `{enabled}`: whether your own login gets mail about its accounts' problems (on by default). Audited; not with an API token |
| `POST /api/v1/alerts/check` | admin | Check now instead of waiting for the next 5-minute round |
| `POST /api/v1/alerts/test` | admin | A test message on every channel; replies with each channel's result |
| `GET /api/v1/alerts/settings` | admin | Settings; secrets only as `*_set` flags |
| `POST /api/v1/alerts/settings` | admin | `{enabled, emails, mail_via: "server"/"smtp", smtp_host, smtp_port, smtp_security: "starttls"/"tls"/"none", smtp_user, smtp_password, smtp_from, telegram_token, telegram_chat, webhook_url, webhook_secret, daily_summary, summary_hour, disk_warn, disk_high, disk_critical, mail_queue_max, reminder_hours}`; empty secrets keep the saved ones |
| `GET /api/v1/alerts/blocklists` | admin | The last blocklist check: `{checked_at, next_at, skipped, dqs, results: [{address, list, list_name, state: "listed"/"not_listed"/"unknown", codes, reason, lookup}]}`; `dqs` is true when Spamhaus was asked through DQS |

Webhooks receive `{"server", "kind": "alerts"/"summary"/"test", "opened", "worse", "reminders", "resolved", "open", "subject", "text"}`; an alert that is one account's problem also carries `account`. With a secret, `X-Adios-Signature: sha256=<hex HMAC-SHA256 of the body>`. Disk, service and mail-queue data come from the agent's read-only `host-health` action; mail through this server uses its `send-alert-mail` action.

**Account owners and resellers.** Some problems are one account's own, and its own login and the reseller that owns the account see them under Monitoring (with a count on the tab) and get them by mail. Admins still see and get everything, as before.

| Key | The account's when |
|---|---|
| `quota:<account>`, `traffic:<account>` | The account exists (disk space at 90% and 100%, monthly traffic at 80% and 100%) |
| `cert:<domain>` | The certificate's account exists and lists the domain, and no other account lists it |
| `dnssec:<domain>`, `dnssec:<domain>:newds` | The same, for the account the DNSSEC watch has for the zone |
| `token:<login>:<name>` | The token belongs to an account's own login (role user) |

Everything else stays with the admins: the agent, disks, services, the mail queue, nightly backups, blocklists, the guard, the server's certificate, and resellers' and admins' API tokens. Who sees an account's problem is worked out every time from the accounts as they are then, so an account moved to another reseller is the new reseller's at once and the old one stops hearing of it. The database keeps an alert's account only while the account exists. Terminating an account takes its alerts, open and solved, back to the admins alone and forgets what was told about them, so a later account of the same name never sees them. The account's login reads its own words ("Your site example.com's certificate expires in 5 days"); a reseller reads the admins' words and the account's name.

Mail goes to the login's contact address under the admins' rules and levels: a problem is told when it is new to that login, when it gets worse, every `reminder_hours` while it lasts, and once when it is solved, never twice in a row. Each login keeps its own record of what it was told: when an account moves, its new reseller hears of the open problems, and its owner is not told again. Each round, a login gets at most one mail, listing at most 20 problems in full and counting the rest. At most 3 such mails per login go out an hour, and 20 mails a round, oldest news first; the rest wait. What a mail tells is saved before it is sent: a lost mail is not sent again, but the next reminder repeats it. Each mail is in the audit log as `alert-mail` (`sent` or `failed`). A login can turn these mails off for itself (`POST /api/v1/alerts/mail`, or the box under Monitoring). That does not stop mail about attacks on the account or new sign-ins, nor the admins' channels. A login without an address, or with the mails off, keeps no record; when it gets mail again, its first mail lists what is open then. With alerts off, nothing is checked and nobody gets these mails. Problems already open when this version first runs are not mailed again; they come with the next reminder. Domain and account names lose control, bidi, zero-width and line-separator characters in titles and mails, and subjects are plain ASCII.

Blocklists: in the first alert round after an hour has passed, the panel asks Spamhaus ZEN (IPv4 and IPv6) and SpamCop (IPv4 only) about each public address of the server, both those on its interfaces and those in `ADIOS_PUBLIC_IPS`. "Check now" does not hurry it, except after the Spamhaus DQS key was added, changed or removed: then the next round checks again, and `next_at` says so. It checks at most 32 addresses and skips private, shared, loopback, link-local, documentation and other reserved ranges. The lookups go through the spam filter's Unbound on 127.0.0.1:5335, because the free lists refuse public resolvers. A listing opens a critical alert (`blocklist:<list>:<address>`) that says what the list's code means and links the list's lookup and removal page. Such alerts go to the admin channels, not to account owners. "No such name" means not listed. A Spamhaus error answer (127.255.255.252, .254 or .255), any other unexpected answer, a timeout or a failed lookup means "not checked": it neither opens an alert nor solves one.

With a Spamhaus DQS key in the spam filter settings, ZEN is asked through DQS instead, as `<address>.<key>.zen.dq.spamhaus.net` (IPv6 addresses as 32 reversed hex digits, as on the public mirror). The queries go through the same Unbound, which resolves names itself (it has no forwarder), so the key, which is part of every query name, goes to Spamhaus's name servers rather than to a provider's or public resolver, and the check sees what Rspamd sees. Each check first asks about 127.0.0.2, which Spamhaus lists in every IP zone for testing. Unless that comes back as a listing, no address is asked and every ZEN result is "not checked", with a reason that says to check the key in the spam filter settings; so a mistyped, expired or refused key never looks like "not listed". A saved key that is not 16 to 63 lowercase letters and digits is not used. Answers are read as on the public mirror, except the error answers, which for DQS are 127.255.255.250 (key disabled), .251 (key illegally used) and .252 (mistyped name). Spamhaus refuses all queries with a key that may not ask its IP lists, and the resolver then fails the lookup, so with DQS the reason for a failed lookup also points to the key setting. Results, alert keys and metrics labels stay `spamhaus-zen`, so an open listing stays the same alert when a key is added or removed; the list shows as "Spamhaus ZEN (DQS)". Query names and lookup errors are never kept, so the key never reaches the stored results, alerts, alert mails, webhooks, the Monitoring page, the API or the metrics. SpamCop still uses its public list. The Mail Doctor asks ZEN the same way. Sources (docs.spamhaus.com): [Access and Authentication](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/020-dqs-auth.html), [Blocklists via DNS Query Requests](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/040-dqs-queries.html), [Testing](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/060-dqs-testing.html), [Migration from Spamhaus Legacy Public Mirrors](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/015-migrating-to-dqs.html), [Available Zones](https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html) and [Configuring a DNS resolver](https://docs.spamhaus.com/datasets/docs/source/40-real-world-usage/Dns/000-intro.html). They do not say what DQS answers for a key that never existed; the test query covers that case whatever the answer is.

**Security guard.** Each round also reads the guard's incidents since the last round. The cursor is kept in the panel's database, so a restart reports nothing twice; after more than an hour without a round it starts an hour back. Only the guard's newest 2000 incidents per round are read. Serious incidents become alerts, each lasting until an hour after its last incident:

| Key | Severity | When |
|---|---|---|
| `guard:attack:panel` | critical | A distributed attack on panel logins |
| `guard:attack:accounts` | high | A distributed attack on accounts' logins or sites (one alert for all accounts) |
| `guard:attack:other` | warning | A distributed attack on names that belong to no account |
| `guard:stuffing` | warning, high when panel logins were tried | Addresses trying many login names |
| `guard:panel-bans` | warning, high when a tried login exists here | Addresses blocked from the panel and every other port |
| `guard` | high, critical while sites are in under-attack mode | The guard did not answer twice in a row. With sites in [under-attack mode](#under-attack-mode) those sites are closed, and the title says which (one by name, a count, or every site) |

While the guard cannot be asked, or no socket is set, none of its alerts counts as solved. Account owners get a mail about brute force, credential stuffing and distributed attacks on their own account (what was attacked, from which addresses, and advice), at most once a day per account and kind and 20 mails a round. Alerts and owner mails show a name an attacker chose only when it belongs to the account or is a plain name of letters, digits, `_` and `-`, because mail apps turn text that looks like a web address into a link. With alerts off, the guard is not read and owners get no such mail.

## Prometheus metrics

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/monitoring/prometheus` | admin | `{enabled, allow_cidrs, token_created, path: "/metrics"}`; the token is never shown again |
| `POST /api/v1/monitoring/prometheus` | admin | `{enabled, allow_cidrs: ["192.0.2.10", "2001:db8:1::/48"], new_token}`: at most 20 addresses or networks, `[]` for any, left out to keep the saved ones. Turning the metrics on, or `new_token`, answers once with `token`. The old token then stops working, as it does when the metrics are turned off |
| `GET /metrics` | scrape token | The metrics, Prometheus text format 0.0.4 |

The metrics are off by default. While they are off, `/metrics` answers exactly like a path that does not exist. API tokens cannot change these settings. Prometheus sends the scrape token (`adiosm_…`) as `Authorization: Bearer <token>`; a panel session does not count. The panel keeps only the token's SHA-256 digest and compares in constant time. Wrong tokens are reported to the guard like failed logins. An address outside `allow_cidrs` gets 403 before the token is looked at. nginx passes `/metrics` on the admin port 2087 only (`deploy/nginx/adios-management.conf`). On a server installed before this, copy that file to `/etc/adios/management-nginx.conf` again and reload `adios-management-nginx`; until then `/metrics` is served on 2083 too, still behind the token.

```yaml
scrape_configs:
  - job_name: adios
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/adios-token
    static_configs:
      - targets: ["server.example.com:2087"]
```

A scrape reads a few rows from the panel's database and never asks the agent. Server and account values come from the samples the alert checks take every 5 minutes, so alerts must be on. Samples older than 15 minutes are left out; `adios_server_sample_timestamp_seconds` shows when the newest one was taken. All metrics are gauges. CPU, disk IO and network values are rates between the last two samples, and are left out after a counter went down (a reboot or restart).

| Metrics | Labels |
|---|---|
| `adios_server_load1`, `adios_server_cpus`, `adios_server_cpu_usage_ratio` (0 to 1), `adios_server_memory_used_bytes`, `adios_server_memory_total_bytes`, `adios_server_swap_used_bytes`, `adios_server_network_receive_bytes_per_second`, `adios_server_network_transmit_bytes_per_second`, `adios_server_processes`, `adios_server_mail_queue_messages`, `adios_server_fullest_disk_used_ratio`, `adios_server_sample_timestamp_seconds` | |
| `adios_account_cpu_usage_cores`, `adios_account_memory_bytes`, `adios_account_io_read_bytes_per_second`, `adios_account_io_write_bytes_per_second`, `adios_account_processes`, `adios_account_disk_used_bytes`, `adios_account_monthly_traffic_bytes` | `account` |
| `adios_accounts`, `adios_accounts_suspended` | |
| `adios_alerts_open` | `severity`: `warning`, `high`, `critical` |
| `adios_certificate_expiry_timestamp_seconds` | `domain` |
| `adios_server_certificate_expiry_timestamp_seconds`, `adios_backup_last_success_timestamp_seconds` (the newest nightly backup without problems), `adios_blocklist_last_check_timestamp_seconds` | |
| `adios_blocklist_status`: 1 for the address's state on the list, 0 for the other two | `address`, `list`, `status`: `listed`, `not_listed`, `unknown` |

Label values come only from the panel's own records: account names, domains with a certificate, and the at most 32 checked addresses.

## Migrating accounts

`adios-panel migrate` moves accounts from a live cPanel or DirectAdmin server over SSH, or imports backup files already on this server. Run it as the panel user. It is a dry run unless `-execute` is given; `-help` lists the flags. See the [migration guide](../../MIGRATION.md#moving-accounts-from-a-live-server).
