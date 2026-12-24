# Unprivileged Panel Server (`coco-panel`)

`coco-panel` is the unprivileged Go web API and single-page UI server for CocoPanel. It never runs as root and submits privileged mutations over the root agent's Unix socket (`coco-agent`).

## Features

- **Role-based authentication (`internal/panelauth`):** Argon2id passwords (19 MiB, 2 passes; at most 4 hashed at once). Older PBKDF2 hashes are checked with the standard library and upgraded at the next login, as are SHA-512 crypt hashes a migration brought from the old server (at most 500,000 rounds, in the same slots as Argon2id). TOTP secrets are sealed with AES-256-GCM (key in `<state>/secrets.key`, or the `panel-secrets.key` systemd credential). Admins and resellers must turn on TOTP before they can do anything else. Each TOTP code works only once. An unknown username takes as long as a wrong password. RFC 6238 TOTP 2FA enrollment/verification, [passkeys](#passkeys), login rate limits with exponential backoff, per-user CIDR allowlists, strict `SameSite=Strict` + `HttpOnly` sessions, constant-time CSRF tokens, and a SHA-256 hash-chained tamper-evident audit log.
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
| `GET /api/v1/users` | any | Admins: every login (`?owner=` filters); resellers: their own and their accounts' logins; users: their own. `two_factor` says whether TOTP is on, `passkeys` how many a login has |
| `POST /api/v1/users` | admin, reseller | `{username, role, password, allow_cidr}`. Admins make `admin`, `reseller` or `user` logins; resellers make `user` logins for their own accounts. A `user` login needs an account with its name and sets that account's password |
| `POST /api/v1/users/password` | any | `{username, current_password, new_password}`. Your own needs the current password; admins and resellers set those they manage without it |
| `POST /api/v1/users/action` | admin, reseller | `{username, action, allow_cidr}`: `delete`, `reset-2fa`, `unlock`, `logout`, `revoke-tokens`, `allow-cidr`. Anyone may `logout` their own other sessions. `reset-2fa` also removes the login's passkeys: it is for a lost phone |
| `POST /api/v1/users/email` | any | `{username, email, current_password}`: the login's contact address (for resets and notices); your own needs your current password |
| `POST /api/v1/auth/reset/request` | public | `{username}` mails a reset link when the login has an address; the answer is the same either way |
| `POST /api/v1/auth/reset` | public | `{token, new_password}`: the link works once, within 30 minutes; every session ends |
| `POST /api/v1/users/login-link` | admin, reseller | `{username}` returns a `path` that signs in as that login once, within a minute ("log in as"); never for admins |
| `GET /api/v1/auth/link?t=` | public | Spends a login link, sets the session cookie and redirects to the panel |
| `GET /api/v1/tokens` | session | Your API tokens (never the token itself) |
| `POST /api/v1/tokens` | session | `{name, read_only, allow_cidr, expires_days}` (1 to 365, default 90); the token is shown once |
| `POST /api/v1/tokens/revoke` | session | `{name}` |

Tokens cannot call `/api/v1/auth/*`, `/api/v1/tokens*` or `/api/v1/users/password`. Read-only tokens may only use `GET`.

**Deleted accounts.** The name of a deleted account can be used again, also by another customer. So the panel deletes what it kept under the name together with the account: mailboxes, forwarders, filters, sender lists, mail log, DMARC reports, certificates, usage history and unfinished uploads, and with the login its sessions, passkeys, tokens, reset links and conversations with the AI assistant. The audit log stays whole, and the admins keep the alerts. What a deleted login used of the assistant still counts for the server, as `(deleted)`.

**Login alerts.** After a sign-in with the password (`POST /api/v1/auth/login`) or a passkey (`POST /api/v1/auth/passkey/login`) from a network the login has not used in the last 90 days (an IPv4 /24 or an IPv6 /64), the panel mails the login's contact address, also when alerts are off. The mail says when (UTC) and from which address, and what to do if it was not them: change the password, which ends every other session, or ask the hosting provider, and remove unknown passkeys and API tokens, which a new password leaves alone. It has no links. A login's first sign-in only records its network; logins that signed in before this version start fresh the same way. Each login keeps its 50 most recent networks, and at most 3 notices go out per login per hour (more new networks are only recorded). Login links ("log in as", billing single sign-on) and API tokens neither send a notice nor record a network. Each notice is in the audit log as `login-alert` (`sent` or `failed`).

## Passkeys

A login can add passkeys and then sign in with a fingerprint, a face, a PIN or a security key instead of its password and 2FA code. The checks are [go-webauthn/webauthn](https://github.com/go-webauthn/webauthn)'s. The panel's pages do not offer passkeys yet; only the API is here.

| Endpoint | Who | What |
|---|---|---|
| `POST /api/v1/auth/passkey/start` | public | `publicKey` (what to ask the browser) and `ceremony` (send it back within 5 minutes) |
| `POST /api/v1/auth/passkey/login` | public | `{ceremony, credential}`; answers and sets the cookie as `/api/v1/auth/login` does |
| `GET /api/v1/auth/passkeys` | session | Your passkeys: `id`, `name`, `host`, `created_at`, `last_used_at` |
| `POST /api/v1/auth/passkeys/start` | session | `{current_password}`; `publicKey` and `ceremony` for a new passkey |
| `POST /api/v1/auth/passkeys` | session | `{name, ceremony, credential}` keeps it; at most 20 per login |
| `POST /api/v1/auth/passkeys/action` | session | `{action, id, name}`: `rename` or `delete` |

In the browser, `credential` is the `toJSON()` of what `navigator.credentials` returns:

```js
const ask = await post("/api/v1/auth/passkey/start", {});
const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(ask.publicKey);
const got = await navigator.credentials.get({ publicKey });
await post("/api/v1/auth/passkey/login", { ceremony: ask.ceremony, credential: got.toJSON() });
```

A new passkey goes the same way with `parseCreationOptionsFromJSON` and `navigator.credentials.create`.

- **Host name.** A passkey works only under the host name it was made with, on ports 2083 and 2087. Under an IP address there are none (400), and Chrome refuses them on a page whose certificate it does not trust.
- **2FA.** The device must check its owner every time, so a passkey counts as both factors. Admins and resellers set up TOTP first all the same: it is their way in when the device is gone.
- **What else applies.** The login's allowed addresses, its account's suspension, login alerts, the audit log and the guard's log lines, as with a password. A lock after wrong passwords does not stop a passkey, since there is nothing to guess.
- **Removing them.** A new password keeps the passkeys. `reset-2fa` and deleting the login remove them. Removing one does not end the sessions opened with it; `logout` does.
- **Copies.** Security keys count their uses. When a count runs backwards there is a second copy of the key, and the sign-in is refused (`denied-passkey-copy` in the audit log).
- Mailbox and FTP logins have no passkeys, and account backups do not hold any.

## Mailbox and FTP logins

As cPanel's webmail and FTP sub-accounts, a mailbox or an FTP account can sign in to the panel with its whole address (`info@example.com`, `deploy@example.com`) and its own password, once the account's login, its reseller or an admin turns that on. It is off for every new mailbox and FTP account. Ordinary logins cannot have `@` in their names, so the two never meet.

- **A mailbox** manages its own password (also for mail and webmail), forwarding (up to 10 addresses, with or without a copy kept), filters and autoreply, its calendars and address books, and sees how much mail it holds and the account's spam settings, with a link to webmail on port 2096 (no single sign-on).
- **An FTP account** sees its own FTP account (folder, quota and how to connect), changes its own password (also for FTP), and has a file manager of its own, inside its folder: it lists, downloads (a folder as a zip), uploads, makes files and folders, renames, edits small files and deletes. Every request reads the login's folder and quota from the FTP server again, and the account's file service opens that folder as the root of the request, so neither `..` nor a link leads out of it. Deleting is for good, as over FTP: a trash inside the folder could be served by the site. What the login writes counts against its FTP quota: the folder is measured first (as the disk quota counts it, for at most 20 seconds, or the write is refused), and an upload stops once it passes the quota. A login for the whole home cannot delete or rename `mail`, `logs` or `tmp`. Copy, move, archives, permissions, links, search and the trash stay with the account's own login, and a plan without the file manager closes it for FTP logins too.
- **Everything else answers 403**: `subLoginRoutes` lists the only endpoints such a login may call, checked before any handler runs, and a test calls every other route with both kinds of session. Such a login is never its account's login: it has no account to manage, no API tokens, no terminal, alerts, lists, billing, "log in as" or plan features.
- **Passwords.** The panel keeps an Argon2id copy of the password whenever it sets the mailbox's or FTP account's password itself (8 to 512 characters); the login can be turned on only then. A migration (`coco-panel migrate`) keeps the old server's SHA-512 crypt hash (`$6$`, also `{SHA512-CRYPT}`, at most 500,000 rounds) as that copy, so such a login can be turned on at once; the panel swaps it for Argon2id at its first sign-in. Mailboxes and FTP accounts with any other kind of hash (MD5, bcrypt), or that came with a whole new list (`/api/v1/services`, kinds `mail` and `ftp`), have no copy until their password is set in the panel once. No agent action checks passwords.
- **Sign-in** goes through `POST /api/v1/auth/login` with the same lockouts (5 wrong passwords, then 30 seconds doubling up to 8 minutes), timing, guard log lines and CSRF tokens as other logins, and needs no 2FA code: mail and FTP take the same password without one. There are no password resets by mail and no login alerts for these logins, since the only address they surely read is the mailbox itself; the account's owner sets a new password instead. A reset request with such a name answers as for any name.
- **It ends at once** (the next request answers 401 and the login's sessions are deleted) when the mailbox or FTP account is deleted, the login is turned off, the account is suspended or terminated, or the address's domain leaves the account. A new password ends the login's other sessions. Terminating an account forgets its logins, so a later account of the same name starts without them.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/sublogins[?account=]` | session | The mailbox and FTP logins of one account, or of all you manage: `kind`, `name`, `account`, `enabled`, `has_password`, `locked` |
| `POST /api/v1/sublogins` | session | `{account, kind, name, enabled}`; `kind` is `mailbox` or `ftp`. 409 when the panel has no copy of the password, or another login of that name is on |
| `GET /api/v1/sub/mailbox` | mailbox | `email`, `quota_mib`, `forward_to`, `keep_copy`, `filters`, `spam` |
| `GET /api/v1/sub/mailbox/usage` | mailbox | `bytes` and `messages` in the mailbox, and `quota_mib` |
| `POST /api/v1/sub/mailbox/forwarders` | mailbox | `{forward_to, keep_copy}`; an empty list stops forwarding |
| `POST /api/v1/sub/mailbox/filters` | mailbox | `{filters}`, as `POST /api/v1/email/filters` |
| `GET /api/v1/sub/mailbox/calendars` | mailbox | Its own calendars and address books, as `GET /api/v1/email/calendars` |
| `POST /api/v1/sub/mailbox/calendars` | mailbox | `{action, kind, id, name, description, color}`, as `POST /api/v1/email/calendars`, for its own mailbox |
| `GET /api/v1/sub/ftp` | ftp | `login`, `folder` (empty for the whole home), `quota_mib` and `connect` (server, port, encryption) |
| `GET /api/v1/sub/files?path=&hidden=&offset=&limit=` | ftp | A folder of the login's, as `GET /api/v1/files`; paths are inside the login's folder |
| `GET /api/v1/sub/files/download?path=` | ftp | A file, with ranges; a folder, or several `path=`, as one zip |
| `PUT /api/v1/sub/files/content?path=&conflict=&parents=1` | ftp | Saves the body as a file, of any size the login's quota and the account have room for (507 when they have not) |
| `POST /api/v1/sub/files/action` | ftp | `{op, path or paths, name, to, content_b64, append, if_match, conflict}`; `op` is `mkdir`, `new-file`, `rename`, `write` (at most 1 MiB) or `delete` (for good) |
| `POST /api/v1/sub/password` | mailbox, ftp | `{current_password, new_password}`; the session that asks stays. After 5 wrong current passwords in 15 minutes it answers 429 |

FTP accounts are made, changed and deleted under [FTP logins](#ftp-logins); a password set there is the panel's copy too, and deleting the FTP account removes its panel sign-in. Both kinds use `GET /api/v1/auth/me` (with an empty `owner`) and `POST /api/v1/auth/logout`.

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
| `GET /api/v1/security/my-ip` | anyone signed in | The block on the caller's own address, if any; with `site` and `via` when it holds for one site [behind Cloudflare](../coco-guard/README.md#sites-behind-cloudflare) only |
| `POST /api/v1/security/lift` | anyone signed in | Lift an automatic service block on the caller's own address (3 a day). Admins may lift any address. |
| `GET /api/v1/security/overview` | anyone signed in | Admins: guard counters, every active block, sites and logins under attack. Resellers and users (and admins with `?account=`): only the blocks and targets of their own accounts, each with its `account`, and no counters. A block with a `site` holds for that site only |
| `GET /api/v1/security/incidents` | anyone signed in | Login, WAF and PHP protection events, oldest first. `?since=` (Unix seconds) and `?limit=` (1 to 2000, default 200). Admins get every event; resellers and users (and admins with `?account=`) the newest `limit` of those aimed at their own accounts, each with its `account` |
| `POST /api/v1/security/ban` | admin | Block an address (not the caller's own) |
| `GET /api/v1/security/cloudflare?account=` | account in scope | [Blocks at Cloudflare](#blocks-outside-the-server): `{on, token_set, zones, blocks: [{source, zone, mode, until}], error, synced_at}` |
| `POST /api/v1/security/cloudflare` | account in scope | `{account, on}`. Turning it on needs the account's saved Cloudflare token (`POST /api/v1/ssl/cloudflare`) and tries it on every zone, at most 10 times an hour per user; turning it off removes the panel's rules and answers `left_behind`, those it could not remove |
| `GET /api/v1/security/null-route` | admin | [The null-route script](#blocks-outside-the-server): `{on, min_secs, max, blocks: [{source, until, done}], error, synced_at}` |
| `POST /api/v1/security/null-route` | admin | `{on, min_secs, max}`: which bans the script gets (at least 900 to 604800 seconds long; 1 to 1000 addresses at once). Refused while the agent finds no script it may run |
| `POST /api/v1/security/waf` | admin | ModSecurity/CRS settings through the agent |
| `POST /api/v1/security/php-guard` | admin, reseller | Snuffleupagus policy for an account in scope |
| `POST /api/v1/security/malware/scan` | account in scope | Scan the account's files |
| `POST /api/v1/security/malware/action` | account in scope | `quarantine`, `clean` or `restore` one file |

`serve -guard-socket` sets the guard control socket (default `/run/coco-guard/control.sock`). Every change is written to the audit log.

The guard knows addresses, login names and site names, not accounts, so the panel matches each event to the account it is aimed at when it reads them:

- a login name that is an account, for SSH, FTP and the panel (exact case);
- an FTP login made from an account's name, `<account>_…`; the longest account name that begins it wins, so `alice_wp_old` is the account `alice_wp`'s when there is one;
- a mail, webmail or FTP address (`name@domain`) whose domain is a website of one account, as below; a mailbox reached through a Dovecot master login (`<address>*<master>`) counts as the address in front;
- a website: the account's domains, addon domains, aliases and subdomains, and any name under them: the nearest parent that an account lists wins, so `shop.alice.example` is bob's when bob lists it, and a name two accounts list stops the search;
- for PHP events, the account the guard names.

Events with no target, with a name the guard cut at 64 characters, or matching no account or two accounts stay admin-only. A block is shown when an event in the guard's newest 2000 set it (same address, service, reason and step, ending at the same time). The guard forgets its events when it restarts, so blocks from before then stay admin-only. Resellers and users read only the guard's newest 2000 events (fewer when WAF records are large), so a quiet account's older events may be missing on a busy server. `?account=` must be a valid account name (else 400) that exists (404) and that the caller manages (403). A bad `since` or `limit` is a 400 for every role. The Security tab shows these views to resellers and users, read-only: only admins lift blocks on other addresses.

### Blocks outside the server

A flood larger than the server's link, and visitors that come through Cloudflare, cannot be stopped by the server's own firewall. So the panel can pass the guard's bans on, and takes them back when they end or are lifted. Both ways are off until someone turns them on. Every minute the panel compares the guard's list with what it has asked for. Each block is noted before it is asked for, so nothing is left behind by a crash or a restart of the panel. Never passed on: private and reserved addresses, this server's own, those on the guard's allow list, Cloudflare's own, and bans with less than 10 minutes left. While the guard does not answer, nothing new is passed on and only what has ended is taken back.

**At Cloudflare**, per account. The token saved for certificates needs one more right for this, Zone > Firewall Services > Edit (the name comes from Cloudflare's dashboard; whether a token has it shows only when the panel adds a rule and removes it again, for an address no visitor can have). The rules are IP Access rules, which every Cloudflare plan has.

- Only bans set by an attack on that account go to its zones: the ones its owner sees under Security. Bans an admin set by hand, and those for attacks on other customers or on the server, do not, so nobody learns from Cloudflare whom somebody else blocked.
- An address that attacked the server directly gets a `block` rule in all the account's zones. One known only from [Cloudflare's header](../coco-guard/README.md#sites-behind-cloudflare) is not proven, so it gets `managed_challenge` (a browser check), and only in the zone of the site it attacked.
- At most 20 zones and 500 rules per account, and 60 changes a minute. Cloudflare takes 1,200 requests in 5 minutes from one login and 50,000 rules per Cloudflare account.
- A rule the owner made for the same address stays as it is. The panel removes only rules it added, known by their ID or by a mark in their note.
- After an error the account's zones are left alone for 5 minutes and `error` tells what Cloudflare said. A rule that cannot be removed for 7 days, for example because a new token does not reach its zone, is forgotten and stays at Cloudflare until the owner removes it.
- Turning it off, removing the token and terminating the account remove the rules first.

**At the provider**, for the whole server. The administrator writes `/etc/coco/hooks/null-route`, which asks the provider to drop an address ([what the script gets](../coco-agent/README.md#the-null-route-script)). It gets every whole-server ban of at least `min_secs` (default a day), by hand or automatic, but none that holds for one site only; at most `max` addresses at once (default 100), the longest bans first. After a restart of the server every address is given to it again. When the script fails for 15 minutes, admins get an alert.

## Host firewall

Admins only, signed in: API tokens get 403 here, and for `kind: "firewall"` on `/api/v1/services`. Every change runs on trial: the agent records it, starts a systemd timer and puts the new rules in force; unless an admin keeps them within 2 minutes, the timer puts the previous rules back. The trial lives in the agent, so closing the browser or restarting the panel changes nothing, and a reboot undoes it ([agent](../coco-agent/README.md)).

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

A spec has `SshPort`, `UserPanelPort`, `AdminPanelPort`, `WebmailPort` (0 or left out: 22, 2083, 2087, 2096), `TcpPorts` and `UdpPorts` (open to everyone; a spec that names neither gets the server's services: TCP 21, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 2222 and 4190, UDP 53, and FTP's passive ports, because everything not named is closed), `AdminAllowCidrs` (who reaches the admin panel port; empty is anyone), `EnableFtpPassive`, `RestrictOutboundSmtp` (left out: on), `BlockedCountries` (ISO 3166-1 codes), `CountryScope` (`all`, the default, or `logins`: websites, incoming mail and DNS stay open to the blocked countries) and `CountryAllowCidrs` (networks country blocks never touch; the admin allow list never is either). Country blocks need the country data first: DB-IP's IP to Country Lite under CC BY 4.0, credited as "IP Geolocation by DB-IP" where the panel shows them, downloaded weekly while a country is blocked. A failed or suspicious update keeps the data in use and raises the `firewall:countries` alert, as do rules running without their country blocks and missing data. Applies, confirms, undos and profile changes are in the audit log; an undo the agent made by itself (timer, restart) is copied there by the next status read or alert round, once.

The Security tab shows the trial with a countdown and "Keep these rules" and "Undo now", the profiles, the blocked countries with their range counts, and the country data's release and last update.

## Account backups

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/backups?account=` | account in scope | Backups and the state of their jobs; `restorable`, or `restore_refused` with a `code` (`incomplete`, `check-needed`, `check-running` or `held`) |
| `POST /api/v1/backups` | account in scope | Start a backup: `format` is `coco`, `cpanel`, `directadmin`, `hestia` (`<user>.<date>.tar`, for `v-restore-user`) or `cyberpanel` (`backup-<domain>-<date>.tar.gz`, for its Restore Website page) |
| `POST /api/v1/backups/restore` | account in scope | `mode` `inspect` checks a backup; `unpack` restores its files, mail and databases into the account ([apps](#apps-nodejs-python-rust-laravel-static-sites-and-containers) afterwards), only after a check made for it since the backup found no holds. Otherwise 409 with the `code` and, for `held`, `hold_count` and up to 20 `holds` |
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
| `webdisk` | Web Disk logins with their folder, read-only flag and password, so devices sign in as before; a login of the same name is replaced, and one whose name another account has is refused |
| `files` | The file manager's preferences |

Links that share a file are not in backups: they end with their account, and a restore never brings one back.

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
| `GET /api/v1/backups/offsite` | admin | Settings (no secrets: `secret_key_set`, `password_set`), the server's SSH key for SFTP, the last nightly run, and `status.unavailable`: why restic cannot run here (missing, broken or older than 0.17), or null |
| `POST /api/v1/backups/offsite` | admin | `{enabled, kind: "s3"/"sftp"/"local"/"", path, host, port, user, endpoint, bucket, region, access_key, secret_key, password, server_name, time, keep_daily, keep_weekly, keep_monthly, cpu_percent}`; the agent tests the target first. Empty `secret_key` and `password` keep the saved ones; without a password one is made. `enabled: true` without a usable restic is 409 with the reason |
| `POST /api/v1/backups/offsite/run` | admin | Start the nightly run now; 409 with the reason without a usable restic |
| `POST /api/v1/backups/offsite/recovery` | admin | The repository password and location, for recovery (audited) |
| `GET /api/v1/backups/offsite/snapshots?account=` | account in scope | The account's off-server copies and its last nightly result; `unavailable` says why there are none to list when restic cannot run |
| `POST /api/v1/backups/offsite/fetch` | account in scope | `{account, snapshot_id}` copies one back as a local backup (a `fetch` job) |

To restore after losing the server: install CocoPanel on the new one, enter the same target and password with the old server's name as the server name, and create the accounts again with the same names. Each account's copies then show up, ready to bring back and restore.

## Mail Doctor

`POST /api/v1/email/doctor` `{address, problem: "send" or "receive", other?, hours?}` checks one address on the caller's own domains and returns:
- `verdict`: a headline and the fix;
- `checks`: plain-words results, each with an optional `action` (`unblock-sender`, `allow-sender`, `lift-ban`, `fix-dns`, `mailbox-settings`);
- `messages`: what happened to recent mail, from the mail logs over the last `hours` (24 by default, at most 72).

Recent mail comes from the agent's read-only `trace-mail` action. Without the agent only the quick checks run. The check of this server's IPv4 addresses on Spamhaus ZEN asks the way the hourly blocklist checks do, through DQS when the spam filter has a key (see Alerts below), and reads the answers the same way; when it could not check, only admins are told why. Behind NAT, give the server's public addresses with `serve -public-ip=203.0.113.5,2001:db8::5` (the unit reads `COCO_PUBLIC_IPS` from `/etc/coco/panel.env`), so the MX check can tell whether mail is routed here.

## Spam filter lists

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/email/senders?account=` | account in scope | The account's blocked and allowed senders |
| `POST /api/v1/email/senders` | account in scope | `{account, list: "block" or "allow", add: [...], remove: [...]}`; adding to one list removes from the other |
| `GET /api/v1/email/spam-filter` | admin | Server-wide blocklist settings (the Spamhaus key is never returned) |
| `POST /api/v1/email/spam-filter` | admin | `{spamhaus_dqs_key, extra_blocklists, global_allow, global_block}`; omit the key to keep it, send `""` to remove it. A key must be 16 to 63 letters and digits (63 is the longest DNS name label) |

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
| [WordPress](#wordpress) | `/api/v1/wordpress` |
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

### Sharing a file by link

A link lets anyone who has its address download one file of the home, without a login, until it expires or has been downloaded as often as allowed. The address is `https://<server>:2083/share/<id>/<key>`, with a random key of 256 bits that the answer shows once: the panel keeps only its SHA-256 digest, so delete the link and make a new one if the address leaks. A link names a path, so whoever downloads gets what is at that path then. Folders are not shared: compress one first.

| Endpoint | What |
|---|---|
| `POST /api/v1/files/shares` | `{account, path, days, max_downloads}`: `days` is 1 to 30 (7 when left out), `max_downloads` 0 (no limit) to 10000. Answers `url`, once, and `share` |
| `GET /api/v1/files/shares?account=` | The account's links, the newest first: `id`, `path`, `created_by`, `created`, `expires`, `max_downloads`, `downloads`, `last_download`, `active`. Never the key |
| `DELETE /api/v1/files/shares/<id>?account=` | Ends a link at once |
| `GET /share/<id>/<key>` | The file, for anyone: always as a download (`application/octet-stream`, `attachment`), never shown in the browser |

A link without a download limit can continue an interrupted download, and only a download from the start counts. A link with a limit counts every download and always sends the whole file. Wrong addresses answer 404 and count as failed logins for coco-guard; a link that ended answers 410. While the account is suspended, its plan leaves out the file manager or the file is gone, the visitor learns only that the file is not available, nothing about the home. Links are forgotten a day after they end, and with their account. The panel's page has no button for links yet.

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
- `POST /api/v1/ftp` `{account, op, login, folder, quota_mib, password}`: `op` (or `action`) is `add`, `change`, `password` or `delete`. `designer` becomes `designer@<main domain>`, with `public_html` as its folder unless another is named. A login with a password set here may also sign in to the panel once it is turned on ([Mailbox and FTP logins](#mailbox-and-ftp-logins)); a new password ends its panel sessions, and deleting the login removes its panel sign-in.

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
- `install` fetches the dependencies, builds the app and, when that went well, restarts it. A project with a file `coco-build.sh` runs that instead of the usual steps (not for static sites). For a container app it runs in the account's container namespace, where the account counts as root, and `podman build` works as usual.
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

**Laravel** (`kind: "laravel"`) answers a whole domain or subdomain from the project's `public` folder, through PHP-FPM with the domain's PHP version or the app's own `php`, or through Octane. There is no `startup`, and settings belong in the project's `.env`.

- `install` runs `composer install`, makes `.env` and the key when they are missing (set up for production), links the storage folder, builds the assets when `package.json` has a `build` script, and caches settings and routes. In an empty folder it makes a new Laravel project first.
- After a change in `.env`, run `["optimize"]` (or install again): Laravel reads its cached settings.
- `migrate: true` runs database migrations on every install. Without it, use `run` with `["migrate", "--force"]`.
- `scheduler: true` runs the scheduled tasks every minute; `workers` run the queue.
- `stop` ends the workers, scheduler and WebSockets; the pages stay, except with Octane. As with every app, it lasts until the account's settings change, the panel is updated or the server restarts; `enabled: false` keeps an app off. `run` with `["down"]` puts the site in maintenance mode.
- `websockets: true` runs Reverb (`laravel/reverb` must be installed) at `/app/` and `/apps/` of the domain; browsers and `.env` use the domain itself (`REVERB_HOST`, `REVERB_PORT=443`, `REVERB_SCHEME=https`).
- `run` takes any artisan command: `["up"]`, `["queue:retry", "all"]`, `["migrate:status"]`.
- `octane: true` keeps the project in memory between requests (Laravel Octane), so that it is not started anew for each one.
- Horizon runs as a worker: `{name: "horizon", run: ["horizon"]}`. It needs `laravel/horizon` and a Redis of the account's own: a container app without a domain (`image: "redis:8"`, `port: 6379`), whose `address` goes into `REDIS_HOST` and `REDIS_PORT` in `.env`. The server's PHP has no Redis extension, so add `predis/predis` and set `REDIS_CLIENT=predis`. This has not been tried yet.

**Laravel Octane** is served by [FrankenPHP](https://frankenphp.dev), PHP and a web server in one program. The administrator puts it on the server with `deploy/frankenphp/frankenphp.sh`; without it `octane: true` is refused.

- The project needs `laravel/octane`: run `composer require laravel/octane` where you develop it. `install` adds it only to a project it has just made, and tries the project before the new version takes over. `octane:install` and `octane:start` are not needed; Octane's own `public/frankenphp-worker.php` is put there when it is missing.
- A project that has `laravel/octane` already runs with Octane as soon as you save `octane: true`. Otherwise its pages answer 502 until `install` went well.
- **The pages run on another PHP than the rest.** FrankenPHP brings its own, PHP 8.6.1 in the version used now, whatever `php` says. `artisan`, the queue and the scheduler stay on the server's. An extension that FrankenPHP does not have cannot be added.
- The project must be written for it. Static variables, singletons and the like keep their values from one visitor to the next, so careless code can show one visitor what belongs to another. [Laravel's documentation](https://laravel.com/docs/octane) says what to look for.
- A changed file or `.env` shows only after `restart` (after `.env` also `run` with `["optimize"]`); `install` restarts by itself. While it starts again, for a few seconds, pages answer 502; files in `public` stay. `octane:reload` and `octane:status` do not know this server.
- It answers as many requests at once as the plan gives PHP, less when the app's `limits` leave no memory for them, and each of these workers starts again after 500 requests. Upload size, time limit and PHP settings are those of the domain. The time limit counts waiting too, for example for the database.
- `stop` ends the pages as well.

## WordPress

What cPanel's WordPress Toolkit does for a site, without a plugin in it. Nothing has to be registered: the panel finds every WordPress in the folders of the account's domains and up to two folders below them.

| Endpoint | What |
|---|---|
| `GET /api/v1/wordpress?account=` | The `sites` (`domain`, `path`, `version`, `address`, `set_up`), whether a task is `running`, and whether this server has WP-CLI (`available`) |
| `GET /api/v1/wordpress/site?account=&domain=&path=` | One `site`: version, language, waiting `updates`, `plugins` and `themes` with theirs, automatic updates, maintenance mode and `admins`; or the `error` that keeps it from starting |
| `POST /api/v1/wordpress/install` | `{account, domain, path, title, admin_user, admin_email, locale}`: a new site with a database of its own |
| `POST /api/v1/wordpress/task` | `{account, domain, path, op, ...}`, see below |
| `GET /api/v1/wordpress/task?account=` | `running`, `exit` and the end of the log of the last install or task; `exit` is null when time or memory ran out |
| `POST /api/v1/wordpress/password` | `{account, domain, path, user}`: a new random password for one of the site's users, by the `id` in `admins`. It is shown once |

`path` is empty for the domain itself, or a folder such as `blog`. `op` is one of:

- `update` with `core` (`minor` or `latest`), `plugins` and `themes` (lists of names, or `["*"]` for all). It brings the database and the translations up to date as well.
- `plugins` or `themes` with `verb` (`install`, `activate`, `deactivate`, `delete`) and `names`. `install` takes names from wordpress.org, and `activate: true` turns on what was installed. A plugin that breaks the site can still be deactivated.
- `maintenance` with `on`.
- `auto-updates` with `core` (`off`, `minor`, `all`), `plugins` and `themes` (true or false). What is left out stays as it is. These are the site's own settings, so WordPress shows them too.
- `verify`: compares WordPress and its plugins with the checksums wordpress.org publishes.
- `address`: gives the site the address its domain has now, everywhere in its database: after its certificate came, or after it moved to another domain.

An install wants an empty folder. The site is built where no visitor reaches it and moved into its folder when it is done, because whoever opens a WordPress that is not set up yet can make it theirs. Its database is named `alice_wp`, `alice_wp2` and so on, counts against the plan, and goes again when the install fails. Nobody knows the password of the first login: ask for one with `password`. Install after the certificate is there, or use `address` later: a new site gets the address its domain has at that moment.

Everything runs with [WP-CLI](https://wp-cli.org/) as the account's user, inside its slice, one task at a time, and writes `.coco-wordpress.log` in the home. The installer puts one fixed release of WP-CLI there; [`deploy/wordpress/wp-cli.sh`](../../deploy/wordpress/wp-cli.sh) does it again, also from a file on a server that does not reach GitHub. Accounts with a shell have it as `wp`. The `wordpress` feature of a plan turns the manager off for the account's own login.

What it does not do: copy a site for tests (staging, cloning), sign in to WordPress with one click, or make networks (multisite; an existing one is found, and says so). It makes no backup before an update: use [`/api/v1/backups`](#account-backups). In a folder, a new site's pages have `index.php` in their addresses (`/blog/index.php/hello/`), because the web server gives an address that is no file to the domain's own `index.php`; a site there that was set to shorter ones, also one that came from another server, shows its start page only.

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

`GET /api/v1/stats/resources?account=&range=day|week|month` gives the account's history in 5-minute, 1-hour or 6-hour points: `cpu_percent` (of one core), `mem_bytes`, `io_read_bps`, `io_write_bps`, `pids`, `disk_bytes`, `traffic_bytes` (the month's so far), `mail_sent` (messages in this time), and `limits` when the account was at one of its plan's limits. `mail_sent` counts what mail apps, webmail and websites handed to the mail server; a message to many recipients counts once, and forwarded mail does not count. It is missing for times without a count, such as on a server without Postfix.

The answer also explains those limits. `limit_hits` has one entry per kind: `kind`, `title`, `times` (checks, 5 minutes apart, that found it), `amount` and its `unit`, `first` and `last`, `meaning` and `fixes`. The words are for the one who asks: an account's owner is told to ask the provider for a larger plan, an admin or reseller which plan field to raise.

| `kind` | `amount` | Counts from |
|---|---|---|
| `cpu` | seconds in which the CPU time ran out | a tenth of the time between two checks |
| `memory` | seconds programs waited for memory | a tenth of the time between two checks |
| `killed` | programs ended because memory ran out | 1 |
| `processes` | new processes refused | 1 |
| `requests` | requests answered with the 508 page | 1 |

`memory`, `killed` and `processes` include the limits of the account's own apps. `limits_not_counted` names the kinds this server cannot count, so that no entry does not read as "never": `processes` needs Linux 6.11, `memory` a kernel with pressure information (PSI), and all of them an agent of this release. History from before the update has no limits. The 508 page also has a second, wider cap in the front server; requests stopped there never reach the account's web server and are not counted.

`GET /api/v1/stats/top?by=cpu|memory|io|disk|traffic|mail|limits&range=hour|day&count=` (admins; resellers for their own accounts) lists the busiest accounts, at most `count` (20, up to 200) of `total`: `account`, `cpu_percent` and `io_bps` (averages), `mem_bytes` and `pids` (highest), `disk_bytes`, `traffic_bytes` and `mail_sent` (in this time) and `limits`. `by=limits` lists only accounts that were at a limit, those with the most checks first; `by=mail` leaves out accounts whose mail is not counted.

`GET /api/v1/stats/server?range=day|week|month` (admin) gives the server's own: `load1`, `cpu_percent` (of all `cpus`), `mem_used_bytes` and `mem_total_bytes`, `swap_used_bytes`, `net_rx_bps` and `net_tx_bps` (real interfaces only), `tasks`, `mail_queue` and `disk_percent` (the fullest filesystem). Both histories are kept for a month.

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

`GET` also returns `under_attack` (`{on, exempt_paths}`, left out while the mode is off with no paths). `POST` keeps it as it is: sent back unchanged it is accepted, sent changed it is refused (400); it changes only under [under-attack mode](#under-attack-mode). A new protected folder that would hold one of its paths is refused until the path is taken out.

## Under-attack mode

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/web/under-attack[?account=]` | anyone signed in | The sites of the accounts in scope (`account`, `domain`, `on`, `exempt_paths`), `all_sites`, `guard` (`ok`, `down`, or `off` when the panel has no guard) and `max_exempt_paths` |
| `POST /api/v1/web/under-attack` | account in scope | `{account, domain, on, exempt_paths}`: one site's switch and the paths that skip the check. Answers the `site` |
| `POST /api/v1/web/under-attack/all` | admin | `{on}`: every site of the server, each with its own paths. Answers `accounts` (how many were written again) and `failed` (accounts left as they were because their plan is missing) |

A site in under-attack mode shows every visitor the guard's browser check before the site sees a request: a page that waits a few seconds in JavaScript, then gets a pass cookie (`coco_pass`, `HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS) that works for an hour, on that site only, from the same IPv4 address or IPv6 /64. Use it while a site is flooded with requests. The page answers 503 with `Retry-After: 300`, so search engines and feed readers come back later rather than drop the page. Visitors without JavaScript, feed readers, apps, other servers' webhooks and monitoring cannot pass, except on the site's exempt paths. The guard's allow list and the server itself always pass. The mode does not turn on by itself; the login check does, on login pages, when the guard sees attacks on them.

- `/.well-known/` always skips the check, so certificates still renew (also over HTTP), as do MTA-STS policies, `security.txt` and app links. `robots.txt` does not.
- Exempt paths: at most 10 per site, such as `/api` or `/webhooks/stripe`. Each one covers itself and everything below it. Letters, digits, `.`, `_`, `~` and `-` only, between single `/`s. Not `/`, `/.well-known`, the guard's `/__coco` paths, a login page (`wp-login.php`, `xmlrpc.php`, `administrator/index.php`, `user/login`, which keep their own check) or a path in a protected folder (whose password it would skip); a password on the whole site still applies on them. The paths are kept while the mode is off.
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
| `GET /api/v1/plans/features` | anyone signed in | The features a plan can leave out: `files`, `web-disk`, `git`, `apps`, `wordpress`, `backups`, `logs`, `web-settings`, `dns`, `processes`, `terminal`, `api-tokens`, `ai` |

A plan's `DisabledFeatures` (cPanel's feature lists) keep its accounts' own logins from those parts of the panel; `api-tokens` also stops the account's existing tokens. Admins and resellers still manage them for the account. `GET /api/v1/auth/me` lists them as `disabled_features`. Mail, databases, cron jobs, domains and SSH have their own limits in the plan (`MaxMailboxes`, `MaxDatabases`, `MaxCronJobs`, `MaxDomains`, `MaxShell`).

## Branding

The panel under a hosting company's own name. The server has one, set by the admins, and each reseller may have one of their own for their customers. Without any, everything says CocoPanel, as before. The panel's pages do not use it yet; only the API is here.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/branding` | public | `{branding}` for the sign-in page, by the host name it was opened under |
| `GET /api/v1/branding/images/{digest}` | public | A picture. A new picture has a new address, so browsers keep it |
| `GET /api/v1/branding/settings?reseller=` | admin, reseller | `branding` as set (`null` without any), and `shown`: what the customers see |
| `POST /api/v1/branding/settings` | admin, reseller | `{name, color, color_dark, support_url, support_email, panel_host}` replaces everything but the pictures; only `name` is needed |
| `DELETE /api/v1/branding/settings?reseller=` | admin, reseller | Removes it with its pictures |
| `PUT /api/v1/branding/images/{logo or icon}?reseller=` | admin, reseller | The file itself as the body: PNG, JPEG or GIF, at most 512 KiB, 2000 pixels a side and about a million in all |
| `DELETE /api/v1/branding/images/{logo or icon}?reseller=` | admin, reseller | Removes the picture |

Resellers reach only their own. Admins name a reseller with `reseller` (in the query, or in the body of `POST`); without it they mean the server's.

- **Who sees which.** `GET /api/v1/auth/me` has the `branding` of the login: `name`, `color`, `color_dark` (for a dark page), `support_url`, `support_email`, `logo` and `icon` (addresses, or empty). An account's logins, mailboxes and FTP logins included, see their reseller's, else the server's. A reseller sees their own, admins the server's.
- **Used whole.** Next to a reseller's name there is never the server's logo or support address, even when the reseller set none.
- **Also in** the mail to customers and resellers (password resets, login alerts, problems, attacks: the sender's name, and the support address and page at the end), the name in authenticator apps, and the name a browser shows when it adds a passkey. The sender's address stays the one of the [alert settings](#alerts). Alerts to admins keep the name CocoPanel. An app or passkey added earlier keeps the name it has.
- **`panel_host`** is the address a reseller's customers open the panel under, such as `panel.example.com`. The sign-in page there shows the reseller's branding, and password reset links and login alerts use it instead of the server's name. A reseller can take a name in a domain of one of their own accounts, an admin any; not the server's own name, nor one another reseller has. It has to lead to this server, and an admin adds it to the server certificate's extra names ([Certificates](#certificates)). Until both are so, links keep the server's name and `panel_host_problem` says what is missing.
- **On other addresses** the sign-in page shows the server's branding. It does not go by customers' domains, or anyone could ask the panel which reseller a domain belongs to.
- SVG is refused because it can hold scripts. The type of a picture is read from its contents.
- Deleting a reseller's last login deletes their branding. Changes are in the audit log as `branding`.
- `/cpanel`, `/whm` and `/webmail` on customers' sites still open the server's own name, and webmail has its own look.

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

**Backups.** CocoPanel backups carry a signed zone's private keys (`dns/<domain>.dnssec.json`, mode 0600 like `ssl/<domain>.key`; who can read them is in [THREAT-MODEL.md](../../THREAT-MODEL.md)), so a migration to another server signs the zone with the same keys and the registrar's DS stays valid; a zone already signed there keeps its own keys (the dry run says so). Restoring a backup into its own account leaves the zones as they are. Keys the agent would not take (an HSM's, an unknown field, a wrong size) are left out with a warning, and the zone is restored unsigned. The other panels' formats carry no keys: cPanel's backups list theirs (`dnssec_keys/<domain>/<keytag>_<keytype>.key`), but cPanel documents neither their format nor their state ([Backup Tarball Contents](https://docs.cpanel.net/knowledge-base/backup/backup-tarball-contents/)), so they are not read and the dry run names the zones that come back unsigned. Writing a cPanel, DirectAdmin or other panel's backup warns that the keys stay behind.

### Secondary name servers

`POST /api/v1/dns/transfers` with `secondaries` (up to 10 addresses) makes PowerDNS a primary: those servers may copy every zone (AXFR) and are told of each change at once (NOTIFY). PowerDNS restarts only when that list changes; the zones follow in the background (`applying`).

- `catalog`, such as `catalog.invalid`, lists every zone in a catalog zone (RFC 9432). A secondary that consumes it (PowerDNS 4.7+, BIND 9.18+, Knot) adds and drops zones by itself; otherwise add each zone on the secondary by hand.
- `tsig: true` makes a TSIG key (`coco-transfer`, `hmac-sha256`) and answers it as `tsig_key`; send the same settings again to see it again. Secondaries with the key may transfer from any address. Each secondary needs it, because change notices are signed with it and a secondary without the key ignores them.
- Signed zones get PowerDNS's `SOA-EDIT` `INCEPTION-INCREMENT`, so the served serial moves with each week's signatures and secondaries copy them before the old ones expire.

Checked with two PowerDNS 4.9 servers: zones added and dropped through the catalog, changes copied within seconds, TSIG transfers from an address outside the list.

## IP addresses of an account's own

An account can have an IPv4 and an IPv6 address to itself (cPanel's "dedicated IP"): its sites answer there, its zones on this server lead there, and its mail can leave from the IPv4 address.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/addresses` | admin | The addresses on this server: `use` is `server` (shared by all accounts), `account`, `free` or `gone` (an account has it, but the server's network settings no longer do) |
| `GET /api/v1/addresses?account=` | account in scope | `{address, own, shared}`: what the account has, how far DNS and mail followed, and the server's shared addresses |
| `POST /api/v1/addresses` | admin | `{account, ipv4, public_ipv4, ipv6, mail}` replaces what the account had; without addresses it goes back to the shared ones |

The panel does not change the server's network settings. Add the address there first; it then shows up as `free`. Behind NAT, `ipv4` is the server's private address and `public_ipv4` the one that leads to it. The server's own addresses cannot be given away, and an address belongs to one account at a time.

- **Sites.** The account's sites go on answering on the shared address, so nothing breaks while DNS caches expire. On its own address only its sites answer: other names, and the address itself, show the main site. Over HTTPS, other names are refused while the main site has no certificate, so visitors never see another site's.
- **DNS.** In zones on this server, A and AAAA records with one of the server's shared addresses, or the account's previous one, get the new one. Name servers and the server's own name keep theirs, and records that lead elsewhere are not touched. New zones start with the account's own address. `state.dns` tells for each domain whether its zone was `updated`, is `unchanged`, is `elsewhere` (with what to set there) or `failed`; sending the request again repeats what failed.
- **Mail** (`mail: true`, IPv4 only) moves domain by domain, once other servers will accept it: the address has reverse DNS, that name leads back to it, and the domain's SPF record in public DNS lists it. The provider of the address sets reverse DNS; the panel cannot. The name becomes the one Postfix greets other servers with. In zones on this server the SPF record gets the address beside the shared one, if it already allowed this server. `state.mail_domains` are the domains that send from the address, `state.mail_waiting` the others with the reason, and `state.mail_note` says what keeps all of them. The panel checks again every six hours, and at once when the request is sent again; a domain whose DNS stops allowing the address goes back to the shared one, and nothing changes while DNS does not answer.

The answer comes once the sites have the address. DNS and mail follow; if they take longer than 45 seconds the answer is 202 with `working: true`, and `GET` shows the outcome.

What leaves from the shared address all the same: mail with a sender of the server's own name (PHP's `mail()` without a sender) and bounces. The other way round, a script of any account that names the domain as its envelope sender (`sendmail -f`) sends from the address too; the mail log shows whose it was. An address given to another account right after it was freed can still get visitors of the old one until DNS caches expire. There is no shared address per reseller, and the WHM API's `setsiteip`, `listips` and `ip=y` of `createacct` are not there.

## Email routing

`GET /api/v1/email/routing?account=` lists each domain's route; `POST /api/v1/email/routing {account, domain, mode}` sets it. `mode` is `auto` (the default: follow the domain's MX, checked every 6 hours), `local` or `remote`. A remote domain (for example on Google Workspace) is not a local mail domain, so mail sent from this server follows its MX instead of landing in an unused local mailbox. `auto` picks local when the domain's best MX points to this server or it has no MX, remote when it points elsewhere or is a null MX, and changes nothing while DNS cannot answer.

Forwarded mail keeps passing SPF: postsrsd rewrites foreign envelope senders to this host (SRS) and maps bounces back; hosted domains keep their senders.

## Mail filters and autoreply

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/email/filters?email=` | mailbox's account in scope | The mailbox's rules and autoreply |
| `POST /api/v1/email/filters` | mailbox's account in scope | `{email, filters: {Rules: [...], Autoreply?}}` replaces them; empty rules and no autoreply removes the script |

A rule is `{Field: from, to, subject or body, Op: contains or is, Value, Action: move, copy, forward, forward-copy, discard or mark-read, Target}`; `Target` is a folder or an address. At most 50 rules. The autoreply is `{Enabled, Subject, Message, Days, Start?, End?}` with dates as `YYYY-MM-DD`. Deleting a mailbox removes its filters.

## Calendars and address books

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/email/calendars?email=` | mailbox's account in scope | The mailbox's calendars and address books (`id`, `kind`, `name`, `description`, `color`, `components`, `items`, `bytes`, `url`) and `connect` (`server`, `home`, `username`) |
| `POST /api/v1/email/calendars` | mailbox's account in scope | `{email, action, ...}`: `create` with `kind` (`calendar` or `addressbook`), `name`, `description?`, `color?` and `id?`; `update` with `id` and what changes; `delete` with `id`. Answers the `id` |

Radicale serves them on port 2080; phones and mail programs log in with the mailbox's address and password and find them themselves. The agent reads and changes Radicale's own files, as Radicale's user and under Radicale's own lock (`manage-dav`, see [the agent](../coco-agent/README.md)), so a change is there for the next client that asks. `kind` in a list is also `subscription` (a calendar a client follows elsewhere) or `other`. `update` changes calendars and address books only, `delete` removes any of them, and those a client made are listed and changed like those made here. A new one gets a random UUID as its `id`; a retry may send the `id` the first try got, and then nothing is made twice. Names have 1 to 100 characters on one line, descriptions at most 1000, colours are `#rrggbb` or `#rrggbbaa`; an empty description or colour on `update` removes it. A mailbox has at most 100. Changes are audited as `mail-calendar-create`, `-update` and `-delete`; changing needs an active account, listing does not.

A mailbox's calendars and address books go with it: deleting the mailbox or its account removes them, and an address made into a mailbox again, by the same account or another, starts with none.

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
| `POST /api/v1/ssl/issue` | account in scope | `{account, domain, wildcard}` gets a certificate in the background (202); at most 10 requests an hour per user, not again within a day of a successful one. `wildcard` adds `*.<domain>`, checked over DNS: the domain's zone must be hosted here and its name servers must be this server's, or the zone must be at Cloudflare, DigitalOcean, Linode or Hetzner and reached by the account's token there (below). Renewals keep the choice |
| `GET /api/v1/ssl/cloudflare?account=` | account in scope | `{set, zones, domains, updated_at}`: whether the account has a Cloudflare API token, and the Cloudflare zones and account domains it reached when saved. The token is never returned |
| `POST /api/v1/ssl/cloudflare` | account in scope | `{account, token}` checks the token with Cloudflare and saves it, sealed; refused when it reaches none of the account's domains, and for the Global API Key. At most 10 checks an hour per user. `{account, remove: true}` removes it. Both answer `left_behind`: check records, and [blocks](#blocks-outside-the-server), that could not be removed |
| `GET /api/v1/ssl/digitalocean?account=` | account in scope | The same for a DigitalOcean API token |
| `POST /api/v1/ssl/digitalocean` | account in scope | The same for a DigitalOcean API token: `{account, token}` checks it with DigitalOcean and saves it, sealed, or `{account, remove: true}` removes it. Its checks count apart from Cloudflare's, 10 an hour per user |
| `GET /api/v1/ssl/linode?account=`, `POST /api/v1/ssl/linode` | account in scope | The same for a Linode API token, with its own count of checks |
| `GET /api/v1/ssl/hetzner?account=`, `POST /api/v1/ssl/hetzner` | account in scope | The same for a Hetzner Console API token, with its own count of checks |
| `GET /api/v1/ssl/host` | admin | The server certificate: `{hostname, auto, certificate: {extra_names, names, skipped, state, ca, not_after, renew_at, last_error}}` |
| `POST /api/v1/ssl/host` | admin | `{extra_names: [...]}`: up to 10 more names, such as the panel's address |
| `POST /api/v1/ssl/host/issue` | admin | Gets the server certificate now (202); it also comes by itself and renews |
| `GET /api/v1/ssl/settings` | admin | `{enabled, order, cas: [{id, name, needs_eab, www_only, steps, eab_set}], available}` |
| `POST /api/v1/ssl/settings` | admin | `{enabled, order: [ca ids], eab: {ca: {kid, hmac_key}}, clear_eab: [ca ids]}`; EAB keys are never returned |

DNS at Cloudflare: with a token saved, a wildcard, or a domain that does not point here (for example behind Cloudflare's proxy), is checked over DNS at Cloudflare when the token reaches an active, fully set-up zone holding the domain (the longest matching name). Without a wildcard, the domain's `www` and `mail` names come along when they point here or to the same addresses as the domain. The token needs Zone > DNS > Edit for those zones (Zone > Zone > Read as well if the check fails). The panel adds `_acme-challenge` TXT records next to any that exist, waits until the zone's name servers show them, and afterwards removes only the records it added, whether the check passed or failed. Each record is noted before it is added, so records left by a crash or a restart are removed at the account's next request or within 6 hours (or forgotten after a week if they cannot be removed). Other domains go on as before; if Cloudflare does not answer, a domain the token reached when saved fails with Cloudflare's reason. Removing the token or terminating the account removes leftover records first.

DNS at DigitalOcean works the same way, with an API token that has the scopes `domain:read`, `domain:create` and `domain:delete` (or `domain:update` for both of the last two). DigitalOcean keeps a domain whatever its name servers are, so a domain counts only when public DNS gives DigitalOcean's name servers (`ns1`, `ns2`, `ns3.digitalocean.com`) for it or for its closest parent at DigitalOcean; otherwise the zone on this server, if any, is used as before. Records are added under the name relative to the domain, with a TTL of 60 seconds. When an account has tokens at both, Cloudflare is asked first. DigitalOcean does not say what a token may change before it is tried, so a token that may only read is saved, and its first check fails with DigitalOcean's reason.

DNS at Linode works the same way, with a personal access token that has the Domains scope with read/write access. A domain counts when it is an active primary (master) domain at Linode and public DNS gives Linode's name servers (`ns1` to `ns5.linode.com`) for it. Records are added with a TTL of 300 seconds, Linode's shortest. Linode says changes reach its name servers within 30 minutes, so a check there may wait that long, and a certificate job for an account with a Linode token may take up to 38 minutes instead of 10; renewals run one domain at a time, so they wait for it too. Only the first 2,000 TXT records of a domain are looked through when a record has to be found by its value.

DNS at Hetzner is the DNS in Hetzner Console (`api.hetzner.cloud`), with an API token of the project that holds the zones and Read & Write access; zones still at the old DNS Console (`dns.hetzner.com`) are not reached, and its tokens do not work. A zone counts when it is a primary zone and public DNS gives only the name servers Hetzner assigned to it. Hetzner carries out a change after answering; the panel waits up to a minute for it, and a change that failed or is still pending fails the check, with the record removed afterwards. Records are added with a TTL of 60 seconds. The order when an account has several tokens is Cloudflare, DigitalOcean, Linode, Hetzner.

At every outside host, the wait asks the zone's name servers directly, as the CA does, at each of their public addresses (at most 8 name servers and 4 addresses each, 4 seconds per question): the record counts when every server that answers shows it. A caching resolver asked too early would remember that there is no such record, often for an hour. Addresses that are loopback, private or link-local are never asked. When none of the name servers answers from this server, public DNS decides as before.

Adding a domain or an account starts a request by itself. Every 6 hours the panel renews what is due, warns in the audit log 14 days before a certificate expires, and forgets domains that are gone. Uploaded certificates (`POST /api/v1/domains` with `action: "tls"`) are not renewed. Pebble tests: set `COCO_PEBBLE_BIN` and `COCO_PEBBLE_SRC` (see `internal/acmeissue/acmetest`) and run `go test -p 1 ./internal/acmeissue/... ./internal/panelapi`.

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

**Telegram.** Every problem goes to one chat, whether a warning, high or critical, and so does its end. To set it up: make a bot with [@BotFather](https://t.me/BotFather), which answers with its token. Write to the bot, or add it to a group and write there. `https://api.telegram.org/bot<token>/getUpdates` then shows the chat's ID (`chat`, `id`; a group's is negative). Enter both under Monitoring and use "Send a test". A report Telegram does not take (no network, too many messages, a wrong chat) waits in the panel's database and is sent again with every round of checks, oldest first, for 24 hours; at most the newest 20 messages wait, and a late one starts with the time it is from. Reports list the most serious problems first. One longer than a Telegram message is sent as up to five, split between lines. The test message is tried once. Mail through an SMTP server and webhooks are not sent again.

Webhooks receive `{"server", "kind": "alerts"/"summary"/"test", "opened", "worse", "reminders", "resolved", "open", "subject", "text"}`; an alert that is one account's problem also carries `account`. With a secret, `X-Coco-Signature: sha256=<hex HMAC-SHA256 of the body>`. Disk, service and mail-queue data come from the agent's read-only `host-health` action; mail through this server uses its `send-alert-mail` action.

**Account owners and resellers.** Some problems are one account's own, and its own login and the reseller that owns the account see them under Monitoring (with a count on the tab) and get them by mail. Admins still see and get everything, as before.

| Key | The account's when |
|---|---|
| `quota:<account>`, `traffic:<account>` | The account exists (disk space at 90% and 100%, monthly traffic at 80% and 100%) |
| `cert:<domain>` | The certificate's account exists and lists the domain, and no other account lists it |
| `dnssec:<domain>`, `dnssec:<domain>:newds` | The same, for the account the DNSSEC watch has for the zone |
| `token:<login>:<name>` | The token belongs to an account's own login (role user) |

Everything else stays with the admins: the agent, disks, services, the mail queue, nightly backups, blocklists, the guard, the server's certificate, and resellers' and admins' API tokens. Who sees an account's problem is worked out every time from the accounts as they are then, so an account moved to another reseller is the new reseller's at once and the old one stops hearing of it. The database keeps an alert's account only while the account exists. Terminating an account takes its alerts, open and solved, back to the admins alone and forgets what was told about them, so a later account of the same name never sees them. The account's login reads its own words ("Your site example.com's certificate expires in 5 days"); a reseller reads the admins' words and the account's name.

Mail goes to the login's contact address under the admins' rules and levels: a problem is told when it is new to that login, when it gets worse, every `reminder_hours` while it lasts, and once when it is solved, never twice in a row. Each login keeps its own record of what it was told: when an account moves, its new reseller hears of the open problems, and its owner is not told again. Each round, a login gets at most one mail, listing at most 20 problems in full and counting the rest. At most 3 such mails per login go out an hour, and 20 mails a round, oldest news first; the rest wait. What a mail tells is saved before it is sent: a lost mail is not sent again, but the next reminder repeats it. Each mail is in the audit log as `alert-mail` (`sent` or `failed`). A login can turn these mails off for itself (`POST /api/v1/alerts/mail`, or the box under Monitoring). That does not stop mail about attacks on the account or new sign-ins, nor the admins' channels. A login without an address, or with the mails off, keeps no record; when it gets mail again, its first mail lists what is open then. With alerts off, nothing is checked and nobody gets these mails. Problems already open when this version first runs are not mailed again; they come with the next reminder. Domain and account names lose control, bidi, zero-width and line-separator characters in titles and mails, and subjects are plain ASCII.

Blocklists: in the first alert round after an hour has passed, the panel asks Spamhaus ZEN (IPv4 and IPv6), SpamCop and PSBL (both IPv4 only) about each public address of the server, both those on its interfaces and those in `COCO_PUBLIC_IPS`. "Check now" does not hurry it, except after the Spamhaus DQS key was added, changed or removed: then the next round checks again, and `next_at` says so. It checks at most 32 addresses and skips private, shared, loopback, link-local, documentation and other reserved ranges. The lookups go through the spam filter's Unbound on 127.0.0.1:5335, because the free lists refuse public resolvers. A listing opens a critical alert (`blocklist:<list>:<address>`) that says what the list's code means and links the list's lookup and removal page. Such alerts go to the admin channels, not to account owners. "No such name" means not listed. PSBL answers 127.0.0.2 for a listing. A Spamhaus error answer (127.255.255.252, .254 or .255), any other unexpected answer, a timeout or a failed lookup means "not checked": it neither opens an alert nor solves one.

With a Spamhaus DQS key in the spam filter settings, ZEN is asked through DQS instead, as `<address>.<key>.zen.dq.spamhaus.net` (IPv6 addresses as 32 reversed hex digits, as on the public mirror). The queries go through the same Unbound, which resolves names itself (it has no forwarder), so the key, which is part of every query name, goes to Spamhaus's name servers rather than to a provider's or public resolver, and the check sees what Rspamd sees. Each check first asks about 127.0.0.2, which Spamhaus lists in every IP zone for testing. Unless that comes back as a listing, no address is asked and every ZEN result is "not checked", with a reason that says to check the key in the spam filter settings; so a mistyped, expired or refused key never looks like "not listed". A saved key that is not 16 to 63 lowercase letters and digits is not used. Answers are read as on the public mirror, except the error answers, which for DQS are 127.255.255.250 (key disabled), .251 (key illegally used) and .252 (mistyped name). Spamhaus refuses all queries with a key that may not ask its IP lists, and the resolver then fails the lookup, so with DQS the reason for a failed lookup also points to the key setting. Results, alert keys and metrics labels stay `spamhaus-zen`, so an open listing stays the same alert when a key is added or removed; the list shows as "Spamhaus ZEN (DQS)". Query names and lookup errors are never kept, so the key never reaches the stored results, alerts, alert mails, webhooks, the Monitoring page, the API or the metrics. SpamCop and PSBL still use their public lists. The Mail Doctor asks ZEN the same way. Sources (docs.spamhaus.com): [Access and Authentication](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/020-dqs-auth.html), [Blocklists via DNS Query Requests](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/040-dqs-queries.html), [Testing](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/060-dqs-testing.html), [Migration from Spamhaus Legacy Public Mirrors](https://docs.spamhaus.com/datasets/docs/source/70-access-methods/data-query-service/015-migrating-to-dqs.html), [Available Zones](https://docs.spamhaus.com/datasets/docs/source/10-data-type-documentation/datasets/040-zones.html) and [Configuring a DNS resolver](https://docs.spamhaus.com/datasets/docs/source/40-real-world-usage/Dns/000-intro.html). They do not say what DQS answers for a key that never existed; the test query covers that case whatever the answer is.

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

The metrics are off by default. While they are off, `/metrics` answers exactly like a path that does not exist. API tokens cannot change these settings. Prometheus sends the scrape token (`cocom_…`) as `Authorization: Bearer <token>`; a panel session does not count. The panel keeps only the token's SHA-256 digest and compares in constant time. Wrong tokens are reported to the guard like failed logins. An address outside `allow_cidrs` gets 403 before the token is looked at. nginx passes `/metrics` on the admin port 2087 only (`deploy/nginx/coco-management.conf`). On a server installed before this, copy that file to `/etc/coco/management-nginx.conf` again and reload `coco-management-nginx`; until then `/metrics` is served on 2083 too, still behind the token.

```yaml
scrape_configs:
  - job_name: coco
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/coco-token
    static_configs:
      - targets: ["server.example.com:2087"]
```

A scrape reads a few rows from the panel's database and never asks the agent. Server and account values come from the samples the alert checks take every 5 minutes, so alerts must be on. Samples older than 15 minutes are left out; `coco_server_sample_timestamp_seconds` shows when the newest one was taken. All metrics are gauges. CPU, disk IO and network values are rates between the last two samples, and are left out after a counter went down (a reboot or restart).

| Metrics | Labels |
|---|---|
| `coco_server_load1`, `coco_server_cpus`, `coco_server_cpu_usage_ratio` (0 to 1), `coco_server_memory_used_bytes`, `coco_server_memory_total_bytes`, `coco_server_swap_used_bytes`, `coco_server_network_receive_bytes_per_second`, `coco_server_network_transmit_bytes_per_second`, `coco_server_processes`, `coco_server_mail_queue_messages`, `coco_server_fullest_disk_used_ratio`, `coco_server_sample_timestamp_seconds` | |
| `coco_account_cpu_usage_cores`, `coco_account_memory_bytes`, `coco_account_io_read_bytes_per_second`, `coco_account_io_write_bytes_per_second`, `coco_account_processes`, `coco_account_disk_used_bytes`, `coco_account_monthly_traffic_bytes` | `account` |
| `coco_accounts`, `coco_accounts_suspended` | |
| `coco_alerts_open` | `severity`: `warning`, `high`, `critical` |
| `coco_certificate_expiry_timestamp_seconds` | `domain` |
| `coco_server_certificate_expiry_timestamp_seconds`, `coco_backup_last_success_timestamp_seconds` (the newest nightly backup without problems), `coco_blocklist_last_check_timestamp_seconds` | |
| `coco_blocklist_status`: 1 for the address's state on the list, 0 for the other two | `address`, `list`, `status`: `listed`, `not_listed`, `unknown` |

Label values come only from the panel's own records: account names, domains with a certificate, and the at most 32 checked addresses.

## AI assistant

Admins, resellers and account owners can ask an AI assistant (Claude, by Anthropic) about their hosting and let it make routine changes. It has no powers of its own: each of its tools is one fixed call to this API, made in-process as the person who chats, so the usual checks decide what it may see and do (the account's scope, the plan's features, the role). An account's owner never names an account: the tools work on their own. Every change waits for that person's approval, with a line the panel writes from the change itself (never the model's words) and, for files, a diff. Tools that read run at once. Passwords, logins, API tokens, the terminal, restoring or deleting backups, creating or terminating accounts, plans and the server's own security settings are not tools at all.

| Endpoint | Who | What |
|---|---|---|
| `GET /api/v1/ai` | any | Whether this login may use the assistant (`enabled`, `access`, `reason` if not), the model, this month's `usage` and `limit`, and a `notice` to show before the first message |
| `GET /api/v1/ai/settings` | admin | Settings; the key only as `api_key_set` |
| `POST /api/v1/ai/settings` | admin | `{enabled, api_key, clear_api_key, model, effort, base_url, proxy_url, access: {admin, reseller, user: off/read/change}, monthly_units: {admin, reseller, user}, server_monthly_units, retention_days}`; fields left out stay; an empty `api_key` keeps the saved one, but a `base_url` on another server needs it again; a `proxy_url` with `xxxxx` for its password, as the settings show it, keeps the saved password |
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

- **Settings.** Off until an admin adds an Anthropic API key (sealed with the panel's secret key, never returned or logged). The model is `claude-opus-5-5` unless changed, at `medium` effort. `base_url` may point to a gateway (HTTPS, or plain HTTP on this machine); `proxy_url` takes `http`, `https`, `socks5` and `socks5h` proxies, and without it the service's `HTTPS_PROXY` counts. With a proxy nothing goes to the provider directly, not even a DNS query for its name: a proxy that is down fails the request. Its password is sealed like the key and shown as `xxxxx`. Changes count from the next request on, also for a chat that is working; when the key, address or proxy changes, or the assistant is turned off, the request under way is cut off too and, unless it is off, asked again the new way. An open conversation can go on with another model or key. Every role may ask for changes by default; `read` lets a role only look things up, `off` hides the assistant. A plan's `ai` feature turns it off for its accounts' own logins.
- **Limits.** Use is counted per login and calendar month (UTC) in units of one uncached input token: output tokens count 5, cache writes 1.25 and cache reads 0.1, as Claude's prices are set. The defaults are 2,000,000 units for an account's login and 5,000,000 for a reseller's (about 8 and 20 USD a month at Claude Opus 5.5's price), no limit for admins, and 50,000,000 for the server; 0 is no limit. A turn stops when a limit is reached.
- **What goes to the provider.** The person's messages and what the tools return: files, logs, mail log lines, DNS records and so on, at most 32 KiB per tool call. Passwords, keys and tokens are masked as `[redacted]` first (assignments such as `DB_PASSWORD=…` or `define('AUTH_KEY', …)`, passwords in URLs, private keys and well-known token formats), and files that hold mainly secrets (`.htpasswd`, `.my.cnf`, private keys, SSH and registry logins) are not shown at all. `edit_file` and `write_file` refuse text with the mask in it, so a masked file is never written back over its secrets. The provider gets an opaque id per login, never the login's name. Declined requests are retried on the provider's fallback model.
- **Changes.** An edit names text that must occur exactly once; the approval shows the diff, and the write fails if the file changed after it was proposed. Deleting moves files to the trash. Approved changes run through the same handlers as the panel's forms and leave their usual audit entries, plus `ai-change` (and `ai-decline` for a declined one).
- **Storage.** Conversations and tool calls are kept sealed in the panel's database, deleted after `retention_days` (30 by default) without use, with at most 50 per login, and with the login. A turn that was running when the panel stopped is marked as such and can go on.

## Migrating accounts

`coco-panel migrate` moves accounts from a live cPanel or DirectAdmin server over SSH, or imports backup files already on this server. Run it as the panel user. It is a dry run unless `-execute` is given; `-help` lists the flags. See the [migration guide](../../MIGRATION.md#moving-accounts-from-a-live-server).
