# Security Guard (`coco-guard`)

`coco-guard` blocks brute-force attacks, runs the browser challenge for web logins and collects security events. The engines live in [`crates/coco-guard-core`](../../crates/coco-guard-core), which has no I/O and is tested on any OS. This binary adds the Linux runtime.

The daemon runs as the unprivileged `coco-guard` user. It holds `CAP_NET_ADMIN` only for `nft` and reads the journal through the `systemd-journal` group.

## What it covers

| Part | How it works |
|---|---|
| Brute-force protection | Login results from SSH, Dovecot (IMAP, POP3, submission), Postfix SASL, Pure-FTPd, Roundcube, Radicale (calendars and contacts), the panel and CMS logins (WordPress, `xmlrpc.php`, Joomla, Drupal, Magento, PrestaShop, OpenCart) |
| Detection | Failures per IPv4 address or IPv6 /64 in a sliding window, credential stuffing (many login names from one source), distributed attacks (many sources against one login or site) |
| Response steps | Web logins: delay (429), browser challenge, short ban, long ban. Other services: 15 min, 1 h, 1 day, 7 days. Offences reset after a quiet day. A source that logged in successfully gets twice the allowance. |
| Bans | `inet coco_guard` table with kernel timeouts, hooked before connection tracking and the main firewall, so a flood from a banned address costs the server as little as nftables allows. Bans expire even if the daemon stops. Service bans leave the panel ports open so users can lift a ban on their own address. Attacks on the panel itself block all ports. |
| Browser challenge | One-time token, a minimum wait in JavaScript, then a pass cookie bound to the address and site. No cryptography; tokens are random values held in memory. |
| Under-attack mode | The browser challenge for every request to a site, switched on per site or for all sites in the panel. |
| Events | ModSecurity audit log and Snuffleupagus messages become incidents in the same feed |
| Malware scan and quarantine | `scan-tree` and `file-action`, run by the root agent as the account's own user |

Log lines are accepted only from their real systemd unit (`trusted-units`). journald sets `_SYSTEMD_UNIT`; the sender sets `SYSLOG_IDENTIFIER`. Without this check, a customer's PHP could log a fake `sshd` failure and get any address banned. Sometimes journald cannot name the unit because the sender already exited; `sshd-session` often logs just before it exits. Such a line counts only if the kernel-reported `_UID` is a system account (999 or lower).

CMS logins are recognised by their address, as the account's web server would run it: `/wp-login.php/x` runs `wp-login.php` and `/administrator/` its `index.php`, so both count. A `?action=` that WordPress may take for a login counts as an attempt. What a request says only in its body is not in nginx's log, so a Joomla login sent to an address that names another component (`?option=com_content`), or a PrestaShop login that names its controller only in the body, is not counted. Nor are logins of other software, or of a plugin that moves the login page.

### Sites behind Cloudflare

nginx sees Cloudflare's servers instead of the visitors of such a site, and each of these servers stands for many visitors of many sites. So a failed login from [Cloudflare's networks](https://www.cloudflare.com/ips/) counts, and is answered, for the one site it was for:

- The firewall never blocks these networks on ports 80 and 443 for a ban. `deny` and the blocklists still do. The gate refuses the login instead, so while the guard is down nothing holds such a visitor back.
- The visitor is taken from `CF-Connecting-IP`, but only in requests from Cloudflare's networks and only for a site whose public addresses are all Cloudflare's. The guard has no network, so it asks the panel, which looks these sites up in DNS every minute. The answer holds for a day and is renewed before it ends. Until then, or without a usable header, Cloudflare's own address counts, for that site only.
- The header [is not proof](https://developers.cloudflare.com/fundamentals/reference/http-headers/): a Cloudflare Worker can send any address to a server it knows. So a visitor known from the header is never banned in the firewall or on another site, and never treated as an address on the `allow` list. Someone who knows the site's real address can still get others checked or blocked on that site; to prevent it, let only Cloudflare reach the site.
- What an address did to the server itself, such as an SSH ban, also holds when it comes back through Cloudflare.
- A network in both `allow` and Cloudflare's list is trusted as a whole, and none of its visitors is checked.

Webmail, calendars and the panel behind Cloudflare still see Cloudflare's address, and so do the sites' own scripts (`REMOTE_ADDR`).

Calendar and contact logins (Radicale on port 2080) are the mailbox's own, so they count with IMAP, POP3 and submission: one ban covers all of them. Radicale sits behind the management web server and sees every request as coming from loopback, so the client's address is read from the address that server forwarded, and only from a request that really arrived over loopback. Nothing is ever counted against the server itself. A successful calendar login is logged without an address, so it cannot grant the larger allowance a success gives; the same client's IMAP success does.

## Commands

```sh
coco-guard run --config /etc/coco/guard.json
coco-guard check-config --config /etc/coco/guard.json
coco-guard render-table --config /etc/coco/guard.json   # the nftables table
coco-guard render-nginx --config /etc/coco/guard.json   # login log snippet for nginx
coco-guard scan FILE...                                  # all cores, prints flagged files as JSON
```

The root agent runs these as an account's own user, in the account's slice, with no network:

```sh
coco-guard scan-tree /home/alice --budget-secs 25
coco-guard file-action quarantine|clean /home/alice public_html/x.php
coco-guard file-action restore /home/alice QUARANTINE_ID
coco-guard file-action list /home/alice
```

Quarantine moves files to `~/.coco-quarantine/` with no permissions. Per-account nginx refuses paths that start with a dot. `clean` removes an injected block only when the rest of the file then scans clean, and keeps the original in quarantine. Otherwise it quarantines a malicious file and leaves a suspicious one for review.

## Configuration

`/etc/coco/guard.json` ([example](../../deploy/guard.json.example)). Every key is optional.

| Key | Default | Meaning |
|---|---|---|
| `allow` | `[]` | Networks never blocked: admin offices, monitoring |
| `deny`, `deny-lists` | `[]` | Networks or blocklist files (one address or CIDR per line) always dropped |
| `cloudflare-networks` | `[]` | Networks of Cloudflare that this version does not know yet |
| `panel-ports` | `[2083, 2087, 2096]` | Kept open during a service ban |
| `policy` | built in | Thresholds and response steps per service family |
| `trusted-units` | Debian unit names | Which units may report each login type |
| `waf-audit-log` | none | ModSecurity JSON audit log to follow |
| `challenge-wait-secs` | `3` | Wait before a challenge token is accepted |

## Sockets

| Socket | Group | Used by |
|---|---|---|
| `/run/coco-guard/gate.sock` | `www-data` | nginx `auth_request` for login URLs |
| `/run/coco-guard/weblog.sock` | `www-data` | nginx syslog datagrams for every POST ([snippet](../../deploy/nginx/coco-guard.conf)) |
| `/run/coco-guard/control.sock` | `coco-panel` | Panel: `status`, `list`, `lookup`, `lift`, `ban`, `incidents`, `attacked`, `proxied`, `confirm-proxied` (one JSON line each way). A `list` row or `lookup` with a `site` holds for that site only, and its `via` says whether the address is the `visitor`'s or Cloudflare's (`edge`). A `list` row has `trusted` when the address is on the allow list and `cloudflare` when it is Cloudflare's: these are never passed on to others |

The nginx sockets belong to `web-group`. On AlmaLinux and Rocky Linux the installer sets it to `nginx`, `trusted-units` `ssh` to `sshd.service`, and gives the service the `nginx` group with a drop-in ([platforms](../../deploy/PLATFORMS.md)).

When `GuardGateSocket` is set in the agent policy, customer vhosts send login URLs through the gate. If the guard is down, nginx serves the login normally (`@coco_open`). So a visitor must not be able to leave a check unanswered: nginx passes the gate only its own headers and the cookies, and the gate answers however long, many or odd these are. The agent refuses a policy whose socket path has anything but letters, digits, `/`, `_`, `-` and `.`, which nginx could read as more than a path; before, such a path left the gate out of every vhost without a word.

A site in under-attack mode sends every request through the gate (`/check` with `X-Coco-Site: 1`), except `/.well-known/` and the paths its owner exempted. Requests from loopback and the `allow` list pass. Without a pass the gate answers 403 with `X-Coco-Verdict: challenge`, never 401, which there is a protected folder's password prompt. nginx then asks `/denied`, which answers by verdict: `challenge` is the challenge page with 503 and `Retry-After: 300`, `delay` a 429, `block` the block page, and none (another 403 of the site, such as a blocked address) a plain "Access denied". Passes and tokens are the same as for logins, and so are the limits: 100,000 tokens and 200,000 passes, oldest dropped first. If the guard is down, such a site is closed (503, `Retry-After: 60`) rather than open to the attack. These checks give the gate 1 second to connect and 3 to answer, so a guard that hangs closes the site the same way; login checks on other sites keep nginx's defaults (60 seconds) and still open the login after that.

nginx takes no URI in `proxy_pass` inside a named location, so `@coco_challenge` and `@coco_denied` set it with `rewrite ... break`.

## Measured

On Debian 13 (WSL2, 8 threads):

- Daemon resident memory: about 3 MiB.
- Scanner: 453 MiB/s on 193 MiB of PHP over 8 threads, and about 200 MiB/s per core.
- Live checks: [`lab/guard_live.py`](../../lab/guard_live.py) (23 checks: journal bans, forged lines ignored, panel login failures blocking every port, kernel sets, lift, IPv6 /64, challenge flow, restart) and [`lab/guard_files_live.py`](../../lab/guard_files_live.py) (19 checks: symlink refusal, quarantine, restore, clean).

## Not done yet

- nginx with the gate, ModSecurity with CRS v4 and Snuffleupagus have not been loaded on a test VM. The CRS v4 release and the Snuffleupagus packages need their own source decision.
- The guard has no network, so the panel passes its bans on to Cloudflare or to the provider ([blocks outside the server](../coco-panel/README.md#blocks-outside-the-server)). There is no XDP program: bans are dropped by nftables before connection tracking. Country blocks are in the agent's firewall (`apply-firewall`).
