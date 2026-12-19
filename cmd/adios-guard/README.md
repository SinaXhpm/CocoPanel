# Security Guard (`adios-guard`)

`adios-guard` blocks brute-force attacks, runs the browser challenge for web logins and collects security events. The engines live in [`crates/adios-guard-core`](../../crates/adios-guard-core), which has no I/O and is tested on any OS. This binary adds the Linux runtime.

The daemon runs as the unprivileged `adios-guard` user. It holds `CAP_NET_ADMIN` only for `nft` and reads the journal through the `systemd-journal` group.

## What it covers

| Part | How it works |
|---|---|
| Brute-force protection | Login results from SSH, Dovecot (IMAP, POP3, submission), Postfix SASL, Pure-FTPd, Roundcube, the panel and CMS logins (WordPress, `xmlrpc.php`, Joomla, Drupal, Magento, PrestaShop, OpenCart) |
| Detection | Failures per IPv4 address or IPv6 /64 in a sliding window, credential stuffing (many login names from one source), distributed attacks (many sources against one login or site) |
| Response steps | Web logins: delay (429), browser challenge, short ban, long ban. Other services: 15 min, 1 h, 1 day, 7 days. Offences reset after a quiet day. A source that logged in successfully gets twice the allowance. |
| Bans | `inet adios_guard` table with kernel timeouts, hooked before the main firewall. Bans expire even if the daemon stops. Service bans leave the panel ports open so users can lift a ban on their own address. Attacks on the panel itself block all ports. |
| Browser challenge | One-time token, a minimum wait in JavaScript, then a pass cookie bound to the address and site. No cryptography; tokens are random values held in memory. |
| Under-attack mode | The browser challenge for every request to a site, switched on per site or for all sites in the panel. |
| Events | ModSecurity audit log and Snuffleupagus messages become incidents in the same feed |
| Malware scan and quarantine | `scan-tree` and `file-action`, run by the root agent as the account's own user |

Log lines are accepted only from their real systemd unit (`trusted-units`). journald sets `_SYSTEMD_UNIT`; the sender sets `SYSLOG_IDENTIFIER`. Without this check, a customer's PHP could log a fake `sshd` failure and get any address banned. Sometimes journald cannot name the unit because the sender already exited; `sshd-session` often logs just before it exits. Such a line counts only if the kernel-reported `_UID` is a system account (999 or lower).

## Commands

```sh
adios-guard run --config /etc/adios/guard.json
adios-guard check-config --config /etc/adios/guard.json
adios-guard render-table --config /etc/adios/guard.json   # the nftables table
adios-guard render-nginx --config /etc/adios/guard.json   # login log snippet for nginx
adios-guard scan FILE...                                  # all cores, prints flagged files as JSON
```

The root agent runs these as an account's own user, in the account's slice, with no network:

```sh
adios-guard scan-tree /home/alice --budget-secs 25
adios-guard file-action quarantine|clean /home/alice public_html/x.php
adios-guard file-action restore /home/alice QUARANTINE_ID
adios-guard file-action list /home/alice
```

Quarantine moves files to `~/.adios-quarantine/` with no permissions. Per-account nginx refuses paths that start with a dot. `clean` removes an injected block only when the rest of the file then scans clean, and keeps the original in quarantine. Otherwise it quarantines a malicious file and leaves a suspicious one for review.

## Configuration

`/etc/adios/guard.json` ([example](../../deploy/guard.json.example)). Every key is optional.

| Key | Default | Meaning |
|---|---|---|
| `allow` | `[]` | Networks never blocked: admin offices, monitoring |
| `deny`, `deny-lists` | `[]` | Networks or blocklist files (one address or CIDR per line) always dropped |
| `panel-ports` | `[2083, 2087, 2096]` | Kept open during a service ban |
| `policy` | built in | Thresholds and response steps per service family |
| `trusted-units` | Debian unit names | Which units may report each login type |
| `waf-audit-log` | none | ModSecurity JSON audit log to follow |
| `challenge-wait-secs` | `3` | Wait before a challenge token is accepted |

## Sockets

| Socket | Group | Used by |
|---|---|---|
| `/run/adios-guard/gate.sock` | `www-data` | nginx `auth_request` for login URLs |
| `/run/adios-guard/weblog.sock` | `www-data` | nginx syslog datagrams for every POST ([snippet](../../deploy/nginx/adios-guard.conf)) |
| `/run/adios-guard/control.sock` | `adios-panel` | Panel: `status`, `list`, `lookup`, `lift`, `ban`, `incidents`, `attacked` (one JSON line each way) |

The nginx sockets belong to `web-group`. On AlmaLinux and Rocky Linux the installer sets it to `nginx`, `trusted-units` `ssh` to `sshd.service`, and gives the service the `nginx` group with a drop-in ([platforms](../../deploy/PLATFORMS.md)).

When `GuardGateSocket` is set in the agent policy, customer vhosts send login URLs through the gate. If the guard is down, nginx serves the login normally (`@adios_open`). The agent refuses a policy whose socket path has anything but letters, digits, `/`, `_`, `-` and `.`, which nginx could read as more than a path; before, such a path left the gate out of every vhost without a word.

A site in under-attack mode sends every request through the gate (`/check` with `X-Adios-Site: 1`), except `/.well-known/` and the paths its owner exempted. Requests from loopback and the `allow` list pass. Without a pass the gate answers 403 with `X-Adios-Verdict: challenge`, never 401, which there is a protected folder's password prompt. nginx then asks `/denied`, which answers by verdict: `challenge` is the challenge page with 503 and `Retry-After: 300`, `delay` a 429, `block` the block page, and none (another 403 of the site, such as a blocked address) a plain "Access denied". Passes and tokens are the same as for logins, and so are the limits: 100,000 tokens and 200,000 passes, oldest dropped first. If the guard is down, such a site is closed (503, `Retry-After: 60`) rather than open to the attack. These checks give the gate 1 second to connect and 3 to answer, so a guard that hangs closes the site the same way; login checks on other sites keep nginx's defaults (60 seconds) and still open the login after that.

nginx takes no URI in `proxy_pass` inside a named location, so `@adios_challenge` and `@adios_denied` set it with `rewrite ... break`.

## Measured

On Debian 13 (WSL2, 8 threads):

- Daemon resident memory: about 3 MiB.
- Scanner: 453 MiB/s on 193 MiB of PHP over 8 threads, and about 200 MiB/s per core.
- Live checks: [`lab/guard_live.py`](../../lab/guard_live.py) (23 checks: journal bans, forged lines ignored, panel login failures blocking every port, kernel sets, lift, IPv6 /64, challenge flow, restart) and [`lab/guard_files_live.py`](../../lab/guard_files_live.py) (19 checks: symlink refusal, quarantine, restore, clean).

## Not done yet

- nginx with the gate, ModSecurity with CRS v4 and Snuffleupagus have not been loaded on a test VM. The CRS v4 release and the Snuffleupagus packages need their own source decision.
- XDP and upstream hooks (Cloudflare, null-route) are not built. Country blocks are in the agent's firewall (`apply-firewall`).
