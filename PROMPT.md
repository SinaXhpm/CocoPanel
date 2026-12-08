# Build brief: AdiosPanel, an open-source hosting control panel

## 1. Mission

You are building AdiosPanel: a free, open-source web hosting control panel. It lets a hosting company leave cPanel/WHM or DirectAdmin without losing features, data or customers. It serves three account levels (admin, reseller, user) on one Linux server.

Why it exists: no free panel combines strong per-account isolation, resellers, billing integration, painless migration from cPanel and DirectAdmin, and a serious security suite. The paid stack (cPanel + CloudLinux + Imunify360) does, at a high price.

Priorities, in this order. When two conflict, the earlier one wins:

1. Security
2. Stability and data safety
3. Compatibility with cPanel and DirectAdmin, and error-free migration from them
4. Performance and low resource use
5. Features

## 2. Hard rules

- **Proven parts only.** Every network service is a widely used, mature open-source project from section 4. Never write our own cryptography, or our own mail, DNS, web, SSH, FTP or database server. Write our own code only for the panel, the root agent, isolation, security orchestration, importers and glue.
- **Boring sources.** Install from Debian 13 packages first. Use a vendor repository only where section 4 allows it. Never use `curl | bash`, unsigned repositories, or compile anything on customer servers.
- **Clean room.** cPanel and DirectAdmin are proprietary. Never copy their code, themes, icons, text or trademarks. Compatibility comes only from their public file formats, APIs, port numbers and hostnames.
- **Disposable test machines.** Develop and test only on throwaway VMs, never with real customer data.
- **Safety wins.** If any requirement here conflicts with security or stability, say so and propose the safer option.

## 3. Decisions already made

- **Name:** AdiosPanel. GitHub organisation: `adios-panel`. Command-line tool: `adios`.
- **License:** GPL-3.0 for the core, MIT for the plugin SDK. There is no paid edition: every feature is free.
- **OS:** Debian 13 first. Keep OS-specific code behind one interface, so Ubuntu LTS and then AlmaLinux 10 can be added later.
- **Scale:** one server per install. Keep the data model and API ready for multi-server, but do not build it now.
- **Accounts:** admin → reseller → user.
- **UI:** our own calm design. It is not a copy of cPanel or DirectAdmin.
- **Exposure:** customers log in to the panel from the first release, so all hardening in section 9 is required.
- **Shape:** a small secure core. Everything else is a plugin that can be updated on its own.
- **Language:** English only.

## 4. Stack

Each part is chosen for its stability and security record, and where possible to match what cPanel and DirectAdmin run, so imported data behaves the same. Versions are what Debian 13 shipped in December 2026. Re-check them before use.

| Service | Component | Source | Why this one |
|---|---|---|---|
| OS | Debian 13 | | About 5 years of security support (with LTS); conservative updates |
| Front web server: TLS, HTTP/2 and HTTP/3, static files, rate limits, WAF | nginx 1.26 | Debian | The most used web server |
| Customer website backend | nginx per account, started on demand | Debian | Serves static files inside the account sandbox and routes dynamic requests to the account runtime |
| PHP | PHP-FPM, one master per account | Debian (8.4) + packages.sury.org (all other versions) | Sury is run by Debian's PHP maintainer; it is the standard source for side-by-side PHP versions |
| SQL databases | MariaDB 11.8 LTS, PostgreSQL 17 | Debian | MariaDB is what most cPanel and DirectAdmin servers run |
| Mail transfer (SMTP) | Postfix 3.10 | Debian | Best security record of the major mail servers (see below) |
| IMAP, POP3, Sieve, quotas | Dovecot 2.4 + Pigeonhole | Debian | The IMAP server cPanel and DirectAdmin use |
| Spam filter, DKIM signing, ARC | Rspamd, stable branch | Rspamd's official repository (Debian's copy lags) | Fast and light; DirectAdmin also offers it |
| Webmail | Roundcube | Debian, or upstream LTS if Debian's security fixes lag | Ships with cPanel and DirectAdmin |
| Authoritative DNS | PowerDNS Authoritative 4.9, embedded backend (LMDB or SQLite) | Debian | cPanel's default DNS server; has an API and DNSSEC |
| Local DNS resolver | Unbound | Debian | Validates DNSSEC (needed for outgoing DANE). Gives Rspamd its own resolver, because blocklists refuse queries from public resolvers |
| FTP | Pure-FTPd | Debian | The default FTP server in cPanel and DirectAdmin |
| SSH and SFTP | OpenSSH | Debian | |
| Certificates | lego, a Go library inside the panel | Pinned Go module | Mature ACME client with many CAs and DNS providers |
| WAF | ModSecurity v3 + nginx connector; OWASP Core Rule Set v4 | Debian (engine); signed upstream CRS release (Debian's CRS 3.3 is old) | Industry-standard rule set |
| PHP runtime protection | Snuffleupagus | Built in our CI; signed packages per PHP version | |
| Firewall | nftables | Debian | The kernel's own firewall |
| Backups | restic | Debian | Encrypted and deduplicated |
| Time sync | chrony | Debian | |
| Panel state and metrics | SQLite, WAL mode | Pinned Go module | No extra server that can fail |
| Plugin: antivirus | ClamAV 1.4 LTS | Debian | |
| Plugin: containers | rootless Podman, Docker-compatible (`docker` commands, Docker Compose files, Docker Hub images) | Debian | Runs Docker workloads with no root daemon, so escaping a container does not give root |
| Plugin: MySQL | MySQL 8.4 LTS instead of MariaDB, chosen at install time | Oracle's repository | For customers who need exact MySQL 8 behaviour |

**Why Postfix and not Exim.** cPanel and DirectAdmin both use Exim, which has had several critical remote-code-execution bugs. Postfix has a far better record. Compatibility is kept by converting Exim-specific data on import (section 12). SpamAssassin settings are converted to Rspamd the same way.

**Source rules**
- Vendor repositories allowed today: packages.sury.org (PHP), Rspamd's repository, Oracle's MySQL repository (plugin only), and signed CRS releases. Each one is pinned, signature-checked, limited with `signed-by`, and recorded in a decision record.
- A new source, or a replaced component, needs a decision record and the owner's approval. Never swap silently.
- AdiosPanel itself ships as signed `.deb` packages from our own APT repository, so install, upgrade and rollback all use apt.
- For attack detection and banning, compare CrowdSec (from its own repository; Debian's copy is old) with our own engine in Phase 0. Measure RAM use, distributed-attack detection and ease of integration, then pick one.

## 5. Architecture

- **Panel server (API + UI):** unprivileged. Written in Go as static binaries, unless you can justify another memory-safe language.
- **Root agent:** the only process with root. It is small, listens only on a Unix socket, and accepts a fixed list of typed actions. It validates every argument, never builds shell strings, and writes every action to an append-only audit log.
- **Desired state:** the panel stores what the server should look like, and the agent reconciles the system to it. Every action is idempotent and survives a crash or reboot halfway through.
- **Independence:** sites, mail and DNS keep working while the panel is down, crashed or upgrading. No customer-facing service depends on the panel. DNS does not depend on MariaDB.
- **Config changes are transactions:** render from templates, then validate with the service's own checker (`nginx -t`, `postfix check`, `doveconf -n`, `php-fpm -t`, `pdnsutil check-zone`, `rspamadm configtest`, `unbound-checkconf`). Write atomically, reload rather than restart where possible, run a health check, and roll back automatically on failure.
- **API first:** every feature is available through the API. The UI and the CLI use only that API.

## 6. Ports and addresses

Use the same port numbers as cPanel, so customers' bookmarks, mail apps and firewall rules keep working after a migration.

| Service | Default port | Notes |
|---|---|---|
| User panel | 2083 (HTTPS) | 2082 only redirects to HTTPS |
| Admin and reseller panel | 2087 (HTTPS) | 2086 only redirects to HTTPS |
| Webmail | 2096 (HTTPS) | 2095 only redirects to HTTPS |
| DirectAdmin users | 2222 → user panel | Optional, off by default; for migrated DirectAdmin customers |
| Websites | 80, 443 (and UDP 443 for HTTP/3) | |
| SMTP | 25 (server to server), 465 (TLS), 587 (STARTTLS) | |
| IMAP and POP3 | 993 and 995 (TLS); 143 and 110 with STARTTLS required | Old mail-app settings keep working; passwords are never sent before TLS |
| FTP | 21 with TLS required; passive ports 49152–65534 | cPanel's passive range. Plain FTP is off; an admin can allow it, with a warning |
| SSH and SFTP | 22 | |
| DNS | 53, TCP and UDP | Open only when the server hosts DNS |

- **Manageable:** the admin can change every port in the panel. The firewall, links, autodiscover and documentation update automatically. A change that locks the admin out rolls back by itself.
- **Service subdomains on port 443:** every domain gets `webmail.<domain>`, `mail.<domain>`, `autodiscover.<domain>` and `autoconfig.<domain>`, plus a panel address. The compatible names already in imported zones (`cpanel.<domain>`, `whm.<domain>`, `webdisk.<domain>` and DirectAdmin's equivalents) keep working. The admin can turn each name on or off.
- **No certificate warnings anywhere:** panel ports, webmail and mail services (Postfix and Dovecot, using SNI) present the certificate of the domain the client used. So `https://<domain>:2083`, and `mail.<domain>` in a mail app, both just work.

## 7. Isolation, quotas and bandwidth (we build this; it is the heart of the product)

Goal: match CloudLinux LVE and CageFS without a custom kernel.

### 7.1 Isolation

- Each account is one Linux user and one systemd slice with cgroup v2 limits: CPU, RAM and swap, IO throughput and IOPS, and process count. Plans set the limits; admins can override them per account.
- Anything that runs account code, or reads account files while serving that account, runs as that user inside that slice and sandbox. This covers PHP-FPM, the per-account nginx, Node.js and Python apps, cron jobs, SSH, SFTP and FTP sessions, the web terminal, containers, file manager operations and that account's backups.
- **Sandbox (the CageFS equivalent):** a private mount namespace. The account sees its own home, a minimal read-only system tree and a private `/tmp`. Other users' homes, processes and names are invisible.
- Per-account services start on demand and stop when idle, so an idle account uses no RAM.
- **Entry-process limit:** cap concurrent requests per account. Extra requests get a clear "resource limit reached" page.
- **Database limits** per account for both engines: connections, query time and size.
- Outbound network policy per account, enforced by cgroup. Only the local mail server may send to port 25.
- **Symlink and hardlink attacks** must be impossible by design. Only the account nginx serves static files with an owner check (`disable_symlinks if_not_owner`). No process that can read more than one account's files may follow a path an account controls.
- **Reserved resources:** system services and the panel run in their own slices with guaranteed CPU and memory (`MemoryMin`, `CPUWeight`). Customer load can never starve sshd, nginx, Postfix, Dovecot, DNS or the panel.
- **Selectors** per account or domain: PHP version, extensions and ini values; Node.js version; Python version.

### 7.2 Disk quotas

- Disk space and inode (file count) quotas per account, enforced by the kernel's quota system. Pick ext4 or XFS project quotas in Phase 0.
- The quota counts files, mail and database size, as cPanel's does. Mailboxes can have their own quotas inside the account's quota.
- **Reseller pools:** a reseller cannot hand out more than their own quota, unless the admin allows overselling for that reseller.
- Warnings at 80% and 95%, by email and in the panel, showing what uses the space. At 100%, writes fail cleanly, and incoming mail is deferred (temporary error), not bounced, during a grace period.

### 7.3 Bandwidth

- **Monthly traffic quota** per account, as on cPanel. It counts web traffic (from nginx logs) and all other traffic of the account's slice (FTP, SFTP, SSH, mail, apps), and resets monthly.
- Warnings at 80% and 100%. At the limit, the plan decides what happens: only notify, slow down, or show a "bandwidth limit exceeded" page (HTTP 509, as cPanel does). Resellers get bandwidth pools like disk pools.
- **Optional speed cap:** a per-account limit on network speed, in and out, for plans that need it.

**Acceptance:** an automated hostile-tenant test suite on a real VM. One account runs a fork bomb, a CPU burner, a RAM hog, a disk filler, an IO storm, a symlink race, `/proc` snooping, attempts to read other homes, port 25 spam, a database connection flood and a bandwidth flood. The neighbour's site must stay responsive (state the latency bound you can prove), no data may cross accounts, and every quota and limit must trigger exactly as configured.

## 8. Shell access: SSH, SFTP and web terminal

- Every account is a real SSH and SFTP user with the same username as its panel login, as on cPanel.
- **Per plan or per account:** no shell, SFTP only, or a jailed shell. The jail is the section 7 sandbox. New plans default to SFTP only.
- **Keys:** add, import or generate SSH keys in the panel. The admin can require keys only (no passwords) server-wide or per account.
- **Web terminal:** a browser terminal with the same jail, limits and audit as SSH. It opens with one click and closes when idle.
- **Tools inside the jail:** the selected PHP version's CLI, Composer, WP-CLI, Git, Node.js and npm, Python and pip, MariaDB and PostgreSQL clients, rsync, zip and unzip, nano and vim, and common shell tools. Their versions match the account's selectors.
- **Extra SFTP and FTP users** per account, each locked to one folder.
- **Admin terminal:** a root terminal in the admin area. It is off by default, needs a fresh 2FA check, and every session is recorded in the audit log.
- Brute-force protection covers SSH and SFTP (section 9).

## 9. Security

### 9.1 The panel itself

- Write a threat model before any code, and update it every phase.
- Keep an inventory of every public port with the reason it is open. Everything else binds to localhost or a Unix socket. Hardening effort goes first to what is always exposed.
- **Login:** Argon2id hashes, TOTP and passkeys, 2FA required for admins and resellers, rate limits with growing delays, lockouts, login alerts, optional IP allow-list per account. API tokens are scoped and expire.
- Separate listeners for the user panel, the admin area and webmail (section 6). One switch restricts the admin area to an allow-list or a VPN.
- Standard web defences: CSRF protection, a strict Content Security Policy, secure session handling.
- Validate input at the API and again in the agent. No secrets in logs. Encrypt stored secrets.
- **Supply chain:** few dependencies, all pinned; reproducible builds; signed releases and a signed update channel; an SBOM.
- **Testing:** unit tests, VM integration tests, fuzzing for every parser (backup importers, configs, API), static analysis and dependency audits in CI. Plan an external security audit before 1.0.
- A tamper-evident audit log of every admin, reseller and user action.

### 9.2 Security suite (the Imunify360 equivalent)

- **Firewall manager** on nftables. Simple mode: profiles and one-click open or close. Advanced mode: rules, IP sets, country blocks, per-service allow-lists. Inbound is denied by default. Rule changes roll back automatically if the admin loses the connection.
- **Brute-force protection** for panel login, webmail, SMTP AUTH, IMAP, POP3, FTP, SFTP, SSH, and CMS logins (WordPress `wp-login.php` and `xmlrpc.php`, Joomla, Drupal, Magento, PrestaShop, OpenCart). Detect single-IP attacks, distributed attacks on one account, and credential stuffing. Respond step by step: delay, challenge, short ban, long ban. Users can see and lift bans on their own IP.
- **IP reputation:** local history plus optional shared blocklists.
- **WAF:** ModSecurity v3 with the OWASP Core Rule Set, tuned profiles for common CMSs, per-domain modes (on, detect-only, off), and a simple workflow for false positives.
- **DDoS protection:**
  - Kernel level: SYN flood handling, per-IP connection and rate limits, an optional early-drop path (XDP).
  - Web level: request rate limits, timeouts for slow requests, HTTP/2 flood limits.
  - An automatic "under attack" mode per domain, with a browser challenge page.
  - Detection and alerts. Attack load counts against the attacked account, so its neighbours stay up.
  - Optional upstream hooks (Cloudflare API, provider null-route).
- **Malware scanner:** our own lightweight scanner for web shells and injected PHP or JavaScript. It scans on upload, on a schedule and on demand, with quarantine and one-click cleanup. ClamAV is an optional plugin.
- **PHP runtime protection (in the first version):** Snuffleupagus for every PHP version, with managed rule sets, per-account policy, a detect-only mode and an incident log. Migrated accounts start in detect-only mode.
- **Automatic security updates:** see section 18.
- **Security dashboard:** incidents and blocked attacks, server-wide and per account.

## 10. Domains, web, DNS, SSL and databases

### 10.1 Domain manager

- One "Domains" page lists every domain of the account by type: main, addon, subdomain, alias (cPanel "parked", DirectAdmin "pointer") and redirect.
- One screen per domain covers:
  - document root (editable, anywhere inside the home)
  - PHP version and nginx routing settings
  - SSL status
  - DNS status ("points to this server" check)
  - mail on or off
  - redirects (301 or 302, force HTTPS, www or non-www)
  - WAF mode, "under attack" mode and logs
- Wildcard subdomains and bulk add are supported.
- **One step:** adding a domain creates the web config, document root, DNS zone with all records (10.4), SSL certificate (10.5) and, optionally, the mail domain.
- **Takeover protection:** a domain can belong to only one account. No account can add a subdomain of another account's domain. The admin can also require proof of ownership (a DNS TXT record) before a domain is added.

### 10.2 Web and PHP

- **Customer sites** use nginx for static files and dynamic request routing. PHP runs in account-specific PHP-FPM. Imported access rules and rewrites must pass compatibility checks before cutover.
- **Panel access** uses a separate nginx service with its own listeners, config, and systemd unit. Direct panel login and service controls must work while customer nginx is stopped or misconfigured.
- **PHP versions:** every version that cPanel and DirectAdmin currently offer, selectable per account and per domain. End-of-life versions are allowed for migrated sites, clearly marked, with a prompt to upgrade. Per-directory `.user.ini` files and per-domain ini values work.

### 10.3 DNS

- PowerDNS uses an embedded backend, never MariaDB, so DNS keeps answering if MariaDB fails.
- One-click DNSSEC with automatic key rollover.
- Standard zone transfers (NOTIFY, AXFR and IXFR with TSIG) and catalog zones for secondary servers.
- It can act as a secondary for zones still hosted on an old cPanel or DirectAdmin server during a migration.
- Zone editor in simple and advanced modes; zone templates; import and export of standard BIND zone files.

### 10.4 Automatic DNS and email-security records

The panel creates these records when a domain is added and keeps them correct afterwards. It fixes drift, or flags it when the record was edited by hand.

| Record | What the panel does |
|---|---|
| A, AAAA, MX, `www`, `mail` and the service subdomains | Point them at this server |
| SPF | Exactly one record, listing this server's sending IPs and any smart host. Existing includes are merged on import, never duplicated. Stay under the 10-lookup limit |
| DKIM | A 2048-bit RSA key per domain, rotated with overlap so mail in transit still verifies. An optional second Ed25519 signature |
| DMARC | Start at `p=none` with reports sent to the built-in collector (11.4). Suggest `quarantine`, then `reject`, once the reports are clean |
| MTA-STS | TXT record plus the policy file served over HTTPS at `mta-sts.<domain>`. Start in testing mode |
| TLS-RPT | TXT record, with reports sent to the built-in collector |
| DANE (TLSA) | For the mail host when DNSSEC is on. Publish new records before the certificate key changes, so mail never fails |
| CAA | Allow only the certificate authorities the panel uses (10.5), merged with any existing CAA records |
| DNSSEC | Sign the zone, show the DS record to add at the registrar, and check that it is there |
| Mail autoconfiguration | SRV and host records for Autodiscover and autoconfig |
| BIMI | Optional, when the owner provides a logo (and a mark certificate if required) |
| Reverse DNS (PTR) | Cannot be set from the server. Check it and give the exact request to send to the provider |

When a zone is hosted elsewhere, push records through the DNS provider's API (Cloudflare and other providers lego supports), or show the exact records to copy with a live "found / missing" check.

### 10.5 SSL certificates

- **Every free ACME certificate authority:** Let's Encrypt, ZeroSSL, Google Trust Services, SSL.com and Actalis. Before building, re-check which ones are still free and trusted (Buypass, for example, ended its free service in 2025). The admin sets the order. Fallback is automatic when one CA fails or hits a rate limit.
- External account binding keys (needed by ZeroSSL, Google, SSL.com and Actalis) are entered once by the admin, with a step-by-step guide in the panel.
- **Challenges:** HTTP-01 and TLS-ALPN-01, and DNS-01 (local PowerDNS or external DNS provider APIs) for wildcards.
- **Coverage:** issue automatically when a domain is added. Cover `www`, the mail and service subdomains, the server hostname and the panel addresses.
- **Renewal:** automatic, following the CA's ACME Renewal Information (ARI). Be ready for shorter certificate lifetimes: the maximum dropped to 200 days in March 2026 and falls to 47 days by 2029.
- Custom and paid certificates can be uploaded. Expiry warnings go out. A certificate is replaced only after its successor has been issued.

### 10.6 Databases

- Database and user names keep the `<user>_` prefix that cPanel and DirectAdmin use, so site configs need no edits.
- Per-account limits and per-user remote access.
- phpMyAdmin and a light PostgreSQL tool, opened by single sign-on and limited to that account's databases.

## 11. Mail

### 11.1 Clients and defaults

- **Clients:** IMAP, POP3 and SMTP submission, always encrypted (section 6). Must work with Outlook, Thunderbird, Apple Mail and phone mail apps. Automatic setup through Outlook Autodiscover, Thunderbird autoconfig and Apple profiles. Roundcube for webmail.
- **Mailbox format:** Maildir++, the format cPanel and DirectAdmin use, so imported mail is a plain file copy.
- **Secure defaults:** TLS 1.2 or newer, modern ciphers, no plain-text logins, DKIM, SPF, DMARC, ARC, MTA-STS, TLS-RPT, DANE when DNSSEC is on (records in 10.4), and SRS for forwarders.
- **Easy mode:** adding a mail domain sets up everything in one step. Advanced mode exposes per-domain and per-mailbox policy.
- **Mailbox features:** quotas, forwarders, autoresponders, Sieve filters, catch-all, aliases, and mailbox import over IMAP.

### 11.2 Spam, in and out

- **Incoming:** Rspamd with strong defaults, optional greylisting, blocklists, per-domain learning, quarantine, allow and block lists, and per-user settings. Easy mode is one slider. Advanced mode exposes the rules.
- **Outgoing spam monitor:** send limits per account, domain, mailbox and script, per hour and per day. Scan outgoing mail. Identify which PHP script sent a message. Detect hacked mailboxes. Hold the queue, suspend the sender and notify, all automatically.
- **Reputation:** blocklist monitoring, an IP warm-up schedule, separate outgoing IPs per reseller, optional relay through a smart host.
- **Rule:** improve deliverability only by legitimate means (correct authentication, reputation, list hygiene). Never build anything that hides the nature of a message from spam filters.

### 11.3 Mail manager (the MailScanner front-end equivalent)

Searchable mail log, delivery tracking, quarantine (view, release, delete), queue manager and reports. Admins see the whole server, resellers their own accounts, and users only their own domains.

### 11.4 Mail monitoring and troubleshooting (easy for users and admins)

- **Delivery log:** for every message, show its status (delivered, deferred, bounced, rejected, spam) and every delivery attempt. The remote server's reply is translated into plain English with the likely fix. Example: "Gmail rejected this: SPF failed. Your SPF record does not list this server. [Fix]".
- **Spam scores:**
  - Incoming: every message shows its Rspamd score and each rule that fired, explained in plain words, with one-click "spam" or "not spam" training.
  - Outgoing: a built-in test checks a sample message (SPF, DKIM and DMARC alignment, reverse DNS, HELO, blocklists, content) and returns a score with fixes.
- **Report collector:** receives DMARC and TLS-RPT reports from Gmail, Microsoft and others. Shows who sends mail as the domain and whether it passes.
- **Troubleshooter wizard:** for "can't send", "can't receive", "my mail goes to spam", "my mail app can't log in" and "mailbox full". It runs the relevant checks: DNS records, ports, certificate, failed logins and brute-force bans for that user (with an unban button), quota, queue and blocklists. Then it shows the fix.
- **Admin view:** queue by domain, top senders, bounce rates, deferrals by destination (for example, Gmail throttling), blocklist hits and outgoing-spam incidents.
- **Alerts:** bounce-rate spikes, queue growth, a server IP on a blocklist, SPF or DKIM failures.

## 12. Compatibility and migration from cPanel and DirectAdmin

**Goal:** an account moved from cPanel or DirectAdmin works on AdiosPanel with no errors and no manual fixes. It keeps the same passwords, paths, database names and users, ports, mail in the mail app (no re-download), cron jobs and DNS. The move takes a few clicks (12.5) and is checked automatically (12.6).

### 12.1 Backup formats: import and export

| Source | Levels | Archives |
|---|---|---|
| cPanel/WHM | Account; WHM level (packages, resellers, ownership) | `cpmove-<user>.tar.gz`, `backup-<date>_<user>.tar.gz` |
| DirectAdmin | User, reseller, admin | `user.<creator>.<user>.tar.gz` or `.tar.zst`, and the reseller and admin equivalents |

Export writes the same formats, so cPanel's and DirectAdmin's own restore tools accept them. Customers can leave AdiosPanel as easily as they arrived.

### 12.2 What must carry over

- Files, with document roots at their exact paths: cPanel's `public_html` and addon folders; DirectAdmin's `domains/<domain>/public_html` and `private_html`.
- Domains, mapped by type: cPanel main, addon, parked (alias) and subdomains; DirectAdmin main, additional domains, pointers and subdomains.
- Password hashes for the account, mailboxes, FTP accounts and database users, so nobody has to reset a password. If a hash type cannot be used (for example MySQL 8 `caching_sha2_password` going into MariaDB), the dry-run report lists it.
- Mail:
  - Maildir++ mailboxes with folders, flags and IMAP UIDs, so mail apps do not download everything again.
  - Quotas; forwarders, aliases, catch-all, and fail or discard rules.
  - Autoresponders, converted to Sieve vacation.
  - Exim filters, converted to Sieve.
  - Pipe-to-program rules, converted to sandboxed delivery as the account's user.
  - SpamAssassin settings, converted to Rspamd.
  - DKIM keys.
- DNS zones with their TTLs, plus DNSSEC keys when present.
- Databases with users, grants and remote hosts, including MySQL 8 collations.
- SSL certificates, keys and chains.
- Cron jobs, FTP accounts and SSH keys (with shell access level).
- PHP version and ini values per domain.
- Packages, limits (disk, bandwidth, CloudLinux LVE limits when present) and feature lists.
- Reseller ownership and reseller limits.
- Webmail address books and identities, where the archive contains them.

### 12.3 Compatibility shims

- Inside each account's sandbox, the PHP paths that cPanel and DirectAdmin scripts hard-code (`/usr/local/bin/php`, `/opt/cpanel/ea-phpXX/root/usr/bin/php`, `/usr/local/phpXX/bin/php`) point to our matching PHP version, so cron jobs and scripts keep working.
- `/usr/sbin/sendmail` works for every account.
- Home directories stay at `/home/<user>`.
- Same ports and service subdomains (section 6).

### 12.4 API compatibility

- **cPanel:** the WHM API 1 and UAPI calls billing systems use (create, suspend, unsuspend, terminate, change package, change password, list accounts, list packages, single sign-on).
- **DirectAdmin:** the API calls billing systems use (the `CMD_API_*` calls for accounts, packages, passwords, suspension and login keys, plus the JSON API where billing modules use it).
- **Goal:** the existing cPanel and DirectAdmin modules in WHMCS, Blesta, HostBill, Paymenter and FOSSBilling work unchanged. Test with the real modules.
- These APIs are off by default, limited to allow-listed IPs, and use their own scoped tokens.
- Also write native AdiosPanel modules for Paymenter and FOSSBilling.

### 12.5 Migration wizard (the main path)

Moving from cPanel or DirectAdmin must be the easiest thing AdiosPanel does. An admin with no command-line skills can move one account or a whole server from the browser:

1. **Connect:** enter the old server's address and a WHM API token (cPanel) or a login key (DirectAdmin). Nothing is installed on the old server. Uploading backup files is the alternative.
2. **Check:** the pre-flight check (12.6) runs and shows the dry-run report before anything moves.
3. **Choose:** pick accounts, packages and resellers, or "everything".
4. **Copy:** files, databases and mail copy while the old server keeps serving visitors. Progress is shown per account. The queue runs several accounts in parallel within set limits and resumes after an interruption.
5. **Cut over:** TTLs are lowered in advance. Coordinate a temporary pause of all source application writers, including scheduled jobs, before the final delta sync of files, databases and mail (dsync or IMAP), then the DNS switch: automatic when AdiosPanel holds the zone, through the old server's API when it holds the zone (with the admin's approval), or a checklist of the exact records or nameservers to change.
6. **Confirm or undo:** the old server's accounts, files and mail are never changed or deleted. DNS records are the only thing changed there. Keep source application writes paused through the switch. Before destination writes begin, DNS can be pointed back to the source. After writes begin, rollback requires pausing and reconciling changes first, including newly delivered mail.

- Downtime is limited to the final sync. Measure and report it per account.
- Smaller paths:
  - An admin uploads one `cpmove` or DirectAdmin backup file.
  - A user restores their own cPanel or DirectAdmin backup from the user panel, if their reseller allows it and within their plan limits.
- After each move, write a per-account report for the admin. Offer an optional ready-made email that tells the customer what changed, if anything.
- Other sources, in this order: Plesk, aaPanel, HestiaCP, CyberPanel, CWP. Add a generic path (SSH file sync, database dump, IMAP sync) for anything else.

### 12.6 No errors, no misconfiguration

- **Pre-flight check of the source, before copying.** Produce the dry-run report: what will transfer, what will change, and what cannot transfer and why. Check:
  - the PHP versions and extensions each site uses
  - database version and features (map MySQL 8 collations such as `utf8mb4_0900_ai_ci`; flag MySQL-8-only syntax)
  - Apache modules and `.htaccess` directives in use (verify equivalent nginx behavior, including access controls, and block cutover on unresolved rules)
  - cron commands and hard-coded paths
  - Node.js and Python apps
  - free disk space and inodes on the target
  - user, domain and database name collisions on the target
  - where each zone's DNS is hosted
- **Prepare the target automatically.** Install missing PHP versions and extensions, create the plans, set limits from the old packages, and tune for the new load (section 13).
- **Change only what must change:** the old server's IPs and hostnames in DNS zones (A, AAAA, SPF and so on) and in panel settings, mapped as the admin confirms. Never edit website files or database content. List old IPs found hard-coded there as warnings.
- **SSL without gaps:** keep imported certificates until DNS points to the new server, then replace them with free ones automatically. Issue earlier through DNS-01 when AdiosPanel controls the zone.
- **No lost mail:** keep syncing mail from the old server until DNS has fully moved (TTL plus a safety margin).
- **Verify every account automatically,** comparing old and new:
  - HTTP status, page title and size for each domain (fetched from the new server before the DNS switch)
  - no new PHP errors
  - each CMS can connect to its database (WordPress, Joomla and others)
  - file counts and checksums, database row counts, message counts per mail folder
  - identical DNS records, apart from the rewritten IPs
  - cron jobs present, SSL valid
- **Hold on failure:** if any check fails, that account's cutover waits. The panel explains why and offers a fix (applied automatically where safe, for example installing a missing PHP extension). Nothing is ever skipped silently.
- **Re-runnable:** running an import again updates the account; it never duplicates anything.

### 12.7 Safety and proof

- Treat every archive and API response from an old server as hostile input: path traversal, symlinks, device files, archive bombs, oversized or malformed fields. Fuzz every importer.
- **Acceptance 1:** keep a corpus of test backups made on real cPanel and DirectAdmin servers (trial licenses), covering everything in 12.2. CI round-trips each one: source backup → import → export → restore on the real source panel → compare. A new mismatch blocks the release.
- **Acceptance 2:** using only the wizard, a tester with no Linux skills moves a 50-account test cPanel server and a test DirectAdmin server, resellers included. Every site, mailbox, login, cron job and DNS record then works unchanged, and every 12.6 check passes.
- UI search understands both panels' terms (for example "Addon Domains", "Domain Pointers", "MultiPHP", "Zone Editor"), so migrated users find things fast.

## 13. Auto-tuning

**Goal:** best-practice settings for every service, with no config-file editing by the admin.

- **Inputs:** CPU cores, RAM, disk type (NVMe, SSD or HDD), number of accounts and their plans, and measured load.
- **What gets tuned:**

| Area | Settings |
|---|---|
| Kernel | Network and memory sysctls, file limits, IO scheduler, swap |
| nginx | Workers, connections, buffers, caching, compression, HTTP/2 and HTTP/3 |
| Account nginx | Worker connections and idle shutdown |
| PHP-FPM, per account | `ondemand` process manager for quiet accounts; `max_children` derived from the account's RAM limit and the measured process size |
| PHP | OPcache, JIT, and defaults for `memory_limit`, upload size and execution time |
| Databases | MariaDB (InnoDB buffer pool, log size, connections), PostgreSQL, Redis |
| Mail | Postfix and Dovecot process and connection limits; Rspamd workers |
| DNS | PowerDNS and Unbound caches |
| Containers (Podman/Docker) | Default CPU and RAM limits inside the account's slice; storage driver; log size caps |
| Other | restic backup CPU and IO limits; ClamAV memory mode |

- **Presets:** ship tested presets for a small VPS (1–2 GB), a medium server (4–16 GB) and a large one (32 GB and up). Document the reasoning and sources for every value.
- **Re-tune:** suggest new values when hardware or load changes (more RAM, many new accounts).
- **Every change:** show the diff and the reason, apply it as a config transaction (section 5), benchmark before and after, and allow a one-click revert. Values the admin sets by hand are pinned and never overwritten.
- Benchmarks run in CI, so a tuning change that makes things slower blocks the release.

## 14. Monitoring

Easy for users, resellers and admins. Plain language, no external services required.

**Users** see in their panel:
- Live and 30-day graphs of CPU, RAM, IO, entry processes and processes. Each limit hit comes with what it means and how to fix it.
- Disk and inode use (with the biggest folders), bandwidth this month, and mail sent, received and bounced.
- An uptime check per domain, SSL expiry dates, and an error-log viewer with hints for common errors (500, 503, 508, PHP fatal errors, database connection errors). Slow PHP scripts from the PHP-FPM slow log.
- Visitor statistics from the server logs, with no external trackers.

**Resellers** see the same for all their accounts, plus top users.

**Admins** see one dashboard with:
- CPU, RAM, load, IO wait, disk and network.
- Each service's status (green or red), with one-click restart and its logs.
- Mail queue size, blocklist status, certificate expiry, backup results, security incidents.
- Top accounts by CPU, RAM, IO, bandwidth and mail.

**Everyone:**
- Alerts with set thresholds, by email, in the panel, by Telegram and by webhook. Alerts are de-duplicated, with an optional daily summary.
- History is kept in a light built-in store (SQLite), within the RAM budget.
- An optional Prometheus endpoint, off by default, serves those who use Grafana.

## 15. Features by level

**User:** domains (10.1), DNS zone editor, SSL, file manager (running as the user), FTP, SFTP, SSH and web terminal (section 8), databases, PHP selector, Node.js and Python apps, containers, cron jobs, mail (section 11), self-service backup and restore, monitoring (section 14), and security (2FA, IP allow-list, malware results, WAF mode, own bans).

**Reseller:** plans with disk, bandwidth and resource limits; create, suspend and terminate accounts; branding (logo, colours, nameservers); log in as a user; usage reports.

**Admin:** setup wizard; plans and feature lists; account and reseller management; port settings (section 6); service manager; PHP version installer; auto-tuning (section 13); security suite; mail manager; backups (local, SFTP, S3-compatible); migrations; updates; plugin manager; monitoring and alerts; audit log; API tokens.

**Leave out** rarely used tools: Site Publisher, Leech Protection, Webalizer and Analog, mailing lists, Apache handlers, MIME types.

## 16. Plugins

- **Core:** accounts, isolation, quotas and bandwidth, web, PHP, databases, DNS, mail, SSL, security suite, monitoring, backup, migration framework, API and the UI shell.
- **First-party plugins,** versioned and updated separately: Node.js and Python managers, containers (rootless Podman, Docker-compatible, inside the account's slice), ClamAV, MySQL 8.4, WordPress manager, Redis, MongoDB, CalDAV and CardDAV, Cloudflare, Git deployment, extra migrators, billing connectors.
- **Third-party plugins** use the same system.
- **Security model:** a plugin runs as a separate unprivileged process. It declares the permissions it needs, and the admin approves them. It talks only to the public API and a narrow plugin API, and can never load code into the root agent. Packages are signed. Disabling a plugin must not break the core.

## 17. UI and UX

- Calm and fast: light and dark themes, readable type, WCAG AA contrast, no clutter, works on phones.
- Easy mode by default with safe settings. Advanced settings are one click away.
- Global search across all functions. Error messages say what to do next.
- Keep all UI text in message files, so another language can be added later without a rewrite.
- Budget: under 300 KB of compressed JavaScript on first load.

## 18. Stability and operations

- **Auto-start:** everything starts at boot in the right order through systemd dependencies: system services first, then the panel, then customer apps marked "always on" (Node.js, Python, containers). Other per-account services start on the first request. Crashed services and apps restart with backoff. After every boot, the health monitor confirms that every site, mailbox and zone answers, and reports anything that did not come back.
- **Supervision:** every service has systemd restart rules, plus a watchdog where supported. A health monitor runs real checks every minute: load a test page, resolve a test zone, send and receive a test mail, log in over IMAP. It restarts whatever fails and alerts the admin.
- **Disk-full protection:** alerts at 80%, 90% and 95%. Postfix stops accepting mail before the disk is full (`queue_minfree`). Logs rotate with size caps. Space stays reserved for root and the panel.
- **Automatic security updates:** Debian security updates install nightly in a set window, with health checks after and automatic rollback. Use a written policy for kernel updates (live patching or a scheduled reboot).
- **Panel updates:**
  - Stable and beta channels. A release reaches stable only after time in beta with no open serious bugs.
  - Every upgrade path from every supported version is tested.
  - Database migrations are backed up first and can be reversed.
  - Sites, mail and DNS stay up during panel upgrades.
- **Support policy:** semantic versioning. Each major version gets security fixes for at least 2 years, following Debian's release cycle. The public API is versioned, and deprecations are announced at least two minor versions ahead.
- **Panel data:** SQLite in WAL mode, backed up before every migration and every night, with integrity checks. Restoring a whole server from backup onto a fresh machine is a tested, documented procedure.
- **Proof of stability, every phase:**
  - A 72-hour soak test under realistic load, with no memory growth and no errors.
  - Chaos tests: kill each service, cut power to the VM mid-operation, fill the disk, corrupt a config, break DNS.
  - The system must recover by itself, or fail safe with a clear alert.
- **Installer:** one command on a fresh, minimal Debian 13. It refuses to install over existing services. Pre-flight checks come first: RAM, disk, FQDN hostname, reverse DNS, open ports, IPv6, time sync. It finishes with auto-tuning and a health check.

## 19. Performance budgets

- Panel server, root agent, security daemon and monitoring together: 150 MB RAM or less at idle, near 0% CPU.
- Minimum server: 1 vCPU and 2 GB RAM for the full stack without ClamAV. A web-only profile runs in 1 GB.
- An idle account has no running processes.
- Report measured numbers every phase. A regression blocks the release.

## 20. Phases

| # | Phase | Contents |
|---|---|---|
| 0 | Foundations | Threat model; architecture; compatibility map (every field in cPanel and DirectAdmin backups and APIs → our data model); package-source decisions; quota filesystem choice; CI with VM tests; cPanel and DirectAdmin test servers |
| 1 | Core and isolation | Accounts, plans, slices, sandbox, disk quotas, bandwidth, nginx routing, per-account PHP-FPM and nginx, PHP selector and shims, MariaDB and PostgreSQL, SSL, ports, auto-start, minimal API and CLI, hostile-tenant suite |
| 2 | Security suite | Everything in section 9 |
| 3 | Panel, domains and DNS | User, reseller and admin UI; domain manager; DNS and automatic records; file manager; SSH, SFTP, FTP and web terminal; cron; monitoring; auto-tuning |
| 4 | Mail | Everything in section 11 |
| 5 | cPanel and DirectAdmin compatibility | restic backups; import and export of both formats; compatible APIs; billing modules; migration wizard; pre-flight and verification; round-trip suite |
| 6 | Other migrators and plugins | Plesk and other sources; plugin system; first-party plugins (containers included) |
| 7 | Hardening and beta | External audit; soak and chaos tests at full scale; documentation; installer; support process |

**Definition of done, every phase:**
- All tests pass, including whichever hostile-tenant, compatibility and chaos suites apply.
- Budgets are measured, the threat model is updated, documentation is written, and known gaps are listed.
- Then stop and wait for the owner's review before starting the next phase.

## 21. How to work

- Before writing code, read this brief, list anything ambiguous or risky, propose the architecture and wait for approval. Ask instead of guessing when a choice is expensive to reverse.
- Make small changes with tests. Never mark stubs or partial work as done. Report plainly what works, what is untested and what is missing.
- Keep personal data and secrets out of code, logs, tests and commits.

## 22. Limits to state openly

- A flood larger than the server's network link cannot be stopped on the server. It needs the provider or a service such as Cloudflare.
- Mail delivery also depends on the reputation of the server's IP address, which software cannot fix. Reverse DNS must be set at the provider.
- Some data cannot move exactly: MySQL 8 password hashes into MariaDB, rare Exim filter features, mailing lists, and settings of paid add-ons (Softaculous, JetBackup, LiteSpeed, Imunify360, CloudLinux). The dry-run report lists every such item.
- Plain FTP and plain-text mail logins are off by default. Customers using them must switch to TLS, which most apps do automatically.
- The UI does not imitate cPanel or DirectAdmin.
- Exchange ActiveSync is out of scope.
