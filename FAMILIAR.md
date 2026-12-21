# Coming from cPanel, WHM or DirectAdmin

What you already know, and what it is here. Moving accounts over is in [MIGRATION.md](MIGRATION.md).

## Addresses

| You type | You get |
|---|---|
| `https://server:2083`, or `http://server:2082` | The account owners' panel |
| `https://server:2087`, or `http://server:2086` | The panel for admins and resellers |
| `https://server:2096` | Webmail |
| `https://server:2222` (DirectAdmin) | The account owners' panel |
| `domain.com/cpanel`, `/whm`, `/webmail` | The panel or webmail, under the server's own name |
| `cpanel.domain.com`, `whm.domain.com`, `webmail.domain.com` | The same |
| Ports 2078 and 2080 | Web Disk; calendars and contacts |

- `http://` becomes `https://` by itself, on the HTTPS ports too. A request that carries an API token without encryption gets an error.
- Old bookmarks (`/cpsess.../frontend/...`) open the panel's first page.
- Plain webmail on port 2095 is closed on purpose. Use 2096.
- After an update from an older version, turn the firewall on again in the panel once, so that it opens ports 2082 and 2086. Existing sites get these addresses during the update.
- To turn off the addresses on customers' sites, empty `/etc/nginx/coco-panel-paths.conf` and `/etc/nginx/coco-panel-names.conf`, then run `systemctl reload nginx`. Updates leave empty files alone.
- A customer's own page at exactly `/cpanel`, `/whm` or `/webmail` is hidden by these addresses, as on cPanel. Pages below them (`/webmail/inbox`) are not. A site of the customer's own at `cpanel.domain.com` stays.

## Logins

- An account's name and password open the panel, SFTP and FTP.
- The first admin login is `admin`, as on DirectAdmin, not `root`. Choose another name with `--admin-user` when you install.
- Admins and resellers need two-factor authentication.
- Locked out? As root, `whmlogin` prints a link that signs you in once.

## Commands

Run them as root. They ask the running panel, so its checks and audit log apply.

| Command | What it does |
|---|---|
| `whmapi1 FUNCTION key=value` | WHM API 1. YAML by default; `--output=json` or `jsonpretty` |
| `uapi --user=ACCOUNT MODULE FUNCTION key=value` | UAPI for one account |
| `whmlogin [LOGIN]` | A login link that works once, within a minute |
| `da login-url`, `da suspend-user`, `da unsuspend-user` | DirectAdmin's commands |
| `/scripts/wwwacct DOMAIN ACCOUNT [PASSWORD] --plan=NAME` | Adds an account. Its limits come from the plan |
| `/scripts/suspendacct ACCOUNT [REASON]`, `unsuspendacct` | Suspends an account, and back |
| `/scripts/removeacct ACCOUNT` (or `killacct`) | Deletes an account. Type its name to confirm, or add `--force` |
| `/scripts/pkgacct ACCOUNT [FOLDER]` | Makes a cPanel backup file; `--format=directadmin` for the other |
| `/scripts/whoowns DOMAIN` | The account that has a domain |
| `/scripts/restartsrv_httpd` and the others | Restarts a service; `--status` only looks |

- `whmapi1 --help` and `uapi --help` list the functions. Others answer with an error, never with a made-up result.
- `/scripts/upcp`, `restorepkg` and `rebuildhttpdconf` say how it is done here.
- A command of the same name that was there before the installation is left alone.

## API for scripts

Account owners' scripts keep working with the same address and header. Only the token is new: make one in the panel.

```sh
curl -H 'Authorization: cpanel alice:TOKEN' \
  'https://server:2083/execute/Email/list_pops'
```

WHM scripts and billing systems use `https://server:2087/json-api/` with `Authorization: whm LOGIN:TOKEN`, and DirectAdmin's use `https://server:2222/CMD_API_...` with the login and the token as the password.

What differs:

- **Databases have one user with the same name.** `create_database`, `create_user` and `set_privileges_on_database` work when you use one name for both. Their passwords need 16 characters or more.
- **cPanel API 2 is not here.** Use UAPI.

## Files and services

| You look for | Here |
|---|---|
| `/etc/userdomains`, `/etc/trueuserdomains`, `/etc/trueuserowners`, `/etc/domainusers` | The same files, for root to read. They follow every change; editing them does nothing |
| `~/public_html`, `~/mail`, `~/logs`, `~/tmp` | The same |
| `~/www`, `~/access-logs` | Not made by default. For new accounts, put the links into the skeleton folder: `mkdir -p /etc/coco/skel`, then `ln -s public_html /etc/coco/skel/www` and `ln -s logs /etc/coco/skel/access-logs` |
| `/var/cpanel`, `/usr/local/cpanel`, `/usr/local/directadmin` | Not there on purpose: other programs would take this server for a cPanel or DirectAdmin one |
| phpMyAdmin | Not included yet |
| Apache | nginx: one in front, and one for each account |
| Exim | Postfix (`mailq`, `postqueue`) |
| SpamAssassin | Rspamd |
| BIND, or cPanel's PowerDNS | PowerDNS (`pdnsutil`) |
| cPHulk, Brute Force Monitor, CSF | CocoPanel's guard and its own firewall |
| CageFS, LVE | Built in: every account has its own limits and sees only itself |
| EasyApache, CustomBuild | PHP versions from Debian packages |

## Words

| cPanel, WHM | DirectAdmin | Here |
|---|---|---|
| Package | Package | Plan |
| Addon domain | Domain | Addon domain |
| Parked domain, alias | Domain pointer | Alias |
| Feature list | Package options | The plan's disabled features |
| AutoSSL | Let's Encrypt | Automatic certificates |
| Zone Editor | DNS Management | DNS records |
| MultiPHP Manager | PHP version selector | PHP version of a domain |
| Setup Node.js App, Setup Python App | Setup Node.js App | Apps, which are also Rust and Laravel projects, static sites and containers |
