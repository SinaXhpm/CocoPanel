# Account Backups (`coco-backup`)

`coco-backup` reads and writes whole-account backups. The engine is in [`internal/acctbackup`](../../internal/acctbackup).

| Panel | Read (restore) | Write (backup) |
|---|---|---|
| CocoPanel | yes | yes |
| cPanel / WHM (`cpmove-<user>.tar.gz`, `backup-<date>_<user>.tar.gz`) | yes | yes |
| DirectAdmin (`user.<reseller>.<user>.tar.gz` / `.tar.zst`) | yes | yes |
| HestiaCP, VestaCP, myVesta (`<user>.<date>.tar`) | yes | HestiaCP, with `coco-backup` only |
| CyberPanel (`backup-<domain>-<date>.tar.gz`) | yes | with `coco-backup` only |
| Plesk for Linux 17 and later, one subscription (`backup_info_<ts>.xml` and `backup_*_<ts>.tzst` in a tar) | yes | — |
| aaPanel (a tar of one `web_<site>_<date>_<time>.tar.gz` and that site's `db_<db>_<date>_<time>.sql.gz`) | yes | — |
| CWP, Control Web Panel (`<user>.tar.gz`) | yes | — |

Archives may be plain tar, gzip, zstd or bzip2. ZIP files and files encrypted with gpg are refused with a hint. Any readable format can be converted into any writable one. Plesk, aaPanel and CWP backups are [described below](#plesk-aapanel-and-cwp-backups), and so are the [Hestia and CyberPanel backups](#writing-hestia-and-cyberpanel-backups) `coco-backup` writes.

## The CocoPanel backup

One plain folder per account. Extracting it with `tar` gives you a single folder you can read, copy or move by hand:

```
alice/
  README.txt        what each folder is
  account.json      settings: domains, mailboxes, forwarders, databases and
                    their users, FTP accounts, SSH keys (passwords as hashes only),
                    settings of sites, mail filters, Git deployment, and the
                    apps with their environment variables as set
  home/             an exact copy of /home/alice: websites in their document
                    roots (home/public_html), mailboxes in home/mail/<domain>/<user>/
  databases/<name>.sql     one SQL dump per database (<name>.pg.sql for PostgreSQL)
  dns/<domain>.zone        DNS zones in BIND format
  ssl/<domain>.crt         certificate (+ .key, and .chain.crt when present)
  cron.txt                 scheduled jobs in crontab format
```

Every account is its own Linux user with its home at `/home/<user>`, the same place cPanel and DirectAdmin use. That home is what SSH, SFTP and the web terminal open, so `home/` can be copied back with `rsync` or `tar` as-is.

The file is `alice-backup.tar.zst` inside `<backup_dir>/alice/<id>/`. Look inside with `tar --zstd -tf alice-backup.tar.zst`.

## Mail in backups

Restores keep mail folders, flags and IMAP UIDs. Dovecot's index, cache and quota files are left out, and an old panel's spam folder becomes `Junk` (see the [migration guide](../../MIGRATION.md#moving-accounts-from-a-live-server)). The spam filter's allow and block lists travel in `account.json`; SpamAssassin's `user_prefs` lists are read from other panels' backups. `inspect` and `unpack` report the mailboxes, folders and messages found.

## Settings in backups

`account.json` also holds what other panels have no place for: the settings and folder passwords of sites, filters and autoreplies of mailboxes, Git deployment, Web Disk logins, the file manager's preferences, and the apps with their services and limits. Passwords of folders are hashes; those of Web Disk logins are the panel's SHA-256 digests of long random passwords. The agent knows most of it; mail filters, Git repositories, Web Disk logins and the file manager's preferences it gets from `coco-panel account-settings`, run as the panel's user. When the panel does not answer, the backup is made without them and says so.

Only CocoPanel's own format keeps these settings, and `pack` and `convert` to another format warn about what they leave out. The planner's inputs contain names only, never variables, hashes or filter texts. Restoring files changes no setting: the panel does that afterwards, through the agent, which checks every one again ([how](../coco-panel/README.md#settings-in-backups)).

Images of containers are left out (`.local/share/containers`): the action `images` gets or builds those that are missing, and a restore of the settings or a move with `coco-panel migrate` starts it by itself. The files that programs in containers wrote are in the backup, and a restore gives them back to the same user of the container, such as `www-data`. That takes an account that has the container app already, so set it up before you restore its files; `coco-panel migrate -from local` does. Without it the files are the account's.

## How a backup or restore runs

The panel asks the root agent to start a job. Backups can take a long time, so the agent starts a separate systemd unit with idle disk priority and returns immediately. The panel shows the job's state.

- **Backup:** root dumps each database and writes `account.json`. `coco-backup pack` then runs **as the account's own user**, in its slice, with no network. Only the account's home (read-only) and its staging folder are visible. The archive is stored root-only in `<backup_dir>/<account>/<id>/`.
- **Check (inspect):** `coco-backup inspect --account <account>` reads the backup as a throwaway user (`DynamicUser`) and changes nothing. The panel turns the result into the restore planner's dry-run report: what will be restored, what changes and what cannot move. The report's `check` lists the holds: what a restore into that account would get wrong, the same holds that stop `migrate -execute`.
- **Restore (unpack):** the agent restores a backup only after a check that found no holds, made for this account after the backup was finished, under the current rules (`CheckVersion`, raised whenever a new kind of hold is found). Otherwise it refuses before anything is recorded, and the Backups tab starts the check or shows the holds. Only the migration tool skips this, because it plans each account and holds it itself. CocoPanel's own backups, nightly copies included, check clean for their own account. `coco-backup unpack` runs as the account's user and writes files and mail into the home. The account's containers stop while their files are replaced, and at the end the account's running apps start again, with the restored files, and so do its containers: unless the account was suspended in the meantime, also when the restore was cut off (its time was up, or the memory). Root then imports each dump, but only into databases the account already owns, and only through a temporary database login whose name (`coco-import-<hex>`) no account can create:
  - **MySQL:** the login is limited to that one database. `DEFINER` clauses are removed during import.
  - **PostgreSQL:** the dump replaces the database. It is dropped and created again, empty, because a plain dump cannot replace what is already there; settings and rights given on the database itself (not on its tables) go back to the panel's. psql reads the dump as the account's user, in a sandbox that reaches only this server's loopback addresses. The login may only sign in to that database and act as its owner, so the owner owns whatever the dump makes; the owner must be one of the account's users, without administrator rights or membership in other roles. Before the dump, psql switches to the owner and locks out its own `\` commands with `\restrict`. pg_dump archives (custom or tar, such as cPanel's `psql/<db>.tar`) become SQL through pg_restore, as the account's user without network. Every check that can fail runs before the drop: the owner, the sign-in, the lock (psql 17.6, 16.10, 15.14, 14.19, 13.22 or later) and reading the archive. When one fails, the database is left as it was and the job's warnings say why. Statements of the dump that fail are skipped, and the warnings give their number and the first error. Dumps from other servers often hold a few that are harmless here, such as comments on built-in extensions or, in dumps made with `pg_dump --clean` (Hestia's), drops of what the new database does not have yet.

- **Upload:** the panel receives a backup file in chunks into the agent's incoming folder, and the agent moves it, as root, into `<backup_dir>/<account>/<id>/` (only a plain file of the panel's user with one link). It is then checked and restored like any other backup.

Backups from other panels go through the same restore planner as migrations. Hostile archives are refused or contained:
- Paths are confined with `os.Root`.
- Entry counts, sizes and nesting are bounded. Archives inside the backup (Plesk, aaPanel) and compressed dumps count with their unpacked size, so a small file that unpacks to a huge one is stopped.
- Links that leave the tree, hard links and devices are skipped.
- setuid bits are dropped.
- A symlink already in the home is replaced, never written through.

## Plesk, aaPanel and CWP backups

These readers follow what each panel's documentation, support articles and forum say about its backups ([sources](#sources-for-plesk-aapanel-and-cwp)). No code of these panels was read or copied. They have been tested only with archives built from those descriptions, never with a backup made by a real server. Whatever cannot move is in the dry-run report, as a warning or as a hold that stops the restore until someone deals with it.

### Plesk

Plesk for Linux 17 (Onyx) and later. The reader takes a backup of **one subscription**: the file Backup Manager downloads, or `plesk bin pleskbackup --domains-name example.com -output-file /root/example.com.tar`. It is a tar of `backup_info_<ts>.xml` (the description) and compressed archives such as `backup_user-data_<ts>.tzst`, `backup_domainmail_<ts>.tzst` and `databases/<db>_<n>/backup_sqldump_<ts>.tzst` (`.tgz` before Plesk 18.0.40). A customer or server backup is read when it holds one subscription.

- **Carried over:** the subscription's system user (the account name), the main domain with its site in `httpdocs`, subdomains, additional sites (as addon domains), domain aliases, each site's PHP version, mailboxes (Maildir) with their aliases, forwarding and catch-all address, MySQL databases with their users and dumps, DNS zones, certificates, the crontab and scheduled commands, and FTP accounts.
- **Passwords:** plain passwords are hashed while the backup is read and are never stored or shown; a PostgreSQL user's becomes a SCRAM-SHA-256 hash. Passwords Plesk encrypted with the server's key or the backup's password cannot be used: the account is held, and those logins need new passwords. A PostgreSQL user without a usable password does not hold the account: it is left out with a warning.
- **Refused:** Plesk for Windows, incremental backups, backups made before Plesk 17, and backups of more than one subscription.
- **Held:** sites and mail turned off on the old server, password-protected directories (they would become public), content the reader does not know, and dumps that belong to no database.
- **Warned about:** web server settings, logs, statistics, mailing lists, autoresponders, the mail of domain aliases, web users, and scheduled tasks that fetch a URL or run a PHP script are not carried over. A site that forwards to an address becomes an alias of the main domain. Mailboxes that forward keep a copy, as Plesk does by default.
- The description comes last in the archive, so mail archives wait in the dump folder until it names their domains. A restore needs room for them as well, and they count twice toward the size limit.

### aaPanel

aaPanel has no account backup: it backs up each site and each database on its own. Put one site's backup and the backups of its databases into a tar, in any folder:

    tar -cf example.tar web_example.com_20241201_120000_a1B2c3.tar.gz db_example_wp_20241201_120001.sql.gz

- The account is named after the site (`shop.example.com` becomes `shop`), and the report says so. To choose another name, convert the tar first: `coco-backup convert --to coco --account NAME < example.tar > NAME.tar.zst`.
- The site's files go to `public_html`. Its databases come with their dumps, but aaPanel's backups hold no database users, so they are not created: add each database and its user on CocoPanel, then restore the backup again to import the data.
- Not in aaPanel's backups, so not carried over: other domains, the PHP version, SSL certificates, cron jobs, FTP accounts and mail.
- If the site's `.user.ini` limits PHP to `/www/wwwroot` (`open_basedir`), the report says how to change it.
- ZIP backups are not read, and a PostgreSQL dump named like a MySQL backup is held.
- Keep the files at the top of the tar or in a folder of your own. A folder named like one in another panel's backups (such as `backup/` or `home/`) makes the tar look like that panel's, unless the format is named: `--format aapanel`, or `--from aapanel` for `convert`.

### CWP

Control Web Panel, formerly CentOS Web Panel. The reader takes `<user>.tar.gz` from CWP's Backup Manager. CWP does not document this layout. The reader follows what its wiki, forum and changelog and a public import script show: `conf.json`, `domains.json`, `subdomains.json`, `contentBackup.json`, `passwd`, `home/`, `mysql/`, `postfix/`, `vmail/`, `named/` and `ssl/`.

- **Account name:** the backup does not hold it (it is the file's name). The reader takes the user from the folders `domains.json` and `subdomains.json` name, else from the prefix of the database names, else from the main domain, and the report says which.
- **Carried over:** domains with their folders and PHP versions, the account's password hash, databases with their users and password hashes (`mysql/user_grants.sql`), mailboxes and forwarders (`postfix/*.sql`, read as data and never run), mail, DNS zones and certificates.
- **Held:** mailboxes turned off on the old server, mailboxes of other domains or with their mail in an unexpected folder, records that cannot be read, and a CWP-to-CWP move archive (`cwpmove-<user>/`), which holds no website files.
- **Warned about:** cron jobs, FTP accounts and autoresponders are not read, and grants on database name patterns are not carried over.

### What the sources leave open

- **Plesk:** the published schemas are from Plesk 17.8.11; elements added later are ignored. Whether a forwarder was set not to keep a copy (possible since Plesk 18.0.37) is not in the documented form. The `privatekey` archive is not documented and is left out. Backup signatures are not checked; the archive is treated as untrusted either way.
- **aaPanel:** backups hold no site settings and no database users. The forum reports that some versions leave dot files such as `.htaccess` out of a site's top folder, so check them after the move. How PostgreSQL backups are named is not documented.
- **CWP:** no public sample of `postfix/mailbox.sql` or `mysql/user_grants.sql` was found. The reader expects mysqldump's `INSERT` statements with PostfixAdmin's columns and MySQL's `SHOW GRANTS` output. An `INSERT` without column names is read in PostfixAdmin's column order, each record is checked against its own address, and the report says so. Whether backups hold `postfix/alias.sql`, and where cron jobs are kept, is not known.

### Sources for Plesk, aaPanel and CWP

**Plesk**
- Documentation: [Backup file structure](https://docs.plesk.com/en/for-hosters-and-providers/advanced-admin-linux/backing-up-restoring-and-migrating-data/restoring-data/defining-objects-for-restoration/backup-file-structure/), [pleskbackup](https://docs.plesk.com/en/for-hosters-and-providers/cli-linux/using-command-line-utilities/pleskbackup-backing-up-content-and-configuration/), [Uploading, downloading and removing backups](https://docs.plesk.com/en/administrator-documentation/files/backups-and-restoration/uploading-downloading-and-removing-backups/), [Global backup settings](https://docs.plesk.com/en/administrator-documentation/files/backups-and-restoration/global-backup-settings/)
- Schemas, for element names: [plesk.xsd](https://installer.plesk.com/PSA_17.8.11/microupdates/MU42/common/PMM/plesk.xsd), [pmm-common.xsd](https://installer.plesk.com/PSA_17.8.11/microupdates/MU21/common/PMM/pmm-common.xsd)
- Support articles: [Local backup structure](https://support.plesk.com/hc/en-us/articles/12377966554135), [Files created during a backup](https://support.plesk.com/hc/en-us/articles/12377245154583), [Extracting files from a backup](https://support.plesk.com/hc/en-us/articles/12376927199895), [Restoring all user databases](https://support.plesk.com/hc/en-us/articles/12387511057175), [Restoring a user database](https://support.plesk.com/hc/en-us/articles/12377479818135), [Database restore: access denied](https://support.plesk.com/hc/en-us/articles/21091750233495), [Encrypting a backup](https://support.plesk.com/hc/en-us/articles/13302875606679), [No space left on device](https://support.plesk.com/hc/en-us/articles/12377379029143), [Cannot open or permission denied](https://support.plesk.com/hc/en-us/articles/12377109846423), [Specified key is not suitable](https://support.plesk.com/hc/en-us/articles/12377675207191), [Mail passwords under symmetric encryption](https://support.plesk.com/hc/en-us/articles/33667433585559), [Forwarding without a copy](https://support.plesk.com/hc/en-us/articles/12377511623703)
- Forum: [slow full backups](https://talk.plesk.com/threads/364031/), [reading mail from a backup](https://talk.plesk.com/threads/383678/), [restoring from /var/lib/psa/dumps](https://talk.plesk.com/threads/340159/), [corrupt backups](https://talk.plesk.com/threads/364715/), [backup passwords](https://talk.plesk.com/threads/344598/), [backups with a password](https://talk.plesk.com/threads/370445/), [backups between Obsidian versions](https://talk.plesk.com/threads/375568/)

**aaPanel**
- Documentation: [Cron](https://www.aapanel.com/docs/Function/Cron.html), [PHP projects](https://www.aapanel.com/docs/Function/php.html), [Settings](https://www.aapanel.com/docs/Function/Settings.html), [PgSQL](https://www.aapanel.com/docs/Function/PgSQL.html), API for [MySQL databases](https://www.aapanel.com/docs/openapi/databases-mysql.json) and [PHP sites](https://www.aapanel.com/docs/openapi/website-php.json)
- Forum: backup file names [6641](https://www.aapanel.com/forum/d/6641), [21933](https://www.aapanel.com/forum/d/21933), [24177](https://www.aapanel.com/forum/d/24177), [26268](https://www.aapanel.com/forum/d/26268), [14109](https://www.aapanel.com/forum/d/14109); database backups [1985](https://www.aapanel.com/forum/d/1985), [19121](https://www.aapanel.com/forum/d/19121), [25019](https://www.aapanel.com/forum/d/25019), [26285](https://www.aapanel.com/forum/d/26285); dot files [24612](https://www.aapanel.com/forum/d/24612); ZIP backups [25051](https://www.aapanel.com/forum/d/25051); `.user.ini` [555](https://www.aapanel.com/forum/d/555), [12324](https://www.aapanel.com/forum/d/12324), [23707](https://www.aapanel.com/forum/d/23707)
- A third party's import guide: [Nefo](https://nefo.io/docs/import)

**CWP**
- Documentation: [Backup Manager changes](https://docs.control-webpanel.com/docs/admin-guide/backup-and-restore/backup-manager-changes), [Set up a backup](https://docs.control-webpanel.com/docs/admin-guide/backup-and-restore/set-up-a-backup), [User backups verification](https://docs.control-webpanel.com/docs/admin-guide/backup-and-restore/user-backups-verification), [API v2 backups](https://docs.control-webpanel.com/docs/developer/api/api-v2/api-v2-backups), [CWP to CWP account move](https://docs.control-webpanel.com/docs/admin-guide/user-accounts/cwp-to-cwp-account-move), [Email API](https://docs.control-webpanel.com/docs/developer/api/api-email), [changelog](https://control-webpanel.com/changelog)
- Wiki: [How to manually import emails](https://wiki.centos-webpanel.com/how-to-manually-import-emails)
- Forum: [missing conf.json](https://forum.centos-webpanel.com/backup/restore-problem-missing-configuration-file-conf-json/), [Restore backup](https://forum.centos-webpanel.com/backup/restore-backup/), [New Backup 2](https://forum.centos-webpanel.com/backup/new-backup-2/), [Error in transfer file](https://forum.centos-webpanel.com/centos-7-problems/error-in-trasnfer-file/), [Postfix MySQL error](https://forum.centos-webpanel.com/e-mail/postfix-mysql-error/), [Mailbox usage bug](https://forum.centos-webpanel.com/centos-webpanel-bugs/mailbox-usage-bug/), [Forwarding all mail for a domain](https://forum.centos-webpanel.com/e-mail/forwarding-all-email-for-a-domain/), [Roundcube login after a cPanel move](https://forum.centos-webpanel.com/centos-webpanel-bugs/roundcube-mail-login-not-working-for-cpanel-migrated-accounts/)
- The file names and formats a public import script expects, [v-import-cwp](https://github.com/Skamasle/sk-import-cpanel-backup-to-vestacp/blob/master/v-import-cwp) (its code was not used)
- PostfixAdmin's `mailbox` and `alias` columns: [Server Fault 797995](https://serverfault.com/questions/797995)

## Writing Hestia and CyberPanel backups

`coco-backup pack --format hestia|cyberpanel` and `convert --to hestia|cyberpanel` write a backup that the panel's own restore takes. The agent's backup job writes them too (`POST /api/v1/backups` with `format` `hestia` or `cyberpanel`), and such a backup checks clean for its own account, so it can be restored on CocoPanel as well. The Backups tab's list does not show these two formats yet.

The archives inside a Hestia or DirectAdmin backup are built in a temporary folder first, because a tar needs each entry's size before its contents. The job names one on disk (`--temp`, in its staging folder): its own `/tmp` is private and, on Debian 13, in memory, where a large site would not fit. Mailbox hashes that carry Dovecot's scheme, as the agent keeps them (`{SHA512-CRYPT}$6$...`), are written without it; the Hestia and CyberPanel writers used to lock such mailboxes.

- **HestiaCP:** a plain tar, `<user>.<date>.tar`. Copy it to `/backup/` on the Hestia server and run `v-restore-user <user> <file>`.
  - Carried over: web domains with their aliases, redirects and PHP versions, certificates (as fixed certificates, which Hestia does not renew), FTP accounts (renamed `<user>_<name>`), DNS zones, mailboxes with their aliases, forwarding and catch-all address, MySQL databases with one user each, cron jobs, SSH keys and the rest of the home.
  - Hestia has no subdomains, so each subdomain becomes a web domain served from its folder.
  - Not carried over, and named in the report: PostgreSQL databases, the owner, the plan's limits, SSH access and the spam filter's lists.
- **Safety on Hestia:** Hestia up to 1.9.4 runs each record of these files through `eval` as root when it restores them. So:
  - Nothing taken from the account may hold a backquote, a backslash or a control character. DNS records and cron jobs with them are left out, and the report names each cron job by its schedule and program only.
  - Forwarding to a command or a file is refused.
  - Every Hestia configuration file is checked again before it is written, and the backup fails if one does not pass.
- **CyberPanel:** `backup-<domain>-<date>.tar.gz`, restored from `/home/backup/` with CyberPanel's Restore Website page.
  - Layout: `meta.xml` describes the website, `public_html/` holds the whole home (the main site is in `public_html/public_html/`) and `vmail/` holds the main domain's mailboxes.
  - Carried over: child domains, aliases, databases with their users, mailboxes, DNS records and certificates.
  - CyberPanel's backups have no cron jobs, FTP accounts, forwarders, mailbox quotas, owner, plan or login password. The report lists what was left out.
- **Tested:** each writer's backups have been read back by CocoPanel's own readers. Neither has been restored on a real Hestia or CyberPanel server.

### Sources for the Hestia and CyberPanel writers

The writers follow what each panel's backup and restore code does. None of that code was copied.

- [HestiaCP](https://github.com/hestiacp/hestiacp) 1.8.12, 1.9.4, 1.9.9 and 1.10.11: `bin/v-backup-user`, `bin/v-restore-user`, `func/main.sh`, `func/rebuild.sh`, `bin/v-add-cron-job`, `bin/v-add-web-domain-ftp`, `bin/v-change-web-domain-docroot` and the Exim configuration.
- [CyberPanel](https://github.com/usmannasir/cyberpanel) 2.3.9, 2.4.9 and 3.0.22: `plogical/backupUtilities.py`, and `plogical/databaseAccounts.py` in 3.0.22.

## Nightly off-server backups

The panel's admin sets a target (S3-compatible storage, an SFTP server or a local folder) and a time; the `coco-offsite-backup.timer` then runs every night. For each account, root dumps the databases and writes `account.json` as for a manual backup, and `coco-backup pack --compress none` runs as the account's user in the same sandbox. restic reads the plain tar from a pipe (`--stdin-from-command`) and stores it as one snapshot per account per night: encrypted, compressed and deduplicated. Unchanged files, folders and databases give the same bytes each night (`--skip-dump-date`, real folder times), so later nights store only what changed.

A snapshot holds one file, `<account>-backup.tar`: the CocoPanel backup described above. `restic dump <snapshot> /<account>-backup.tar | tar -x` gives the plain folder. In the panel, "Bring back to this server" copies a snapshot into `<backup_dir>/<account>/<id>/`, where it can be checked and restored like any backup.

After the accounts, one more snapshot (tag `coco-server`) holds the server's own settings: the agent's database, the panel's database and secret key (made and read without root opening the panel's files in place), and `/etc/coco` without the backup target's own folder. Restoring a whole server from it is not yet a tested procedure; see `TASKS.md`.

Snapshots carry the tag `coco-account:<account>` and the server's name as the restic host. An account that took the name of a deleted account on this server also tags its snapshots `coco-uid:<uid>`, and lists only those. The deleted account's copies stay in the repository, reachable with restic, and keep their own retention count. Retention (`restic forget --prune`) keeps the admin's daily, weekly and monthly counts per account, for this server's snapshots only; `restic check` runs on Sundays. Results are in `<backup_dir>/offsite-run.json` and `<backup_dir>/<account>/offsite.json`.

Off-server backups need restic 0.17 or later: `--stdin-from-command` and exit code 10 (no repository yet) came with 0.17.0. The installer leaves restic out where the distribution's is older or missing (Ubuntu 22.04 and 24.04, AlmaLinux and Rocky Linux without EPEL). The agent runs `restic version` each time off-server backups are shown or used. Without a usable restic, the settings say why, nightly backups cannot be turned on or started (turning them off still works), an owner's list of copies says why, the nightly run stops before the first account, and with nightly backups on the admin gets an alert. To use them there, install restic 0.17 or later as `/usr/bin/restic`, or put it elsewhere and set `ResticBin` in `/etc/coco/agent.json`; the panel sees it at once.

## Commands

```sh
coco-backup inspect [--format F] [--account NAME] < archive     # JSON report and its check, nothing written
coco-backup unpack  --home DIR --dumps DIR [--account NAME] < archive
coco-backup pack    --format coco|cpanel|directadmin|hestia|cyberpanel [--compress none] --bundle account.json --home DIR --dumps DIR [--temp DIR] > archive
coco-backup convert --to coco|cpanel|directadmin|hestia|cyberpanel [--from F] [--account NAME] [--temp DIR] < archive > archive
```

`F` is one of `coco`, `cpanel`, `directadmin`, `hestia`, `cyberpanel`, `plesk`, `aapanel` or `cwp`; without it the format is detected. `--temp` is the folder for temporary files instead of `$TMPDIR`: pack builds the archives inside a DirectAdmin or Hestia backup there, and convert unpacks the whole account there.

## Not done yet

- **Tested:** synthetic archives built to each panel's documented layout, round trips through all five writers, and Debian runs as an unprivileged user inside the job sandbox. The tests of the Plesk, aaPanel and CWP readers, and of the Hestia and CyberPanel writers, have run on Windows only; for Linux the code was built but not run.
- **Not yet tested:** backups made by real cPanel, DirectAdmin, Hestia, CyberPanel, Plesk, aaPanel or CWP servers (see `TASKS.md`, licensed round trips), and the agent's job path end to end with MariaDB.
- **Formats:** the Backups tab lists CocoPanel, cPanel and DirectAdmin backups only; the API and the agent's job also write Hestia and CyberPanel backups.
- **Older CyberPanel backups:** before 2.3, a child domain's folder outside `public_html/` came as `<domain>-docroot/`. The reader names such folders in the report but does not read them.
- **PostgreSQL:** the import has not run against a real PostgreSQL server yet. It needs password sign-in over 127.0.0.1: Debian's default (`scram-sha-256`) allows it, AlmaLinux's (`ident`) does not, and the installer does not change it. Users are created from SCRAM-SHA-256 hashes, and from MD5 hashes with a warning to set a new password. Plesk's plain passwords become SCRAM-SHA-256 hashes while the backup is read (4096 rounds, as PostgreSQL makes them), but only ASCII ones: PostgreSQL runs other text through SASLprep first, which the reader does not do. Users without a usable hash are left out with a warning. cPanel's PostgreSQL users and grants are read from `psql_users.sql` and `psql_grants.sql`, at the top of the archive or in `psql/`, as the SQL psql runs: `CREATE USER` with the hash the old server kept, and `GRANT <database> TO <user>`, since each cPanel database has a group role of its name ([archive contents](https://docs.cpanel.net/knowledge-base/backup/backup-tarball-contents/), [a real archive's listing](https://docs.serversaustralia.com.au/docs/how-to-restoring-databases-on-a-server-with-an-mma-for-cpanelwhm-server.md), [both files run with psql](https://www.jvmhost.com/articles/import-postgresql-cpanel-to-directadmin/), [database roles](http://web.archive.org/web/20250713110231/https://support.cpanel.net/hc/en-us/community/posts/19630114141847-Roles-Privileges-and-Templates-in-PostgreSQL)). Those pages show the files, that psql runs them, and the group roles; the exact form of a grant line was checked in cPanel's own modules on its public update server, and none of their code was used. No file from a real server has been tried. The account's own PostgreSQL user, named after the account, is left out with a warning, so a migration does not create a database that only it could reach: add the database and a user to the account, then restore the backup again.
