# Account Backups (`adios-backup`)

`adios-backup` reads and writes whole-account backups. The engine is in [`internal/acctbackup`](../../internal/acctbackup).

| Panel | Read (restore) | Write (backup) |
|---|---|---|
| AdiosPanel | yes | yes |
| cPanel / WHM (`cpmove-<user>.tar.gz`, `backup-<date>_<user>.tar.gz`) | yes | yes |
| DirectAdmin (`user.<reseller>.<user>.tar.gz` / `.tar.zst`) | yes | yes |
| HestiaCP, VestaCP, myVesta (`<user>.<date>.tar`) | yes | — |
| CyberPanel (`backup-<domain>-<date>.tar.gz`) | yes | — |

Archives may be plain tar, gzip, zstd or bzip2. Any readable format can be converted into any writable one.

## The AdiosPanel backup

One plain folder per account. Extracting it with `tar` gives you a single folder you can read, copy or move by hand:

```
alice/
  README.txt        what each folder is
  account.json      settings: domains, mailboxes, forwarders, databases and
                    their users, FTP accounts, SSH keys (passwords as hashes only)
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

## How a backup or restore runs

The panel asks the root agent to start a job. Backups can take a long time, so the agent starts a separate systemd unit with idle disk priority and returns immediately. The panel shows the job's state.

- **Backup:** root dumps each database and writes `account.json`. `adios-backup pack` then runs **as the account's own user**, in its slice, with no network. Only the account's home (read-only) and its staging folder are visible. The archive is stored root-only in `<backup_dir>/<account>/<id>/`.
- **Check (inspect):** `adios-backup inspect` reads the backup as a throwaway user (`DynamicUser`) and changes nothing. The panel turns the result into the restore planner's dry-run report: what will be restored, what changes and what cannot move.
- **Restore (unpack):** `adios-backup unpack` runs as the account's user and writes files and mail into the home. Root then imports each dump, but only into databases the account already owns, and only through a temporary database user limited to that one database. `DEFINER` clauses are removed during import.

Backups from other panels go through the same restore planner as migrations. Hostile archives are refused or contained:
- Paths are confined with `os.Root`.
- Entry counts, sizes and nesting are bounded.
- Links that leave the tree, hard links and devices are skipped.
- setuid bits are dropped.
- A symlink already in the home is replaced, never written through.

## Commands

```sh
adios-backup inspect [--format F] < archive                      # JSON report, nothing written
adios-backup unpack  --home DIR --dumps DIR [--account NAME] < archive
adios-backup pack    --format adios|cpanel|directadmin --bundle account.json --home DIR --dumps DIR > archive
adios-backup convert --to adios|cpanel|directadmin [--from F] < archive > archive
```

## Not done yet

- **Tested:** synthetic archives built to each panel's documented layout, round trips through all three writers, and Debian runs as an unprivileged user inside the job sandbox.
- **Not yet tested:** backups made by real cPanel, DirectAdmin, Hestia or CyberPanel servers (see `TASKS.md`, licensed round trips), and the agent's job path end to end with MariaDB.
- **Formats:** no Plesk, aaPanel or CWP readers. No Hestia or CyberPanel writers.
- **PostgreSQL:** dumps are backed up but not imported automatically.
- **Not built:** scheduled and incremental backups (restic), off-server storage, and uploading a backup through the panel. For now, copy a file into `<backup_dir>/<account>/<id>/`.
