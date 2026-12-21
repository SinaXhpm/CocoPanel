# Account Backups (`coco-backup`)

`coco-backup` reads and writes whole-account backups. The engine is in [`internal/acctbackup`](../../internal/acctbackup).

| Panel | Read (restore) | Write (backup) |
|---|---|---|
| CocoPanel | yes | yes |
| cPanel / WHM (`cpmove-<user>.tar.gz`, `backup-<date>_<user>.tar.gz`) | yes | yes |
| DirectAdmin (`user.<reseller>.<user>.tar.gz` / `.tar.zst`) | yes | yes |
| HestiaCP, VestaCP, myVesta (`<user>.<date>.tar`) | yes | — |
| CyberPanel (`backup-<domain>-<date>.tar.gz`) | yes | — |

Archives may be plain tar, gzip, zstd or bzip2. Any readable format can be converted into any writable one.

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

`account.json` also holds what other panels have no place for: the settings and folder passwords of sites, filters and autoreplies of mailboxes, Git deployment, and the apps with their services and limits. Passwords of folders are hashes. The agent knows most of it; mail filters and Git repositories it gets from `coco-panel account-settings`, run as the panel's user. When the panel does not answer, the backup is made without them and says so.

Only CocoPanel's own format keeps these settings, and `pack` and `convert` to another format warn about what they leave out. The planner's inputs contain names only, never variables, hashes or filter texts. Restoring files changes no setting: the panel does that afterwards, through the agent, which checks every one again ([how](../coco-panel/README.md#settings-in-backups)).

Images of containers are left out (`.local/share/containers`): the action `images` gets or builds those that are missing, and a restore of the settings or a move with `coco-panel migrate` starts it by itself. The files that programs in containers wrote are in the backup, and a restore gives them back to the same user of the container, such as `www-data`. That takes an account that has the container app already, so set it up before you restore its files; `coco-panel migrate -from local` does. Without it the files are the account's.

## How a backup or restore runs

The panel asks the root agent to start a job. Backups can take a long time, so the agent starts a separate systemd unit with idle disk priority and returns immediately. The panel shows the job's state.

- **Backup:** root dumps each database and writes `account.json`. `coco-backup pack` then runs **as the account's own user**, in its slice, with no network. Only the account's home (read-only) and its staging folder are visible. The archive is stored root-only in `<backup_dir>/<account>/<id>/`.
- **Check (inspect):** `coco-backup inspect` reads the backup as a throwaway user (`DynamicUser`) and changes nothing. The panel turns the result into the restore planner's dry-run report: what will be restored, what changes and what cannot move.
- **Restore (unpack):** `coco-backup unpack` runs as the account's user and writes files and mail into the home. Root then imports each dump, but only into databases the account already owns, and only through a temporary database user limited to that one database. `DEFINER` clauses are removed during import. The account's containers stop while their files are replaced. At the end the account's running apps start again, with the restored files, and so do its containers: unless the account was suspended in the meantime, also when the restore was cut off (its time was up, or the memory).

- **Upload:** the panel receives a backup file in chunks into the agent's incoming folder, and the agent moves it, as root, into `<backup_dir>/<account>/<id>/` (only a plain file of the panel's user with one link). It is then checked and restored like any other backup.

Backups from other panels go through the same restore planner as migrations. Hostile archives are refused or contained:
- Paths are confined with `os.Root`.
- Entry counts, sizes and nesting are bounded.
- Links that leave the tree, hard links and devices are skipped.
- setuid bits are dropped.
- A symlink already in the home is replaced, never written through.

## Nightly off-server backups

The panel's admin sets a target (S3-compatible storage, an SFTP server or a local folder) and a time; the `coco-offsite-backup.timer` then runs every night. For each account, root dumps the databases and writes `account.json` as for a manual backup, and `coco-backup pack --compress none` runs as the account's user in the same sandbox. restic reads the plain tar from a pipe (`--stdin-from-command`) and stores it as one snapshot per account per night: encrypted, compressed and deduplicated. Unchanged files, folders and databases give the same bytes each night (`--skip-dump-date`, real folder times), so later nights store only what changed.

A snapshot holds one file, `<account>-backup.tar`: the CocoPanel backup described above. `restic dump <snapshot> /<account>-backup.tar | tar -x` gives the plain folder. In the panel, "Bring back to this server" copies a snapshot into `<backup_dir>/<account>/<id>/`, where it can be checked and restored like any backup.

After the accounts, one more snapshot (tag `coco-server`) holds the server's own settings: the agent's database, the panel's database and secret key (made and read without root opening the panel's files in place), and `/etc/coco` without the backup target's own folder. Restoring a whole server from it is not yet a tested procedure; see `TASKS.md`.

Snapshots carry the tag `coco-account:<account>` and the server's name as the restic host. Retention (`restic forget --prune`) keeps the admin's daily, weekly and monthly counts per account, for this server's snapshots only; `restic check` runs on Sundays. Results are in `<backup_dir>/offsite-run.json` and `<backup_dir>/<account>/offsite.json`.

## Commands

```sh
coco-backup inspect [--format F] < archive                      # JSON report, nothing written
coco-backup unpack  --home DIR --dumps DIR [--account NAME] < archive
coco-backup pack    --format coco|cpanel|directadmin [--compress none] --bundle account.json --home DIR --dumps DIR > archive
coco-backup convert --to coco|cpanel|directadmin [--from F] < archive > archive
```

## Not done yet

- **Tested:** synthetic archives built to each panel's documented layout, round trips through all three writers, and Debian runs as an unprivileged user inside the job sandbox.
- **Not yet tested:** backups made by real cPanel, DirectAdmin, Hestia or CyberPanel servers (see `TASKS.md`, licensed round trips), and the agent's job path end to end with MariaDB.
- **Formats:** no Plesk, aaPanel or CWP readers. No Hestia or CyberPanel writers.
- **PostgreSQL:** dumps are backed up but not imported automatically.
