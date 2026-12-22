# Destination platforms

CocoPanel is developed and tested on Debian 13 (trixie). The installer also accepts the candidate platforms below, for `--profile web-only` only. They are candidates because CocoPanel has not run on any of them: no Linux test machine was available when they were added on December 18, 2026. Use a candidate server for testing until its live checks in [TASKS.md](../TASKS.md) §1 pass.

| Destination | Profiles | PHP | Status |
|---|---|---|---|
| Debian 13 | full, web-only | 8.4 | Supported, covered by the [lab](../lab) |
| Ubuntu 22.04 LTS | web-only | 8.1 | Candidate, untested |
| Ubuntu 24.04 LTS | web-only | 8.3 | Candidate, untested |
| Ubuntu 26.04 LTS | web-only | 8.5 | Candidate, untested |
| AlmaLinux 10, Rocky Linux 10 | web-only | 8.3 | Candidate, untested; SELinux must not be enforcing |

The web-only profile hosts sites, PHP, cron jobs and SSH/SFTP accounts; mail, DNS and databases stay on other servers. The installer reads `ID` and `VERSION_ID` from `/etc/os-release`. It accepts `debian` 13, `ubuntu` 22.04, 24.04 and 26.04, and `almalinux` or `rocky` 10 with a minor release, such as 10.1. It refuses everything else, including AlmaLinux and Rocky Linux 9, CentOS Stream, AlmaLinux Kitten (a preview stream whose `VERSION_ID` is `10`), RHEL and Ubuntu's interim releases.

The source server of a migration can run any distribution. cPanel and DirectAdmin backups are read offline, so accounts from CentOS 7, AlmaLinux 8 or 9 and other older servers can move to any destination. [Migration](../MIGRATION.md)

## How it works

Two files hold everything that differs per distribution:

- [platform.sh](platform.sh) is sourced by the installer, the update, the build, the maintenance setup and the lab scripts. One `case` per platform sets its packages, service and file names, host checks and maintenance files. A few functions do the work that differs, such as `coco_preflight`, `coco_after_packages`, `coco_configure_jail`, `coco_configure_host` and `coco_kernel_package`. [lib.sh](lib.sh) has what the installer shares with the update. Debian 13's values are what the installer used before the other platforms existed.
- [platform-policy.json](platform-policy.json) holds the settings the installer adds to `/etc/coco/agent.json` and `/etc/coco/guard.json`. Debian 13 has none.

The agent does not look at the distribution. Policy fields describe the host instead:

| Field | Unset, as on Debian 13 | Set on candidates |
|---|---|---|
| `PhpVersions` | `["8.4"]` from agent.json.example | The release's PHP: 8.1, 8.3 or 8.5 on Ubuntu, 8.3 on EL |
| `SystemPhpVersion` | Every PHP has versioned binaries, such as `/usr/sbin/php-fpm8.4` | EL: 8.3 runs as `/usr/sbin/php-fpm` and `/usr/bin/php`, also in cron jobs |
| `SshUnit`, `CronUnit` | `ssh.service`, `cron.service` | EL: `sshd.service`, `crond.service` |
| `CustomerNginxGroup` | `www-data` | EL: `nginx` |
| `NginxVersion` | Current nginx syntax | Before 1.25.1, `listen ... ssl http2` instead of `http2 on`. Before 1.19.5, account web servers start without `-e stderr` |
| `SystemdVersion` | `PrivateTmp=disconnected` | Before 257, `TemporaryFileSystem=/tmp:mode=1777,nosuid,nodev /var/tmp:mode=1777,nosuid,nodev` |
| `SystemdVersion` | `PrivateUsers=identity` | Before 257, `PrivateUsers=yes`, and none for the accounts' web servers ([why](../cmd/coco-agent/README.md#account-code-and-the-servers-user-namespace)) |
| `SystemdVersion` | Jobs through `systemd-run --expand-environment=no` | Before 254, which lacks the option, each `$` of a job's command is doubled |

The installer writes `NginxVersion` and `SystemdVersion` on every candidate after installing the packages, and never on Debian 13. With these fields unset, the agent renders what it rendered before. The test `debian_render_matches_golden_file` compares every per-account file the agent writes, for one account that uses them all, with [debian13-account.txt](../crates/coco-agent-core/testdata/debian13-account.txt), which was captured before the change. The tests for the candidates check that their files differ from it only where intended.

On Debian 13 the installer and the maintenance setup run the same commands as before. One Python step is new: it reads platform-policy.json and writes nothing when the platform has no guard settings, as Debian has none. The step that writes agent.json also reads that file, and adds nothing for Debian. [platform_sh_test.sh](../lab/platform_sh_test.sh) runs platform.sh with stubbed system commands and checks every platform's settings, including Debian's package lists. [home_volume_sh_test.sh](../lab/home_volume_sh_test.sh) does the same for home-volume.sh and its change of `/etc/fstab`.

[update.sh](update.sh) works on every platform. It adds the PHP packages a new version wants with the platform's package manager, reads the nginx and systemd versions again, and puts this platform's changes back into the files it replaces: the jail's SFTP server and `/etc` names, the default server for older nginx, and the guard's groups. It opens no ports, so one that an administrator closed in firewalld stays closed. `agent.json` keeps the PHP version, `NginxVersion` and `SystemdVersion` it had, so moving a server to a newer release of its distribution, such as with `do-release-upgrade`, is not supported. [update_sh_test.sh](../lab/update_sh_test.sh) runs the whole script on a pretend server of Debian 13, Ubuntu 22.04 and AlmaLinux 10, also with updates that fail and have to be taken back. On Debian 13 it ran the same commands and wrote the same files as the script before this change.

To build the programs, a server needs Rust 1.85 or later and Go 1.21 or later, which fetches the version `go.mod` asks for. Every platform has them in its own packages:

| Platform | Rust | Go |
|---|---|---|
| Debian 13 | `cargo` 1.85 | `golang-go` 1.24 |
| Ubuntu 22.04, 24.04 | `cargo-1.91`, since `cargo` is 1.75 | `golang-1.26-go` |
| Ubuntu 26.04 | `cargo` 1.93 | `golang-go` 1.26 |
| AlmaLinux 10, Rocky Linux 10 | `cargo` 1.97 in 10.3 (10.0 had 1.84) | `golang` 1.27 in 10.3 |

The update installs them when it has to build, as on Debian. The installer builds on the candidates only with tools that are there already, and names the packages when they are not. Programs built elsewhere need a C library at least as new as the one of the computer that built them. Build them on the same distribution and release and pass them with `--bin-dir`; the installer and the update both take it.


Accounts' SSH logins run in the accounts' own slices where sshd can use a PAM service of their own for them ([how it works](../cmd/coco-agent/README.md#ssh-logins)). `install_account_pam` in lib.sh installs that service from [pam](pam) if `ssh -V` shows OpenSSH 9.8 or later, other than 10.4 and 10.5. That is so on Debian 13 (10.0) and EL 10 (9.9). Ubuntu 22.04 (8.9) and 24.04 (9.6) keep logins in logind's `user-<uid>.slice`, with the plan's limits separately; on 26.04 the installer finds out. The file differs on EL, whose `password-auth` includes pam_systemd.

The panel's forms suggest the server's PHP instead of 8.4: the installer sets `COCO_DEFAULT_PHP` for the panel in `/etc/systemd/system/coco-panel.service.d/50-coco-platform.conf`, and restores use it too. `coco-panel migrate` still assumes 8.4 when the old server names no version, so pass `-php` with the server's version.

## The full profile

Only Debian 13 offers `--profile full`. On the candidates the installer stops and gives the reason:

- **Dovecot 2.3.** Ubuntu 22.04 and 24.04, AlmaLinux 10 and Rocky Linux 10 have Dovecot 2.3. CocoPanel's Dovecot settings ([99-coco.conf](mail/dovecot/99-coco.conf) and the files the agent writes) use Dovecot 2.4 syntax, such as `mail_driver` and `ssl_server_cert_file`, which 2.3 does not accept. CocoPanel does not keep a second configuration for 2.3 that nothing would test. The web-only profile turns the agent's mail management off, so no Dovecot settings are written on these servers.
- **EPEL, Berkeley DB and Valkey.** On AlmaLinux and Rocky Linux, PowerDNS, Pure-FTPd, Roundcube, PostSRSd and gunicorn come only from EPEL, which CocoPanel does not enable. Their Postfix is built without Berkeley DB, so the `hash:` maps CocoPanel writes do not work; its default is `lmdb:`. Redis, which Rspamd uses, is replaced by Valkey.
- **Ubuntu 26.04** has Dovecot 2.4.2, but also PostSRSd 2, whose configuration file and Postfix lookup differ from the 1.x that [postfix.sh](mail/postfix.sh) sets up. Its PowerDNS 5.0 and the webmail on PHP 8.5 have not been checked.

## Ubuntu 22.04, 24.04 and 26.04

| | 22.04 | 24.04 | 26.04 |
|---|---|---|---|
| Standard support until | May 2027 | May 2029 | May 2031 |
| nginx | 1.18.0 | 1.24.0 | 1.28.3 |
| PHP | 8.1 | 8.3 | 8.5 |
| systemd | 249 | 255 | 259 |
| restic | 0.12.1 | 0.16.4 | 0.18.1 |
| bubblewrap | 0.6.1 | 0.9.0 | 0.11.1 |
| Dovecot | 2.3.16 | 2.3.21 | 2.4.2 |

- **PHP.** The installer installs `phpX.Y-fpm`, `phpX.Y-cli` and the extensions Debian gets for the release's own PHP. Other versions would need Ondřej Surý's Launchpad PPA, which is not packages.sury.org, the PHP repository PROMPT.md §4 allows for Debian.
- **nginx and systemd.** 22.04's nginx 1.18 predates `ssl_reject_handshake` (1.19.4), the `-e` switch (1.19.5) and the `http2` directive (1.25.1); 24.04's 1.24 predates `http2`. Before 1.25.1 the installer also puts `http2` on the listen lines of the default server, the one for names no site claims, because nginx 1.24 warns when the servers of a port disagree on it. On nginx 1.18 that server presents the server's own certificate and closes the connection, instead of rejecting the handshake. 22.04 and 24.04 have systemd before 257, so account units get a private tmpfs on `/tmp` and `/var/tmp` instead of `PrivateTmp=disconnected`, which older systemd ignores. Every other unit setting CocoPanel uses already exists in systemd 249.
- **AppArmor.** 24.04 lets a program create user namespaces only with an AppArmor profile that allows it (`kernel.apparmor_restrict_unprivileged_userns=1`). Without one, bubblewrap, the SSH/SFTP account jail, fails with `setting up uid map: Permission denied`. Ubuntu's profile for bubblewrap, `bwrap-userns-restrict`, is an opt-in extra in `apparmor-profiles` on 24.04; an update that turned it on was reverted (LP #2072811). 26.04 loads it by default, and 22.04 has no restriction. The installer refuses a host with the restriction and no profile for bubblewrap, and prints the commands that load Ubuntu's profile. Setting `kernel.apparmor_restrict_unprivileged_userns=0` instead turns the protection off for every program, which is the administrator's decision. Remove a self-made profile for `/usr/bin/bwrap` before upgrading to 26.04, because it conflicts with Ubuntu's (LP #2169201).
- **ufw** is installed but inactive by default. If it is active, the installer warns: allow 80, 443, 2083, 2087 and 2222/tcp in it, because ufw's rules and CocoPanel's both apply.
- **restic.** Off-site backups need restic 0.17 or later (`backup --stdin-from-command`). 22.04 and 24.04 have older versions, so the installer leaves restic out there and says so; 26.04 installs it. The panel's backup settings say why too, and off-site backups work as soon as a newer restic is installed (see [coco-backup](../cmd/coco-backup/README.md#nightly-off-server-backups)).
- **Ubuntu 26.04** is included because it is the current LTS, with standard support until May 2031 and current nginx, systemd and restic. New installs use chrony instead of systemd-timesyncd, mount `/tmp` as tmpfs, and use sudo-rs and Rust coreutils by default. The installer has not run with them yet.
- **Maintenance.** [configure-upgrades.sh](configure-upgrades.sh) uses unattended-upgrades as on Debian, with [90coco-ubuntu](upgrades/90coco-ubuntu). It keeps the origins of Ubuntu's own configuration (the security pocket, and ESM with Ubuntu Pro) and adds the release and `-updates` pockets. The kernel tracking package is the installed `linux-image-*` package that depends on the running kernel, so GA, HWE and cloud kernels keep their track. Set `COCO_KERNEL_METAPACKAGE` when there is none or more than one. `update-notifier-common` writes `/run/reboot-required`. [Upgrades](upgrades/README.md)

## AlmaLinux 10 and Rocky Linux 10

The packages come from BaseOS and AppStream only. These are AlmaLinux 10.3's versions; Rocky Linux 10.3 has the same ones where they were compared (nginx, PHP, Dovecot, Postfix, Valkey, OpenSSH, bubblewrap, cronie and chrony).

| Package | Version | Repository |
|---|---|---|
| nginx | 1.26.3 | AppStream |
| php-fpm, php-cli | 8.3.38 (`php8.4-*` 8.4.29 conflicts with them) | AppStream |
| systemd | 257 | BaseOS |
| openssh-server | 9.9p1 | BaseOS |
| bubblewrap | 0.10.0 | BaseOS |
| cronie, chrony | 1.7.0, 4.8 | BaseOS |
| dnf, dnf-automatic | 4.20.0 | BaseOS |
| dovecot | 2.3.21 | AppStream |
| postfix | 3.8.5, without Berkeley DB | AppStream |
| valkey (no redis) | 8.1.12 | AppStream |
| pdns, pure-ftpd, roundcubemail, postsrsd, python3-gunicorn, restic | 5.0.7, 1.0.52, 1.6.22, 2.1.0, 23.0.0, 0.19.1 | EPEL 10 only |

- **PHP 8.3** is AppStream's default and is supported for the life of RHEL 10; PHP 8.4, added in 10.2, retires in May 2029. PHP 8.3's binaries have no version in their names (`/usr/sbin/php-fpm`, `/usr/bin/php`), so the agent gets `SystemPhpVersion`. The `php8.4` packages conflict with it and are not used. The distribution's own pool, `php-fpm.service`, starts with nginx (php-fpm adds a `Wants=` to `nginx.service`) and is left as it is; CocoPanel's account pools run separately.
- **PHP extensions.** AppStream has all of Debian's list: MySQL is `php-mysqlnd`, zip is `php-pecl-zip`, curl is part of `php-common` and SQLite of `php-pdo`. `php-process` adds posix, shmop and System V IPC, which Debian has in `php8.4-common`. Debian's PHP also has sodium, which AppStream lacks (WordPress brings a replacement written in PHP), and ffi, which is left out here (`php-ffi`).
- **Names.** nginx's workers run as `nginx`. Sites and the guard's sockets ([guard](../cmd/coco-guard/README.md)) use that group, and the rotated traffic log ([coco-web-el](logrotate/coco-web-el)) belongs to that user. SSH is `sshd.service`, cron is `crond.service` (cronie), time is `chronyd.service`, and SFTP is `/usr/libexec/openssh/sftp-server`. The account jail also shows the `/etc` names where EL keeps shell, TLS, PHP and MySQL client settings: `bashrc`, `crypto-policies`, `pki`, `php.ini`, `php.d`, `my.cnf`, `my.cnf.d`, `redhat-release` and `system-release`.
- **Services.** Installing a package on EL does not start its service, and nginx is not enabled by default, so the installer starts `chronyd` and enables `nginx`. The `server` in EL's nginx.conf is not a `default_server`, and conf.d comes before it, so CocoPanel's default server answers; `nginx -t` warns about the conflicting server name `_`.
- **SELinux** is enforcing by default. nginx and PHP-FPM run as `httpd_t`, which may not bind 2087 and 2222 (`unreserved_port_t`) or 2083 (`radsec_port_t`), connect to the panel's socket, or read sites under `/home` (`httpd_enable_homedirs` is off, and the files need web content labels). CocoPanel has no SELinux policy module yet, so the installer refuses an enforcing host and never changes the mode itself. Running permissive or disabled is the administrator's decision. Permissive keeps the file labels and logs what enforcing would deny, so it is easier to return from, and it is the mode in which a policy can be collected.
- **firewalld** runs on a standard install; cloud images may not have it. It keeps its own nftables table, and a packet must be accepted by that table and by CocoPanel's `inet coco` table. When firewalld is running, the installer opens http, https and 2083, 2087 and 2222/tcp in its default zone, permanently. Open any later port in both.
- **XFS.** AlmaLinux and Rocky Linux format the system, and a separate `/home`, as XFS by default. CocoPanel holds accounts to their limits with the project quotas of ext4 or XFS, through the same tools (`chattr`, `setquota`, `repquota`). XFS turns quotas on only while it is being mounted. For a `/home` of its own, `home-volume.sh xfs` adds `prjquota` to its line in `/etc/fstab` and mounts it anew, or leaves that to the next restart while it is in use. For a `/home` on the system disk, run `grubby --update-kernel=ALL --args=rootflags=prjquota` and restart; `/etc/default/grub` alone did not reach the boot entries on Rocky Linux 10. The installer checks the result and names the command that fits. A new volume from `home-volume.sh` is ext4 everywhere. What differs on XFS: a full account gets "No space left on device" instead of "Disk quota exceeded", and the limits hold for root too. So in a full account the agent writes SSH keys and mail filters over the old file instead of beside it, and adding a site there fails until there is room. Not yet run on a server; [quota_smoke.py](../lab/quota_smoke.py), and the agents' live tests with `COCO_LAB_FS=xfs`, check it.
- **No EPEL or other repositories.** The installer adds no package repository on any candidate. PROMPT.md §4 allows only the vendor repositories it lists, each pinned, signature-checked and recorded in a decision record, as install.sh does for Rspamd's on Debian with its key's fingerprint. EPEL is not among them; adding it needs a decision record and the owner's approval. Without EPEL there is no restic, so off-site backups are unavailable. Rspamd's EL repository also needs EPEL, but only the full profile uses Rspamd. If EPEL is approved later: its key's fingerprint is published, it needs the CRB repository (on by default on AlmaLinux, off on Rocky Linux), and AlmaLinux's x86-64-v2 build gets AlmaLinux's own rebuild of it.
- **CPU.** RHEL 10 and Rocky Linux 10 need an x86-64-v3 processor (with AVX2). AlmaLinux 10 also ships an x86-64-v2 build for older processors. CocoPanel's binaries are built for the baseline x86-64 (Go's default `GOAMD64=v1` and Rust's default target CPU; the repository changes neither), so they run on both.
- **Maintenance.** [configure-upgrades.sh](configure-upgrades.sh) installs `dnf-automatic`, `dnf-plugins-core` and `grubby`, and runs `dnf-automatic-install.timer` at 03:00 with [CocoPanel's settings](upgrades/dnf-automatic.conf). DNF keeps three kernels (`installonly_limit=3`) and never removes the running one. With `--scheduled-reboots`, the reboot timer checks that the day's run succeeded, that `grubby --default-kernel` names an existing kernel, and that `dnf needs-restarting -r` reports a needed reboot. [Upgrades](upgrades/README.md)

## Check a destination

On a fresh host, `sudo bash deploy/install.sh --check --profile web-only` runs every host check, including the platform's, and changes nothing. Add `--bin-dir` with prebuilt Linux binaries when the host has no build tools. `bash deploy/configure-upgrades.sh --check` checks the maintenance packages without installing them; on EL, DNF may refresh its metadata cache.

In a disposable virtual machine of the platform, run `COCO_BIN_DIR=/path/to/linux/binaries bash lab/platform_guest.sh` as root from the checkout. It resolves the platform's packages, and those a build needs, without installing them, runs both checks, confirms that the full profile is refused, and inspects synthetic cPanel and DirectAdmin backups. Then install and run the live checks in [TASKS.md](../TASKS.md) §1.

## Sources

Checked on December 18, 2026.

### Ubuntu

- https://ubuntu.com/about/release-cycle: end of standard support, May 2027, May 2029 and May 2031.
- https://launchpad.net/ubuntu/+source/nginx, https://launchpad.net/ubuntu/+source/php-defaults, https://launchpad.net/ubuntu/+source/systemd, https://launchpad.net/ubuntu/+source/restic, https://launchpad.net/ubuntu/+source/bubblewrap, https://launchpad.net/ubuntu/+source/dovecot, https://launchpad.net/ubuntu/+source/pdns and https://launchpad.net/ubuntu/+source/postsrsd: the versions per release.
- https://packages.ubuntu.com/jammy/php-fpm, https://packages.ubuntu.com/noble/php-fpm and https://packages.ubuntu.com/resolute/php-fpm: `php-fpm` depends on `php8.1-fpm`, `php8.3-fpm` and `php8.5-fpm`.
- https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/: chrony, tmpfs `/tmp`, sudo-rs, Rust coreutils, PHP 8.5, Dovecot 2.4.2 and systemd 259 in 26.04.
- https://packages.ubuntu.com/noble/amd64/apparmor/filelist: 24.04's apparmor ships `/usr/lib/sysctl.d/10-apparmor.conf`, which sets the user namespace restriction.
- https://gitlab.com/apparmor/apparmor/-/raw/master/profiles/apparmor.d/unprivileged_userns: the profile for unconfined programs denies capabilities in the new namespace.
- https://www.mail-archive.com/ubuntu-bugs@lists.ubuntu.com/msg6297256.html: on 24.04, `bwrap` fails with `setting up uid map: Permission denied`.
- https://packages.ubuntu.com/noble-updates/all/apparmor-profiles/filelist: `bwrap-userns-restrict` is in `/usr/share/apparmor/extra-profiles`.
- https://launchpad.net/ubuntu/noble/+source/apparmor/+changelog: the update that installed `/etc/apparmor.d/bwrap-userns-restrict` on 24.04 was reverted (LP #2072811).
- https://packages.ubuntu.com/resolute/amd64/apparmor/filelist and https://github.com/microsoft/vscode/pull/351952: 26.04 ships and loads `bwrap-userns-restrict`.
- https://gitlab.com/apparmor/apparmor/-/raw/master/profiles/apparmor/profiles/extras/bwrap-userns-restrict: what the profile allows bubblewrap, and that what it starts runs under `unpriv_bwrap`.
- https://packages.ubuntu.com/jammy/amd64/apparmor/filelist: 22.04 has no restriction.
- https://www.mail-archive.com/ubuntu-bugs@lists.ubuntu.com/msg6317299.html: a self-made bwrap profile conflicts with Ubuntu's after an upgrade to 26.04 (LP #2169201).
- https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/jammy/plain/kernel/user_namespace.c: Ubuntu's kernel has `kernel.unprivileged_userns_clone`, on by default.
- https://documentation.ubuntu.com/server/how-to/software/automatic-updates/: the default origins of unattended-upgrades (release, security, ESM; `-updates` commented out).
- https://git.launchpad.net/update-notifier/plain/data/notify-reboot-required and https://packages.ubuntu.com/noble/all/update-notifier-common/filelist: `update-notifier-common` writes the reboot marker.
- https://launchpad.net/ubuntu/+source/linux-meta and https://packages.ubuntu.com/jammy-updates/linux-image-generic-hwe-22.04: kernel tracking packages and their dependency on the versioned kernel.
- https://rspamd.com/apt-stable/dists/: Rspamd's repository has jammy, noble, resolute and trixie.

- http://archive.ubuntu.com/ubuntu/dists/: the package indexes of jammy, noble and resolute with their `-updates` (December 21, 2026). They have every name in platform.sh, and the versions of Rust and Go above.
- https://packages.ubuntu.com/jammy-updates/amd64/cargo-1.91/filelist and https://packages.ubuntu.com/jammy-updates/amd64/golang-1.26-go/filelist: `/usr/lib/rust-1.91/bin/cargo` and `/usr/lib/go-1.26/bin/go`.

### AlmaLinux and Rocky Linux 10: packages

- https://repo.almalinux.org/almalinux/10/AppStream/x86_64/os/repodata/repomd.xml, https://download.rockylinux.org/pub/rocky/10/AppStream/x86_64/os/repodata/repomd.xml and the same for BaseOS: the package indexes of both 10.3 (December 21, 2026). They have every name in platform.sh, list the extensions each PHP package provides, and `php-pecl-zip` 1.22.3 is built for PHP 8.3 (`zend-abi` 20230831).
- https://vault.almalinux.org/10.0/AppStream/x86_64/os/repodata/repomd.xml, and 10.1 and 10.2: `php-pecl-zip` and `php-process` were there from 10.0 on; Rust was 1.84.1, 1.88.0 and 1.92.0.
- https://repo.almalinux.org/almalinux/10.3/BaseOS/x86_64/os/Packages/ and https://repo.almalinux.org/almalinux/10.3/AppStream/x86_64/os/Packages/: AlmaLinux 10.3's packages and versions, including dnf and dnf-automatic 4.20.0, dnf-plugins-core 4.7.0, grubby and the kernel packages (`kernel`, `kernel-core`, `kernel-modules`). No redis, rspamd, python3-gunicorn or libdb.
- https://download.rockylinux.org/pub/rocky/10.3/AppStream/x86_64/os/Packages/p/, https://download.rockylinux.org/pub/rocky/10.3/AppStream/x86_64/os/Packages/n/ and https://download.rockylinux.org/pub/rocky/10.3/BaseOS/x86_64/os/Packages/b/: Rocky Linux 10.3's PHP, Postfix, nginx and bubblewrap.
- https://dl.fedoraproject.org/pub/epel/10.3/Everything/x86_64/Packages/p/ and https://dl.fedoraproject.org/pub/epel/10.3/Everything/x86_64/Packages/r/: PowerDNS, PostSRSd, Pure-FTPd, gunicorn, restic and Roundcube are in EPEL 10.3; rspamd is not.
- https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle: nginx 1.26 and PHP 8.3 are supported for the life of RHEL 10; PHP 8.4 retires in May 2029.
- https://gitlab.com/redhat/centos-stream/rpms/php/-/raw/c10s/php.spec and https://gitlab.com/redhat/centos-stream/rpms/php8.4/-/raw/c10s/php8.4.spec: the unversioned PHP binaries, php-fpm's drop-in for `nginx.service`, and the conflicts of `php8.4` with `php`.
- https://gitlab.com/redhat/centos-stream/rpms/postfix/-/raw/c10s/postfix.spec: Postfix is built without Berkeley DB on EL 10, with `default_database_type = lmdb`.
- https://gitlab.com/redhat/centos-stream/rpms/dovecot/-/raw/c10s/dovecot.spec: Dovecot 2.3.21.
- https://gitlab.com/redhat/centos-stream/rpms/valkey/-/raw/c10s/valkey.spec: Valkey replaces Redis.
- https://gitlab.com/redhat/centos-stream/rpms/openssh/-/raw/c10s/openssh.spec: OpenSSH 9.9p1, with `/usr/libexec/openssh/sftp-server` in openssh-server.
- https://gitlab.com/redhat/centos-stream/rpms/cronie/-/raw/c10s/cronie.spec and https://gitlab.com/redhat/centos-stream/rpms/chrony/-/raw/c10s/chrony.spec: `crond.service` and `chronyd.service`.
- https://gitlab.com/redhat/centos-stream/rpms/nginx/-/raw/c10s/nginx.conf and https://nginx.org/en/docs/http/request_processing.html: EL's built-in server, where conf.d is included, and how nginx picks the server for a request.
- https://gitlab.com/redhat/centos-stream/rpms/nginx/-/raw/c10s/nginx.logrotate: how EL's nginx reopens its logs.

### AlmaLinux and Rocky Linux 10: releases and defaults

- https://wiki.almalinux.org/release-notes/10.3.html: AlmaLinux 10.3, CRB enabled by default, and the x86-64-v2 build, meant only for older hardware.
- https://git.almalinux.org/rpms/almalinux-release/raw/branch/a10/almalinux-release.spec and https://git.rockylinux.org/staging/rpms/rocky-release/-/raw/r10/SPECS/rocky-release.spec: `ID` is `almalinux` or `rocky`, `VERSION_ID` is `10.3`.
- https://git.almalinux.org/rpms/almalinux-kitten-release/raw/branch/a10s/almalinux-kitten-release.spec and https://gitlab.com/redhat/centos-stream/rpms/centos-stream-release/-/raw/c10s/centos-stream-release.spec: AlmaLinux Kitten is `almalinux` with `VERSION_ID` `10`; CentOS Stream 10 is `centos` `10`.
- https://git.almalinux.org/rpms/almalinux-release/raw/branch/a10/90-default.preset, https://git.almalinux.org/rpms/almalinux-release/raw/branch/a10/99-default-disable.preset and https://git.rockylinux.org/staging/rpms/rocky-release/-/raw/r10/SOURCES/90-default.preset: the services enabled by default (sshd, crond, chronyd, firewalld), and that nginx and the dnf-automatic timers are not.
- https://repo.almalinux.org/almalinux/10.3/BaseOS/x86_64/os/repodata/repomd.xml: points to the comps file, in which firewalld, grubby and openssh-server are mandatory in the core group.
- https://raw.githubusercontent.com/AlmaLinux/cloud-images/HEAD/http/almalinux-10.gencloud-x86_64.ks: the cloud image has no firewalld.
- https://access.redhat.com/solutions/7122807: RHEL 10 does not boot on processors without x86-64-v3.
- https://docs.rockylinux.org/10/releases/release_notes/10_3/: Rocky Linux 10 no longer supports x86-64-v2 hardware.
- https://repo.almalinux.org/almalinux/10.3/BaseOS/x86_64_v2/os/: AlmaLinux's x86-64-v2 repository.

### Repositories and keys

- https://docs.rspamd.com/downloads/ and https://rspamd.com/rpm-stable/centos-10/rspamd.repo: Rspamd's packages for EL 10 need EPEL; the repository is signed (`gpgcheck=1`, `repo_gpgcheck=1`).
- https://keyserver.ubuntu.com/pks/lookup?op=index&fingerprint=on&search=0xFFA232EDBF21E25E: Rspamd's signing key, 3FA347D5E599BE4595CA2576FFA232EDBF21E25E, the fingerprint install.sh pins. Rspamd does not publish it on its own site.
- https://fedoraproject.org/security/: EPEL 10's key fingerprint, 7D8D 15CB FC4E 6268 8591 FB26 33D9 8517 E37E D158.
- https://docs.fedoraproject.org/en-US/epel/getting-started/ and https://git.rockylinux.org/staging/rpms/rocky-release/-/raw/r10/SOURCES/rocky.repo: EPEL 10 needs CRB, which Rocky Linux 10 leaves off.
- https://almalinux.org/blog/2025-05-13-epel-10-kitten-v2/ and https://epel.repo.almalinux.org/10.3/x86_64_v2/Packages/: AlmaLinux's own EPEL rebuild for its x86-64-v2 build.

### DNF, dnf-automatic and needs-restarting

- https://raw.githubusercontent.com/rpm-software-management/dnf/4.20.0/doc/automatic.rst: `dnf-automatic [<config file>]`, and `reboot` takes never, when-changed or when-needed.
- https://raw.githubusercontent.com/rpm-software-management/dnf/4.20.0/etc/systemd/dnf-automatic-install.service and https://raw.githubusercontent.com/rpm-software-management/dnf/4.20.0/etc/systemd/dnf-automatic-install.timer: the stock command line and schedule (06:00 plus up to an hour, `Persistent=true`), which CocoPanel's drop-ins replace.
- https://gitlab.com/redhat/centos-stream/rpms/dnf/-/raw/c10s/0011-Automatic-check-availability-of-config-file.patch: the configuration file given to dnf-automatic must exist.
- https://gitlab.com/redhat/centos-stream/rpms/dnf-plugins-core/-/raw/c10s/dnf-plugins-core.spec: EL 10 stays on DNF 4, and `dnf needs-restarting` comes with dnf-plugins-core.
- https://raw.githubusercontent.com/rpm-software-management/dnf-plugins-core/4.7.0/doc/needs_restarting.rst and https://raw.githubusercontent.com/rpm-software-management/dnf-plugins-core/4.7.0/plugins/needs_restarting.py: `needs-restarting -r` exits 1 when a reboot is needed, and the packages that need one (kernel, glibc, systemd and others).
- https://raw.githubusercontent.com/rpm-software-management/dnf/4.20.0/doc/conf_ref.rst, https://raw.githubusercontent.com/rpm-software-management/dnf/4.20.0/etc/dnf/dnf-strict.conf and https://gitlab.com/redhat/centos-stream/rpms/dnf/-/raw/c10s/dnf.spec: `installonly_limit=3` in EL's dnf.conf, and the running kernel is protected from removal.

### SELinux, firewalld and file systems on EL 10

- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_selinux/changing-selinux-states-and-modes: enforcing by default, and the permissive and disabled modes.
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_selinux/writing-a-custom-selinux-policy: writing a policy module.
- https://github.com/fedora-selinux/selinux-policy/blob/c10s/policy/modules/contrib/apache.te and https://www.mankier.com/8/httpd_selinux: what `httpd_t` may do, and `httpd_enable_homedirs`.
- https://firewalld.org/documentation/man-pages/firewalld.conf.html and https://www.netfilter.org/projects/nftables/manpage.html: firewalld's own table, and that an accept in one nftables table does not end the evaluation in another.
- https://docs.redhat.com/zh-cn/documentation/red_hat_enterprise_linux/10/html/configuring_firewalls_and_packet_filters/when-to-use-firewalld-or-nftables (Chinese edition): when to use firewalld or nftables directly on RHEL 10.
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html-single/managing_file_systems/index and https://github.com/rhinstaller/anaconda/blob/rhel-10/data/profile.d/rhel.conf: XFS is the default file system.
- https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/managing_file_systems/assembly_limiting-storage-space-usage-on-xfs-with-quotas_managing-file-systems and https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_file_systems/limiting-storage-space-usage-on-ext4-with-quotas: XFS and ext4 quotas.
- https://raw.githubusercontent.com/torvalds/linux/v6.12/fs/xfs/xfs_trans_dquot.c and https://raw.githubusercontent.com/torvalds/linux/v6.12/fs/xfs/xfs_super.c: XFS holds root to project limits, answers `ENOSPC`, and shows `prjquota` or `pqnoenforce` among its mount options.
- https://forums.rockylinux.org/t/root-filesystem-quotas/20297: on Rocky Linux 10 `rootflags` in `/etc/default/grub` did not reach the boot entries; `grubby` is the suggested way.
- https://salsa.debian.org/kernel-team/linux/-/raw/debian/latest/debian/patches/debian/add-sysctl-to-disallow-unprivileged-CLONE_NEWUSER-by-default.patch: `kernel.unprivileged_userns_clone` is a Debian kernel patch, absent from EL's kernel.

### nginx, systemd and restic

- https://nginx.org/en/docs/http/ngx_http_v2_module.html: the `http2` directive appeared in 1.25.1.
- https://nginx.org/en/docs/http/ngx_http_ssl_module.html: `ssl_reject_handshake` appeared in 1.19.4.
- https://nginx.org/en/docs/switches.html: the `-e` switch appeared in 1.19.5.
- https://raw.githubusercontent.com/systemd/systemd/main/NEWS: `PrivateTmp=disconnected` arrived in systemd 257.
- https://raw.githubusercontent.com/systemd/systemd/v255/src/core/load-fragment-gperf.gperf.in and https://raw.githubusercontent.com/systemd/systemd/v255/src/shared/conf-parser.c: systemd 255 reads `PrivateTmp=` as a boolean and ignores a value it cannot parse.
- https://raw.githubusercontent.com/systemd/systemd/v257/man/systemd.exec.xml and the same file of v249, v255 and v259: `PrivateUsers=identity` keeps the first 65536 user and group IDs and is new in 257; `yes` keeps only root and the unit's own.
- `src/login/logind-user.c` and `src/login/org.freedesktop.login1.policy` in v249, v255, v257 and v259 of the same repository: logind goes on without a masked `user@<uid>.service`, and lets every user keep theirs running.
- https://github.com/restic/restic/blob/master/CHANGELOG.md: `backup --stdin-from-command` arrived in restic 0.17.0.
