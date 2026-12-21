# Source and destination operating systems

AdiosPanel reads cPanel and DirectAdmin account backups offline. The source server can run a different distribution from the destination. Archive detection uses the account marker and member layout. It does not depend on the source package manager. Document roots and FTP directories may use `/home/USER`, numbered volumes such as `/home12/USER`, or `/var/www/vhosts/USER`. Unknown absolute document roots require review before cutover. [Migration scope and inspection limits](../MIGRATION.md)

| Fresh destination | Installer and maintenance profile | Verification scope |
|---|---|---|
| Debian 13 | APT, versioned PHP-FPM, Debian kernel metapackage | Existing Debian integration lab covers management, tenant isolation and service-specific checks. |
| Ubuntu 22.04 and 24.04 LTS | APT, distribution PHP version, Ubuntu kernel tracking package | Candidate destination profiles. Full installation and restore acceptance remain open. |
| AlmaLinux 9 and Rocky Linux 9 | DNF 4, distribution PHP-FPM and DNF Automatic | Candidate destination profiles. Full installation, enforcing SELinux, mail, DNS and restore acceptance remain open. |
| CentOS Stream 9 | Same EL9 profile | Candidate destination profile with the same acceptance requirements. |
| Legacy CentOS Linux 7 and 8 | Source backups only | The importer can inspect compatible archive layouts from retired releases. |

CentOS Linux and CentOS Stream have distinct lifecycles. [CentOS release lifecycle](https://centos.org/cl-vs-cs/)

## Check a destination

On a fresh system with current package indexes, run `bash deploy/install.sh --check-packages --profile full` or select `web-only`. This asks the native package manager to resolve the requested installation without installing the packages. DNF may update its metadata cache. The full EL9 profile needs repositories providing PowerDNS and Pure-FTPd, including EPEL and its dependencies. Use the vendor repositories appropriate to the release. The installer uses the repositories already configured on the host.

The existing host prerequisites still apply, including systemd, the repository's Go and Rust build toolchains and an ext4 home volume mounted with project quotas. An EL9 host installed with XFS for `/home` needs a compatible home volume. The installer leaves SELinux enforcement in place. Verify the management listeners, sockets and per-account file access under the host's security policy before serving traffic.

The installer selects the installed PHP CLI/FPM major and minor version, initializes the agent policy with it, and supplies the same default to the panel forms. On EL9 the distribution PHP version uses `/usr/sbin/php-fpm` and `/usr/bin/php`. Additional configured PHP versions continue to use their versioned binaries.

## Maintenance

Run `bash deploy/configure-upgrades.sh --check` to check the maintenance prerequisites on the destination. Use the standalone configuration only on AdiosPanel hosts. Existing cPanel and DirectAdmin source hosts keep their own package and service lifecycle during migration.

Ubuntu keeps its vendor security origin configuration and includes its release and updates pockets. Kernel selection follows the installed tracking package. Set `ADIOS_KERNEL_METAPACKAGE` when the track is ambiguous. EL9 uses the installed kernel packages from enabled DNF repositories. Its scheduled reboot option checks the successful DNF run that day, the default boot kernel, the active kernel and panel health. Reboots default to manual. [Maintenance schedule and recovery](upgrades/README.md)

To run the migration and maintenance smoke test in a disposable native VM, provide a Linux panel binary and run `ADIOS_PANEL_BIN=/path/to/adios-panel bash lab/platform_guest.sh` from the checkout. This verifies synthetic cPanel and DirectAdmin account inspection and the maintenance dependency check. Production acceptance also requires real account fixtures, service logins, database and mailbox comparisons, and a reboot into an updated kernel.
