# shellcheck shell=bash
# Everything the installer and the maintenance setup do differently per
# distribution: packages, service and file names, host checks and upgrades.
# Sourced by deploy/install.sh, deploy/configure-upgrades.sh and
# lab/platform_guest.sh; the agent's and the guard's settings per platform
# are in deploy/platform-policy.json. Debian 13 is the reference: its values
# are exactly what the installer did before other platforms existed.
# deploy/PLATFORMS.md explains the choices and gives their sources.

# Prints the platform of an os-release ID and VERSION_ID, or fails.
# AlmaLinux Kitten (VERSION_ID 10, without a minor release) is a preview
# stream like CentOS Stream and is not a destination.
adios_platform() {
  case "$1:$2" in
    debian:13) echo debian-13 ;;
    ubuntu:22.04) echo ubuntu-22.04 ;;
    ubuntu:24.04) echo ubuntu-24.04 ;;
    ubuntu:26.04) echo ubuntu-26.04 ;;
    almalinux:10.[0-9]* | rocky:10.[0-9]*) echo el-10 ;;
    *) return 1 ;;
  esac
}

# Sets the adios_* settings of a platform printed by adios_platform.
adios_platform_load() {
  adios_id=$1
  # debian, ubuntu or el, and its package manager.
  adios_distro=debian
  adios_pkg=apt
  adios_label=Debian
  # Not yet installed and tested end to end (deploy/PLATFORMS.md).
  adios_candidate=true
  # The distribution's PHP, its FPM binary, and the panel's default PHP for
  # new sites when it is not the panel's built-in 8.4.
  adios_php=
  adios_fpm=
  adios_panel_php=
  # Packages for every profile, and the full profile's own.
  adios_base_pkgs=()
  adios_full_pkgs=()
  # Why the full profile is not offered; empty where it is.
  adios_full_blocker=
  # Why restic (off-site backups) is not installed; empty where it is.
  adios_no_restic=
  # Started when the clock is not synchronised.
  adios_ntp_unit=systemd-timesyncd
  # Printed when the home base is not on ext4 with project quotas.
  adios_fs_hint=
  # Front web server's group, its traffic log rotation (deploy/logrotate).
  adios_web_group=www-data
  adios_logrotate=adios-web
  # Account jail: the SFTP server, and /etc names to show besides Debian's.
  adios_sftp_server=/usr/lib/openssh/sftp-server
  adios_jail_etc=
  # Whether this host's nginx and systemd versions go into agent.json, which
  # then renders syntax they understand. Debian's are the agent's defaults.
  adios_detect_versions=true
  # Host checks and firewalls (see adios_preflight), and where the kernel
  # lists the loaded AppArmor profiles.
  adios_check_apparmor=false
  adios_apparmor_profiles=/sys/kernel/security/apparmor/profiles
  adios_check_selinux=false
  adios_open_firewalld=false
  adios_warn_ufw=false
  # Maintenance: APT policy file in deploy/upgrades, the package that writes
  # /run/reboot-required, and the kernel tracking package's pattern.
  adios_upgrade_policy=90adios-upgrades
  adios_reboot_marker_pkg=reboot-notifier
  adios_kernel_re='^linux-image-[a-z][a-z0-9-]*$'

  case "$adios_id" in
    debian-13)
      adios_candidate=false
      adios_php=8.4
      adios_fpm=/usr/sbin/php-fpm8.4
      adios_base_pkgs=(nginx php8.4-fpm openssl acl quota e2fsprogs libsqlite3-0 nftables openssh-server openssh-sftp-server openssh-client bubblewrap logrotate cron ca-certificates curl restic git bind9-dnsutils)
      adios_full_pkgs=(mariadb-server postgresql pdns-server pdns-backend-sqlite3 postfix postfix-pcre postsrsd dovecot-imapd dovecot-pop3d pure-ftpd unbound dns-root-data podman nodejs npm gunicorn python3-venv)
      adios_detect_versions=false
      ;;
    ubuntu-22.04 | ubuntu-24.04 | ubuntu-26.04)
      adios_distro=ubuntu
      adios_label=Ubuntu
      adios_check_apparmor=true
      adios_warn_ufw=true
      adios_upgrade_policy=90adios-ubuntu
      adios_reboot_marker_pkg=update-notifier-common
      adios_kernel_re='^linux-image-[a-z][a-z0-9.-]*$'
      case "$adios_id" in
        ubuntu-22.04)
          adios_php=8.1
          adios_full_blocker="Ubuntu 22.04 has Dovecot 2.3, and AdiosPanel's mail configuration is written for Dovecot 2.4."
          adios_no_restic="Ubuntu 22.04 has restic 0.12.1; off-site backups need 0.17 or later."
          ;;
        ubuntu-24.04)
          adios_php=8.3
          adios_full_blocker="Ubuntu 24.04 has Dovecot 2.3, and AdiosPanel's mail configuration is written for Dovecot 2.4."
          adios_no_restic="Ubuntu 24.04 has restic 0.16.4; off-site backups need 0.17 or later."
          ;;
        ubuntu-26.04)
          adios_php=8.5
          adios_ntp_unit=chrony
          adios_full_blocker="Ubuntu 26.04 has PostSRSd 2, which AdiosPanel's Postfix setup does not configure yet, and its Dovecot 2.4.2, PowerDNS 5 and PHP 8.5 webmail setup are not checked yet."
          ;;
      esac
      adios_fpm=/usr/sbin/php-fpm$adios_php
      adios_panel_php=$adios_php
      adios_base_pkgs=(nginx "php$adios_php-fpm" "php$adios_php-cli" openssl acl quota e2fsprogs libsqlite3-0 nftables openssh-server openssh-sftp-server openssh-client bubblewrap logrotate cron ca-certificates curl git bind9-dnsutils)
      [[ -n "$adios_no_restic" ]] || adios_base_pkgs+=(restic)
      ;;
    el-10)
      adios_distro=el
      adios_pkg=dnf
      adios_label="Enterprise Linux"
      # AppStream's default PHP, supported for the life of the release; its
      # binaries have no version in their names.
      adios_php=8.3
      adios_fpm=/usr/sbin/php-fpm
      adios_panel_php=8.3
      adios_base_pkgs=(nginx php-fpm php-cli php-opcache openssl acl quota e2fsprogs sqlite-libs nftables openssh-server openssh-clients bubblewrap logrotate cronie ca-certificates curl git bind-utils chrony)
      adios_full_blocker="AlmaLinux and Rocky Linux 10 have Dovecot 2.3, while AdiosPanel's mail configuration is written for Dovecot 2.4; PowerDNS, Pure-FTPd, Roundcube, PostSRSd and gunicorn come only from EPEL, which AdiosPanel does not enable; and their Postfix has no Berkeley DB for the hash: maps AdiosPanel writes."
      adios_no_restic="restic comes only from EPEL, which AdiosPanel does not enable."
      adios_ntp_unit=chronyd
      adios_fs_hint="AlmaLinux and Rocky Linux put /home on XFS by default. Give the home base its own ext4 volume mounted with prjquota (see deploy/PLATFORMS.md)."
      adios_web_group=nginx
      adios_logrotate=adios-web-el
      adios_sftp_server=/usr/libexec/openssh/sftp-server
      adios_jail_etc="bashrc crypto-policies my.cnf my.cnf.d php.d php.ini pki redhat-release system-release"
      adios_check_selinux=true
      adios_open_firewalld=true
      ;;
    *)
      echo "Unknown platform $adios_id" >&2
      return 1
      ;;
  esac
}

# Refreshes the package lists. DNF refreshes them by itself.
adios_pkg_update() {
  if [[ "$adios_pkg" == apt ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o Acquire::Retries=2 update
  fi
}

# Installs packages without recommended or weak dependencies.
adios_pkg_install() {
  if [[ "$adios_pkg" == apt ]]; then
    apt-get install -y --no-install-recommends "$@"
  else
    dnf -y --setopt=install_weak_deps=False install "$@"
  fi
}

# Whether dotted version $1 is older than $2.
adios_version_lt() {
  [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | sed -n 1p)" == "$1" ]]
}

# This platform's host checks, after the common ones. Reads the host and
# changes nothing. Fails with the reason when the host cannot be used.
adios_preflight() {
  local profile=$1 mode
  if $adios_candidate; then
    echo "INFO: ${PRETTY_NAME:-$adios_id} is a candidate platform; AdiosPanel has not been tested on it yet (deploy/PLATFORMS.md)."
  fi
  if [[ "$profile" == full && -n "$adios_full_blocker" ]]; then
    echo "ERROR: The full profile is not available on ${PRETTY_NAME:-$adios_id} yet. $adios_full_blocker Install with --profile web-only (see deploy/PLATFORMS.md)." >&2
    return 1
  fi
  # Ubuntu 24.04 lets a program create user namespaces only if an AppArmor
  # profile allows it, and the account jail (bubblewrap) needs them. 26.04
  # loads Ubuntu's profile for bubblewrap by default; 22.04 has no limit.
  if $adios_check_apparmor &&
     [[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]] &&
     ! grep -qE '^(bwrap|/usr/bin/bwrap) \(' "$adios_apparmor_profiles" 2>/dev/null; then
    cat >&2 <<'EOF'
ERROR: AppArmor does not let bubblewrap, the SSH/SFTP account jail, create user namespaces
(kernel.apparmor_restrict_unprivileged_userns=1, and no AppArmor profile for bwrap is loaded).
Load Ubuntu's profile for bubblewrap, then run the installer again:
  apt-get install apparmor-profiles
  install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/
  apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
deploy/PLATFORMS.md describes the alternative.
EOF
    return 1
  fi
  if $adios_check_selinux; then
    mode="$(getenforce 2>/dev/null || echo Disabled)"
    if [[ "$mode" == Enforcing ]]; then
      cat >&2 <<'EOF'
ERROR: SELinux is enforcing, and AdiosPanel has no SELinux policy yet: nginx could not listen
on the panel's ports or reach the panel's socket, and sites under /home would not be served.
Running with SELinux permissive or disabled is your decision; deploy/PLATFORMS.md explains
what it changes. AdiosPanel does not change the SELinux mode itself.
EOF
      return 1
    fi
    echo "INFO: SELinux is ${mode,,}."
  fi
  if $adios_open_firewalld && systemctl is-active --quiet firewalld.service; then
    echo "INFO: firewalld is running. The installer opens 80, 443, 2083, 2087 and 2222/tcp in its default zone; AdiosPanel's own firewall rules apply as well."
  fi
  if $adios_warn_ufw && command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    echo "WARN: ufw is active. Allow 80, 443, 2083, 2087 and 2222/tcp in it, or sites and the panel cannot be reached."
  fi
  if [[ -n "$adios_no_restic" ]]; then
    echo "INFO: restic will not be installed: $adios_no_restic Off-site backups are unavailable until restic 0.17 or later is installed as /usr/bin/restic (or ResticBin in /etc/adios/agent.json points to it)."
  fi
}

# After the base packages: checks the PHP the agent will run and reads the
# nginx and systemd versions into adios_nginx_version and
# adios_systemd_version (unset on Debian). Starts what EL leaves off.
adios_after_packages() {
  local have
  adios_nginx_version=
  adios_systemd_version=
  if $adios_detect_versions; then
    have="$("$adios_fpm" -v 2>/dev/null)" || have=
    have="${have%%$'\n'*}"
    if [[ "$have" != "PHP $adios_php."* ]]; then
      echo "ERROR: Expected PHP $adios_php at $adios_fpm; found ${have:-nothing}." >&2
      return 1
    fi
    adios_nginx_version="$(nginx -v 2>&1 | sed -n 's|^nginx version: nginx/\([0-9][0-9.]*\).*|\1|p')"
    adios_systemd_version="$(systemctl --version | awk 'NR == 1 { print $2 }')"
    if [[ ! "$adios_nginx_version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ || ! "$adios_systemd_version" =~ ^[0-9]+$ ]]; then
      echo "ERROR: Could not read the nginx and systemd versions." >&2
      return 1
    fi
  fi
  if [[ "$adios_distro" == el ]]; then
    # Debian's packages start their services. EL's do not, and its presets
    # leave nginx disabled.
    systemctl enable --now chronyd.service || echo "WARN: chronyd did not start; check time synchronisation."
    systemctl enable nginx.service
  fi
}

# Points the installed account jail at this platform's SFTP server and /etc.
adios_configure_jail() {
  local jail=$1
  if [[ "$adios_sftp_server" != /usr/lib/openssh/sftp-server ]]; then
    sed -i "s|^sftp_server=/usr/lib/openssh/sftp-server\$|sftp_server=$adios_sftp_server|" "$jail"
    grep -qx "sftp_server=$adios_sftp_server" "$jail" || return 1
  fi
  if [[ -n "$adios_jail_etc" ]]; then
    sed -i "s|^platform_etc=\$|platform_etc=\"$adios_jail_etc\"|" "$jail"
    grep -qx "platform_etc=\"$adios_jail_etc\"" "$jail" || return 1
  fi
}

# Fits the default server in file $1 (adios-default.conf) to older nginx.
# Before 1.25.1, HTTP/2 is a listen option, as in the agent's sites, and
# nginx 1.24 warns when the servers of a port disagree on it. Before 1.19.4
# there is no ssl_reject_handshake: the default HTTPS server shows the
# server's own certificate and closes the connection instead.
adios_nginx_compat() {
  local default_conf=$1
  [[ -n "$adios_nginx_version" ]] || return 0
  if adios_version_lt "$adios_nginx_version" 1.25.1; then
    sed -i -e 's|^    listen 443 ssl default_server;$|    listen 443 ssl http2 default_server;|' \
      -e 's|^    listen \[::\]:443 ssl default_server;$|    listen [::]:443 ssl http2 default_server;|' "$default_conf"
    grep -q '^    listen 443 ssl http2 default_server;$' "$default_conf" || return 1
  fi
  if adios_version_lt "$adios_nginx_version" 1.19.4; then
    sed -i 's|^    ssl_reject_handshake on;$|    ssl_certificate /etc/adios/management-chain.pem;\n    ssl_certificate_key /etc/adios/management-key.pem;\n    return 444;|' "$default_conf"
    grep -q '^    return 444;$' "$default_conf" || return 1
  fi
}

# A drop-in for adios-guard.service that replaces www-data with the front
# web server's group: the guard's nginx sockets belong to that group.
adios_guard_groups() {
  printf '[Service]\nSupplementaryGroups=\nSupplementaryGroups=systemd-journal adm %s adios-panel\n' "$adios_web_group"
}

# Opens the web and panel ports in firewalld's default zone, if it runs.
adios_open_ports() {
  if $adios_open_firewalld && systemctl is-active --quiet firewalld.service; then
    echo "==> Opening the web and panel ports in firewalld..."
    firewall-cmd --permanent --add-service=http --add-service=https --add-port=2083/tcp --add-port=2087/tcp --add-port=2222/tcp
    firewall-cmd --reload
  fi
}

# After AdiosPanel's units and nginx files are installed, before systemd
# reloads and nginx starts.
adios_configure_host() {
  adios_nginx_compat /etc/nginx/conf.d/adios-default.conf
  if [[ "$adios_web_group" != www-data ]]; then
    install -d -m 0755 /etc/systemd/system/adios-guard.service.d
    adios_guard_groups > /etc/systemd/system/adios-guard.service.d/50-adios-platform.conf
  fi
  adios_open_ports
}

# Prints the kernel tracking package for the running kernel $1 on APT
# platforms, or fails with what to set instead.
adios_kernel_package() {
  local release=$1 flavor tracked
  if [[ "$adios_distro" == debian ]]; then
    if [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\+deb[0-9]+|-[0-9]+)-([a-z0-9-]+)$ ]] &&
       [[ "$(dpkg-query -W -f='${db:Status-Status}' "linux-image-$release" 2>/dev/null)" == installed ]]; then
      echo "linux-image-${BASH_REMATCH[2]}"
      return
    fi
    echo "Could not identify the Debian kernel flavor. Set ADIOS_KERNEL_METAPACKAGE to its tracking package." >&2
    return 1
  fi
  # Ubuntu: the installed package that depends on the running kernel, so GA,
  # HWE and cloud kernel tracks are kept.
  flavor="$(printf '%s\n' "$release" | sed -En 's/^[0-9.]+-[0-9]+-([a-z0-9-]+)$/\1/p')"
  if [[ -z "$flavor" ]]; then
    echo "Could not identify the Ubuntu kernel flavor. Set ADIOS_KERNEL_METAPACKAGE to its tracking package." >&2
    return 1
  fi
  mapfile -t tracked < <(dpkg-query -W -f='${db:Status-Status}\t${Package}\t${Depends}\n' 'linux-image-*' 2>/dev/null |
    awk -F '\t' -v f="$flavor" '$1 == "installed" && $2 ~ /^linux-image-[a-z]/ && $3 ~ ("linux-image-(unsigned-)?[0-9][0-9.]*-[0-9]+-" f "([ ,(]|$)") { print $2 }')
  if (( ${#tracked[@]} != 1 )); then
    echo "Found ${#tracked[@]} Ubuntu kernel tracking packages for $release. Set ADIOS_KERNEL_METAPACKAGE to the one to follow." >&2
    return 1
  fi
  echo "${tracked[0]}"
}
