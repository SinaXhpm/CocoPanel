# shellcheck shell=bash
# Everything the installer, updates and the maintenance setup do differently
# per distribution: packages, service and file names, host checks and upgrades.
# Sourced by deploy/install.sh, update.sh, build.sh, configure-upgrades.sh and
# lab/platform_guest.sh; the agent's and the guard's settings per platform
# are in deploy/platform-policy.json. Debian 13 is the reference: its values
# are exactly what the installer did before other platforms existed.
# deploy/PLATFORMS.md explains the choices and gives their sources.

# Prints the platform of an os-release ID and VERSION_ID, or fails.
# AlmaLinux Kitten (VERSION_ID 10, without a minor release) is a preview
# stream like CentOS Stream and is not a destination.
coco_platform() {
  case "$1:$2" in
    debian:13) echo debian-13 ;;
    ubuntu:22.04) echo ubuntu-22.04 ;;
    ubuntu:24.04) echo ubuntu-24.04 ;;
    ubuntu:26.04) echo ubuntu-26.04 ;;
    almalinux:10.[0-9]* | rocky:10.[0-9]*) echo el-10 ;;
    *) return 1 ;;
  esac
}

# Sets the coco_* settings of a platform printed by coco_platform.
coco_platform_load() {
  coco_id=$1
  # debian, ubuntu or el, and its package manager.
  coco_distro=debian
  coco_pkg=apt
  coco_pkg_cmd="apt-get install"
  coco_label=Debian
  # Not yet installed and tested end to end (deploy/PLATFORMS.md).
  coco_candidate=true
  # The distribution's PHP, its FPM binary, and the panel's default PHP for
  # new sites when it is not the panel's built-in 8.4.
  coco_php=
  coco_fpm=
  coco_panel_php=
  # Packages for every profile, and the full profile's own.
  coco_base_pkgs=()
  coco_full_pkgs=()
  # What a build needs, and folders to look for it besides the PATH. Rust has
  # to be 1.85 or later. Go's own modules, and a newer Go where go.mod asks for
  # one, come from the Internet, checked against go.sum and Go's public
  # checksum database.
  coco_build_pkgs=(cargo rustc gcc libc6-dev pkg-config libsqlite3-dev golang-go ca-certificates)
  coco_build_path=
  # Why the full profile is not offered; empty where it is.
  coco_full_blocker=
  # Why restic (off-site backups) is not installed; empty where it is.
  coco_no_restic=
  # Started when the clock is not synchronised.
  coco_ntp_unit=systemd-timesyncd
  # How a kernel option (%s) is added.
  coco_kernel_option="add %s to GRUB_CMDLINE_LINUX in /etc/default/grub, run update-grub"
  # Front web server's group, its traffic log rotation (deploy/logrotate).
  coco_web_group=www-data
  coco_logrotate=coco-web
  # Account jail: the SFTP server, and /etc names to show besides Debian's.
  coco_sftp_server=/usr/lib/openssh/sftp-server
  coco_jail_etc=
  # PAM service of accounts' SSH logins (deploy/pam).
  coco_account_pam=coco-account
  # Whether this host's nginx and systemd versions go into agent.json, which
  # then renders syntax they understand. Debian's are the agent's defaults.
  coco_detect_versions=true
  # Host checks and firewalls (see coco_preflight), and where the kernel
  # lists the loaded AppArmor profiles.
  coco_check_apparmor=false
  coco_apparmor_profiles=/sys/kernel/security/apparmor/profiles
  coco_check_selinux=false
  coco_open_firewalld=false
  coco_warn_ufw=false
  # Maintenance: APT policy file in deploy/upgrades, the package that writes
  # /run/reboot-required, and the kernel tracking package's pattern.
  coco_upgrade_policy=90coco-upgrades
  coco_reboot_marker_pkg=reboot-notifier
  coco_kernel_re='^linux-image-[a-z][a-z0-9-]*$'

  case "$coco_id" in
    debian-13)
      coco_candidate=false
      coco_php=8.4
      coco_fpm=/usr/sbin/php-fpm8.4
      coco_base_pkgs=(nginx php8.4-fpm php8.4-mysql php8.4-pgsql php8.4-sqlite3 php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd php8.4-intl php8.4-bcmath openssl acl quota e2fsprogs libsqlite3-0 nftables openssh-server openssh-sftp-server openssh-client bubblewrap logrotate cron ca-certificates curl restic git bind9-dnsutils)
      coco_full_pkgs=(mariadb-server postgresql pdns-server pdns-backend-sqlite3 postfix postfix-pcre postsrsd dovecot-imapd dovecot-pop3d pure-ftpd unbound dns-root-data podman uidmap passt catatonit nodejs npm gunicorn python3-venv composer unzip cargo rustc g++ make pkg-config libssl-dev)
      coco_detect_versions=false
      ;;
    ubuntu-22.04 | ubuntu-24.04 | ubuntu-26.04)
      coco_distro=ubuntu
      coco_label=Ubuntu
      coco_check_apparmor=true
      coco_warn_ufw=true
      coco_upgrade_policy=90coco-ubuntu
      coco_reboot_marker_pkg=update-notifier-common
      coco_kernel_re='^linux-image-[a-z][a-z0-9.-]*$'
      if [[ "$coco_id" != ubuntu-26.04 ]]; then
        # The Rust of rustc is 1.75 there. Newer ones have packages of their
        # own, whose programs are outside the PATH.
        coco_build_pkgs=(cargo-1.91 rustc-1.91 gcc libc6-dev pkg-config libsqlite3-dev golang-1.26-go ca-certificates)
        coco_build_path=/usr/lib/rust-1.91/bin:/usr/lib/go-1.26/bin
      fi
      case "$coco_id" in
        ubuntu-22.04)
          coco_php=8.1
          coco_full_blocker="Ubuntu 22.04 has Dovecot 2.3, and CocoPanel's mail configuration is written for Dovecot 2.4."
          coco_no_restic="Ubuntu 22.04 has restic 0.12.1; off-site backups need 0.17 or later."
          ;;
        ubuntu-24.04)
          coco_php=8.3
          coco_full_blocker="Ubuntu 24.04 has Dovecot 2.3, and CocoPanel's mail configuration is written for Dovecot 2.4."
          coco_no_restic="Ubuntu 24.04 has restic 0.16.4; off-site backups need 0.17 or later."
          ;;
        ubuntu-26.04)
          coco_php=8.5
          coco_ntp_unit=chrony
          coco_full_blocker="Ubuntu 26.04 has PostSRSd 2, which CocoPanel's Postfix setup does not configure yet, and its Dovecot 2.4.2, PowerDNS 5 and PHP 8.5 webmail setup are not checked yet."
          ;;
      esac
      coco_fpm=/usr/sbin/php-fpm$coco_php
      coco_panel_php=$coco_php
      coco_base_pkgs=(nginx "php$coco_php-fpm" "php$coco_php-cli")
      local ext
      for ext in mysql pgsql sqlite3 mbstring xml curl zip gd intl bcmath; do coco_base_pkgs+=("php$coco_php-$ext"); done
      coco_base_pkgs+=(openssl acl quota e2fsprogs libsqlite3-0 nftables openssh-server openssh-sftp-server openssh-client bubblewrap logrotate cron ca-certificates curl git bind9-dnsutils)
      [[ -n "$coco_no_restic" ]] || coco_base_pkgs+=(restic)
      ;;
    el-10)
      coco_distro=el
      coco_pkg=dnf
      coco_pkg_cmd="dnf install"
      coco_label="Enterprise Linux"
      # AppStream's default PHP, supported for the life of the release; its
      # binaries have no version in their names.
      coco_php=8.3
      coco_fpm=/usr/sbin/php-fpm
      coco_panel_php=8.3
      # curl is in php-common, SQLite in php-pdo. php-process has what
      # Debian's php8.4-common brings: posix, shmop and System V IPC.
      coco_base_pkgs=(nginx php-fpm php-cli php-opcache php-mysqlnd php-pgsql php-pdo php-mbstring php-xml php-gd php-intl php-bcmath php-process php-pecl-zip openssl acl quota e2fsprogs sqlite-libs nftables openssh-server openssh-clients bubblewrap logrotate cronie ca-certificates curl git bind-utils chrony)
      coco_build_pkgs=(cargo rust gcc glibc-devel pkgconf-pkg-config sqlite-devel golang ca-certificates)
      coco_full_blocker="AlmaLinux and Rocky Linux 10 have Dovecot 2.3, while CocoPanel's mail configuration is written for Dovecot 2.4; PowerDNS, Pure-FTPd, Roundcube, PostSRSd and gunicorn come only from EPEL, which CocoPanel does not enable; and their Postfix has no Berkeley DB for the hash: maps CocoPanel writes."
      coco_no_restic="restic comes only from EPEL, which CocoPanel does not enable."
      coco_ntp_unit=chronyd
      coco_kernel_option="run grubby --update-kernel=ALL --args=%s"
      coco_web_group=nginx
      coco_logrotate=coco-web-el
      coco_sftp_server=/usr/libexec/openssh/sftp-server
      coco_account_pam=coco-account-el
      coco_jail_etc="bashrc crypto-policies my.cnf my.cnf.d php.d php.ini pki redhat-release system-release"
      coco_check_selinux=true
      coco_open_firewalld=true
      ;;
    *)
      echo "Unknown platform $coco_id" >&2
      return 1
      ;;
  esac
  # PHP and its extensions among them, which an update brings up to date.
  coco_php_pkgs=()
  local p
  for p in "${coco_base_pkgs[@]}"; do
    [[ "$p" != php* ]] || coco_php_pkgs+=("$p")
  done
}

# Makes the build tools of the platform's packages the ones a build finds.
coco_use_build_tools() {
  [[ -z "$coco_build_path" ]] || export PATH="$coco_build_path:$PATH"
}

# Whether this computer has what a build needs.
coco_can_build() {
  { command -v cargo && command -v go && command -v gcc && pkg-config --exists sqlite3; } >/dev/null 2>&1
}

# Refreshes the package lists. DNF refreshes them by itself.
coco_pkg_update() {
  if [[ "$coco_pkg" == apt ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o Acquire::Retries=2 update
  fi
}

# Installs packages without recommended or weak dependencies.
coco_pkg_install() {
  if [[ "$coco_pkg" == apt ]]; then
    apt-get install -y --no-install-recommends "$@"
  else
    dnf -y --setopt=install_weak_deps=False install "$@"
  fi
}

# coco_pkg_missing PACKAGE...: those this server does not have, one per line.
coco_pkg_missing() {
  local p
  for p in "$@"; do
    if [[ "$coco_pkg" == apt ]]; then
      [[ "$(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null)" == installed ]] || echo "$p"
    else
      rpm -q --quiet "$p" || echo "$p"
    fi
  done
}

# Whether dotted version $1 is older than $2.
coco_version_lt() {
  [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | sed -n 1p)" == "$1" ]]
}

# Whether a file system of type $1, mounted with the options $2, limits the
# disk space of accounts. XFS says pqnoenforce while it only counts.
coco_quota_volume() {
  [[ "$1" == ext4 || "$1" == xfs ]] && [[ ",$2," == *,prjquota,* ]]
}

# What to do about home base $1, which cannot limit accounts: it is on a file
# system of type $2 that is mounted at $3.
coco_quota_volume_help() {
  echo "ERROR: $1 cannot limit the disk space of accounts: that takes ext4 or XFS with the mount option prjquota (found $2)."
  if [[ "$2" == xfs && "$3" == "$1" ]]; then
    echo "This turns it on for the XFS file system there, and keeps its files; run it and start again:"
    echo "  bash deploy/home-volume.sh xfs"
    return
  fi
  echo "This sets it up, if $1 is empty; run one of them and start again:"
  echo "  bash deploy/home-volume.sh disk /dev/NAME     with an empty disk or partition"
  echo "  bash deploy/home-volume.sh image 50           with 50 GiB of the system disk"
  if [[ "$2" == xfs && "$3" == / ]]; then
    echo "Or let the accounts share the system disk, which they can then fill together: ${coco_kernel_option/\%s/rootflags=prjquota} and restart the server. After that, 'findmnt -no OPTIONS /' must show prjquota."
  fi
}

# This platform's host checks, after the common ones. Reads the host and
# changes nothing. Fails with the reason when the host cannot be used.
coco_preflight() {
  local profile=$1 mode
  if $coco_candidate; then
    echo "INFO: ${PRETTY_NAME:-$coco_id} is a candidate platform; CocoPanel has not been tested on it yet (deploy/PLATFORMS.md)."
  fi
  if [[ "$profile" == full && -n "$coco_full_blocker" ]]; then
    echo "ERROR: The full profile is not available on ${PRETTY_NAME:-$coco_id} yet. $coco_full_blocker Install with --profile web-only (see deploy/PLATFORMS.md)." >&2
    return 1
  fi
  # Ubuntu 24.04 lets a program create user namespaces only if an AppArmor
  # profile allows it, and the account jail (bubblewrap) needs them. 26.04
  # loads Ubuntu's profile for bubblewrap by default; 22.04 has no limit.
  if $coco_check_apparmor &&
     [[ "$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]] &&
     ! grep -qE '^(bwrap|/usr/bin/bwrap) \(' "$coco_apparmor_profiles" 2>/dev/null; then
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
  if $coco_check_selinux; then
    mode="$(getenforce 2>/dev/null || echo Disabled)"
    if [[ "$mode" == Enforcing ]]; then
      cat >&2 <<'EOF'
ERROR: SELinux is enforcing, and CocoPanel has no SELinux policy yet: nginx could not listen
on the panel's ports or reach the panel's socket, and sites under /home would not be served.
Running with SELinux permissive or disabled is your decision; deploy/PLATFORMS.md explains
what it changes. CocoPanel does not change the SELinux mode itself.
EOF
      return 1
    fi
    echo "INFO: SELinux is ${mode,,}."
  fi
  if $coco_open_firewalld && systemctl is-active --quiet firewalld.service; then
    echo "INFO: firewalld is running. The installer opens 80, 443, 2083, 2087 and 2222/tcp in its default zone; CocoPanel's own firewall rules apply as well."
  fi
  if $coco_warn_ufw && command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    echo "WARN: ufw is active. Allow 80, 443, 2083, 2087 and 2222/tcp in it, or sites and the panel cannot be reached."
  fi
  if [[ -n "$coco_no_restic" ]]; then
    echo "INFO: restic will not be installed: $coco_no_restic Off-site backups are unavailable until restic 0.17 or later is installed as /usr/bin/restic (or ResticBin in /etc/coco/agent.json points to it)."
  fi
}

# Checks the PHP the agent runs, and reads the nginx and systemd versions into
# coco_nginx_version and coco_systemd_version (empty on Debian).
coco_read_versions() {
  local have
  coco_nginx_version=
  coco_systemd_version=
  if $coco_detect_versions; then
    have="$("$coco_fpm" -v 2>/dev/null)" || have=
    have="${have%%$'\n'*}"
    if [[ "$have" != "PHP $coco_php."* ]]; then
      echo "ERROR: Expected PHP $coco_php at $coco_fpm; found ${have:-nothing}." >&2
      return 1
    fi
    coco_nginx_version="$(nginx -v 2>&1 | sed -n 's|^nginx version: nginx/\([0-9][0-9.]*\).*|\1|p')"
    coco_systemd_version="$(systemctl --version | awk 'NR == 1 { print $2 }')"
    if [[ ! "$coco_nginx_version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ || ! "$coco_systemd_version" =~ ^[0-9]+$ ]]; then
      echo "ERROR: Could not read the nginx and systemd versions." >&2
      return 1
    fi
  fi
}

# After the installer's packages: reads the versions, and starts what EL
# leaves off.
coco_after_packages() {
  coco_read_versions || return 1
  if [[ "$coco_distro" == el ]]; then
    # Debian's packages start their services. EL's do not, and its presets
    # leave nginx disabled.
    systemctl enable --now chronyd.service || echo "WARN: chronyd did not start; check time synchronisation."
    systemctl enable nginx.service
  fi
}

# Points the installed account jail at this platform's SFTP server and /etc.
coco_configure_jail() {
  local jail=$1
  if [[ "$coco_sftp_server" != /usr/lib/openssh/sftp-server ]]; then
    sed -i "s|^sftp_server=/usr/lib/openssh/sftp-server\$|sftp_server=$coco_sftp_server|" "$jail"
    grep -qx "sftp_server=$coco_sftp_server" "$jail" || return 1
  fi
  if [[ -n "$coco_jail_etc" ]]; then
    sed -i "s|^platform_etc=\$|platform_etc=\"$coco_jail_etc\"|" "$jail"
    grep -qx "platform_etc=\"$coco_jail_etc\"" "$jail" || return 1
  fi
}

# Fits the default server in file $1 (coco-default.conf) to older nginx.
# Before 1.25.1, HTTP/2 is a listen option, as in the agent's sites, and
# nginx 1.24 warns when the servers of a port disagree on it. Before 1.19.4
# there is no ssl_reject_handshake: the default HTTPS server shows the
# server's own certificate and closes the connection instead.
coco_nginx_compat() {
  local default_conf=$1
  [[ -n "$coco_nginx_version" ]] || return 0
  if coco_version_lt "$coco_nginx_version" 1.25.1; then
    sed -i -e 's|^    listen 443 ssl default_server;$|    listen 443 ssl http2 default_server;|' \
      -e 's|^    listen \[::\]:443 ssl default_server;$|    listen [::]:443 ssl http2 default_server;|' "$default_conf"
    grep -q '^    listen 443 ssl http2 default_server;$' "$default_conf" || return 1
  fi
  if coco_version_lt "$coco_nginx_version" 1.19.4; then
    sed -i 's|^    ssl_reject_handshake on;$|    ssl_certificate /etc/coco/management-chain.pem;\n    ssl_certificate_key /etc/coco/management-key.pem;\n    return 444;|' "$default_conf"
    grep -q '^    return 444;$' "$default_conf" || return 1
  fi
}

# A drop-in for coco-guard.service that replaces www-data with the front
# web server's group: the guard's nginx sockets belong to that group.
coco_guard_groups() {
  printf '[Service]\nSupplementaryGroups=\nSupplementaryGroups=systemd-journal adm %s coco-panel\n' "$coco_web_group"
}

# Opens the web and panel ports in firewalld's default zone, if it runs. Only
# the installer does: an update leaves a port closed that somebody closed.
coco_open_ports() {
  if $coco_open_firewalld && systemctl is-active --quiet firewalld.service; then
    echo "==> Opening the web and panel ports in firewalld..."
    firewall-cmd --permanent --add-service=http --add-service=https --add-port=2083/tcp --add-port=2087/tcp --add-port=2222/tcp
    firewall-cmd --reload
  fi
}

# After CocoPanel's units and nginx files are installed, before systemd
# reloads and nginx starts.
coco_configure_host() {
  coco_nginx_compat /etc/nginx/conf.d/coco-default.conf
  if [[ "$coco_web_group" != www-data ]]; then
    install -d -m 0755 /etc/systemd/system/coco-guard.service.d
    coco_guard_groups > /etc/systemd/system/coco-guard.service.d/50-coco-platform.conf
  fi
}

# Prints the kernel tracking package for the running kernel $1 on APT
# platforms, or fails with what to set instead.
coco_kernel_package() {
  local release=$1 flavor tracked
  if [[ "$coco_distro" == debian ]]; then
    # Point releases of Debian's kernel are named like 6.12.90+deb13.1-amd64.
    if [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\+deb[0-9]+(\.[0-9]+)?|-[0-9]+)-([a-z][a-z0-9-]*)$ ]] &&
       [[ "$(dpkg-query -W -f='${db:Status-Status}' "linux-image-$release" 2>/dev/null)" == installed ]]; then
      echo "linux-image-${BASH_REMATCH[3]}"
      return
    fi
    echo "Could not identify the Debian kernel flavor. Set COCO_KERNEL_METAPACKAGE to its tracking package." >&2
    return 1
  fi
  # Ubuntu: the installed package that depends on the running kernel, so GA,
  # HWE and cloud kernel tracks are kept.
  flavor="$(printf '%s\n' "$release" | sed -En 's/^[0-9.]+-[0-9]+-([a-z0-9-]+)$/\1/p')"
  if [[ -z "$flavor" ]]; then
    echo "Could not identify the Ubuntu kernel flavor. Set COCO_KERNEL_METAPACKAGE to its tracking package." >&2
    return 1
  fi
  mapfile -t tracked < <(dpkg-query -W -f='${db:Status-Status}\t${Package}\t${Depends}\n' 'linux-image-*' 2>/dev/null |
    awk -F '\t' -v f="$flavor" '$1 == "installed" && $2 ~ /^linux-image-[a-z]/ && $3 ~ ("linux-image-(unsigned-)?[0-9][0-9.]*-[0-9]+-" f "([ ,(]|$)") { print $2 }')
  if (( ${#tracked[@]} != 1 )); then
    echo "Found ${#tracked[@]} Ubuntu kernel tracking packages for $release. Set COCO_KERNEL_METAPACKAGE to the one to follow." >&2
    return 1
  fi
  echo "${tracked[0]}"
}
