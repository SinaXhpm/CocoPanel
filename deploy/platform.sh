# Shared release classification for installation and maintenance. Call after
# reading /etc/os-release. Keep legacy source backups independent of this list.
adios_platform() {
  case "$1:$2" in
    debian:13) echo debian ;;
    ubuntu:22.04|ubuntu:24.04) echo ubuntu ;;
    almalinux:9|almalinux:9.*|rocky:9|rocky:9.*) echo el9 ;;
    centos:9) [[ "$3" == "CentOS Stream" ]] && echo el9 || return 1 ;;
    *) return 1 ;;
  esac
}

# Shared with the read-only dependency check so both resolve the same packages.
adios_packages() {
  case "$1" in
    el9)
      base_pkgs=(nginx php-fpm php-cli openssl acl quota e2fsprogs sqlite-libs nftables openssh-server cronie ca-certificates curl)
      if [[ "$2" == full ]]; then
        base_pkgs+=(mariadb-server postgresql-server pdns pdns-backend-sqlite postfix postfix-pcre dovecot pure-ftpd unbound podman)
      fi ;;
    debian|ubuntu)
      base_pkgs=(nginx php-fpm php-cli openssl acl quota e2fsprogs libsqlite3-0 nftables openssh-server cron ca-certificates curl)
      if [[ "$2" == full ]]; then
        base_pkgs+=(mariadb-server postgresql pdns-server pdns-backend-sqlite3 postfix postfix-pcre dovecot-imapd dovecot-pop3d pure-ftpd unbound podman)
      fi ;;
  esac
}
