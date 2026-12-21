# Steps that deploy/install.sh, deploy/update.sh and deploy/build.sh share.
# Run from the repository's root. shellcheck shell=bash

# Rust programs run as root from /usr/local/sbin, Go programs as users of
# their own from /usr/local/bin.
coco_sbin=(coco-agent coco-quota-agent coco-guard)
coco_bin=(coco-panel coco-billing coco-account-id coco-web-access coco-fpm-plan coco-backup coco-files)

# What a build needs. Go's own modules and toolchain come from the Internet,
# checked against go.sum and Go's public checksum database.
build_pkgs=(cargo rustc gcc libc6-dev pkg-config libsqlite3-dev golang-go ca-certificates)

# PHP, with the extensions WordPress, Laravel and most sites expect.
php_pkgs=(php8.4-fpm php8.4-mysql php8.4-pgsql php8.4-sqlite3 php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd php8.4-intl php8.4-bcmath)
# What customers' Node.js, Python, Laravel and Rust projects run on and are
# built with; the last three are for what common crates compile.
project_pkgs=(nodejs npm gunicorn python3-venv composer unzip cargo rustc g++ make pkg-config libssl-dev)

# Containers: rootless Podman, its user namespaces and network, and the small
# program that is a container's first process.
container_pkgs=(podman uidmap passt catatonit)

die() { echo "ERROR: $*" >&2; exit 1; }

# missing_pkgs PACKAGE...: those this server does not have, one per line.
missing_pkgs() {
  local p
  for p in "$@"; do
    [[ "$(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null)" == installed ]] || echo "$p"
  done
}

# programs_ready DIR: all programs are in DIR and run on this machine.
programs_ready() {
  local p status
  for p in "${coco_sbin[@]}" "${coco_bin[@]}"; do
    [[ -f "$1/$p" ]] || return 1
  done
  for p in coco-agent coco-files; do
    status=0
    "$1/$p" </dev/null >/dev/null 2>&1 || status=$?
    # 126 and 127: made for another kind of computer, or a library is missing.
    (( status < 126 )) || die "$1/$p does not run here; build the programs on Debian 13 of the same kind (deploy/build.sh), or remove $1 to build them here."
  done
}

# install_programs DIR
install_programs() {
  local p
  # Copied next to the old one and renamed, so a running program is replaced.
  for p in "${coco_sbin[@]}"; do
    install -m 0755 "$1/$p" "/usr/local/sbin/.$p.new" && mv -f "/usr/local/sbin/.$p.new" "/usr/local/sbin/$p"
  done
  for p in "${coco_bin[@]}"; do
    install -m 0755 "$1/$p" "/usr/local/bin/.$p.new" && mv -f "/usr/local/bin/.$p.new" "/usr/local/bin/$p"
  done
  # SSH/SFTP account jail: login shells for SFTP-only and jailed-shell accounts.
  install -d -m 0755 /usr/local/lib/coco
  install -m 0755 deploy/jail/coco-jail /usr/local/lib/coco/coco-jail
  install -m 0755 deploy/jail/coco-sftp-shell /usr/local/bin/coco-sftp-shell
  install -m 0755 deploy/jail/coco-jail-shell /usr/local/bin/coco-jail-shell
}

# ssh_names_pam_service: whether OpenSSH here lets a Match block name the PAM
# service (PAMServiceName). It came with 9.8. 10.4 refused it in Match blocks
# by mistake; Debian's changelog lists the fix for 10.5 and again for 10.6, so
# 10.5 does not count here. ssh and sshd come from one source, in one version.
ssh_names_pam_service() {
  local major minor
  [[ "$(ssh -V 2>&1)" =~ ^OpenSSH_([0-9]+)\.([0-9]+) ]] || return 1
  major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]}
  (( major > 9 || (major == 9 && minor >= 8) )) || return 1
  (( major != 10 || (minor != 4 && minor != 5) ))
}

# install_account_pam FILE [DESTINATION]: the PAM service (from deploy/pam)
# that puts accounts' SSH logins into the accounts' own slices. The agent
# names it in accounts' sshd settings while the file is there, so it is only
# installed where sshd accepts that.
install_account_pam() {
  local dest=${2:-/etc/pam.d/coco-account}
  if ssh_names_pam_service; then
    install -m 0644 "$1" "$dest"
  else
    rm -f "$dest"
    echo "INFO: this OpenSSH cannot give accounts a PAM service of their own (that needs 9.8 or later, and not 10.4 or 10.5). SSH logins have the plan's limits separately from the account's sites and apps."
  fi
}

# install_commands: the commands cPanel, WHM and DirectAdmin administrators
# know, as links to coco-panel. Nothing that is already there is replaced.
install_commands() {
  local c link panel=/usr/local/bin/coco-panel scripts=/usr/local/lib/coco/scripts
  for c in whmapi1 uapi whmlogin da; do
    link="/usr/local/bin/$c"
    [[ -e "$link" || -L "$link" ]] || ln -s coco-panel "$link"
  done
  install -d -m 0755 "$scripts"
  for c in $("$panel" scripts); do
    ln -sfn "$panel" "$scripts/$c"
  done
  [[ -e /scripts || -L /scripts ]] || ln -s "$scripts" /scripts
}

# install_units: systemd units and the OOM order of the host's services.
install_units() {
  local svc
  install -m 0644 deploy/systemd/*.slice deploy/systemd/*.socket deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/
  # Core host services rank below customer processes for the OOM killer.
  # (Debian's postgresql@.service already sets its own, lower value.)
  for svc in mariadb.service nginx.service postfix@.service dovecot.service pdns.service unbound.service rspamd.service redis-server.service; do
    install -d -m 0755 "/etc/systemd/system/${svc}.d"
    install -m 0644 deploy/systemd/oom/50-coco-oom.conf "/etc/systemd/system/${svc}.d/50-coco-oom.conf"
  done
  systemctl daemon-reload
}

# own_postgres_tuning: the agent writes PostgreSQL's tuning as root, and only
# into folders nobody else can change. Debian gives this one to postgres,
# which needs no more than to read it.
own_postgres_tuning() {
  local dir
  for dir in /etc/postgresql/*/main/conf.d; do
    [[ ! -d "$dir" ]] || { chown root:root "$dir" && chmod 0755 "$dir"; }
  done
}

# install_web_config: the two web servers' configuration, checked.
install_web_config() {
  install -m 0644 deploy/nginx/coco-management.conf /etc/coco/management-nginx.conf
  install -m 0644 deploy/nginx/coco-customer-routes.conf /etc/nginx/conf.d/coco-customer-routes.conf
  install -m 0644 deploy/nginx/coco-guard.conf /etc/nginx/conf.d/coco-guard.conf
  # Our default server replaces Debian's welcome site.
  rm -f /etc/nginx/sites-enabled/default
  install -m 0644 deploy/nginx/coco-default.conf /etc/nginx/conf.d/coco-default.conf
  if [[ ! -e /proc/net/if_inet6 ]]; then
    sed -i '/listen \[::\]/d' /etc/nginx/conf.d/coco-default.conf /etc/coco/management-nginx.conf
  fi
  # cPanel's and DirectAdmin's addresses on every site. An administrator
  # turns them off by emptying the file, which stays empty.
  local f
  for f in coco-panel-paths.conf coco-panel-names.conf; do
    [[ -f "/etc/nginx/$f" && ! -s "/etc/nginx/$f" ]] || install -m 0644 "deploy/nginx/$f" "/etc/nginx/$f"
  done
  # A server without webmail has nothing to lead to there.
  [[ -d /var/lib/roundcube ]] || sed -i '/:2096/d' /etc/nginx/coco-panel-paths.conf
  # The distribution's own changes when deploy/platform.sh is loaded (the
  # installer loads it): older nginx, the guard's groups, the firewall.
  if declare -F coco_configure_host >/dev/null; then
    coco_configure_host
  fi
  nginx -t -c /etc/nginx/nginx.conf
}

# setup_ftp PUBLIC_IPS: the first IPv4 address clients know the server by,
# when no interface has it (NAT).
setup_ftp() {
  local ip nat="" IFS=,
  for ip in $1; do
    if [[ "$ip" =~ ^[0-9.]+$ ]] && ! ip -o -4 addr show | grep -qwF "inet $ip"; then
      nat="$ip"
      break
    fi
  done
  bash deploy/ftp/pure-ftpd.sh "$nat"
  systemctl enable pure-ftpd.service
  systemctl restart pure-ftpd.service
}
