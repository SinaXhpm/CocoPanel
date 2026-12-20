# Steps that deploy/install.sh, deploy/update.sh and deploy/build.sh share.
# Run from the repository's root. shellcheck shell=bash

# Rust programs run as root from /usr/local/sbin, Go programs as users of
# their own from /usr/local/bin.
adios_sbin=(adios-agent adios-quota-agent adios-guard)
adios_bin=(adios-panel adios-billing adios-account-id adios-web-access adios-fpm-plan adios-backup adios-files)

# What a build needs. Go's own modules and toolchain come from the Internet,
# checked against go.sum and Go's public checksum database.
build_pkgs=(cargo rustc gcc libc6-dev pkg-config libsqlite3-dev golang-go ca-certificates)

# PHP, with the extensions WordPress, Laravel and most sites expect.
php_pkgs=(php8.4-fpm php8.4-mysql php8.4-pgsql php8.4-sqlite3 php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd php8.4-intl php8.4-bcmath)
# What customers' Node.js, Python, Laravel and Rust projects run on and are
# built with; the last three are for what common crates compile.
project_pkgs=(nodejs npm gunicorn python3-venv composer unzip cargo rustc g++ make pkg-config libssl-dev)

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
  for p in "${adios_sbin[@]}" "${adios_bin[@]}"; do
    [[ -f "$1/$p" ]] || return 1
  done
  for p in adios-agent adios-files; do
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
  for p in "${adios_sbin[@]}"; do
    install -m 0755 "$1/$p" "/usr/local/sbin/.$p.new" && mv -f "/usr/local/sbin/.$p.new" "/usr/local/sbin/$p"
  done
  for p in "${adios_bin[@]}"; do
    install -m 0755 "$1/$p" "/usr/local/bin/.$p.new" && mv -f "/usr/local/bin/.$p.new" "/usr/local/bin/$p"
  done
  # SSH/SFTP account jail: login shells for SFTP-only and jailed-shell accounts.
  install -d -m 0755 /usr/local/lib/adios
  install -m 0755 deploy/jail/adios-jail /usr/local/lib/adios/adios-jail
  install -m 0755 deploy/jail/adios-sftp-shell /usr/local/bin/adios-sftp-shell
  install -m 0755 deploy/jail/adios-jail-shell /usr/local/bin/adios-jail-shell
}

# install_commands: the commands cPanel, WHM and DirectAdmin administrators
# know, as links to adios-panel. Nothing that is already there is replaced.
install_commands() {
  local c link panel=/usr/local/bin/adios-panel scripts=/usr/local/lib/adios/scripts
  for c in whmapi1 uapi whmlogin da; do
    link="/usr/local/bin/$c"
    [[ -e "$link" || -L "$link" ]] || ln -s adios-panel "$link"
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
    install -m 0644 deploy/systemd/oom/50-adios-oom.conf "/etc/systemd/system/${svc}.d/50-adios-oom.conf"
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
  install -m 0644 deploy/nginx/adios-management.conf /etc/adios/management-nginx.conf
  install -m 0644 deploy/nginx/adios-customer-routes.conf /etc/nginx/conf.d/adios-customer-routes.conf
  install -m 0644 deploy/nginx/adios-guard.conf /etc/nginx/conf.d/adios-guard.conf
  # Our default server replaces Debian's welcome site.
  rm -f /etc/nginx/sites-enabled/default
  install -m 0644 deploy/nginx/adios-default.conf /etc/nginx/conf.d/adios-default.conf
  if [[ ! -e /proc/net/if_inet6 ]]; then
    sed -i '/listen \[::\]/d' /etc/nginx/conf.d/adios-default.conf /etc/adios/management-nginx.conf
  fi
  # cPanel's and DirectAdmin's addresses on every site. An administrator
  # turns them off by emptying the file, which stays empty.
  local f
  for f in adios-panel-paths.conf adios-panel-names.conf; do
    [[ -f "/etc/nginx/$f" && ! -s "/etc/nginx/$f" ]] || install -m 0644 "deploy/nginx/$f" "/etc/nginx/$f"
  done
  # A server without webmail has nothing to lead to there.
  [[ -d /var/lib/roundcube ]] || sed -i '/:2096/d' /etc/nginx/adios-panel-paths.conf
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
