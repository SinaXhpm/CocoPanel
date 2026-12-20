#!/usr/bin/env bash
# One-command AdiosPanel installer for a fresh, minimal Debian 13 (trixie) host.
set -euo pipefail

ADIOS_PROFILE="full"     # full | web-only
ADIOS_HOME_BASE="/home"
ADIOS_PUBLIC_IPS=""
ADIOS_ADMIN_USER="admin"
ADIOS_REBOOT_POLICY=--manual-reboots

usage() {
  cat <<'EOF'
Usage: sudo bash deploy/install.sh [--profile full|web-only] [--home-base /home] [--public-ip IP[,IP]] [--admin-user admin] [--scheduled-reboots|--fast-reboots]
Requires a clean Debian 13 (trixie) host with ext4 + prjquota support on home storage;
deploy/home-volume.sh sets that up. Programs are taken from bin/ when
deploy/build.sh has put them there, and are built here otherwise.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) ADIOS_PROFILE="${2:-}"; shift 2 ;;
    --home-base) ADIOS_HOME_BASE="${2:-}"; shift 2 ;;
    --public-ip) ADIOS_PUBLIC_IPS="${2:-}"; shift 2 ;;
    --admin-user) ADIOS_ADMIN_USER="${2:-}"; shift 2 ;;
    --scheduled-reboots|--fast-reboots) ADIOS_REBOOT_POLICY="$1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: deploy/install.sh must run as root." >&2
  exit 1
fi

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"
# shellcheck source=deploy/lib.sh
. deploy/lib.sh
[[ "$ADIOS_PROFILE" == full || "$ADIOS_PROFILE" == web-only ]] || die "--profile is full or web-only."

echo "==> Running AdiosPanel pre-flight checks..."

if [[ -r /etc/os-release ]]; then
  # shellcheck source=/dev/null
  . /etc/os-release
  if [[ "${ID:-}" != "debian" || "${VERSION_ID:-}" != "13" ]]; then
    echo "ERROR: Debian 13 (trixie) required; found ID=${ID:-unknown} VERSION_ID=${VERSION_ID:-unknown}" >&2
    exit 1
  fi
fi

# 1. Refuse to install over existing conflicting web, mail, DB, or panel stacks.
for svc in nginx apache2 httpd lsws postfix exim4 dovecot pdns mariadb postgresql cpanel directadmin adios-panel; do
  if systemctl is-active --quiet "$svc" 2>/dev/null || [[ -f "/etc/systemd/system/${svc}.service" ]]; then
    echo "ERROR: Existing service detected ($svc). AdiosPanel requires a clean server." >&2
    exit 1
  fi
done

for port in 80 443 2078 2080 2082 2083 2086 2087 2096 2222 21 25 465 587 993 4190 53 3306 5432; do
  if ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then
    echo "ERROR: Required port ${port}/tcp is already in use." >&2
    exit 1
  fi
done

# 2. RAM, disk, FQDN hostname, PTR hint, IPv6, and time sync checks.
ram_mib="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"
min_ram_mib=1800
[[ "$ADIOS_PROFILE" == "web-only" ]] && min_ram_mib=900
if (( ram_mib < min_ram_mib )); then
  echo "ERROR: Insufficient RAM (${ram_mib} MiB < ${min_ram_mib} MiB required for ${ADIOS_PROFILE})." >&2
  exit 1
fi

free_gib="$(df -BG --output=avail "$ADIOS_HOME_BASE" | tail -n 1 | tr -dc '0-9')"
if (( free_gib < 8 )); then
  echo "ERROR: At least 8 GiB free disk space required on ${ADIOS_HOME_BASE} (found ${free_gib} GiB)." >&2
  exit 1
fi

fqdn="$(hostname -f 2>/dev/null || true)"
if [[ -z "$fqdn" || "$fqdn" != *.* ]]; then
  echo "ERROR: Set a valid FQDN hostname first (hostnamectl set-hostname panel.example.com)." >&2
  exit 1
fi

if ! timedatectl status 2>/dev/null | grep -qiE "System clock synchronized:\s*yes|NTP service:\s*active"; then
  echo "WARN: NTP time sync is not active yet; enabling systemd-timesyncd..."
  systemctl enable --now systemd-timesyncd 2>/dev/null || true
fi

if ip -6 route show default 2>/dev/null | grep -q .; then
  echo "OK: IPv6 default route detected."
else
  echo "INFO: No IPv6 default route detected (IPv4-only mode)."
fi

fstype="$(findmnt -no FSTYPE -T "$ADIOS_HOME_BASE")"
vol_uuid="$(findmnt -no UUID -T "$ADIOS_HOME_BASE")"
mount_opts="$(findmnt -no OPTIONS -T "$ADIOS_HOME_BASE")"
if [[ "$fstype" != "ext4" || -z "$vol_uuid" || "$mount_opts" != *prjquota* ]]; then
  cat >&2 <<EOF
ERROR: ${ADIOS_HOME_BASE} cannot limit the disk space of accounts: that takes ext4 with the mount option prjquota (found ${fstype}).
This sets it up, if ${ADIOS_HOME_BASE} is empty; run one of them and start again:
  bash deploy/home-volume.sh disk /dev/NAME     with an empty disk or partition
  bash deploy/home-volume.sh image 50           with 50 GiB of the system disk
EOF
  exit 1
fi

# The SSH/SFTP account jail (bubblewrap) runs without privileges and needs
# unprivileged user namespaces, which Debian 13 allows by default.
if [[ "$(sysctl -n kernel.unprivileged_userns_clone 2>/dev/null || echo 1)" != "1" \
   || "$(sysctl -n user.max_user_namespaces 2>/dev/null || echo 1)" == "0" ]]; then
  echo "ERROR: Unprivileged user namespaces are disabled; the SSH/SFTP account jail needs them." >&2
  exit 1
fi

# Ready-made programs, or the packages to build them.
build=false
programs_ready bin || build=true

echo "==> Installing base Debian packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=2 update
base_pkgs=(nginx "${php_pkgs[@]}" openssl acl quota e2fsprogs libsqlite3-0 nftables openssh-server openssh-sftp-server openssh-client bubblewrap logrotate cron ca-certificates curl restic git bind9-dnsutils)
if [[ "$ADIOS_PROFILE" == "full" ]]; then
  base_pkgs+=(mariadb-server postgresql pdns-server pdns-backend-sqlite3 postfix postfix-pcre postsrsd dovecot-imapd dovecot-pop3d pure-ftpd unbound dns-root-data podman "${project_pkgs[@]}")
fi
if $build; then base_pkgs+=("${build_pkgs[@]}"); fi
apt-get install -y --no-install-recommends "${base_pkgs[@]}"

if [[ "$ADIOS_PROFILE" == "full" ]]; then
  echo "==> Adding Rspamd's signed package repository (Debian's copy lags)..."
  # The key is trusted only if its fingerprint matches this pinned value.
  rspamd_fpr="3FA347D5E599BE4595CA2576FFA232EDBF21E25E"
  apt-get install -y --no-install-recommends gnupg
  install -d -m 0755 /etc/apt/keyrings
  key_tmp="$(mktemp)"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$key_tmp" https://rspamd.com/apt-stable/gpg.key
  key_fpr="$(gpg --show-keys --with-colons "$key_tmp" | awk -F: '$1 == "fpr" { print $10; exit }')"
  if [[ "$key_fpr" != "$rspamd_fpr" ]]; then
    rm -f "$key_tmp"
    echo "ERROR: Rspamd's signing key has fingerprint ${key_fpr:-none}, expected ${rspamd_fpr}." >&2
    exit 1
  fi
  gpg --dearmor < "$key_tmp" > /etc/apt/keyrings/rspamd.gpg
  rm -f "$key_tmp"
  chmod 0644 /etc/apt/keyrings/rspamd.gpg
  echo "deb [signed-by=/etc/apt/keyrings/rspamd.gpg] https://rspamd.com/apt-stable/ trixie main" > /etc/apt/sources.list.d/rspamd.list
  # Only Rspamd itself may come from that repository.
  cat > /etc/apt/preferences.d/adios-rspamd <<'PIN'
Package: *
Pin: origin rspamd.com
Pin-Priority: 1

Package: rspamd
Pin: origin rspamd.com
Pin-Priority: 990
PIN
  apt-get -o Acquire::Retries=2 update
  apt-get install -y --no-install-recommends rspamd redis-server dovecot-lmtpd dovecot-sieve dovecot-managesieved
fi

echo "==> Creating isolated panel & billing accounts..."
id -u adios-panel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin adios-panel
id -u adios-billing >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin adios-billing
id -u adios-webmail >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin adios-webmail
id -u adios-management >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin adios-management
id -u adios-guard >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin adios-guard
panel_uid="$(id -u adios-panel)"

echo "==> Installing AdiosPanel's programs..."
if $build; then bash deploy/build.sh bin; fi
install_programs bin
install_commands

install -d -m 0755 /etc/adios /etc/adios/tls /etc/adios/traffic /etc/adios/nginx-accounts /etc/adios/php-fpm /etc/nginx/adios-sites.d /etc/postfix/adios /etc/powerdns/adios-zones /etc/rspamd/local.d
install -d -m 0700 -o root -g root /var/lib/adios-agent /var/lib/adios-quota-agent
install -d -m 0700 -o adios-panel -g adios-panel /var/lib/adios-panel /var/lib/adios-account-id
install -d -m 0711 -o adios-panel -g adios-panel /var/lib/adios-web-access
# ACME HTTP-01 answers: written by the panel, read by the front web server.
install -d -m 0755 -o adios-panel -g adios-panel /var/lib/adios-acme /var/lib/adios-acme/.well-known /var/lib/adios-acme/.well-known/acme-challenge
install -d -m 0700 -o adios-billing -g adios-billing /var/lib/adios-billing
# Account backups (root-only) and the panel's incoming folder for migrations.
# Both must be on the same filesystem: the agent moves files, never copies.
install -d -m 0700 -o root -g root /var/backups/adios
# Off-server backups: settings, repository password and SSH key; restic's cache.
install -d -m 0700 -o root -g root /etc/adios/backup /etc/adios/backup/ssh /var/cache/adios-restic
install -d -m 0700 -o adios-panel -g adios-panel /var/backups/adios-incoming
# Front web server traffic log: root-owned, outside every home.
install -d -m 0750 -o root -g adm /var/log/adios-web
install -m 0644 deploy/logrotate/adios-web /etc/logrotate.d/adios-web

if [[ ! -f /var/lib/adios-account-id/identities.sqlite3 ]]; then
  runuser -u adios-panel -- /usr/local/bin/adios-account-id init -state /var/lib/adios-account-id -uid-range 40000-49999 -project-range 100000-109999
fi

# The server's own certificate, for the panel, Postfix and Dovecot. Self-signed
# until the panel gets one from a CA (hostname and panel addresses), which
# happens by itself once the hostname points to this server.
if [[ ! -f /etc/adios/management-chain.pem ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -subj "/CN=${fqdn}" \
    -keyout /etc/adios/management-key.pem \
    -out /etc/adios/management-chain.pem
  chmod 0600 /etc/adios/management-key.pem
fi

if [[ ! -f /etc/adios/guard.json ]]; then
  install -m 0640 -o root -g adios-guard deploy/guard.json.example /etc/adios/guard.json
fi

if [[ ! -f /etc/adios/agent.json ]]; then
  python3 - "$panel_uid" "$vol_uuid" "$ADIOS_HOME_BASE" "$ADIOS_PROFILE" <<'PY'
import json, os, sys
with open("deploy/agent.json.example", "r", encoding="utf-8") as f:
    pol = json.load(f)
pol["PanelUID"] = int(sys.argv[1])
pol["VolumeUUID"] = sys.argv[2]
pol["HomeBase"] = sys.argv[3]
# Sites listen on IPv6 too, unless the kernel has no IPv6 at all.
pol["CustomerIPv6"] = os.path.exists("/proc/net/if_inet6")
if sys.argv[4] == "web-only":
    # What is not installed is refused with a clear answer.
    for service in ("Databases", "Ftp", "Mail", "Dns", "Containers"):
        pol["Manage" + service] = False
with open("/etc/adios/agent.json", "w", encoding="utf-8") as f:
    json.dump(pol, f, indent=2)
PY
  chmod 0600 /etc/adios/agent.json
fi

if [[ "$ADIOS_PROFILE" == "full" ]]; then
  echo "==> Configuring DNS: PowerDNS with its embedded SQLite backend and DNSSEC..."
  # Unbound is only the spam filter's resolver and has a port of its own.
  # Its package starts it on port 53, which PowerDNS needs.
  install -m 0644 deploy/mail/unbound/adios-rspamd.conf /etc/unbound/unbound.conf.d/adios-rspamd.conf
  # Without working IPv6 (no default route), Unbound keeps waiting on IPv6
  # name servers and the spam filter's lookups time out.
  if ip -6 route show default 2>/dev/null | grep -q .; then
    rm -f /etc/unbound/unbound.conf.d/adios-no-ipv6.conf
  else
    printf 'server:\n  do-ip6: no\n' > /etc/unbound/unbound.conf.d/adios-no-ipv6.conf
  fi
  unbound-checkconf
  systemctl restart unbound.service
  # Debian's default backend reads BIND files, which pdnsutil cannot change.
  rm -f /etc/powerdns/pdns.d/bind.conf
  install -m 0640 -o root -g pdns deploy/dns/adios-pdns.conf /etc/powerdns/pdns.d/adios.conf
  install -d -m 0750 -o pdns -g pdns /var/lib/powerdns
  if [[ ! -s /var/lib/powerdns/adios.sqlite3 ]]; then
    runuser -u pdns -- python3 -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.executescript(open(sys.argv[2]).read()); c.commit()' \
      /var/lib/powerdns/adios.sqlite3 /usr/share/doc/pdns-backend-sqlite3/schema.sqlite3.sql
  fi
  systemctl restart pdns.service

  echo "==> Configuring webmail: Roundcube on port 2096..."
  echo "roundcube-core roundcube/dbconfig-install boolean true" | debconf-set-selections
  echo "roundcube-core roundcube/database-type select sqlite3" | debconf-set-selections
  apt-get install -y --no-install-recommends roundcube-core roundcube-sqlite3 roundcube-plugins
  # Webmail runs as its own user: its database, temporary files and logs.
  for d in /var/lib/dbconfig-common/sqlite3/roundcube /var/lib/roundcube/temp /var/log/roundcube; do
    install -d "$d" && chown -R adios-webmail:adios-webmail "$d"
  done
  if ! grep -q "AdiosPanel webmail" /etc/roundcube/config.inc.php 2>/dev/null; then
    des_key="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | cut -c1-24)"
    sed "s|@DES_KEY@|${des_key}|" deploy/webmail/config.inc.php > /etc/roundcube/config.inc.php
  fi
  chown root:adios-webmail /etc/roundcube/config.inc.php /etc/roundcube/debian-db-roundcube.php
  chmod 0640 /etc/roundcube/config.inc.php /etc/roundcube/debian-db-roundcube.php
  # Single sign-on from the panel: redeems the ticket adios-agent leaves in
  # /run/adios-webmail-sso and logs the mailbox in with Dovecot's master
  # login. Without a ticket the plugin does nothing at all.
  rc_plugins=/usr/share/roundcube/plugins
  [[ -d "$rc_plugins" ]] || rc_plugins=/var/lib/roundcube/plugins
  install -d -m 0755 "$rc_plugins/adios_sso"
  install -m 0644 deploy/webmail/plugins/adios_sso/adios_sso.php "$rc_plugins/adios_sso/adios_sso.php"
  install -m 0644 deploy/webmail/php-fpm-webmail.conf /etc/php/8.4/fpm/pool.d/adios-webmail.conf
  php-fpm8.4 -t
  systemctl restart php8.4-fpm.service

  echo "==> Configuring calendars and contacts: Radicale on port 2080..."
  apt-get install -y --no-install-recommends radicale
  # Nothing but the installer writes in here.
  install -d -m 0755 -o root -g root /etc/radicale
  install -m 0644 deploy/dav/config /etc/radicale/config
  # Dovecot checks the passwords now, over IMAP on loopback.
  rm -f /etc/radicale/adios-users
  install -d -m 0750 -o radicale -g radicale /var/lib/radicale /var/lib/radicale/collections
  install -d -m 0755 /etc/systemd/system/radicale.service.d
  install -m 0644 deploy/systemd/radicale.service.d/50-adios.conf /etc/systemd/system/radicale.service.d/50-adios.conf
  systemctl daemon-reload
  systemctl enable --now radicale.service

  echo "==> Configuring mail: Dovecot folders, Rspamd spam filter and its resolver..."
  install -d -m 0755 /etc/dovecot/sieve /etc/rspamd/adios /etc/rspamd/local.d /etc/rspamd/lua.local.d
  install -m 0644 deploy/mail/dovecot/99-adios.conf /etc/dovecot/conf.d/99-adios.conf
  install -m 0644 deploy/mail/dovecot/adios-spam.sieve /etc/dovecot/sieve/adios-spam.sieve
  sievec /etc/dovecot/sieve/adios-spam.sieve
  for f in options.inc settings.conf milter_headers.conf dkim_signing.conf; do
    install -m 0644 "deploy/mail/rspamd/local.d/$f" "/etc/rspamd/local.d/$f"
  done
  install -m 0644 deploy/mail/rspamd/lua.local.d/adios_senders.lua /etc/rspamd/lua.local.d/adios_senders.lua
  for m in user-allow user-block global-allow global-block global-block-ip dkim-selectors; do
    [[ -f "/etc/rspamd/adios/$m.map" ]] || printf '# AdiosPanel: managed by adios-agent\n' > "/etc/rspamd/adios/$m.map"
  done
  [[ -f /etc/dovecot/adios-sni.conf ]] || printf '# AdiosPanel: managed by adios-agent\n' > /etc/dovecot/adios-sni.conf
  # An earlier version gave Radicale a Dovecot auth socket of its own; it now
  # logs in to IMAP like a mail client, so the listener goes away again.
  rm -f /etc/dovecot/adios-dav.conf
  # Dovecot's authentication runs as the "dovecot" user, not as root, so the
  # mailbox passwords and the webmail master login have to be readable by
  # its group. Servers installed before this was fixed have a root-only
  # file and turn every mailbox login away, so repair the mode here too.
  [[ -f /etc/dovecot/adios-users ]] || install -m 0640 -o root -g dovecot /dev/null /etc/dovecot/adios-users
  chown root:dovecot /etc/dovecot/adios-users
  chmod 0640 /etc/dovecot/adios-users
  if [[ -f /etc/dovecot/adios-master ]]; then
    chown root:dovecot /etc/dovecot/adios-master
    chmod 0640 /etc/dovecot/adios-master
  fi
  # Postfix: hosted domains and mailboxes from the agent's maps, Rspamd,
  # Dovecot LMTP delivery, and logged-in sending on 587 and 465.
  bash deploy/mail/postfix.sh
  doveconf -n > /dev/null
  rspamadm configtest
  postfix check
  systemctl restart rspamd dovecot postfix

  echo "==> Configuring FTP: the panel's logins only, encrypted..."
  setup_ftp "$ADIOS_PUBLIC_IPS"
fi

# The panel's public addresses, for servers behind NAT (the Mail Doctor
# compares them with MX records). Interface addresses are found on their own.
if [[ -n "$ADIOS_PUBLIC_IPS" || ! -f /etc/adios/panel.env ]]; then
  if [[ -n "$ADIOS_PUBLIC_IPS" && ! "$ADIOS_PUBLIC_IPS" =~ ^[0-9A-Fa-f.:,]+$ ]]; then
    echo "ERROR: --public-ip takes IP addresses separated by commas." >&2
    exit 1
  fi
  printf 'ADIOS_PUBLIC_IPS=%s\n' "$ADIOS_PUBLIC_IPS" > /etc/adios/panel.env
  chmod 0644 /etc/adios/panel.env
fi

echo "==> Installing hardened systemd slices, sockets, and management proxy..."
install_units
install_web_config
own_postgres_tuning
systemctl reload-or-restart nginx.service
# The panel serves the WHM and DirectAdmin billing APIs itself (2087 and 2222).
systemctl enable --now adios-agent.socket adios-quota.socket adios-panel.socket adios-management-nginx.service adios-guard.service adios-db-watchdog.timer adios-usage.timer adios-logrotate.timer

echo "==> Applying initial §13 hardware auto-tuning..."
cores="$(nproc)"
runuser -u adios-panel -- python3 - "$cores" "$ram_mib" <<'PY'
import json, socket, sys
req = {
    "Action": "apply-host-tuning",
    "Owner": "root",
    "Profile": {
        "cpu_cores": int(sys.argv[1]),
        "total_ram_mib": int(sys.argv[2]),
        "disk_kind": "ssd",
        "active_accounts": 10,
        "enable_clamav": False,
        "host_databases": True,
    },
    "ApplyDatabases": True,
    "ApplySysctl": True,
    "Generation": 1,
}
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.settimeout(30)
    s.connect("/run/adios-agent.sock")
    s.sendall(json.dumps(req).encode())
    s.shutdown(socket.SHUT_WR)
    resp = json.loads(s.recv(65536).decode() or "{}")
    if not resp.get("ok"):
        # The server works without it, so the installation goes on.
        print(f"WARN: tuning was not applied ({resp.get('error')}). The reason: journalctl -u 'adios-agent@*' -n 20. The panel can apply it later.")
PY

echo "==> Making the first admin login..."
admin_password="${ADIOS_ADMIN_PASSWORD:-}"
shown_password="the one from ADIOS_ADMIN_PASSWORD"
if [[ -z "$admin_password" ]]; then
  admin_password="$(head -c 400 /dev/urandom | tr -dc 'a-km-zA-HJ-NP-Z2-9' | cut -c1-20)"
  shown_password="$admin_password   (shown only now)"
fi
# Through a pipe, so the password is in no process list.
printf '%s' "$admin_password" | runuser -u adios-panel -- \
  /usr/local/bin/adios-panel bootstrap -state /var/lib/adios-panel -username "$ADIOS_ADMIN_USER" -role admin -owner root > /dev/null

echo "==> Running post-install health verification..."
curl -kfsS https://127.0.0.1:2087/api/v1/health
echo ""
bash deploy/configure-upgrades.sh "$ADIOS_REBOOT_POLICY"
cat <<EOF

AdiosPanel is installed.

  Admins and resellers:  https://${fqdn}:2087
  Account owners:        https://${fqdn}:2083
  Login:                 ${ADIOS_ADMIN_USER}
  Password:              ${shown_password}

The first sign-in asks for two-factor authentication. Then, in the panel:
  1. Turn automatic certificates on (SSL). The server gets a trusted one as
     soon as ${fqdn} points here; until then browsers warn.
  2. Name your name servers (DNS), and add the first account.

Coming from cPanel, WHM or DirectAdmin? whmapi1, uapi and the scripts in
/scripts work here too, and FAMILIAR.md says where everything is.
EOF
