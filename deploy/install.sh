#!/usr/bin/env bash
# One-command AdiosPanel installer for a fresh, minimal Debian 13 (trixie)
# host, or a candidate platform from deploy/PLATFORMS.md. What differs per
# distribution is in deploy/platform.sh and deploy/platform-policy.json.
set -euo pipefail

ADIOS_PROFILE="full"     # full | web-only
ADIOS_HOME_BASE="/home"
ADIOS_PUBLIC_IPS=""
ADIOS_ADMIN_USER="admin"
ADIOS_REBOOT_POLICY=--manual-reboots
check_only=false
binary_dir=""

usage() {
  cat <<'EOF'
Usage: sudo bash deploy/install.sh [--check] [--bin-dir PATH] [--profile full|web-only] [--home-base /home] [--public-ip IP[,IP]] [--admin-user admin] [--scheduled-reboots]
--check runs preflight checks without changing the host. --bin-dir uses trusted prebuilt Linux binaries.
Requires a clean Debian 13 (trixie) host with ext4 + prjquota support on home storage. Ubuntu 22.04,
24.04 and 26.04 LTS, AlmaLinux 10 and Rocky Linux 10 are untested candidates for --profile web-only
(see deploy/PLATFORMS.md).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) check_only=true; shift ;;
    --bin-dir) binary_dir="${2:?--bin-dir requires a directory}"; shift 2 ;;
    --profile) ADIOS_PROFILE="${2:-}"; shift 2 ;;
    --home-base) ADIOS_HOME_BASE="${2:-}"; shift 2 ;;
    --public-ip) ADIOS_PUBLIC_IPS="${2:-}"; shift 2 ;;
    --admin-user) ADIOS_ADMIN_USER="${2:-}"; shift 2 ;;
    --scheduled-reboots) ADIOS_REBOOT_POLICY=--scheduled-reboots; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

case "$ADIOS_PROFILE" in full|web-only) ;; *) echo "Invalid --profile. Choose full or web-only." >&2; exit 2 ;; esac
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=deploy/platform.sh
. "$repo_root/deploy/platform.sh"
rust_bins=(adios-agent adios-quota-agent adios-guard)
go_bins=(adios-panel adios-billing adios-account-id adios-web-access adios-fpm-plan adios-backup adios-files)
if [[ -n "$binary_dir" ]]; then
  binary_dir="$(cd "$binary_dir" && pwd)"
  for name in "${rust_bins[@]}" "${go_bins[@]}"; do
    [[ -f "$binary_dir/$name" && -x "$binary_dir/$name" ]] || { echo "Missing executable: $binary_dir/$name" >&2; exit 1; }
  done
else
  for tool in go cargo rustc cc; do
    command -v "$tool" >/dev/null || { echo "Missing build tool: $tool. Install the project toolchain or use --bin-dir." >&2; exit 1; }
  done
fi
for tool in python3 ss ip findmnt systemctl; do
  command -v "$tool" >/dev/null || { echo "Missing preflight command: $tool" >&2; exit 1; }
done
management_ips="$(python3 - "$ADIOS_PUBLIC_IPS" <<'PY'
import ipaddress, sys
try:
    for raw in sys.argv[1].split(",") if sys.argv[1] else []:
        ip = ipaddress.ip_address(raw)
        if ip.is_unspecified or ip.is_multicast or "%" in raw:
            raise ValueError()
        print(ip)
except ValueError:
    sys.exit("Invalid --public-ip. Supply comma-separated IPv4 or IPv6 addresses.")
PY
)"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: deploy/install.sh must run as root." >&2
  exit 1
fi

echo "==> Running AdiosPanel pre-flight checks..."

if [[ ! -r /etc/os-release ]]; then
  echo "ERROR: Cannot verify Debian 13 without /etc/os-release." >&2
  exit 1
else
  # shellcheck source=/dev/null
  . /etc/os-release
  if ! platform="$(adios_platform "${ID:-}" "${VERSION_ID:-}")"; then
    echo "ERROR: Debian 13 (trixie) required; found ID=${ID:-unknown} VERSION_ID=${VERSION_ID:-unknown}. deploy/PLATFORMS.md lists the candidate platforms." >&2
    exit 1
  fi
  adios_platform_load "$platform"
fi
# The checks for this distribution (nothing more on Debian 13).
adios_preflight "$ADIOS_PROFILE" || exit 1

# 1. Refuse to install over existing conflicting web, mail, DB, or panel stacks.
for svc in nginx apache2 httpd lsws postfix exim4 dovecot pdns mariadb postgresql cpanel directadmin adios-panel; do
  if systemctl is-active --quiet "$svc" 2>/dev/null || [[ -f "/etc/systemd/system/${svc}.service" ]]; then
    echo "ERROR: Existing service detected ($svc). AdiosPanel requires a clean server." >&2
    exit 1
  fi
done

for port in 80 443 2083 2087 2222 25 465 587 993 4190 53 3306 5432; do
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
if [[ ! "$fqdn" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z0-9-]+$ ]]; then
  echo "ERROR: Set a valid FQDN hostname first (hostnamectl set-hostname panel.example.com)." >&2
  exit 1
fi

if ! timedatectl status 2>/dev/null | grep -qiE "System clock synchronized:\s*yes|NTP service:\s*active"; then
  echo "WARN: NTP time sync is not active yet."
  need_ntp=true
fi

if ip -6 route show default 2>/dev/null | grep -q .; then
  echo "OK: IPv6 default route detected."
else
  echo "INFO: No IPv6 default route detected (IPv4-only mode)."
fi

fstype="$(findmnt -no FSTYPE -T "$ADIOS_HOME_BASE")"
vol_uuid="$(findmnt -no UUID -T "$ADIOS_HOME_BASE")"
mount_opts="$(findmnt -no OPTIONS -T "$ADIOS_HOME_BASE")"
if [[ "$fstype" != "ext4" || -z "$vol_uuid" ]]; then
  echo "ERROR: ${ADIOS_HOME_BASE} must live on ext4 with a valid UUID (found ${fstype})." >&2
  [[ -z "$adios_fs_hint" ]] || echo "$adios_fs_hint" >&2
  exit 1
fi
if [[ "$mount_opts" != *prjquota* ]]; then
  echo "ERROR: Mount option prjquota missing on ${ADIOS_HOME_BASE}; enable project quota in /etc/fstab before installing." >&2
  exit 1
fi

# The SSH/SFTP account jail (bubblewrap) runs without privileges and needs
# unprivileged user namespaces, which Debian 13 allows by default. (EL's
# kernel has no kernel.unprivileged_userns_clone, only the second setting;
# Ubuntu's AppArmor limit is checked by adios_preflight.)
if [[ "$(sysctl -n kernel.unprivileged_userns_clone 2>/dev/null || echo 1)" != "1" \
   || "$(sysctl -n user.max_user_namespaces 2>/dev/null || echo 1)" == "0" ]]; then
  echo "ERROR: Unprivileged user namespaces are disabled; the SSH/SFTP account jail needs them." >&2
  exit 1
fi

if $check_only; then
  echo "Preflight passed for $fqdn ($ADIOS_PROFILE)."
  exit 0
fi
cd "$repo_root"
if [[ -z "$binary_dir" ]]; then
  echo "==> Building binaries before changing system packages..."
  cargo build --workspace --release --locked
  binary_dir="$repo_root/target/release"
  for cmd in "${go_bins[@]}"; do
    CGO_ENABLED=0 go build -o "$binary_dir/$cmd" "./cmd/$cmd"
  done
fi
if [[ "${need_ntp:-false}" == true ]]; then systemctl enable --now "$adios_ntp_unit" 2>/dev/null || true; fi
echo "==> Installing base $adios_label packages..."
adios_pkg_update
base_pkgs=("${adios_base_pkgs[@]}")
if [[ "$ADIOS_PROFILE" == "full" ]]; then
  base_pkgs+=("${adios_full_pkgs[@]}")
fi
adios_pkg_install "${base_pkgs[@]}"
adios_after_packages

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

echo "==> Installing binaries..."
for cmd in "${rust_bins[@]}"; do
  install -m 0755 "$binary_dir/$cmd" "/usr/local/sbin/$cmd"
done
for cmd in "${go_bins[@]}"; do
  install -m 0755 "$binary_dir/$cmd" "/usr/local/bin/$cmd"
done
# SSH/SFTP account jail: login shells for SFTP-only and jailed-shell accounts.
install -d -m 0755 /usr/local/lib/adios
install -m 0755 deploy/jail/adios-jail /usr/local/lib/adios/adios-jail
adios_configure_jail /usr/local/lib/adios/adios-jail
install -m 0755 deploy/jail/adios-sftp-shell /usr/local/bin/adios-sftp-shell
install -m 0755 deploy/jail/adios-jail-shell /usr/local/bin/adios-jail-shell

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
install -m 0644 "deploy/logrotate/$adios_logrotate" /etc/logrotate.d/adios-web

if [[ ! -f /var/lib/adios-account-id/identities.sqlite3 ]]; then
  runuser -u adios-panel -- /usr/local/bin/adios-account-id init -state /var/lib/adios-account-id -uid-range 40000-49999 -project-range 100000-109999
fi

# The server's own certificate, for the panel, Postfix and Dovecot. Self-signed
# until the panel gets one from a CA (hostname and panel addresses), which
# happens by itself once the hostname points to this server.
if [[ ! -f /etc/adios/management-chain.pem ]]; then
  names="DNS:$fqdn,IP:127.0.0.1"
  for address in $management_ips; do names+=",IP:$address"; done
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -addext "subjectAltName=$names" \
    -subj "/CN=${fqdn}" \
    -keyout /etc/adios/management-key.pem \
    -out /etc/adios/management-chain.pem
  chmod 0600 /etc/adios/management-key.pem
fi

if [[ ! -f /etc/adios/guard.json ]]; then
  install -m 0640 -o root -g adios-guard deploy/guard.json.example /etc/adios/guard.json
  # This distribution's guard settings, if it has any (none on Debian 13).
  python3 - "$platform" <<'PY'
import json, sys
with open("deploy/platform-policy.json", "r", encoding="utf-8") as f:
    override = json.load(f)[sys.argv[1]]["guard"]
if override:
    with open("/etc/adios/guard.json", "r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg.update(override)
    with open("/etc/adios/guard.json", "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
PY
fi

if [[ ! -f /etc/adios/agent.json ]]; then
  python3 - "$panel_uid" "$vol_uuid" "$ADIOS_HOME_BASE" "$ADIOS_PROFILE" "$platform" "${adios_nginx_version:-}" "${adios_systemd_version:-}" <<'PY'
import json, os, sys
with open("deploy/agent.json.example", "r", encoding="utf-8") as f:
    pol = json.load(f)
pol["PanelUID"] = int(sys.argv[1])
pol["VolumeUUID"] = sys.argv[2]
pol["HomeBase"] = sys.argv[3]
# Sites listen on IPv6 too, unless the kernel has no IPv6 at all.
pol["CustomerIPv6"] = os.path.exists("/proc/net/if_inet6")
if sys.argv[4] == "web-only":
    for service in ("Databases", "Ftp", "Mail", "Dns", "Containers"):
        pol["Manage" + service] = False
# This distribution's PHP, names and versions; Debian 13 has none.
with open("deploy/platform-policy.json", "r", encoding="utf-8") as f:
    pol.update(json.load(f)[sys.argv[5]]["agent"])
if sys.argv[6]:
    pol["NginxVersion"] = sys.argv[6]
if sys.argv[7]:
    pol["SystemdVersion"] = int(sys.argv[7])
with open("/etc/adios/agent.json", "w", encoding="utf-8") as f:
    json.dump(pol, f, indent=2)
PY
  chmod 0600 /etc/adios/agent.json
fi

if [[ "$ADIOS_PROFILE" == "full" ]]; then
  echo "==> Configuring DNS: PowerDNS with its embedded SQLite backend and DNSSEC..."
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
  install -m 0644 deploy/webmail/php-fpm-webmail.conf /etc/php/8.4/fpm/pool.d/adios-webmail.conf
  php-fpm8.4 -t
  systemctl restart php8.4-fpm.service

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
  install -m 0644 deploy/mail/unbound/adios-rspamd.conf /etc/unbound/unbound.conf.d/adios-rspamd.conf
  # Without working IPv6 (no default route), Unbound keeps waiting on IPv6
  # name servers and the spam filter's lookups time out.
  if ip -6 route show default 2>/dev/null | grep -q .; then
    rm -f /etc/unbound/unbound.conf.d/adios-no-ipv6.conf
  else
    printf 'server:\n  do-ip6: no\n' > /etc/unbound/unbound.conf.d/adios-no-ipv6.conf
  fi
  [[ -f /etc/dovecot/adios-sni.conf ]] || printf '# AdiosPanel: managed by adios-agent\n' > /etc/dovecot/adios-sni.conf
  # Postfix: hosted domains and mailboxes from the agent's maps, Rspamd,
  # Dovecot LMTP delivery, and logged-in sending on 587 and 465.
  bash deploy/mail/postfix.sh
  unbound-checkconf
  doveconf -n > /dev/null
  rspamadm configtest
  postfix check
  systemctl restart unbound rspamd dovecot postfix
fi

# The panel's public addresses, for servers behind NAT (the Mail Doctor
# compares them with MX records). Interface addresses are found on their own.
if [[ -n "$ADIOS_PUBLIC_IPS" || ! -f /etc/adios/panel.env ]]; then
  printf 'ADIOS_PUBLIC_IPS=%s\n' "$ADIOS_PUBLIC_IPS" > /etc/adios/panel.env
  chmod 0644 /etc/adios/panel.env
fi
# The panel's forms suggest this distribution's PHP for new sites where it
# is not the panel's built-in 8.4.
if [[ -n "$adios_panel_php" ]]; then
  install -d -m 0755 /etc/systemd/system/adios-panel.service.d
  printf '[Service]\nEnvironment=ADIOS_DEFAULT_PHP=%s\n' "$adios_panel_php" > /etc/systemd/system/adios-panel.service.d/50-adios-platform.conf
fi

echo "==> Installing hardened systemd slices, sockets, and management proxy..."
install -m 0644 deploy/systemd/*.slice deploy/systemd/*.socket deploy/systemd/*.service deploy/systemd/*.timer /etc/systemd/system/
# Core host services rank below customer processes for the OOM killer.
# (Debian's postgresql@.service already sets its own, lower value.)
for svc in mariadb.service nginx.service postfix@.service dovecot.service pdns.service unbound.service rspamd.service redis-server.service; do
  install -d -m 0755 "/etc/systemd/system/${svc}.d"
  install -m 0644 deploy/systemd/oom/50-adios-oom.conf "/etc/systemd/system/${svc}.d/50-adios-oom.conf"
done
install -m 0644 deploy/nginx/adios-management.conf /etc/adios/management-nginx.conf
install -m 0644 deploy/nginx/adios-customer-routes.conf /etc/nginx/conf.d/adios-customer-routes.conf
install -m 0644 deploy/nginx/adios-guard.conf /etc/nginx/conf.d/adios-guard.conf
# Our default server replaces Debian's welcome site.
rm -f /etc/nginx/sites-enabled/default
install -m 0644 deploy/nginx/adios-default.conf /etc/nginx/conf.d/adios-default.conf
[[ -e /proc/net/if_inet6 ]] || sed -i '/listen \[::\]/d' /etc/nginx/conf.d/adios-default.conf
# Older nginx, the guard's groups and the firewall (nothing on Debian 13).
adios_configure_host
nginx -t -c /etc/nginx/nginx.conf
systemctl reload-or-restart nginx.service
systemctl daemon-reload
# The panel serves the WHM and DirectAdmin billing APIs itself (2087 and 2222).
systemctl enable --now adios-agent.socket adios-quota.socket adios-panel.socket adios-management-nginx.service adios-guard.service adios-usage.timer adios-logrotate.timer adios-firewall.service adios-countries.timer
if [[ "$ADIOS_PROFILE" == "full" ]]; then systemctl enable --now adios-db-watchdog.timer; fi

echo "==> Applying initial §13 hardware auto-tuning..."
cores="$(nproc)"
runuser -u adios-panel -- python3 - "$cores" "$ram_mib" "$ADIOS_PROFILE" <<'PY'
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
        "host_databases": sys.argv[3] == "full",
    },
    "ApplyDatabases": sys.argv[3] == "full",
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
        raise SystemExit(f"Auto-tuning warning: {resp}")
PY

if [[ -n "${ADIOS_ADMIN_PASSWORD:-}" ]]; then
  echo "==> Bootstrapping admin login from ADIOS_ADMIN_PASSWORD..."
  runuser -u adios-panel -- env ADIOS_PANEL_PASSWORD="$ADIOS_ADMIN_PASSWORD" \
    /usr/local/bin/adios-panel bootstrap -state /var/lib/adios-panel -username "$ADIOS_ADMIN_USER" -role admin -owner root
else
  echo "INFO: Run 'sudo -u adios-panel ADIOS_PANEL_PASSWORD=... /usr/local/bin/adios-panel bootstrap -state /var/lib/adios-panel -username ${ADIOS_ADMIN_USER} -role admin -owner root' to set your initial admin password."
fi

echo "==> Running post-install health verification..."
curl -kfsS https://127.0.0.1:2087/api/v1/health
echo ""
bash deploy/configure-upgrades.sh "$ADIOS_REBOOT_POLICY"
echo "AdiosPanel installed successfully. Admin recovery URL: https://${fqdn}:2087"
for address in $management_ips; do
  if [[ "$address" == *:* ]]; then address="[$address]"; fi
  echo "Direct management URL: https://$address:2087/"
done
echo "Local management URL (on the server): https://127.0.0.1:2087/"
openssl x509 -in /etc/adios/management-chain.pem -noout -fingerprint -sha256
if $adios_candidate; then
  echo "NOTE: ${PRETTY_NAME:-$platform} is a candidate platform that has not been tested yet. deploy/PLATFORMS.md lists what to check before hosting customers."
fi
