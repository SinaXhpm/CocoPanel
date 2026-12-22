#!/usr/bin/env bash
# One-command CocoPanel installer for a fresh, minimal Debian 13 (trixie)
# host, or a candidate platform from deploy/PLATFORMS.md. What differs per
# distribution is in deploy/platform.sh and deploy/platform-policy.json.
set -euo pipefail

COCO_PROFILE="full"     # full | web-only
COCO_HOME_BASE="/home"
COCO_PUBLIC_IPS=""
COCO_ADMIN_USER="admin"
COCO_REBOOT_POLICY=--manual-reboots
check_only=false
binary_dir=""

usage() {
  cat <<'EOF'
Usage: sudo bash deploy/install.sh [--check] [--bin-dir PATH] [--profile full|web-only] [--home-base /home] [--public-ip IP[,IP]] [--admin-user admin] [--scheduled-reboots|--fast-reboots]
--check runs preflight checks without changing the host. --bin-dir uses trusted prebuilt Linux binaries.
Requires a clean Debian 13 (trixie) host with ext4 + prjquota support on home storage;
deploy/home-volume.sh sets that up. Programs are taken from --bin-dir, or from bin/ when
deploy/build.sh has put them there, and are built here otherwise. Ubuntu 22.04,
24.04 and 26.04 LTS, AlmaLinux 10 and Rocky Linux 10 are untested candidates for --profile web-only
(see deploy/PLATFORMS.md); --fast-reboots is for Debian and Ubuntu only.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) check_only=true; shift ;;
    --bin-dir) binary_dir="${2:?--bin-dir requires a directory}"; shift 2 ;;
    --profile) COCO_PROFILE="${2:-}"; shift 2 ;;
    --home-base) COCO_HOME_BASE="${2:-}"; shift 2 ;;
    --public-ip) COCO_PUBLIC_IPS="${2:-}"; shift 2 ;;
    --admin-user) COCO_ADMIN_USER="${2:-}"; shift 2 ;;
    --scheduled-reboots|--fast-reboots) COCO_REBOOT_POLICY="$1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

# --bin-dir is relative to where the installer was started.
if [[ -n "$binary_dir" ]]; then
  binary_dir="$(cd "$binary_dir" && pwd)"
fi
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"
# shellcheck source=deploy/lib.sh
. deploy/lib.sh
# shellcheck source=deploy/platform.sh
. deploy/platform.sh
[[ "$COCO_PROFILE" == full || "$COCO_PROFILE" == web-only ]] || die "--profile is full or web-only."
for tool in python3 ss ip findmnt systemctl; do
  command -v "$tool" >/dev/null || { echo "Missing preflight command: $tool" >&2; exit 1; }
done
management_ips="$(python3 - "$COCO_PUBLIC_IPS" <<'PY'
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

echo "==> Running CocoPanel pre-flight checks..."

if [[ ! -r /etc/os-release ]]; then
  echo "ERROR: Cannot verify Debian 13 without /etc/os-release." >&2
  exit 1
else
  # shellcheck source=/dev/null
  . /etc/os-release
  if ! platform="$(coco_platform "${ID:-}" "${VERSION_ID:-}")"; then
    echo "ERROR: Debian 13 (trixie) required; found ID=${ID:-unknown} VERSION_ID=${VERSION_ID:-unknown}. deploy/PLATFORMS.md lists the candidate platforms." >&2
    exit 1
  fi
  coco_platform_load "$platform"
fi
# The checks for this distribution (nothing more on Debian 13).
coco_preflight "$COCO_PROFILE" || exit 1
# coco-fast-reboot knows Debian's and Ubuntu's kernel names only, and the
# maintenance setup refuses it elsewhere: say so now, not after installing.
if [[ "$COCO_REBOOT_POLICY" == --fast-reboots && "$coco_pkg" != apt ]]; then
  die "--fast-reboots is for Debian and Ubuntu; use --scheduled-reboots on ${PRETTY_NAME:-$platform}."
fi

# An installation that stopped before its end (a download that hung, a lost
# connection) leaves this file. Running the installer again goes on with it.
unfinished=/etc/coco/install-unfinished
again=false
if [[ -f "$unfinished" ]]; then
  first_profile="$(cat "$unfinished")"
  [[ "$first_profile" == "$COCO_PROFILE" ]] || die "The installation that stopped here used --profile ${first_profile}. Run it again with --profile ${first_profile}."
  again=true
  echo "An earlier run of the installer stopped before its end; this one goes on with it."
elif [[ -f /etc/coco/agent.json && -x /usr/local/bin/coco-panel ]]; then
  die "CocoPanel is installed here already. To bring it up to date: bash deploy/update.sh"
fi

# 1. Refuse to install over existing conflicting web, mail, DB, or panel stacks.
# A second run accepts what the first one installed.
for svc in nginx apache2 httpd lsws postfix exim4 dovecot pdns mariadb postgresql cpanel directadmin coco-panel; do
  case " nginx postfix dovecot pdns mariadb postgresql coco-panel " in
    *" $svc "*) ! $again || continue ;;
  esac
  if systemctl is-active --quiet "$svc" 2>/dev/null || [[ -f "/etc/systemd/system/${svc}.service" ]]; then
    echo "ERROR: Existing service detected ($svc). CocoPanel requires a clean server." >&2
    exit 1
  fi
done

for port in 80 443 2078 2080 2082 2083 2086 2087 2096 2222 21 25 465 587 993 4190 53 3306 5432; do
  if ! $again && ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then
    echo "ERROR: Required port ${port}/tcp is already in use." >&2
    exit 1
  fi
done

# 2. RAM, disk, FQDN hostname, PTR hint, IPv6, and time sync checks.
ram_mib="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo)"
min_ram_mib=1800
[[ "$COCO_PROFILE" == "web-only" ]] && min_ram_mib=900
if (( ram_mib < min_ram_mib )); then
  echo "ERROR: Insufficient RAM (${ram_mib} MiB < ${min_ram_mib} MiB required for ${COCO_PROFILE})." >&2
  exit 1
fi

free_gib="$(df -BG --output=avail "$COCO_HOME_BASE" | tail -n 1 | tr -dc '0-9')"
if (( free_gib < 8 )); then
  echo "ERROR: At least 8 GiB free disk space required on ${COCO_HOME_BASE} (found ${free_gib} GiB)." >&2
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

fstype="$(findmnt -no FSTYPE -T "$COCO_HOME_BASE")"
vol_uuid="$(findmnt -no UUID -T "$COCO_HOME_BASE")"
mount_opts="$(findmnt -no OPTIONS -T "$COCO_HOME_BASE")"
if [[ "$fstype" != "ext4" || -z "$vol_uuid" || "$mount_opts" != *prjquota* ]]; then
  cat >&2 <<EOF
ERROR: ${COCO_HOME_BASE} cannot limit the disk space of accounts: that takes ext4 with the mount option prjquota (found ${fstype}).
This sets it up, if ${COCO_HOME_BASE} is empty; run one of them and start again:
  bash deploy/home-volume.sh disk /dev/NAME     with an empty disk or partition
  bash deploy/home-volume.sh image 50           with 50 GiB of the system disk
EOF
  [[ -z "$coco_fs_hint" ]] || echo "$coco_fs_hint" >&2
  exit 1
fi

# The SSH/SFTP account jail (bubblewrap) and accounts' containers (Podman) run
# without privileges and need unprivileged user namespaces, which Debian 13
# allows by default. (EL's kernel has no kernel.unprivileged_userns_clone,
# only the second setting; Ubuntu's AppArmor limit is checked by
# coco_preflight.)
if [[ "$(sysctl -n kernel.unprivileged_userns_clone 2>/dev/null || echo 1)" != "1" \
   || "$(sysctl -n user.max_user_namespaces 2>/dev/null || echo 1)" == "0" ]]; then
  echo "ERROR: Unprivileged user namespaces are disabled; the SSH/SFTP account jail needs them." >&2
  exit 1
fi

# Ready-made programs: from --bin-dir, or from bin/ when deploy/build.sh put
# them there. Otherwise they are built here: on Debian 13 with Debian's
# packages, installed below; elsewhere with tools that are already here.
build=false
if [[ -n "$binary_dir" ]]; then
  programs_ready "$binary_dir" || die "--bin-dir ${binary_dir} needs every one of: ${coco_sbin[*]} ${coco_bin[*]}"
elif programs_ready bin; then
  binary_dir="$repo_root/bin"
else
  build=true
  binary_dir="$repo_root/bin"
  coco_use_build_tools
  if [[ "$platform" != debian-13 ]]; then
    coco_can_build || die "To build the programs here, install what that needs first: $coco_pkg_cmd ${coco_build_pkgs[*]}. Or use --bin-dir."
  fi
fi

if $check_only; then
  echo "Preflight passed for $fqdn ($COCO_PROFILE)."
  exit 0
fi

install -d -m 0755 /etc/coco
printf '%s\n' "$COCO_PROFILE" > "$unfinished"

if $build && [[ "$platform" != debian-13 ]]; then
  echo "==> Building the programs before changing system packages..."
  bash deploy/build.sh bin
  build=false
fi
if [[ "${need_ntp:-false}" == true ]]; then systemctl enable --now "$coco_ntp_unit" 2>/dev/null || true; fi
echo "==> Installing base $coco_label packages..."
# Packages that a stopped run left half set up.
if $again && [[ "$coco_pkg" == apt ]]; then DEBIAN_FRONTEND=noninteractive dpkg --configure -a; fi
coco_pkg_update
base_pkgs=("${coco_base_pkgs[@]}")
if [[ "$COCO_PROFILE" == "full" ]]; then
  base_pkgs+=("${coco_full_pkgs[@]}")
fi
# Only Debian 13 gets here with programs still to build (see above).
if $build; then base_pkgs+=("${coco_build_pkgs[@]}"); fi
coco_pkg_install "${base_pkgs[@]}"
coco_after_packages

if [[ "$COCO_PROFILE" == "full" ]]; then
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
  cat > /etc/apt/preferences.d/coco-rspamd <<'PIN'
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
id -u coco-panel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin coco-panel
id -u coco-billing >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin coco-billing
id -u coco-webmail >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin coco-webmail
id -u coco-management >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin coco-management
id -u coco-guard >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin coco-guard
panel_uid="$(id -u coco-panel)"

echo "==> Installing CocoPanel's programs..."
if $build; then bash deploy/build.sh bin; fi
# Programs, and the SSH/SFTP account jail's login shells.
install_programs "$binary_dir"
# The jail's SFTP server and /etc names on this distribution.
coco_configure_jail /usr/local/lib/coco/coco-jail
install_account_pam "deploy/pam/$coco_account_pam"
install_commands
install_wp_cli

install -d -m 0755 /etc/coco /etc/coco/tls /etc/coco/traffic /etc/coco/nginx-accounts /etc/coco/php-fpm /etc/nginx/coco-sites.d /etc/postfix/coco /etc/powerdns/coco-zones /etc/rspamd/local.d
install -d -m 0700 -o root -g root /var/lib/coco-agent /var/lib/coco-quota-agent
install -d -m 0700 -o coco-panel -g coco-panel /var/lib/coco-panel /var/lib/coco-account-id
install -d -m 0711 -o coco-panel -g coco-panel /var/lib/coco-web-access
# ACME HTTP-01 answers: written by the panel, read by the front web server.
install -d -m 0755 -o coco-panel -g coco-panel /var/lib/coco-acme /var/lib/coco-acme/.well-known /var/lib/coco-acme/.well-known/acme-challenge
install -d -m 0700 -o coco-billing -g coco-billing /var/lib/coco-billing
# Account backups (root-only) and the panel's incoming folder for migrations.
# Both must be on the same filesystem: the agent moves files, never copies.
install -d -m 0700 -o root -g root /var/backups/coco
# Where the administrator puts the null-route script (cmd/coco-agent/README.md).
install -d -m 0700 -o root -g root /etc/coco/hooks
# Off-server backups: settings, repository password and SSH key; restic's cache.
install -d -m 0700 -o root -g root /etc/coco/backup /etc/coco/backup/ssh /var/cache/coco-restic
install -d -m 0700 -o coco-panel -g coco-panel /var/backups/coco-incoming
# Front web server traffic log: root-owned, outside every home.
install -d -m 0750 -o root -g adm /var/log/coco-web
install -m 0644 "deploy/logrotate/$coco_logrotate" /etc/logrotate.d/coco-web

if [[ ! -f /var/lib/coco-account-id/identities.sqlite3 ]]; then
  runuser -u coco-panel -- /usr/local/bin/coco-account-id init -state /var/lib/coco-account-id -uid-range 40000-49999 -project-range 100000-109999
fi

# The server's own certificate, for the panel, Postfix and Dovecot. Self-signed
# until the panel gets one from a CA (hostname and panel addresses), which
# happens by itself once the hostname points to this server.
if [[ ! -f /etc/coco/management-chain.pem ]]; then
  names="DNS:$fqdn,IP:127.0.0.1"
  for address in $management_ips; do names+=",IP:$address"; done
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -addext "subjectAltName=$names" \
    -subj "/CN=${fqdn}" \
    -keyout /etc/coco/management-key.pem \
    -out /etc/coco/management-chain.pem
  chmod 0600 /etc/coco/management-key.pem
fi

if [[ ! -f /etc/coco/guard.json ]]; then
  install -m 0640 -o root -g coco-guard deploy/guard.json.example /etc/coco/guard.json
  # This distribution's guard settings, if it has any (none on Debian 13).
  python3 - "$platform" <<'PY'
import json, sys
with open("deploy/platform-policy.json", "r", encoding="utf-8") as f:
    override = json.load(f)[sys.argv[1]]["guard"]
if override:
    with open("/etc/coco/guard.json", "r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg.update(override)
    with open("/etc/coco/guard.json", "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
PY
fi

if [[ ! -f /etc/coco/agent.json ]]; then
  python3 - "$panel_uid" "$vol_uuid" "$COCO_HOME_BASE" "$COCO_PROFILE" "$platform" "${coco_nginx_version:-}" "${coco_systemd_version:-}" <<'PY'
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
    # No webmail, so no PHP service of its own to show either.
    pol["WebmailPhpUnit"] = ""
# This distribution's PHP, names and versions; Debian 13 has none.
with open("deploy/platform-policy.json", "r", encoding="utf-8") as f:
    pol.update(json.load(f)[sys.argv[5]]["agent"])
if sys.argv[6]:
    pol["NginxVersion"] = sys.argv[6]
if sys.argv[7]:
    pol["SystemdVersion"] = int(sys.argv[7])
with open("/etc/coco/agent.json", "w", encoding="utf-8") as f:
    json.dump(pol, f, indent=2)
PY
  chmod 0600 /etc/coco/agent.json
fi

if [[ "$COCO_PROFILE" == "full" ]]; then
  echo "==> Configuring DNS: PowerDNS with its embedded SQLite backend and DNSSEC..."
  # Unbound is only the spam filter's resolver and has a port of its own.
  # Its package starts it on port 53, which PowerDNS needs.
  install -m 0644 deploy/mail/unbound/coco-rspamd.conf /etc/unbound/unbound.conf.d/coco-rspamd.conf
  # Without working IPv6 (no default route), Unbound keeps waiting on IPv6
  # name servers and the spam filter's lookups time out.
  if ip -6 route show default 2>/dev/null | grep -q .; then
    rm -f /etc/unbound/unbound.conf.d/coco-no-ipv6.conf
  else
    printf 'server:\n  do-ip6: no\n' > /etc/unbound/unbound.conf.d/coco-no-ipv6.conf
  fi
  unbound-checkconf
  systemctl restart unbound.service
  # Debian's default backend reads BIND files, which pdnsutil cannot change.
  rm -f /etc/powerdns/pdns.d/bind.conf
  install -m 0640 -o root -g pdns deploy/dns/coco-pdns.conf /etc/powerdns/pdns.d/coco.conf
  install -d -m 0750 -o pdns -g pdns /var/lib/powerdns
  if [[ ! -s /var/lib/powerdns/coco.sqlite3 ]]; then
    runuser -u pdns -- python3 -c 'import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.executescript(open(sys.argv[2]).read()); c.commit()' \
      /var/lib/powerdns/coco.sqlite3 /usr/share/doc/pdns-backend-sqlite3/schema.sqlite3.sql
  fi
  systemctl restart pdns.service

  echo "==> Configuring webmail: Roundcube on port 2096..."
  echo "roundcube-core roundcube/dbconfig-install boolean true" | debconf-set-selections
  echo "roundcube-core roundcube/database-type select sqlite3" | debconf-set-selections
  apt-get install -y --no-install-recommends roundcube-core roundcube-sqlite3 roundcube-plugins
  # Webmail runs as its own user: its database, temporary files and logs.
  for d in /var/lib/dbconfig-common/sqlite3/roundcube /var/lib/roundcube/temp /var/log/roundcube; do
    install -d "$d" && chown -R coco-webmail:coco-webmail "$d"
  done
  if ! grep -q "CocoPanel webmail" /etc/roundcube/config.inc.php 2>/dev/null; then
    des_key="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | cut -c1-24)"
    sed "s|@DES_KEY@|${des_key}|" deploy/webmail/config.inc.php > /etc/roundcube/config.inc.php
  fi
  chown root:coco-webmail /etc/roundcube/config.inc.php /etc/roundcube/debian-db-roundcube.php
  chmod 0640 /etc/roundcube/config.inc.php /etc/roundcube/debian-db-roundcube.php
  # Single sign-on from the panel: redeems the ticket coco-agent leaves in
  # /run/coco-webmail-sso and logs the mailbox in with Dovecot's master
  # login. Without a ticket the plugin does nothing at all.
  rc_plugins=/usr/share/roundcube/plugins
  [[ -d "$rc_plugins" ]] || rc_plugins=/var/lib/roundcube/plugins
  install -d -m 0755 "$rc_plugins/coco_sso"
  install -m 0644 deploy/webmail/plugins/coco_sso/coco_sso.php "$rc_plugins/coco_sso/coco_sso.php"
  install -m 0644 deploy/webmail/php-fpm-webmail.conf /etc/php/8.4/fpm/pool.d/coco-webmail.conf
  php-fpm8.4 -t
  systemctl restart php8.4-fpm.service

  echo "==> Configuring calendars and contacts: Radicale on port 2080..."
  apt-get install -y --no-install-recommends radicale
  # Nothing but the installer writes in here.
  install -d -m 0755 -o root -g root /etc/radicale
  install -m 0644 deploy/dav/config /etc/radicale/config
  # Dovecot checks the passwords now, over IMAP on loopback.
  rm -f /etc/radicale/coco-users
  install -d -m 0750 -o radicale -g radicale /var/lib/radicale /var/lib/radicale/collections
  install -d -m 0755 /etc/systemd/system/radicale.service.d
  install -m 0644 deploy/systemd/radicale.service.d/50-coco.conf /etc/systemd/system/radicale.service.d/50-coco.conf
  systemctl daemon-reload
  systemctl enable --now radicale.service

  echo "==> Configuring mail: Dovecot folders, Rspamd spam filter and its resolver..."
  install -d -m 0755 /etc/dovecot/sieve /etc/rspamd/coco /etc/rspamd/local.d /etc/rspamd/lua.local.d
  install -m 0644 deploy/mail/dovecot/99-coco.conf /etc/dovecot/conf.d/99-coco.conf
  install -m 0644 deploy/mail/dovecot/coco-spam.sieve /etc/dovecot/sieve/coco-spam.sieve
  sievec /etc/dovecot/sieve/coco-spam.sieve
  for f in options.inc settings.conf milter_headers.conf dkim_signing.conf; do
    install -m 0644 "deploy/mail/rspamd/local.d/$f" "/etc/rspamd/local.d/$f"
  done
  install -m 0644 deploy/mail/rspamd/lua.local.d/coco_senders.lua /etc/rspamd/lua.local.d/coco_senders.lua
  for m in user-allow user-block global-allow global-block global-block-ip dkim-selectors; do
    [[ -f "/etc/rspamd/coco/$m.map" ]] || printf '# CocoPanel: managed by coco-agent\n' > "/etc/rspamd/coco/$m.map"
  done
  [[ -f /etc/dovecot/coco-sni.conf ]] || printf '# CocoPanel: managed by coco-agent\n' > /etc/dovecot/coco-sni.conf
  # An earlier version gave Radicale a Dovecot auth socket of its own; it now
  # logs in to IMAP like a mail client, so the listener goes away again.
  rm -f /etc/dovecot/coco-dav.conf
  # Dovecot's authentication runs as the "dovecot" user, not as root, so the
  # mailbox passwords and the webmail master login have to be readable by
  # its group. Servers installed before this was fixed have a root-only
  # file and turn every mailbox login away, so repair the mode here too.
  [[ -f /etc/dovecot/coco-users ]] || install -m 0640 -o root -g dovecot /dev/null /etc/dovecot/coco-users
  chown root:dovecot /etc/dovecot/coco-users
  chmod 0640 /etc/dovecot/coco-users
  if [[ -f /etc/dovecot/coco-master ]]; then
    chown root:dovecot /etc/dovecot/coco-master
    chmod 0640 /etc/dovecot/coco-master
  fi
  # Postfix: hosted domains and mailboxes from the agent's maps, Rspamd,
  # Dovecot LMTP delivery, and logged-in sending on 587 and 465.
  bash deploy/mail/postfix.sh
  doveconf -n > /dev/null
  rspamadm configtest
  postfix check
  systemctl restart rspamd dovecot postfix

  echo "==> Configuring FTP: the panel's logins only, encrypted..."
  setup_ftp "$COCO_PUBLIC_IPS"
fi

# The panel's public addresses, for servers behind NAT (the Mail Doctor
# compares them with MX records). Interface addresses are found on their own.
if [[ -n "$COCO_PUBLIC_IPS" || ! -f /etc/coco/panel.env ]]; then
  printf 'COCO_PUBLIC_IPS=%s\n' "$COCO_PUBLIC_IPS" > /etc/coco/panel.env
  chmod 0644 /etc/coco/panel.env
fi
# The panel's forms suggest this distribution's PHP for new sites where it
# is not the panel's built-in 8.4.
if [[ -n "$coco_panel_php" ]]; then
  install -d -m 0755 /etc/systemd/system/coco-panel.service.d
  printf '[Service]\nEnvironment=COCO_DEFAULT_PHP=%s\n' "$coco_panel_php" > /etc/systemd/system/coco-panel.service.d/50-coco-platform.conf
fi

echo "==> Installing hardened systemd slices, sockets, and management proxy..."
install_units
# install_web_config also runs coco_configure_host before it checks nginx:
# older nginx and the guard's groups (nothing on Debian 13).
install_web_config
coco_open_ports
own_postgres_tuning
# The drop-ins coco_configure_host may have written.
systemctl daemon-reload
systemctl reload-or-restart nginx.service
# The panel serves the WHM and DirectAdmin billing APIs itself (2087 and 2222).
systemctl enable --now coco-agent.socket coco-quota.socket coco-panel.socket coco-management-nginx.service coco-guard.service coco-usage.timer coco-logrotate.timer coco-firewall.service coco-countries.timer
if [[ "$COCO_PROFILE" == "full" ]]; then systemctl enable --now coco-db-watchdog.timer; fi

echo "==> Applying initial §13 hardware auto-tuning..."
cores="$(nproc)"
runuser -u coco-panel -- python3 - "$cores" "$ram_mib" "$COCO_PROFILE" <<'PY'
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
    s.connect("/run/coco-agent.sock")
    s.sendall(json.dumps(req).encode())
    s.shutdown(socket.SHUT_WR)
    resp = json.loads(s.recv(65536).decode() or "{}")
    if not resp.get("ok"):
        # The server works without it, so the installation goes on.
        print(f"WARN: tuning was not applied ({resp.get('error')}). The reason: journalctl -u 'coco-agent@*' -n 20. The panel can apply it later.")
PY

echo "==> Making the first admin login..."
admin_password="${COCO_ADMIN_PASSWORD:-}"
shown_password="the one from COCO_ADMIN_PASSWORD"
if [[ -z "$admin_password" ]]; then
  admin_password="$(head -c 400 /dev/urandom | tr -dc 'a-km-zA-HJ-NP-Z2-9' | cut -c1-20)"
  shown_password="$admin_password   (shown only now)"
fi
# Through a pipe, so the password is in no process list. A login that a
# stopped run made, and nobody used, gets this password.
made="$(printf '%s' "$admin_password" | runuser -u coco-panel -- \
  /usr/local/bin/coco-panel bootstrap -state /var/lib/coco-panel -username "$COCO_ADMIN_USER" -role admin -owner root -again)"
[[ "$made" != *'"password":"kept"'* ]] || shown_password="the one it had: it was in use already"

echo "==> Running post-install health verification..."
curl -kfsS https://127.0.0.1:2087/api/v1/health
echo ""
bash deploy/configure-upgrades.sh "$COCO_REBOOT_POLICY"
rm -f "$unfinished"
cat <<EOF

CocoPanel is installed.

  Admins and resellers:  https://${fqdn}:2087
  Account owners:        https://${fqdn}:2083
  Login:                 ${COCO_ADMIN_USER}
  Password:              ${shown_password}

The first sign-in asks for two-factor authentication. Then, in the panel:
  1. Turn automatic certificates on (SSL). The server gets a trusted one as
     soon as ${fqdn} points here; until then browsers warn.
  2. Name your name servers (DNS), and add the first account.

Coming from cPanel, WHM or DirectAdmin? whmapi1, uapi and the scripts in
/scripts work here too, and FAMILIAR.md says where everything is.

Until ${fqdn} points here, the panel is also at these addresses, with the
server's own certificate (compare its fingerprint below with your browser's):
EOF
for address in $management_ips; do
  if [[ "$address" == *:* ]]; then address="[$address]"; fi
  echo "  https://$address:2087/"
done
echo "  https://127.0.0.1:2087/   (on the server itself)"
openssl x509 -in /etc/coco/management-chain.pem -noout -fingerprint -sha256
if $coco_candidate; then
  echo "NOTE: ${PRETTY_NAME:-$platform} is a candidate platform that has not been tested yet. deploy/PLATFORMS.md lists what to check before hosting customers."
fi
