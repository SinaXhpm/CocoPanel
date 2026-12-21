#!/usr/bin/env bash
# Brings an installed server to the version in this repository: programs,
# systemd units, the panel's web server, and the FTP server's settings.
# Accounts, their files, mail, databases and all settings stay as they are.
#
#   git pull && sudo bash deploy/update.sh
#
# Programs come from bin/ when deploy/build.sh made them for this version,
# and are built here otherwise. If the panel does not answer afterwards, the
# old programs come back.
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=deploy/lib.sh
. deploy/lib.sh
[[ "$(id -u)" -eq 0 ]] || die "run this as root."
[[ ! -f /etc/coco/install-unfinished ]] || die "The installation has not finished. Run it again to finish it: bash deploy/install.sh --profile $(cat /etc/coco/install-unfinished)"
[[ -f /etc/coco/agent.json && -x /usr/local/bin/coco-panel ]] || die "CocoPanel is not installed here; use deploy/install.sh."

# Packages that came with a later version than the one installed here. Only
# the full profile has the FTP server, containers and the tools for projects.
wanted=("${php_pkgs[@]}")
[[ ! -x /usr/sbin/pure-ftpd ]] || wanted+=("${container_pkgs[@]}" "${project_pkgs[@]}")
mapfile -t missing < <(missing_pkgs "${wanted[@]}")
if (( ${#missing[@]} )); then
  echo "==> Installing packages this version adds: ${missing[*]}"
  if apt-get -o Acquire::Retries=2 update &&
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"; then
    # The accounts' PHP has new extensions after a reload.
    systemctl try-reload-or-restart 'coco-fpm-*.service' || true
  else
    echo "WARN: they could not be installed; apps, containers and PHP extensions that need them do not work until 'apt-get install ${missing[*]}' succeeds. The update goes on." >&2
  fi
fi

# bin/ may be left from an earlier version: only what is newer than the
# sources counts.
newest="$(find cmd crates internal billing go.mod Cargo.lock -type f -printf '%T@\n' | sort -n | tail -n 1)"
if ! programs_ready bin || [[ "$(stat -c %Y bin/coco-panel)" -lt "${newest%.*}" ]]; then
  if ! { command -v cargo && command -v go && pkg-config --exists sqlite3; } >/dev/null 2>&1; then
    apt-get -o Acquire::Retries=2 update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${build_pkgs[@]}"
  fi
  bash deploy/build.sh bin
fi

previous=/usr/local/lib/coco/previous
install -d -m 0700 "$previous"
for p in "${coco_sbin[@]}"; do [[ ! -f "/usr/local/sbin/$p" ]] || cp -p "/usr/local/sbin/$p" "$previous/$p"; done
for p in "${coco_bin[@]}"; do [[ ! -f "/usr/local/bin/$p" ]] || cp -p "/usr/local/bin/$p" "$previous/$p"; done
cp -p /etc/coco/management-nginx.conf "$previous/management-nginx.conf"
# The panel's data, as the old version can read it.
panel_copy="/var/lib/coco-panel/before-update.sqlite3"
rm -f "$panel_copy"
runuser -u coco-panel -- /usr/local/bin/coco-panel backup-db -state /var/lib/coco-panel -dest "$panel_copy"

# The panel and its web server; the agent starts anew for every request.
restart() {
  systemctl daemon-reload
  systemctl restart coco-panel.socket coco-agent.socket coco-quota.socket
  systemctl stop coco-panel.service
  systemctl restart coco-management-nginx.service
  ! systemctl is-active --quiet coco-guard.service || systemctl restart coco-guard.service
}
answers() {
  local i
  for i in {1..20}; do
    curl -kfsS -m 10 https://127.0.0.1:2087/api/v1/health >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

echo "==> Installing the new version..."
install_programs bin
install_commands
install_units
install_web_config
own_postgres_tuning
/usr/sbin/nginx -t -c /etc/coco/management-nginx.conf
restart
if ! answers; then
  echo "The panel does not answer; putting the old programs back..." >&2
  for p in "${coco_sbin[@]}"; do [[ ! -f "$previous/$p" ]] || install -m 0755 "$previous/$p" "/usr/local/sbin/$p"; done
  for p in "${coco_bin[@]}"; do [[ ! -f "$previous/$p" ]] || install -m 0755 "$previous/$p" "/usr/local/bin/$p"; done
  install -m 0644 "$previous/management-nginx.conf" /etc/coco/management-nginx.conf
  restart
  answers || true
  die "the update failed and was taken back. 'journalctl -u coco-panel -u coco-management-nginx -n 50' says why."
fi
systemctl reload-or-restart nginx.service
if [[ -x /usr/sbin/pure-ftpd ]]; then
  # shellcheck source=/dev/null
  [[ ! -r /etc/coco/panel.env ]] || . /etc/coco/panel.env
  setup_ftp "${COCO_PUBLIC_IPS:-}"
fi
# Laravel Octane's program, on servers whose administrator installed it.
if [[ -e /usr/local/lib/coco/frankenphp ]]; then
  bash deploy/frankenphp/frankenphp.sh ||
    echo "WARN: FrankenPHP is not the version this one was made with; Laravel projects with Octane run on the old one. To try again: bash deploy/frankenphp/frankenphp.sh" >&2
fi
# An earlier version gave containers units of their own; now they are apps.
for unit in /etc/systemd/system/coco-ctr-*.service; do
  [[ -e "$unit" ]] || continue
  echo "Removing ${unit##*/}: containers are apps now; set it up again there."
  systemctl disable --now "${unit##*/}" || true
  rm -f "$unit"
done
echo "==> Bringing the accounts' files up to date..."
# The web server and service files this version writes for each account.
# What stays the same is not restarted.
if ! /usr/local/sbin/coco-agent -reconcile >/dev/null; then
  echo "Some accounts still have the files of the old version; the lines above say why. Their sites keep running. To try again: /usr/local/sbin/coco-agent -reconcile" >&2
fi
echo "CocoPanel is up to date. The old programs and a copy of the panel's data are in $previous and $panel_copy."
