#!/usr/bin/env bash
# Brings an installed server to the version in this repository: programs,
# systemd units, the panel's web server, and the FTP server's settings.
# Accounts, their files, mail, databases and all settings stay as they are.
#
#   git pull && sudo bash deploy/update.sh [--bin-dir PATH]
#
# Programs come from --bin-dir, which has to have those of this version, or
# from bin/ when deploy/build.sh made them for it, and are built here
# otherwise. If a step fails or the panel does not answer afterwards, the old
# version comes back.
set -euo pipefail

binary_dir=
while (( $# )); do
  case "$1" in
    --bin-dir) binary_dir="$(cd "${2:?--bin-dir requires a directory}" && pwd)"; shift 2 ;;
    -h | --help) echo "Usage: sudo bash deploy/update.sh [--bin-dir PATH]"; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done
cd "$(dirname "$0")/.."
# shellcheck source=deploy/lib.sh
. deploy/lib.sh
# shellcheck source=deploy/platform.sh
. deploy/platform.sh
[[ "$(id -u)" -eq 0 ]] || die "run this as root."
[[ ! -f /etc/coco/install-unfinished ]] || die "The installation has not finished. Run it again to finish it: bash deploy/install.sh --profile $(cat /etc/coco/install-unfinished)"
[[ -f /etc/coco/agent.json && -x /usr/local/bin/coco-panel ]] || die "CocoPanel is not installed here; use deploy/install.sh."
# shellcheck source=/dev/null
. /etc/os-release
platform="$(coco_platform "${ID:-}" "${VERSION_ID:-}")" ||
  die "this version of CocoPanel does not know ${PRETTY_NAME:-this distribution}. deploy/PLATFORMS.md lists those it runs on."
coco_platform_load "$platform"
[[ -z "$binary_dir" ]] || programs_ready "$binary_dir" || die "--bin-dir ${binary_dir} needs every one of: ${coco_sbin[*]} ${coco_bin[*]}"

# Packages that came with a later version than the one installed here. Only
# the full profile has the FTP server, containers and the tools for projects.
wanted=("${coco_php_pkgs[@]}")
[[ -n "$coco_full_blocker" || ! -x /usr/sbin/pure-ftpd ]] || wanted+=("${container_pkgs[@]}" "${project_pkgs[@]}")
mapfile -t missing < <(coco_pkg_missing "${wanted[@]}")
if (( ${#missing[@]} )); then
  echo "==> Installing packages this version adds: ${missing[*]}"
  if coco_pkg_update && coco_pkg_install "${missing[@]}"; then
    # The accounts' PHP has new extensions after a reload.
    systemctl try-reload-or-restart 'coco-fpm-*.service' || true
  else
    echo "WARN: they could not be installed; apps, containers and PHP extensions that need them do not work until '$coco_pkg_cmd ${missing[*]}' succeeds. The update goes on." >&2
  fi
fi

# This server's nginx, which the web configuration has to suit.
coco_read_versions || die "the update stopped before changing CocoPanel."

if [[ -z "$binary_dir" ]]; then
  binary_dir=bin
  # bin/ may be left from an earlier version: only what is newer than the
  # sources counts.
  newest="$(find cmd crates internal billing go.mod Cargo.lock -type f -printf '%T@\n' | sort -n | tail -n 1)"
  if ! programs_ready bin || [[ "$(stat -c %Y bin/coco-panel)" -lt "${newest%.*}" ]]; then
    coco_use_build_tools
    if ! coco_can_build; then
      coco_pkg_update
      coco_pkg_install "${coco_build_pkgs[@]}"
    fi
    bash deploy/build.sh bin
  fi
fi

# The files an update replaces, by the names they are kept under.
replaced=(/usr/local/lib/coco/coco-jail /etc/coco/management-nginx.conf /etc/nginx/coco-panel-{paths,names}.conf
  /etc/nginx/conf.d/coco-{customer-routes,guard,default}.conf)
for p in "${coco_sbin[@]}"; do replaced+=("/usr/local/sbin/$p"); done
for p in "${coco_bin[@]}" coco-sftp-shell coco-jail-shell; do replaced+=("/usr/local/bin/$p"); done
for p in deploy/systemd/*.{slice,socket,service,timer}; do replaced+=("/etc/systemd/system/${p##*/}"); done
previous=/usr/local/lib/coco/previous
rm -rf "$previous"
install -d -m 0700 "$previous"
for f in "${replaced[@]}"; do [[ ! -f "$f" ]] || cp -p "$f" "$previous/${f##*/}"; done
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
# Puts back what was there. A file that came with the new version goes.
take_back() {
  trap - EXIT
  trap '' HUP INT TERM
  set +e
  echo "The new version does not work here; putting the old one back..." >&2
  local f
  for f in "${replaced[@]}"; do
    if [[ -f "$previous/${f##*/}" ]]; then
      cp -p --remove-destination "$previous/${f##*/}" "$f"
    else
      rm -f "$f"
    fi
  done
  restart
  answers || echo "WARN: the panel does not answer with the old version either." >&2
  die "the update failed and was taken back. The lines above, or 'journalctl -u coco-panel -u coco-management-nginx -n 50', say why."
}

echo "==> Installing the new version..."
# Whatever stops the script from here on, a failed step, Ctrl+C or a lost
# connection, must not leave half of each version.
trap take_back EXIT
install_programs "$binary_dir"
coco_configure_jail /usr/local/lib/coco/coco-jail
install_commands
install_units
install_web_config
own_postgres_tuning
/usr/sbin/nginx -t -c /etc/coco/management-nginx.conf
restart
if ! answers; then
  echo "The panel does not answer." >&2
  take_back
fi
trap - EXIT
systemctl reload-or-restart nginx.service
if [[ -x /usr/sbin/pure-ftpd ]]; then
  # shellcheck source=/dev/null
  [[ ! -r /etc/coco/panel.env ]] || . /etc/coco/panel.env
  setup_ftp "${COCO_PUBLIC_IPS:-}"
fi
install_wp_cli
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
# Only now: it runs the new coco-agent at every SSH login of an account, once
# the files below name it.
# deploy/platform.sh names the file of a distribution that has its own.
install_account_pam "deploy/pam/${coco_account_pam:-coco-account}"
echo "==> Bringing the accounts' files up to date..."
# The web server and service files this version writes for each account.
# What stays the same is not restarted.
if ! /usr/local/sbin/coco-agent -reconcile >/dev/null; then
  echo "Some accounts still have the files of the old version; the lines above say why. Their sites keep running. To try again: /usr/local/sbin/coco-agent -reconcile" >&2
fi
echo "CocoPanel is up to date. The old programs and a copy of the panel's data are in $previous and $panel_copy."
