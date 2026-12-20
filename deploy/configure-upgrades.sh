#!/usr/bin/env bash
# Install AdiosPanel's Debian package and kernel maintenance policy.
set -euo pipefail

check=false
reboots=manual
for arg in "$@"; do
  case "$arg" in
    --check) check=true ;;
    --scheduled-reboots) reboots=scheduled ;;
    --fast-reboots) reboots=fast ;;
    --manual-reboots) reboots=manual ;;
    *) echo "Usage: bash deploy/configure-upgrades.sh [--check] [--manual-reboots|--scheduled-reboots|--fast-reboots]" >&2; exit 2 ;;
  esac
done

. /etc/os-release
if [[ "$ID" != debian || "${VERSION_CODENAME:-}" != trixie ]]; then
  echo "Debian 13 (trixie) is required." >&2
  exit 1
fi
if ! $check && (( EUID != 0 )); then
  echo "Run as root to install the maintenance policy." >&2
  exit 1
fi

assets="$(cd "$(dirname "$0")/upgrades" && pwd)"
packages=(unattended-upgrades curl)
if systemd-detect-virt --quiet --container; then
  echo "Container detected. The host manages the kernel."
  if [[ "$reboots" != manual ]]; then
    echo "Configure scheduled kernel reboots on the container host." >&2
    exit 1
  fi
else
  release="$(uname -r)"
  kernel="${ADIOS_KERNEL_METAPACKAGE:-}"
  if [[ -z "$kernel" ]]; then
    if [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+(\+deb[0-9]+(\.[0-9]+)?|-[0-9]+)-([a-z][a-z0-9-]*)$ ]] &&
       [[ "$(dpkg-query -W -f='${db:Status-Status}' "linux-image-$release" 2>/dev/null)" == installed ]]; then
      kernel="linux-image-${BASH_REMATCH[3]}"
    else
      echo "Could not identify the Debian kernel flavor. Set ADIOS_KERNEL_METAPACKAGE to its tracking package." >&2
      exit 1
    fi
  fi
  if [[ ! "$kernel" =~ ^linux-image-[a-z][a-z0-9-]*$ ]]; then
    echo "Expected a Debian linux-image flavor metapackage." >&2
    exit 1
  fi
  packages+=("$kernel" reboot-notifier kexec-tools)
  echo "Kernel tracking package: $kernel. Reboot policy: $reboots."
fi

if $check; then
  apt-config -c "$assets/90adios-upgrades" dump >/dev/null
  apt-get --simulate install --no-upgrade --no-install-recommends "${packages[@]}"
  exit
fi

export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=2 update
apt-get install -y --no-upgrade --no-install-recommends "${packages[@]}"
install -m 0644 "$assets/90adios-upgrades" /etc/apt/apt.conf.d/
for unit in apt-daily.timer apt-daily-upgrade.timer apt-daily-upgrade.service; do
  install -D -m 0644 "$assets/$unit.conf" "/etc/systemd/system/$unit.d/50-adios.conf"
done
install -m 0644 "$assets"/adios-maintenance-reboot.{service,timer} /etc/systemd/system/
install -m 0755 "$assets/adios-fast-reboot" /usr/local/sbin/adios-fast-reboot
fast=/etc/systemd/system/adios-maintenance-reboot.service.d/50-fast.conf
if [[ "$reboots" == fast ]]; then
  install -D -m 0644 "$assets/adios-maintenance-reboot.fast.conf" "$fast"
else
  rm -f "$fast"
fi
systemctl daemon-reload
systemctl enable apt-daily.timer apt-daily-upgrade.timer
systemctl restart apt-daily.timer apt-daily-upgrade.timer
if [[ "$reboots" != manual ]]; then
  systemctl enable --now adios-maintenance-reboot.timer
else
  systemctl disable --now adios-maintenance-reboot.timer
fi
