#!/usr/bin/env bash
# Install CocoPanel's package and kernel maintenance policy: Debian's, or a
# candidate platform's from deploy/platform.sh.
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

assets="$(cd "$(dirname "$0")/upgrades" && pwd)"
# shellcheck source=deploy/platform.sh
. "$assets/../platform.sh"
. /etc/os-release
if ! platform="$(coco_platform "${ID:-}" "${VERSION_ID:-}")"; then
  echo "Debian 13 (trixie) is required. deploy/PLATFORMS.md lists the candidate platforms." >&2
  exit 1
fi
coco_platform_load "$platform"
if ! $check && (( EUID != 0 )); then
  echo "Run as root to install the maintenance policy." >&2
  exit 1
fi

if [[ "$coco_pkg" == dnf ]]; then
  # dnf-automatic installs the updates; dnf needs-restarting and grubby
  # decide whether the reboot timer may restart the host.
  packages=(dnf-automatic dnf-plugins-core)
  if [[ "$reboots" == fast ]]; then
    # coco-fast-reboot knows Debian's and Ubuntu's kernel and initrd names
    # only; on EL it would always fall back to a usual reboot.
    echo "Fast reboots are set up on Debian and Ubuntu only. Use --scheduled-reboots." >&2
    exit 1
  fi
  if systemd-detect-virt --quiet --container; then
    echo "Container detected. The host manages the kernel."
    if [[ "$reboots" != manual ]]; then
      echo "Configure scheduled kernel reboots on the container host." >&2
      exit 1
    fi
  else
    packages+=(grubby)
    echo "Kernel packages: kernel from the enabled repositories. Reboot policy: $reboots."
  fi
  if $check; then
    # DNF may refresh its metadata cache; nothing is installed.
    for package in "${packages[@]}"; do
      rpm -q "$package" >/dev/null 2>&1 || dnf -q list --available "$package" >/dev/null
    done
    echo "Available: ${packages[*]}."
    exit
  fi
  coco_pkg_install "${packages[@]}"
  install -D -m 0644 "$assets/dnf-automatic.conf" /etc/coco/dnf-automatic.conf
  install -D -m 0644 "$assets/dnf-automatic-install.service.conf" /etc/systemd/system/dnf-automatic-install.service.d/50-coco.conf
  install -D -m 0644 "$assets/apt-daily-upgrade.timer.conf" /etc/systemd/system/dnf-automatic-install.timer.d/50-coco.conf
  install -D -m 0644 "$assets/reboot-el10.conf" /etc/systemd/system/coco-maintenance-reboot.service.d/50-coco.conf
  timers=(dnf-automatic-install.timer)
else
  packages=(unattended-upgrades curl)
  if systemd-detect-virt --quiet --container; then
    echo "Container detected. The host manages the kernel."
    if [[ "$reboots" != manual ]]; then
      echo "Configure scheduled kernel reboots on the container host." >&2
      exit 1
    fi
  else
    release="$(uname -r)"
    kernel="${COCO_KERNEL_METAPACKAGE:-}"
    if [[ -z "$kernel" ]]; then
      kernel="$(coco_kernel_package "$release")" || exit 1
    fi
    if [[ ! "$kernel" =~ $coco_kernel_re ]]; then
      echo "Expected a $coco_label linux-image flavor metapackage." >&2
      exit 1
    fi
    packages+=("$kernel" "$coco_reboot_marker_pkg" kexec-tools)
    echo "Kernel tracking package: $kernel. Reboot policy: $reboots."
  fi

  if $check; then
    apt-config -c "$assets/$coco_upgrade_policy" dump >/dev/null
    apt-get --simulate install --no-upgrade --no-install-recommends "${packages[@]}"
    exit
  fi

  export DEBIAN_FRONTEND=noninteractive
  apt-get -o Acquire::Retries=2 update
  apt-get install -y --no-upgrade --no-install-recommends "${packages[@]}"
  install -m 0644 "$assets/$coco_upgrade_policy" /etc/apt/apt.conf.d/90coco-upgrades
  for unit in apt-daily.timer apt-daily-upgrade.timer apt-daily-upgrade.service; do
    install -D -m 0644 "$assets/$unit.conf" "/etc/systemd/system/$unit.d/50-coco.conf"
  done
  timers=(apt-daily.timer apt-daily-upgrade.timer)
fi
install -m 0644 "$assets"/coco-maintenance-reboot.{service,timer} /etc/systemd/system/
install -m 0755 "$assets/coco-fast-reboot" /usr/local/sbin/coco-fast-reboot
fast=/etc/systemd/system/coco-maintenance-reboot.service.d/50-fast.conf
if [[ "$reboots" == fast ]]; then
  install -D -m 0644 "$assets/coco-maintenance-reboot.fast.conf" "$fast"
else
  rm -f "$fast"
fi
systemctl daemon-reload
systemctl enable "${timers[@]}"
systemctl restart "${timers[@]}"
if [[ "$reboots" != manual ]]; then
  systemctl enable --now coco-maintenance-reboot.timer
else
  systemctl disable --now coco-maintenance-reboot.timer
fi
