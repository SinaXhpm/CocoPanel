#!/usr/bin/env bash
# Live test of `deploy/configure-upgrades.sh --fast-reboots` in a virtual
# machine with a kernel of its own. Run as root on Debian 13 with /dev/kvm and
# the packages qemu-system-x86 debootstrap fdisk:
#
#   bash lab/fast_reboot_vm.sh [MIRROR]
#
# The machine starts an old kernel, gets the newest one from the setup script,
# and restarts three times: fast, as usual because the boot menu was changed,
# and fast into a start that does not find its disk.
set -euo pipefail
# With mounts of its own: a copy of one in another service's view would keep
# the disk in use after `umount`.
[[ -n "${OWN_MOUNTS:-}" ]] || exec env OWN_MOUNTS=1 unshare --mount --propagation private bash "$0" "$@"
cd "$(dirname "$0")/.."
mirror="${1:-http://deb.debian.org/debian}"
security="${mirror%/debian}/debian-security"
[[ "$mirror" != *deb.debian.org* ]] || security=http://security.debian.org/debian-security
work="${WORK:-/var/tmp/adios-fast-reboot}"
disk="$work/disk.img" root="$work/root"
mkdir -p "$root"
loop=""
unmount() {
  ! mountpoint -q "$root" || umount -R "$root"
  if [[ -n "$loop" ]]; then
    e2fsck -fp "${loop}p1" > "$work/fsck.log" || (( $? == 1 ))
    losetup -d "$loop"
  fi
  loop=""
}
trap unmount EXIT

if [[ ! -f "$work/ready" ]]; then
  echo "==> Making the machine's disk..."
  rm -f "$disk"
  truncate -s 8G "$disk"
  echo 'start=2048, type=83, bootable' | sfdisk -q "$disk"
  loop="$(losetup --show -fP "$disk")"
  mkfs.ext4 -q "${loop}p1"
  mount "${loop}p1" "$root"
  debootstrap --variant=minbase --include=systemd-sysv,dbus,iproute2,ca-certificates,python3,openssl,curl,udev trixie "$root" "$mirror" > "$work/debootstrap.log"
  printf 'deb %s trixie main\ndeb %s trixie-updates main\ndeb %s trixie-security main\n' "$mirror" "$mirror" "$security" > "$root/etc/apt/sources.list"
  echo force-unsafe-io > "$root/etc/dpkg/dpkg.cfg.d/fast"  # a disk image of a test
  for d in dev proc sys; do mount --rbind "/$d" "$root/$d"; mount --make-rslave "$root/$d"; done
  in_root() { chroot "$root" env DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8 "$@"; }
  in_root apt-get -qq update
  old="$(in_root apt-cache search --names-only '^linux-image-6\.[0-9.]+\+deb13-amd64$' | awk '{print $1}' | sort -V | head -n 1)"
  in_root apt-get -qq install -y --no-install-recommends "$old" grub-pc reboot-notifier unattended-upgrades > "$work/apt.log" 2>&1
  echo "${old#linux-image-}" > "$root/etc/old-kernel"
  echo "UUID=$(blkid -s UUID -o value "${loop}p1") / ext4 errors=remount-ro 0 1" > "$root/etc/fstab"
  sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX="console=ttyS0,115200"/' "$root/etc/default/grub"
  in_root grub-install --target=i386-pc "$loop" > "$work/grub.log" 2>&1
  in_root update-grub >> "$work/grub.log" 2>&1
  printf '[Match]\nName=en* eth*\n[Network]\nDHCP=yes\n' > "$root/etc/systemd/network/lan.network"
  rm -f "$root/etc/resolv.conf"; echo "nameserver 10.0.2.3" > "$root/etc/resolv.conf"
  echo vm > "$root/etc/hostname"
  in_root systemctl -q enable systemd-networkd.service systemd-networkd-wait-online.service
  in_root apt-get clean
  unmount
  touch "$work/ready"
fi

echo "==> Putting the test into it..."
cp --sparse=always "$disk" "$work/run.img"
loop="$(losetup --show -fP "$work/run.img")"
mount "${loop}p1" "$root"
cp -r deploy "$root/opt/deploy"
# A login prompt on the console would cut off what the test writes there.
ln -sf /dev/null "$root/etc/systemd/system/serial-getty@ttyS0.service"
cat > "$root/opt/stage.sh" <<'STAGE'
#!/bin/bash
# Runs at every start of the machine and leads to the next one.
set -euo pipefail
exec > /dev/ttyS0 2>&1
trap 'echo "TEST failed at line $LINENO of stage $stage"; systemctl --no-block poweroff' ERR
stage=$(( $(cat /opt/stage 2>/dev/null || echo 0) + 1 )); echo "$stage" > /opt/stage
runs="$(uname -r)"; old="$(cat /etc/old-kernel)"
echo "TEST stage $stage runs $runs"
is() { [[ "$1" == "$2" ]] || { echo "TEST expected '$2', got '$1'"; false; }; }
no() { if "$@"; then echo "TEST not expected: $*"; false; fi; }
case $stage in
  1)
    is "$runs" "$old"
    bash /opt/deploy/configure-upgrades.sh --fast-reboots
    test -e /run/reboot-required
    adios-fast-reboot --check
    is "$(cat /sys/kernel/kexec_loaded)" 0
    # What the nightly restart asks for: upgrades that ended today, and a panel
    # that answers.
    openssl req -x509 -newkey rsa:2048 -nodes -keyout /run/key -out /run/cert -days 2 -subj /CN=vm 2>/dev/null
    mkdir -p /run/web/api/v1; echo ok > /run/web/api/v1/health
    systemd-run -q --unit=panel python3 -c 'import http.server as h, ssl, os; os.chdir("/run/web"); s=h.HTTPServer(("127.0.0.1",2087), h.SimpleHTTPRequestHandler); c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/run/cert","/run/key"); s.socket=c.wrap_socket(s.socket, server_side=True); s.serve_forever()'
    sleep 2
    touch /run/adios-apt-upgrade-start; sleep 1; mkdir -p /var/lib/apt/periodic; touch /var/lib/apt/periodic/upgrade-stamp
    echo "TEST restart: fast"
    systemctl start adios-maintenance-reboot.service
    journalctl -b -u adios-maintenance-reboot.service -o cat | grep "Restarting without"
    ;;
  2)
    is "$(linux-version compare "$runs" gt "$old" && echo newer)" newer
    grep -q " panic=30" /proc/cmdline
    no test -e /run/reboot-required
    cp /etc/default/grub /opt/grub; echo 'GRUB_DEFAULT=1' >> /etc/default/grub
    no adios-fast-reboot --check
    echo "TEST restart: usual"
    adios-fast-reboot
    ;;
  3)
    no grep -q "panic=" /proc/cmdline
    cp /opt/grub /etc/default/grub
    sed 's/root=UUID=[^ ]*/root=UUID=00000000-0000-4000-8000-000000000000/' /proc/cmdline > /run/cmdline
    mount --bind /run/cmdline /proc/cmdline
    echo "TEST restart: fast, without its disk"
    adios-fast-reboot
    ;;
  4)
    no grep -q "panic=" /proc/cmdline
    echo "TEST done"
    systemctl --no-block poweroff
    ;;
esac
STAGE
cat > "$root/etc/systemd/system/stage.service" <<'UNIT'
[Unit]
After=network-online.target multi-user.target
Wants=network-online.target
[Service]
Type=exec
ExecStart=/bin/bash /opt/stage.sh
[Install]
WantedBy=multi-user.target
UNIT
ln -sf ../stage.service "$root/etc/systemd/system/multi-user.target.wants/stage.service"
unmount

echo "==> Starting the machine..."
timeout 420 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1536 -nographic \
  -drive "file=$work/run.img,format=raw,if=virtio,cache=unsafe" -nic user,model=virtio < /dev/null |
  python3 -u -c '
import re, sys, time
start, hardware, left, went, seen = time.monotonic(), 0, None, "", []
out = open(sys.argv[1], "w")
for raw in sys.stdin.buffer:
    line, now = raw.decode("utf-8", "replace").rstrip(), time.monotonic() - start
    print(f"{now:7.1f} {line}", file=out, flush=True)
    hardware += "SeaBIOS (version" in line
    if m := re.search(r"TEST (.*)", line):
        text = m[1]
        if text.startswith("restart: "):
            left, went = now, text
        elif text.startswith("stage ") and left:
            text += f"; {now - left:.1f} s after \"{went}\""
        seen.append((text.split(" runs ")[0], hardware))
        print(f"{text} [{hardware} hardware starts]", flush=True)
    elif re.search(r"No fast restart|A usual restart|Restarting without|A fast restart would|^Kernel tracking|^E: |^Err:|^Setting up linux-image|Rebooting automatically", line):
        print("  " + line, flush=True)
want = [("stage 1", 1), ("restart: fast", 1), ("stage 2", 1), ("restart: usual", 1), ("stage 3", 2),
        ("restart: fast, without its disk", 2), ("stage 4", 3), ("done", 3)]
if seen != want:
    sys.exit(f"FAIL: expected {want}\nthe console is in {sys.argv[1]}")
print("PASS: fast restart into the new kernel, usual restart when needed, back by itself after a failed one")
' "$work/console.log"
