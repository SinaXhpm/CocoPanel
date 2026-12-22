#!/usr/bin/env bash
# Checks deploy/home-volume.sh: which volumes it takes and refuses, and what
# it does to /etc/fstab. The system commands it calls are replaced by stubs
# and /etc/fstab by a file in a temporary folder, the only place it writes to;
# lab/quota_smoke.py checks the quotas themselves. Needs bash and awk (Git
# Bash on Windows works). Run: bash lab/home_volume_sh_test.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
work="$(mktemp -d)"
[[ -n "$work" ]] || exit 1
trap 'rm -rf -- "$work"' EXIT
failed=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failed=1; }
eq() { if [[ "$1" == "$2" ]]; then pass "$3"; else fail "$3"; printf '  got:  %s\n  want: %s\n' "$1" "$2"; fi; }
has() { if [[ "$1" == *"$2"* ]]; then pass "$3"; else fail "$3"; printf '  got: %s\n' "$1"; fi; }

mkdir "$work/bin" "$work/etc" "$work/boot"
tr -d '\r' < deploy/home-volume.sh | sed "s|/etc/fstab|$work/etc/fstab|g; s|/boot/config-|$work/boot/config-|g; s|/lib/modules/|$work/modules/|g" > "$work/home-volume.sh"
stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$work/bin/$1"; chmod +x "$work/bin/$1"; }
stub id 'echo 0'
stub uname 'echo 6.12.0-test'
stub systemctl 'echo "systemctl $*" >> "$WORK/calls"'
stub mountpoint '[[ -n "$(cat "$WORK/mounted")" ]]'
# "$WORK/mounted" holds the type and options the volume is mounted with.
stub findmnt 'read -r type opts < "$WORK/mounted"
case "$2" in FSTYPE) echo "$type" ;; OPTIONS) echo "$opts" ;; SOURCE) echo /dev/mapper/vg-home ;; esac'
stub umount 'echo "umount $*" >> "$WORK/calls"; [[ ! -e "$WORK/busy" ]] || exit 32; : > "$WORK/mounted"'
# Mounting turns quotas on when fstab asks for them and the kernel has them.
stub mount 'echo "mount $*" >> "$WORK/calls"
if grep -q "[[:space:]]$1[[:space:]].*prjquota" "$WORK/etc/fstab"; then
  [[ ! -e "$WORK/no-mount" ]] || exit 32
  if [[ -e "$WORK/no-quota" ]]; then echo "xfs rw,noquota"; else echo "xfs rw,nodev,nosuid,prjquota"; fi > "$WORK/mounted"
else
  echo "xfs rw,relatime,noquota" > "$WORK/mounted"
fi'

fstab='# made by the installer
UUID=11111111-0000-4000-8000-000000000001 /     xfs  defaults 0 0
#/dev/old /home xfs defaults 0 0
/dev/mapper/vg-home /home xfs defaults,nodev 0 0
UUID=22222222-0000-4000-8000-000000000002 none swap defaults 0 0'
want='# made by the installer
UUID=11111111-0000-4000-8000-000000000001 /     xfs  defaults 0 0
#/dev/old /home xfs defaults 0 0
/dev/mapper/vg-home /home xfs defaults,nodev,nosuid,prjquota 0 0
UUID=22222222-0000-4000-8000-000000000002 none swap defaults 0 0'

# run MOUNTED [ARGUMENT...]: the script on a fresh system; $out, $rc, $calls.
flags=()
run() {
  local f
  rm -f "$work/busy" "$work/no-mount" "$work/no-quota" "$work/etc/fstab.before-xfs-quotas"
  for f in "${flags[@]}"; do : > "$work/$f"; done
  printf '%s\n' "$fstab" > "$work/etc/fstab"
  printf '%s' "$1" > "$work/mounted"
  [[ -z "$1" ]] || echo >> "$work/mounted"
  : > "$work/calls"
  shift
  out="$(WORK="$work" PATH="$work/bin:$PATH" bash "$work/home-volume.sh" "$@" 2>&1)"
  rc=$?
  calls="$(grep -v systemctl "$work/calls" | paste -sd ';')"
}
now() { cat "$work/etc/fstab"; }
off="xfs rw,relatime,attr2,inode64,noquota"

echo "== an XFS /home"
run "$off" xfs
eq "$rc $calls" "0 umount /home;mount /home" "is mounted anew"
eq "$(now)" "$want" "only its line in fstab changes"
eq "$(cat "$work/etc/fstab.before-xfs-quotas")" "$fstab" "the old fstab is kept"
has "$out" "ready, with all its files" "says so"
has "$(cat "$work/mounted")" prjquota "has its quotas"

echo "CONFIG_XFS_QUOTA=y" > "$work/boot/config-6.12.0-test"
flags=(busy)
run "$off" xfs
eq "$rc $calls" "0 umount /home" "in use: is left mounted"
eq "$(now)" "$want" "in use: fstab has the option for the next start"
has "$out" "Restart the server" "in use: asks for a restart"
has "$out" "fstab.before-xfs-quotas back" "in use: names the way back"
out="$(WORK="$work" PATH="$work/bin:$PATH" bash "$work/home-volume.sh" xfs 2>&1)"
eq "$(now)" "$want" "a second run before the restart: fstab stays"
eq "$(cat "$work/etc/fstab.before-xfs-quotas")" "$fstab" "a second run before the restart: so does the old one"
has "$out" "Restart the server" "a second run before the restart: asks again"
rm -f "$work/busy"
out="$(WORK="$work" PATH="$work/bin:$PATH" bash "$work/home-volume.sh" xfs 2>&1)"
has "$out" "ready, with all its files" "a second run once it is free: is mounted anew"

for f in no-mount no-quota; do
  flags=("$f")
  run "$off" xfs
  eq "$rc" 1 "$f: fails"
  eq "$(now)" "$fstab" "$f: fstab is as it was"
  eq "$(cat "$work/mounted")" "xfs rw,relatime,noquota" "$f: is mounted as it was"
  has "$out" "everything is as it was before" "$f: says so"
done
flags=()

echo "== refused, with nothing changed"
untouched() { eq "$rc [$calls]" "1 []" "$1: refused"; eq "$(now)" "$fstab" "$1: fstab is untouched"; has "$out" "$2" "$1: says why"; }
echo "# CONFIG_XFS_QUOTA is not set" > "$work/boot/config-6.12.0-test"
run "$off" xfs; untouched "a kernel without XFS quotas" "no quotas for XFS"
rm -f "$work/boot/config-6.12.0-test"
run "xfs rw,inode64,usrquota,grpquota" xfs; untouched "other quotas" "other quotas already"
run "xfs rw,inode64,pqnoenforce" xfs; untouched "quotas that only count" "other quotas already"
run "$off" image 50; untouched "image on an XFS /home" "home-volume.sh xfs"
run "ext4 rw,relatime" xfs; untouched "ext4 without quotas" "tune2fs"
run "btrfs rw,relatime" xfs; untouched "btrfs" "takes ext4 or XFS"
run "" xfs; untouched "no volume of its own" "not a file system of its own"
keep="$fstab"
fstab="${fstab//"/dev/mapper/vg-home /home xfs"/"/dev/mapper/vg-home /homes xfs"}"
run "$off" xfs; untouched "no line in fstab" "no single xfs line"
fstab="$keep"$'\n/dev/sdb1 /home xfs defaults 0 0'
run "$off" xfs; untouched "two lines in fstab" "no single xfs line"
fstab="$keep"
[[ ! -e "$work/etc/fstab.new-coco" ]] && pass "no half-made fstab stays" || fail "no half-made fstab stays"

echo "== ready already"
for m in "xfs rw,inode64,prjquota" "ext4 rw,noatime,nodev,nosuid,prjquota"; do
  run "$m" xfs
  eq "$rc [$calls] $out" "0 [] /home is ready already." "${m%% *}"
done
run "$off"
eq "$rc" 2 "no argument: shows the help"
has "$out" "home-volume.sh xfs" "the help names xfs"
run "$off" disk
eq "$rc" 2 "disk without a name: shows the help"

echo
if [[ $failed == 0 ]]; then echo "all passed"; else echo "FAILED"; exit 1; fi
