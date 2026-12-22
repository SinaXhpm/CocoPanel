#!/usr/bin/env bash
# Gives the customers' homes a file system that can limit each account's disk
# space (project quotas), which the panel requires. Once, before
# deploy/install.sh, on a server whose /home cannot do it yet:
#
#   home-volume.sh image SIZE_GIB   a file on the system disk holds /home;
#                                   for a server with one disk
#   home-volume.sh disk /dev/NAME   an empty disk or partition of its own;
#                                   faster, and the better choice
#   home-volume.sh xfs              /home is an XFS file system of its own
#                                   already, as AlmaLinux and Rocky Linux make
#                                   it: turns its quotas on
#
# It touches nothing that holds data. For the first two, /home must be empty
# and the disk must be blank; they make an ext4 file system. The third keeps
# all files. HOME_BASE=/srv/home ... puts the homes elsewhere.
set -euo pipefail

home="${HOME_BASE:-/home}"
image=/var/lib/coco-home.img
die() { echo "ERROR: $*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || die "run this as root."
[[ $# -eq 2 || "$*" == xfs ]] || { sed -n '2,/^[^#]/s/^# \{0,1\}//p' "$0"; exit 2; }
[[ "$home" == /?* && "$home" != / ]] || die "HOME_BASE must be a folder such as /home."

# Whether $home is mounted with project quotas that are enforced.
has_quotas() { [[ ",$(findmnt -no OPTIONS "$home")," == *,prjquota,* ]]; }
reload_units() {
  if command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; then systemctl daemon-reload; fi
}

# XFS turns quotas on only while it is being mounted, not later. So the option
# goes into /etc/fstab, and the file system is mounted anew.
enable_xfs_quotas() {
  local opts config
  opts="$(findmnt -no OPTIONS "$home")"
  [[ ",$opts," == *,noquota,* ]] || die "$home has other quotas already ($opts). Add prjquota to its options in /etc/fstab yourself and restart the server."
  for config in "/boot/config-$(uname -r)" "/lib/modules/$(uname -r)/config"; do
    [[ ! -r "$config" ]] || grep -qx CONFIG_XFS_QUOTA=y "$config" || die "this kernel has no quotas for XFS."
  done
  cp -p /etc/fstab /etc/fstab.new-coco
  if ! awk -v home="$home" '
      $1 !~ /^#/ && $2 == home && $3 == "xfs" {
        n = split("nodev nosuid prjquota", want, " ")
        for (i = 1; i <= n; i++)
          if (index("," $4 ",", "," want[i] ",") == 0) $4 = $4 "," want[i]
        found++
      }
      { print }
      END { exit found != 1 }' /etc/fstab > /etc/fstab.new-coco; then
    rm -f /etc/fstab.new-coco
    die "/etc/fstab has no single xfs line for $home. Add prjquota to the options it is mounted with yourself, and restart the server."
  fi
  if cmp -s /etc/fstab /etc/fstab.new-coco; then
    rm -f /etc/fstab.new-coco # an earlier run's change, which waits for a restart
  else
    cp -p /etc/fstab /etc/fstab.before-xfs-quotas
    mv -f /etc/fstab.new-coco /etc/fstab
    reload_units
  fi
  cd /
  if ! umount "$home" 2>/dev/null; then
    echo "$home is in use, so its quotas start with the next restart: its line in /etc/fstab has them now."
    echo "Restart the server, then run deploy/install.sh, which checks them. The restart counts every file once, which can take minutes."
    echo "Should $home be missing after it, put /etc/fstab.before-xfs-quotas back as /etc/fstab."
    return
  fi
  if ! mount "$home" || ! has_quotas; then
    umount "$home" 2>/dev/null || true
    [[ ! -e /etc/fstab.before-xfs-quotas ]] || mv -f /etc/fstab.before-xfs-quotas /etc/fstab
    reload_units
    mount "$home" || die "$home could not be mounted again; /etc/fstab is as it was before."
    die "$home could not be mounted with project quotas; everything is as it was before."
  fi
  echo "$home is ready, with all its files. Now run deploy/install.sh."
}

if mountpoint -q "$home"; then
  fstype="$(findmnt -no FSTYPE "$home")"
  if [[ "$fstype" == ext4 || "$fstype" == xfs ]] && has_quotas; then
    echo "$home is ready already."
    exit 0
  fi
  case "$fstype" in
    xfs)
      [[ "$1" == xfs ]] || die "$home is an XFS file system of its own. Turn its quotas on instead, which keeps its files: home-volume.sh xfs"
      enable_xfs_quotas
      exit 0
      ;;
    ext4)
      die "$home is an ext4 file system of its own without project quotas. To change it: save its files, unmount it, run 'tune2fs -O project,quota -Q prjquota $(findmnt -no SOURCE "$home")', add prjquota to its options in /etc/fstab and mount it again."
      ;;
    *) die "$home is a file system of its own ($fstype), which cannot limit accounts. It takes ext4 or XFS." ;;
  esac
fi
[[ "$1" != xfs ]] || die "$home is not a file system of its own. See 'Prepare /home' in deploy/README.md."
if [[ -d "$home" ]] && find "$home" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit | grep -q .; then
  die "$home is not empty; move what is in it away first, for example: mv $home $home.old"
fi
grep -qE "^[^#]+[[:space:]]${home}[[:space:]]" /etc/fstab && die "/etc/fstab already has a line for $home; remove or fix it first."

options="noatime,nodev,nosuid,prjquota"
check=2
case "$1" in
  image)
    size="$2"
    [[ "$size" =~ ^[0-9]{1,5}$ ]] && (( size >= 10 )) || die "give the size in GiB, 10 or more."
    [[ ! -e "$image" ]] || die "$image exists already."
    free="$(df -BG --output=avail "$(dirname "$image")" | tail -n 1 | tr -dc 0-9)"
    (( free >= size + 5 )) || die "the system disk has ${free} GiB free; leave 5 GiB for the system and its databases."
    # The space is reserved now: a home that runs out of disk below its file
    # system would lose data.
    fallocate -l "${size}G" "$image"
    chmod 0600 "$image"
    source="$image"
    options="loop,$options"
    check=0
    ;;
  disk)
    source="$2"
    [[ -b "$source" ]] || die "$source is not a disk."
    [[ -z "$(lsblk -nro MOUNTPOINTS "$source" | tr -d '[:space:]')" ]] || die "$source is in use."
    [[ "$(lsblk -nro NAME "$source" | wc -l)" -eq 1 ]] || die "$source has partitions; name an empty one, or an empty disk."
    if [[ -n "$(wipefs -n "$source")" || -n "$(blkid -p -s TYPE -o value "$source" 2>/dev/null)" ]]; then
      die "$source is not blank. If nothing on it is needed any more, clear it yourself: wipefs -a $source"
    fi
    ;;
  *) die "say image or disk." ;;
esac

mkfs.ext4 -q -L coco-home -m 1 -O quota,project -E quotatype=prjquota "$source"
if [[ "$1" == disk ]]; then
  source="UUID=$(blkid -p -s UUID -o value "$source")"
fi
install -d -m 0755 "$home"
cp -p /etc/fstab /etc/fstab.before-coco
printf '%s %s ext4 %s 0 %s\n' "$source" "$home" "$options" "$check" >> /etc/fstab
reload_units
if ! mount "$home" || ! has_quotas; then
  umount "$home" 2>/dev/null || true
  mv -f /etc/fstab.before-coco /etc/fstab
  [[ "$1" != image ]] || rm -f "$image" # made a moment ago, and empty
  die "$home could not be mounted with project quotas; everything is as it was before. Debian's cloud kernels lack such quotas: run 'apt-get install linux-image-amd64', restart the server and try again."
fi
chmod 0755 "$home"
echo "$home is ready: $(df -h --output=size "$home" | tail -n 1 | tr -d ' ') for the customers' files. Now run deploy/install.sh."
