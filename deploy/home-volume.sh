#!/usr/bin/env bash
# Gives the customers' homes a file system that can limit each account's disk
# space (ext4 with project quotas), which the panel requires. Once, before
# deploy/install.sh, on a server whose /home cannot do it yet:
#
#   home-volume.sh image SIZE_GIB   a file on the system disk holds /home;
#                                   for a server with one disk
#   home-volume.sh disk /dev/NAME   an empty disk or partition of its own;
#                                   faster, and the better choice
#
# It touches nothing that holds data: /home must be empty and the disk must
# be blank. HOME_BASE=/srv/home ... puts the homes elsewhere.
set -euo pipefail

home="${HOME_BASE:-/home}"
image=/var/lib/adios-home.img
die() { echo "ERROR: $*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || die "run this as root."
[[ $# -eq 2 ]] || { sed -n '2,/^[^#]/s/^# \{0,1\}//p' "$0"; exit 2; }
[[ "$home" == /?* && "$home" != / ]] || die "HOME_BASE must be a folder such as /home."

if mountpoint -q "$home"; then
  opts="$(findmnt -no FSTYPE,OPTIONS "$home")"
  if [[ "$opts" == ext4*prjquota* ]]; then
    echo "$home is ready already."
    exit 0
  fi
  die "$home is a file system of its own ($opts). To change it: save its files, unmount it, run 'tune2fs -O project,quota -Q prjquota $(findmnt -no SOURCE "$home")', add prjquota to its options in /etc/fstab and mount it again."
fi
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

mkfs.ext4 -q -L adios-home -m 1 -O quota,project -E quotatype=prjquota "$source"
if [[ "$1" == disk ]]; then
  source="UUID=$(blkid -p -s UUID -o value "$source")"
fi
install -d -m 0755 "$home"
cp -p /etc/fstab /etc/fstab.before-adios
printf '%s %s ext4 %s 0 %s\n' "$source" "$home" "$options" "$check" >> /etc/fstab
if command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; then systemctl daemon-reload; fi
if ! mount "$home" || [[ "$(findmnt -no OPTIONS "$home")" != *prjquota* ]]; then
  umount "$home" 2>/dev/null || true
  mv -f /etc/fstab.before-adios /etc/fstab
  [[ "$1" != image ]] || rm -f "$image" # made a moment ago, and empty
  die "$home could not be mounted with project quotas; everything is as it was before. Debian's cloud kernels lack such quotas: run 'apt-get install linux-image-amd64', restart the server and try again."
fi
chmod 0755 "$home"
echo "$home is ready: $(df -h --output=size "$home" | tail -n 1 | tr -d ' ') for the customers' files. Now run deploy/install.sh."
