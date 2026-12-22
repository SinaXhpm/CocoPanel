#!/usr/bin/env bash
# Puts FrankenPHP, which serves Laravel projects with Octane, on this server:
# exactly the release named here, from its makers' page at GitHub, and only
# when its SHA-256 is the one below. The installer does not run it, because
# the program takes 190 MB and brings a PHP of its own, which the
# distribution's updates do not reach. Where it is, deploy/update.sh keeps it
# at the release named here. Safe to run again.
#
#   frankenphp.sh          downloads it
#   frankenphp.sh FILE     takes FILE instead, for a server that cannot reach
#                          GitHub; the checksum has to be the same
#
# A newer release: change the version and both checksums, which GitHub shows
# next to each file (see PHASE-0.md, FrankenPHP decision).
set -euo pipefail

version=1.14.2
sha256_x86_64=6422a4eb6c0006e3c25f9314d62b85d590c4fdbf00cc172004477ed4af41fdf3
sha256_aarch64=098a6795f550eda11ef2a41ef8e927069010deea11c8715097c2a18146817c3b

# FRANKENPHP and CADDYFILE in crates/coco-agent-core/src/octane.rs
program=/usr/local/lib/coco/frankenphp
settings=/usr/local/lib/coco/frankenphp.caddyfile
ini=/etc/frankenphp/php.d/coco.ini # the program itself looks there

here="$(dirname "$0")"
die() { echo "ERROR: $*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || die "run this as root."
machine="$(uname -m)"
case "$machine" in
  x86_64) sha256=$sha256_x86_64 ;;
  aarch64) sha256=$sha256_aarch64 ;;
  *) die "FrankenPHP ${version} is pinned here for x86_64 and aarch64, not for ${machine}." ;;
esac
url="https://github.com/php/frankenphp/releases/download/v${version}/frankenphp-linux-${machine}-gnu"
is_right() { [[ -f "$1" && ! -L "$1" ]] && sha256sum -- "$1" | grep -q "^${sha256} "; }

new="" changed=""
trap 'rm -f -- "$new"' EXIT
# put FILE PLACE: a new file in its place with one rename; same content stays.
put() {
  if [[ -f "$2" && ! -L "$2" ]] && cmp -s -- "$1" "$2"; then return; fi
  install -d -m 0755 "${2%/*}"
  install -m 0644 -- "$1" "$2.new"
  mv -f -- "$2.new" "$2"
  changed=1
}

# What the program is told: first, so that it fits the agent even where the
# program cannot be had now.
put "$here/Caddyfile" "$settings"
new="$(mktemp)"
cat "$here/coco.ini" > "$new"
# Where this server has its certificates, and where its own PHP looks for
# MariaDB. The program was built with neither.
for ca in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
  if [[ -f "$ca" ]]; then
    printf 'openssl.cafile=%s\ncurl.cainfo=%s\n' "$ca" "$ca" >> "$new"
    break
  fi
done
socket="$(php -r 'echo ini_get("pdo_mysql.default_socket");' 2>/dev/null || true)"
[[ "$socket" == /* ]] || socket=/run/mysqld/mysqld.sock
printf 'pdo_mysql.default_socket=%s\nmysqli.default_socket=%s\n' "$socket" "$socket" >> "$new"
put "$new" "$ini"
rm -f -- "$new"

if ! is_right "$program"; then
  # Next to its place, so that the last step is a rename: a project that runs
  # now keeps the file it has open.
  new="$(mktemp "${program%/*}/.frankenphp.XXXXXX")"
  if [[ -n "${1:-}" ]]; then
    cp -- "$1" "$new"
  else
    curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --max-time 1800 --max-filesize 400000000 -o "$new" "$url"
  fi
  is_right "$new" || die "this is not FrankenPHP ${version} for ${machine}: its SHA-256 is not the one in ${0##*/}. The program was not changed."
  chown root:root "$new"
  chmod 0755 "$new"
  runuser -u nobody -- "$new" version >/dev/null || die "FrankenPHP ${version} does not run on this server. The program was not changed."
  mv -f -- "$new" "$program"
  changed=1
fi

# Projects that run go on with what they started with until then.
if [[ -n "$changed" ]]; then
  units=()
  for exe in /proc/[0-9]*/exe; do
    [[ "$(readlink "$exe" 2>/dev/null)" == "$program"* ]] || continue
    unit="$(grep -o 'coco-app-[^/]*\.service' "${exe%/exe}/cgroup" 2>/dev/null | head -n 1 || true)"
    [[ -z "$unit" ]] || units+=("$unit")
  done
  if ((${#units[@]})); then
    echo "Restarting ${#units[@]} projects with it."
    systemctl --no-block try-restart "${units[@]}"
  fi
fi
echo "FrankenPHP ${version} is in place. Laravel projects can turn Octane on."
