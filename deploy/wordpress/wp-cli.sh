#!/usr/bin/env bash
# Puts WP-CLI, which the panel's WordPress manager works with, on this
# server: exactly the release named here, from its makers' page at GitHub,
# and only when its SHA-512 is the one below. Safe to run again: a copy that
# is right already stays. deploy/install.sh and deploy/update.sh run it.
#
#   wp-cli.sh          downloads it
#   wp-cli.sh FILE     takes FILE instead, for a server that cannot reach
#                      GitHub; the checksum has to be the same
#
# A newer release: change both lines. The checksum is published next to the
# download as wp-cli-VERSION.phar.sha512 (see PHASE-0.md, WP-CLI decision).
set -euo pipefail

version=3.0.1
sha512=1483f4d6e463633adf961044b8dee3d231e74a5b44351cc37705ae42d48314262bd8f026218347211fab8b515d270f678d9665b97359de90c050403c70b6b66d

phar=/usr/local/lib/coco/wp-cli.phar # WP_CLI in crates/coco-agent-core/src/wordpress.rs
command=/usr/local/bin/wp
url="https://github.com/wp-cli/wp-cli/releases/download/v${version}/wp-cli-${version}.phar"

[[ "$(id -u)" -eq 0 ]] || { echo "ERROR: run this as root." >&2; exit 1; }
is_right() { [[ -f "$1" && ! -L "$1" ]] && sha512sum -- "$1" | grep -q "^${sha512} "; }

if ! is_right "$phar"; then
  install -d -m 0755 "${phar%/*}"
  # Next to its place, so that the last step is a rename: a task that runs
  # now keeps the file it has open.
  new="$(mktemp "${phar%/*}/.wp-cli.XXXXXX")"
  trap 'rm -f -- "$new"' EXIT
  if [[ -n "${1:-}" ]]; then
    cp -- "$1" "$new"
  else
    curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --max-time 180 --max-filesize 30000000 -o "$new" "$url"
  fi
  if ! is_right "$new"; then
    echo "ERROR: this is not WP-CLI ${version}: its SHA-512 is not the one in ${0}. Nothing was changed." >&2
    exit 1
  fi
  chown root:root "$new"
  chmod 0644 "$new"
  mv -f -- "$new" "$phar"
fi
# `wp` for accounts with a shell, as on other panels. A `wp` that is there
# already stays. WP-CLI itself refuses to run as root.
if [[ ! -e "$command" && ! -L "$command" ]]; then
  printf '#!/bin/sh\nexec php %s "$@"\n' "$phar" > "$command"
  chmod 0755 "$command"
fi
echo "WP-CLI ${version} is in place."
