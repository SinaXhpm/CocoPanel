#!/usr/bin/env bash
# Read-only package checks and archive inspection on a fresh distro VM.
set -euo pipefail
cd "$(dirname "$0")/.."
. /etc/os-release
. deploy/platform.sh
echo "Testing $PRETTY_NAME: $(adios_platform "$ID" "$VERSION_ID" "$NAME")"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for panel in cpanel directadmin; do
  tree="$work/$panel"
  if [[ "$panel" == cpanel ]]; then
    mkdir -p "$tree/cp"
    printf 'DNS=alice.example.test\n' > "$tree/cp/alice"
    printf '%s\n' 'shop.example.test=/home12/alice/public_html/shop' > "$tree/addons"
  else
    mkdir -p "$tree/backup/alice.example.test"
    printf 'username=alice\ndomain=alice.example.test\n' > "$tree/backup/user.conf"
    printf 'docroot=/home12/alice/domains/alice.example.test/public_html\n' > "$tree/backup/alice.example.test/domain.conf"
  fi
  tar czf "$work/source.tar.gz" -C "$tree" .
  "${ADIOS_PANEL_BIN:-adios-panel}" inspect-migration -archive "$work/source.tar.gz" > "$work/report"
  python3 - "$work/report" "$panel" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["metadata"]
assert r["account"] == "alice" and r["ready_to_execute"]
roots = [d["docroot_rel"] for d in r["domains"]]
expected = "public_html/shop" if sys.argv[2] == "cpanel" else "domains/alice.example.test/public_html"
assert expected in roots, roots
PY
  echo "PASS $panel migration inspection"
done
bash deploy/configure-upgrades.sh --check
echo "PASS package maintenance preflight"
