#!/usr/bin/env bash
# Checks a fresh, disposable VM of a candidate platform before a real
# install: platform detection, package resolution, the installer's and the
# maintenance setup's preflight checks, and migration inspection. Nothing is
# installed; APT and DNF may refresh their caches.
#
# Run as root from a checkout, with the Linux binaries (as for
# install.sh --bin-dir):
#   COCO_BIN_DIR=/path/to/binaries bash lab/platform_guest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
bin_dir="${COCO_BIN_DIR:?Set COCO_BIN_DIR to the folder with the Linux binaries}"
. /etc/os-release
. deploy/platform.sh
platform="$(coco_platform "${ID:-}" "${VERSION_ID:-}")" || { echo "FAIL: deploy/platform.sh does not know $PRETTY_NAME" >&2; exit 1; }
coco_platform_load "$platform"
echo "Testing $PRETTY_NAME as $platform"

# The web-only packages, and what a build needs, resolve from the host's
# repositories.
resolves() {
  local out
  if [[ "$coco_pkg" == apt ]]; then
    apt-get --simulate install --no-install-recommends "$@" >/dev/null
  else
    out="$(LC_ALL=C dnf --assumeno --setopt=install_weak_deps=False install "$@" 2>&1 || true)"
    if ! grep -qE '^(Operation aborted\.|Nothing to do\.)' <<<"$out"; then
      printf '%s\n' "$out" >&2
      return 1
    fi
  fi
}
resolves "${coco_base_pkgs[@]}" || { echo "FAIL: the web-only packages do not resolve" >&2; exit 1; }
echo "PASS package resolution: ${coco_base_pkgs[*]}"
resolves "${coco_build_pkgs[@]}" || { echo "FAIL: the build packages do not resolve" >&2; exit 1; }
echo "PASS build package resolution: ${coco_build_pkgs[*]}"

# The host checks; an FQDN and an ext4 home volume with prjquota are the
# VM's business, so a failure here is reported, not fatal.
if bash deploy/install.sh --check --profile web-only --bin-dir "$bin_dir"; then
  echo "PASS installer preflight"
else
  echo "CHECK installer preflight failed; see the message above"
fi
if [[ -n "$coco_full_blocker" ]]; then
  full_out="$(bash deploy/install.sh --check --profile full --bin-dir "$bin_dir" 2>&1 || true)"
  if ! grep -q 'The full profile is not available' <<<"$full_out"; then
    printf '%s\n' "$full_out" >&2
    echo "FAIL: the full profile was not refused on $platform" >&2
    exit 1
  fi
  echo "PASS full profile refused"
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for panel in cpanel directadmin; do
  tree="$work/$panel"
  if [[ "$panel" == cpanel ]]; then
    mkdir -p "$tree/cp"
    printf 'DNS=alice.example.test\n' > "$tree/cp/alice"
    printf '%s\n' 'shop.example.test=/home2/alice/public_html/shop' > "$tree/addons"
  else
    mkdir -p "$tree/backup/alice.example.test"
    printf 'username=alice\ndomain=alice.example.test\n' > "$tree/backup/user.conf"
    printf 'docroot=/home2/alice/domains/alice.example.test/public_html\n' > "$tree/backup/alice.example.test/domain.conf"
  fi
  tar czf "$work/source.tar.gz" -C "$tree" .
  "$bin_dir/coco-panel" inspect-migration -archive "$work/source.tar.gz" > "$work/report"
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
