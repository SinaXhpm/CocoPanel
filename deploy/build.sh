#!/usr/bin/env bash
# Builds every CocoPanel program into bin/. The installer does it by itself
# on the server; on a small server it is quicker to run this on another
# Debian 13 computer and copy the repository over with its bin/ folder.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=deploy/lib.sh
. deploy/lib.sh

out="${1:-bin}"
missing=()
command -v cargo >/dev/null || missing+=(cargo)
command -v go >/dev/null || missing+=(golang-go)
command -v gcc >/dev/null || missing+=(gcc)
{ command -v pkg-config >/dev/null && pkg-config --exists sqlite3; } || missing+=(pkg-config libsqlite3-dev)
if (( ${#missing[@]} > 0 )); then
  die "building needs more packages: apt-get install ${build_pkgs[*]}"
fi

install -d -m 0755 "$out"
echo "==> Building the Rust programs..."
cargo build --workspace --release --locked
for p in "${coco_sbin[@]}"; do install -m 0755 "${CARGO_TARGET_DIR:-target}/release/$p" "$out/$p"; done
echo "==> Building the Go programs..."
# go.mod asks for a newer Go than Debian 13 has; Go then fetches exactly that
# version itself and checks it, so go.mod must name one with the security fixes.
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" CGO_ENABLED=0
for p in "${coco_bin[@]}"; do go build -trimpath -o "$out/$p" "./cmd/$p"; done
echo "The programs are in $out/"
