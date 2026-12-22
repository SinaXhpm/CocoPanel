#!/usr/bin/env bash
# Builds every CocoPanel program into bin/. The installer does it by itself
# on the server; on a small server it is quicker to run this on another
# computer with the same distribution (Debian 13, say) and copy the
# repository over with its bin/ folder.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=deploy/lib.sh
. deploy/lib.sh
# shellcheck source=deploy/platform.sh
. deploy/platform.sh
# Where this distribution keeps the tools. One that deploy/platform.sh does
# not know can build too, with tools from elsewhere.
# shellcheck source=/dev/null
[[ ! -r /etc/os-release ]] || . /etc/os-release
coco_platform_load "$(coco_platform "${ID:-}" "${VERSION_ID:-}" || echo debian-13)"
coco_use_build_tools

out="${1:-bin}"
coco_can_build || die "building needs more packages: $coco_pkg_cmd ${coco_build_pkgs[*]}"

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
