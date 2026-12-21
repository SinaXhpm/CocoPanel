#!/usr/bin/env bash
# Offline checks of deploy/wordpress/wp-cli.sh: what it puts in place, what
# it refuses and what it leaves alone. Runs a copy of it with folders and a
# checksum of the test's own; root's commands and the download are stubs.
# Needs only bash (Git Bash on Windows works). Run: bash lab/wp_cli_sh_test.sh
set -uo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
fails=0
check() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
same() { [[ "$1" == "$2" ]]; }

printf 'the release\n' > "$work/release"
printf 'something else\n' > "$work/other"
sum=$(sha512sum "$work/release" | cut -d' ' -f1)
script="$work/wp-cli.sh"
sed -e "s|^sha512=.*|sha512=$sum|" -e "s|=/usr/local/|=$work/usr/|" deploy/wordpress/wp-cli.sh > "$script"
phar="$work/usr/lib/coco/wp-cli.phar"
wp="$work/usr/bin/wp"
mkdir -p "$work/usr/bin"

export work
id() { echo 0; }
chown() { echo "chown $*" >> "$work/calls"; }
curl() {
  echo "curl $*" >> "$work/calls"
  [[ "$SERVES" != nothing ]] || return 22
  while [[ "$1" != -o ]]; do shift; done
  cp "$work/$SERVES" "$2"
}
export -f id chown curl
run() { SERVES="$1" bash "$script" "${@:2}" > "$work/out" 2>&1; }
left_over() { find "$work/usr/lib/coco" -name '.wp-cli.*' | grep -q .; }

run nothing
check "a failed download is an error" test $? -ne 0
check "and leaves nothing" test ! -e "$phar" -a ! -e "$wp"
run other
check "a wrong checksum is an error" test $? -ne 0
check "and leaves nothing in place" test ! -e "$phar" -a ! -e "$wp"
check "nor a temporary file" eval '! left_over'
run release
check "the release is installed" test $? -eq 0
check "with its content" cmp -s "$work/release" "$phar"
check "for root alone to change" grep -q '^chown root:root ' "$work/calls"
check "from GitHub, over TLS" grep -qE "^curl .*--proto =https .*https://github\.com/wp-cli/wp-cli/releases/download/v([0-9.]+)/wp-cli-\1\.phar$" "$work/calls"
check "with a command for shells" same "$(cat "$wp")" $'#!/bin/sh\nexec php '"$phar"' "$@"'
: > "$work/calls"
run nothing
check "a second run needs no download" test $? -eq 0 -a ! -s "$work/calls"
cp "$work/other" "$phar"
echo mine > "$wp"
run other
check "an old version stays when the new one cannot be had" cmp -s "$work/other" "$phar"
run release
check "and is replaced when it can" cmp -s "$work/release" "$phar"
check "somebody else's wp command stays" same "$(cat "$wp")" mine
rm "$phar"
run nothing "$work/other"
check "a wrong file by hand is refused" test $? -ne 0 -a ! -e "$phar"
run nothing "$work/release"
check "the right file by hand is taken" cmp -s "$work/release" "$phar"
check "the pinned checksum is a SHA-512" grep -qE '^sha512=[0-9a-f]{128}$' deploy/wordpress/wp-cli.sh
check "the agent looks where it is put" grep -q "\"$(sed -n 's/^phar=\([^ ]*\).*/\1/p' deploy/wordpress/wp-cli.sh)\"" crates/coco-agent-core/src/wordpress.rs

if ((fails)); then echo "$fails failed"; exit 1; fi
echo "all passed"
