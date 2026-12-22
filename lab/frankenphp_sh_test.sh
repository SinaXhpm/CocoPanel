#!/usr/bin/env bash
# Offline checks of deploy/frankenphp/frankenphp.sh: what it puts in place,
# what it refuses, what it leaves alone and which projects it restarts. Runs a
# copy of it with folders and checksums of the test's own; root's commands and
# the download are stubs. Needs only bash (Git Bash on Windows works).
# Run: bash lab/frankenphp_sh_test.sh
set -uo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
fails=0
check() { if "${@:2}"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
same() { [[ "$1" == "$2" ]]; }

printf 'the release\n' > "$work/release"
printf 'the release for ARM\n' > "$work/arm"
printf 'something else\n' > "$work/other"
sum() { sha256sum "$1" | cut -d' ' -f1; }
mkdir -p "$work/deploy" "$work/etc/ssl/certs" "$work/proc/12" "$work/proc/34" "$work/proc/56"
cp deploy/frankenphp/{Caddyfile,coco.ini} "$work/deploy/"
script="$work/deploy/frankenphp.sh"
sed -e "s|^sha256_x86_64=.*|sha256_x86_64=$(sum "$work/release")|" -e "s|^sha256_aarch64=.*|sha256_aarch64=$(sum "$work/arm")|" \
  -e "s|=/usr/local/|=$work/usr/|" -e "s|=/etc/|=$work/etc/|" -e "s| /etc/ssl/| $work/etc/ssl/|" -e "s| /etc/pki/| $work/etc/pki/|" \
  -e "s| /proc/| $work/proc/|" deploy/frankenphp/frankenphp.sh > "$script"
program="$work/usr/lib/coco/frankenphp"
settings="$program.caddyfile"
ini="$work/etc/frankenphp/php.d/coco.ini"
touch "$work/etc/ssl/certs/ca-certificates.crt"
# Three running programs: a project's, another app's, and one of no app.
touch "$work"/proc/{12,34,56}/exe
echo "0::/coco.slice/coco-acct-alice.slice/coco-acct-alice-site.slice/coco-app-alice-site.service" > "$work/proc/12/cgroup"
echo "0::/coco.slice/coco-acct-bob.slice/coco-acct-bob-shop.slice/coco-app-bob-shop.service" > "$work/proc/34/cgroup"
echo "0::/user.slice" > "$work/proc/56/cgroup"

export work program MACHINE=x86_64 RUNS=yes
id() { echo 0; }
uname() { echo "$MACHINE"; }
chown() { echo "chown $*" >> "$work/calls"; }
systemctl() { echo "systemctl $*" >> "$work/calls"; }
runuser() { echo "runuser $*" >> "$work/calls"; [[ "$RUNS" == yes ]]; }
php() { printf '%s' "${PHP_SOCKET:-}"; }
readlink() {
  case "$1" in
    */12/exe | */56/exe) echo "$program (deleted)" ;;
    *) echo /usr/bin/node ;;
  esac
}
curl() {
  echo "curl $*" >> "$work/calls"
  [[ "$SERVES" != nothing ]] || return 22
  while [[ "$1" != -o ]]; do shift; done
  cp "$work/$SERVES" "$2"
}
export -f id uname chown systemctl runuser php readlink curl
run() { : > "$work/calls"; SERVES="$1" bash "$script" "${@:2}" > "$work/out" 2>&1; }
left_over() { find "$work/usr/lib/coco" -name '.frankenphp.*' | grep -q .; }

run nothing
check "a failed download is an error" test $? -ne 0
check "and leaves no program" test ! -e "$program"
check "but the settings are there" cmp -s deploy/frankenphp/Caddyfile "$settings"
run other
check "a wrong checksum is an error" test $? -ne 0
check "and leaves no program" test ! -e "$program"
check "nor a temporary file" eval '! left_over'
RUNS=no run release
check "a program that does not run here is refused" test $? -ne 0 -a ! -e "$program"
run release
check "the release is installed" test $? -eq 0
check "with its content" cmp -s "$work/release" "$program"
check "for root alone to change" grep -q '^chown root:root ' "$work/calls"
check "after nobody tried it" grep -q '^runuser -u nobody -- .* version$' "$work/calls"
check "from GitHub, over TLS" grep -qE "^curl .*--proto =https .*https://github\.com/php/frankenphp/releases/download/v[0-9.]+/frankenphp-linux-x86_64-gnu$" "$work/calls"
check "projects that run start again, and nothing else" same "$(grep ^systemctl "$work/calls")" "systemctl --no-block try-restart coco-app-alice-site.service"
check "PHP gets production's values" grep -qx 'display_errors=0' "$ini"
check "and this server's certificates" grep -qx "openssl.cafile=$work/etc/ssl/certs/ca-certificates.crt" "$ini"
check "and the usual place of MariaDB" grep -qx 'pdo_mysql.default_socket=/run/mysqld/mysqld.sock' "$ini"
run nothing
check "a second run needs no download and restarts nothing" test $? -eq 0 -a ! -s "$work/calls"
PHP_SOCKET=/var/lib/mysql/mysql.sock run nothing
check "MariaDB is where the server's PHP has it" grep -qx 'mysqli.default_socket=/var/lib/mysql/mysql.sock' "$ini"
check "and a changed setting restarts the projects" grep -q try-restart "$work/calls"
cp "$work/other" "$program"
run other
check "an old version stays when the new one cannot be had" cmp -s "$work/other" "$program"
run release
check "and is replaced when it can" cmp -s "$work/release" "$program"
rm "$program"
run nothing "$work/other"
check "a wrong file by hand is refused" test $? -ne 0 -a ! -e "$program"
(cd "$work" && SERVES=nothing bash deploy/frankenphp.sh release > out 2>&1)
check "the right file by hand is taken, from any folder" cmp -s "$work/release" "$program"
MACHINE=aarch64 run arm
check "another processor has a file of its own" cmp -s "$work/arm" "$program"
check "with its name" grep -q 'frankenphp-linux-aarch64-gnu$' "$work/calls"
MACHINE=riscv64 run release
check "and an unknown one is refused" test $? -ne 0
check "the pinned checksums are SHA-256" same "$(grep -cE '^sha256_(x86_64|aarch64)=[0-9a-f]{64}$' deploy/frankenphp/frankenphp.sh)" 2
for name in program settings; do
  check "the agent looks for the $name where it is put" grep -q "\"$(sed -n "s/^$name=\([^ ]*\).*/\1/p" deploy/frankenphp/frankenphp.sh)\"" crates/coco-agent-core/src/octane.rs
done

if ((fails)); then echo "$fails failed"; cat "$work/out"; exit 1; fi
echo "all passed"
