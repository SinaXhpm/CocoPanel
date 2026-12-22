#!/usr/bin/env bash
# Offline checks of deploy/update.sh on every platform: it runs whole, on a
# copy whose paths lead into a pretend server in a temporary folder. The
# package managers, systemctl, nginx, curl and CocoPanel's programs are stubs
# that record how they are called. Needs only bash and GNU tools (Git Bash on
# Windows works). Run: bash lab/update_sh_test.sh [PART...]
set -uo pipefail
cd "$(dirname "$0")/.."
if (( $# != 1 )); then
  # Every part has a pretend server of its own, so they run at the same time.
  (( $# )) || set -- debian packages build tools bindir alma jammy silent silent-alma nginx restart interrupt refused
  out=$(mktemp -d) || exit 1
  trap 'rm -rf -- "${out:?}"' EXIT
  for part in "$@"; do bash lab/update_sh_test.sh "$part" > "$out/$part" 2>&1 & done
  wait
  cat "$out"/*
  passed="$(grep -lx 'all passed' "$out"/* | wc -l)"
  echo
  if (( passed != $# )); then echo "$(( $# - passed )) of $# parts FAILED"; exit 1; fi
  echo "all $# parts passed"
  exit
fi
part=$1
work=$(mktemp -d) || exit 1
trap 'rm -rf -- "${work:?}"' EXIT
fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }
eq() { if [[ "$1" == "$2" ]]; then pass "$3"; else fail "$3: got [$1], want [$2]"; fi; }
has() { if [[ "$1" == *"$2"* ]]; then pass "$3"; else fail "$3: [$1] lacks [$2]"; fi; }
lacks() { if [[ "$1" != *"$2"* ]]; then pass "$3"; else fail "$3: [$1] has [$2]"; fi; }
check() { if "${@:2}"; then pass "$1"; else fail "$1"; fi; }

export root="$work/root" repo="$work/repo" work
calls="$work/calls"

# The repository's copy. Every path of the server's starts with $root there.
mkdir -p "$repo"
cp -r deploy "$repo/deploy"
for d in cmd crates internal billing; do mkdir "$repo/$d" && echo source > "$repo/$d/file"; done
echo > "$repo/go.mod"
echo > "$repo/Cargo.lock"
# So does one that is a default value: ${2:-/etc/...}.
into_root='s#(^|:-|[^A-Za-z0-9_.-])/(etc|usr|var|run|scripts|proc)(/|[" ;]|$)#\1'"$root"'/\2\3#g'
for f in update.sh lib.sh; do sed -i -E "2,\$ $into_root; 2,\$ $into_root" "$repo/deploy/$f"; done
# The jail's own settings stay the real server's: they are what is checked.
sed -i -E "s#(coco_fpm=|coco_nginx_compat |install -d -m 0755 |coco_guard_groups > )/#\1$root/#" "$repo/deploy/platform.sh"
left="$(grep -nE '(^|:-|[^A-Za-z0-9_.-])/(etc|usr|var|run|scripts|proc)(/|[" ;]|$)' "$repo"/deploy/{update,lib}.sh | grep -v '^[^:]*:1:' || true)"
if [[ -n "$left" ]]; then echo "FAIL the copy still has paths of this computer: $left"; exit 1; fi
# Steps with files of their own.
echo 'echo "pure-ftpd.sh $*" >> "$work/calls"' > "$repo/deploy/ftp/pure-ftpd.sh"
for f in wordpress/wp-cli frankenphp/frankenphp; do
  echo "echo ${f##*/}.sh"' >> "$work/calls"; [[ "${STOP:-}" != download ]]' > "$repo/deploy/$f.sh"
done
cat > "$repo/deploy/build.sh" <<'SH'
echo "build.sh $* with ${PATH%%"$work"*}" >> "$work/calls"
cp -r "$work/new" "$1"
SH

# What stands for CocoPanel's programs, in the version before and the new one.
for v in old new; do
  mkdir "$work/$v"
  for p in coco-agent coco-quota-agent coco-guard coco-panel coco-billing coco-account-id coco-web-access coco-fpm-plan coco-backup coco-files; do
    cat > "$work/$v/$p" <<PROGRAM
#!/usr/bin/env bash
# $p $v
case "$p \${1:-}" in
  "coco-panel scripts") echo upcp ;;
  "coco-panel backup-db") echo data > "\$5" ;;
  "coco-agent -reconcile") echo "$p $v -reconcile" >> "$work/calls" ;;
esac
PROGRAM
  done
  chmod +x "$work/$v"/*
done

# Stubs. $work/installed lists the server's packages.
mkdir "$work/bin"
stub() { { echo '#!/usr/bin/env bash'; cat; } > "$work/bin/$1"; chmod +x "$work/bin/$1"; }
stub id <<<'echo 0'
stub sleep <<<':'
stub ip <<<':'
# Without the modes, which Git Bash cannot always set.
stub install <<'SH'
folder=
while [[ "$1" == -* ]]; do
  case "$1" in -d) folder=1; shift ;; -m) shift 2 ;; *) echo "install: what is $1?" >&2; exit 1 ;; esac
done
if [[ -n "$folder" ]]; then mkdir -p "$@"; else cp --remove-destination "$@"; fi
SH
stub systemctl <<'SH'
echo "systemctl $*" >> "$work/calls"
new() { grep -qs 'coco-panel new' "$root/usr/local/bin/coco-panel"; }
case "$*" in
  --version) echo "systemd ${SYSTEMD:-257} (${SYSTEMD:-257}-1)" ;;
  daemon-reload) if [[ "${STOP:-}" == interrupt ]] && new; then kill -TERM $PPID; fi ;;
  "restart coco-management-nginx.service") if [[ "${STOP:-}" == restart ]] && new; then exit 1; fi ;;
esac
SH
stub runuser <<<'shift 3; "$@"'
stub curl <<'SH'
[[ "${STOP:-}" != answer ]] || ! grep -q 'coco-panel new' "$root/usr/local/bin/coco-panel"
SH
stub nginx <<'SH'
[[ "$1" != -v ]] || { echo "nginx version: nginx/${NGINX:-1.26.3}" >&2; exit; }
echo "nginx $*" >> "$work/calls"
[[ "${STOP:-}" != nginx ]] || { echo "nginx: configuration file test failed" >&2; exit 1; }
SH
stub dpkg-query <<'SH'
[[ "$DISTRO" != el ]] || exit 127
! grep -qx -- "${*: -1}" "$work/installed" || echo installed
SH
stub rpm <<'SH'
[[ "$DISTRO" == el ]] || exit 127
grep -qx -- "${*: -1}" "$work/installed"
SH
stub apt-get <<'SH'
[[ "$DISTRO" != el ]] || exit 127
echo "apt-get $*" >> "$work/calls"
[[ "${STOP:-}" != packages ]] || exit 100
[[ "$1" != install ]] || printf '%s\n' "$@" >> "$work/installed"
SH
stub dnf <<'SH'
[[ "$DISTRO" == el ]] || exit 127
echo "dnf $*" >> "$work/calls"
printf '%s\n' "$@" >> "$work/installed"
SH
stub firewall-cmd <<<'echo "firewall-cmd $*" >> "$work/calls"'
stub ssh <<<'echo "OpenSSH_${SSH:-10.0}p2, OpenSSL 3.5.1 1 Jul 2025" >&2'
for t in cargo go gcc; do stub "$t" <<<':'; done
stub pkg-config <<<'[[ "${TOOLS:-yes}" == yes ]] || grep -q "sqlite.*-dev" "$work/installed"'
export PATH="$work/bin:$PATH"

# server PLATFORM ID VERSION FPM PHP: an installed server of the version
# before, which had neither coco-files nor the timer for countries.
server() {
  export DISTRO=apt
  [[ "$1" != el-10 ]] || DISTRO=el
  rm -rf -- "${work:?}/root" "${work:?}/repo/bin"
  mkdir -p "$root"/{etc/{coco,pam.d,nginx/{conf.d,sites-enabled},systemd/system},usr/{sbin,local/{bin,sbin,lib/coco}},var/lib/coco-panel,proc/net}
  touch "$root/proc/net/if_inet6"
  printf 'ID=%s\nVERSION_ID="%s"\nPRETTY_NAME="%s %s"\n' "$2" "$3" "$2" "$3" > "$root/etc/os-release"
  echo '{}' > "$root/etc/coco/agent.json"
  cp "$work/old"/coco-{agent,quota-agent,guard} "$root/usr/local/sbin/"
  cp "$work/old"/coco-{panel,billing,account-id,web-access,fpm-plan,backup} "$root/usr/local/bin/"
  local f
  for f in deploy/systemd/*.{slice,socket,service,timer}; do echo "# old" > "$root/etc/systemd/system/${f##*/}"; done
  rm "$root/etc/systemd/system/coco-countries.timer"
  # What the installer put there and an update writes again, unchanged.
  for f in mariadb nginx postfix@ dovecot pdns unbound rspamd redis-server; do
    mkdir "$root/etc/systemd/system/$f.service.d"
    cp deploy/systemd/oom/50-coco-oom.conf "$root/etc/systemd/system/$f.service.d/"
  done
  if [[ "$1" == el-10 ]]; then
    mkdir "$root/etc/systemd/system/coco-guard.service.d"
    ( . deploy/platform.sh; coco_platform_load el-10; coco_guard_groups ) > "$root/etc/systemd/system/coco-guard.service.d/50-coco-platform.conf"
  fi
  for f in etc/coco/management-nginx.conf etc/nginx/conf.d/coco-{customer-routes,guard,default}.conf etc/nginx/coco-panel-{paths,names}.conf \
    usr/local/lib/coco/coco-jail usr/local/bin/coco-{sftp,jail}-shell; do echo "# old" > "$root/$f"; done
  cp "$work/bin/nginx" "$root/usr/sbin/nginx"
  printf '#!/usr/bin/env bash\necho "PHP %s.9 (fpm-fcgi)"\n' "$5" > "$root/usr/sbin/$4"
  chmod +x "$root/usr/sbin/$4"
  # Every package the lists name.
  ( . deploy/platform.sh; coco_platform_load "$1"; . deploy/lib.sh; printf '%s\n' "${coco_base_pkgs[@]}" "${project_pkgs[@]}" "${container_pkgs[@]}" ) > "$work/installed"
  cp -r "$work/new" "$repo/bin"
}
debian() { server debian-13 debian 13 php-fpm8.4 8.4; }
jammy() { server ubuntu-22.04 ubuntu 22.04 php-fpm8.1 8.1; export NGINX=1.18.0 SYSTEMD=249 SSH=8.9; }
alma() { server el-10 almalinux 10.3 php-fpm 8.3; export SSH=9.9; }
without() { local p; for p in "$@"; do sed -i "/^$p\$/d" "$work/installed"; done; }
update() { : > "$calls"; ( cd "$work" && bash "$repo/deploy/update.sh" "$@" ) > "$work/out" 2>&1; echo "rc=$?"; }
packages() { grep -E '^(apt-get|dnf|build.sh|firewall-cmd)' "$calls"; }
state() { ( cd "$root" && find . -path ./usr/local/lib/coco/previous -prune -o -type f ! -name before-update.sqlite3 -print | grep -v '/coco/scripts/\|/bin/\(whmapi1\|uapi\|whmlogin\|da\)$\|^./scripts/' | sort | xargs md5sum ); }
taken_back() {
  check "$2: the update fails" test "$1" != "rc=0"
  eq "$(diff <(echo "$before") <(state))" "" "$2: every file is as it was"
  has "$(tail -n 1 "$work/out")" "the update failed and was taken back" "$2: it says so"
  lacks "$(cat "$calls")" "reload-or-restart nginx.service" "$2: the sites' web server is left alone"
  lacks "$(cat "$calls")" "-reconcile" "$2: so are the accounts' files"
  has "$(tail -n 4 "$calls")" "systemctl restart coco-management-nginx.service" "$2: the panel starts with the old version"
}

echo "== $part"
case "$part" in
debian)
debian
eq "$(update)" "rc=0" "an update without new packages"
eq "$(packages)" "" "installs nothing"
check "the new programs are there" grep -q 'coco-panel new' "$root/usr/local/bin/coco-panel"
check "and one that this version added" grep -q 'coco-files new' "$root/usr/local/bin/coco-files"
check "the account jail is as shipped" cmp -s deploy/jail/coco-jail "$root/usr/local/lib/coco/coco-jail"
check "so is the default web server" cmp -s deploy/nginx/coco-default.conf "$root/etc/nginx/conf.d/coco-default.conf"
check "and the units" cmp -s deploy/systemd/coco-countries.timer "$root/etc/systemd/system/coco-countries.timer"
check "no settings of another platform" test ! -e "$root/etc/systemd/system/coco-guard.service.d/50-coco-platform.conf"
check "the old programs are kept" grep -q 'coco-panel old' "$root/usr/local/lib/coco/previous/coco-panel"
check "with a copy of the panel's data" test -s "$root/var/lib/coco-panel/before-update.sqlite3"
check "the accounts' SSH logins have their PAM service" cmp -s deploy/pam/coco-account "$root/etc/pam.d/coco-account"
eq "$(tail -n 3 "$calls")" "systemctl reload-or-restart nginx.service
wp-cli.sh
coco-agent new -reconcile" "the accounts' files come last, by the new agent"
;;
packages)
debian
without php8.4-zip podman
eq "$(update)" "rc=0" "an update that adds a PHP extension"
eq "$(packages)" "apt-get -o Acquire::Retries=2 update
apt-get install -y --no-install-recommends php8.4-zip" "installs it, and nothing of the full profile"
has "$(cat "$calls")" "try-reload-or-restart coco-fpm-*.service" "the accounts' PHP is reloaded"
debian
cp "$work/bin/nginx" "$root/usr/sbin/pure-ftpd"
touch "$root/usr/local/lib/coco/frankenphp"
without php8.4-zip podman nodejs
eq "$(update)" "rc=0" "the same on the full profile"
has "$(packages)" "install -y --no-install-recommends php8.4-zip podman nodejs" "installs the full profile's too"
has "$(cat "$calls")" "pure-ftpd.sh" "and sets the FTP server up"
has "$(cat "$calls")" "frankenphp.sh" "FrankenPHP is brought up to date where it is installed"
eq "$(STOP=download update)" "rc=0" "downloads that fail do not stop the update"
has "$(cat "$work/out")" "try again: bash deploy/wordpress/wp-cli.sh" "it says what to run for WP-CLI"
has "$(cat "$work/out")" "try again: bash deploy/frankenphp/frankenphp.sh" "and for FrankenPHP"
eq "$(tail -n 1 "$calls")" "coco-agent new -reconcile" "and the accounts' files are still written again"
debian
without php8.4-zip
eq "$(STOP=packages update)" "rc=0" "packages that cannot be installed do not stop the update"
has "$(cat "$work/out")" "until 'apt-get install php8.4-zip' succeeds" "it says what to run"
;;
build)
debian
touch -d '2001-01-01' "$repo"/bin/*
eq "$(update)" "rc=0" "programs of an earlier version"
eq "$(packages)" "build.sh bin with " "are built again, with the tools that are there"
debian
rm -r -- "${work:?}/repo/bin"
eq "$(TOOLS=no update)" "rc=0" "no programs and no tools"
eq "$(packages)" "apt-get -o Acquire::Retries=2 update
apt-get install -y --no-install-recommends cargo rustc gcc libc6-dev pkg-config libsqlite3-dev golang-go ca-certificates
build.sh bin with " "installs the tools, then builds"
;;
tools)
alma
rm -r -- "${work:?}/repo/bin"
eq "$(TOOLS=no update)" "rc=0" "the same on AlmaLinux"
eq "$(packages)" "dnf -y --setopt=install_weak_deps=False install cargo rust gcc glibc-devel pkgconf-pkg-config sqlite-devel golang ca-certificates
build.sh bin with " "with its own packages"
jammy
rm -r -- "${work:?}/repo/bin"
eq "$(TOOLS=no update)" "rc=0" "the same on Ubuntu 22.04"
eq "$(packages)" "apt-get -o Acquire::Retries=2 update
apt-get install -y --no-install-recommends cargo-1.91 rustc-1.91 gcc libc6-dev pkg-config libsqlite3-dev golang-1.26-go ca-certificates
build.sh bin with /usr/lib/rust-1.91/bin:/usr/lib/go-1.26/bin:" "with the Rust and Go that are new enough, where Ubuntu keeps them"
;;
bindir)
debian
mv "$repo/bin" "$work/elsewhere"
touch -d '2001-01-01' "$work"/elsewhere/*
eq "$(update --bin-dir elsewhere)" "rc=0" "programs from --bin-dir, given from another folder"
eq "$(packages)" "" "are not built again"
check "and installed" grep -q 'coco-panel new' "$root/usr/local/bin/coco-panel"
debian
rm "$work/elsewhere/coco-guard"
before="$(state)"
eq "$(update --bin-dir elsewhere)" "rc=1" "--bin-dir without all of them is refused"
eq "$(state)" "$before" "and nothing is changed"
;;
alma)
alma
without php-pecl-zip php-process
eq "$(update)" "rc=0" "an update that adds PHP extensions"
eq "$(packages)" "dnf -y --setopt=install_weak_deps=False install php-process php-pecl-zip" "installs them with DNF, and opens no ports"
eq "$(grep -E '^(sftp_server|platform_etc)=' "$root/usr/local/lib/coco/coco-jail")" 'sftp_server=/usr/libexec/openssh/sftp-server
platform_etc="bashrc crypto-policies my.cnf my.cnf.d php.d php.ini pki redhat-release system-release"' "the account jail keeps this platform's SFTP server and /etc names"
has "$(cat "$root/etc/systemd/system/coco-guard.service.d/50-coco-platform.conf")" " nginx " "the guard keeps the web server's group"
check "the default web server is as shipped" cmp -s deploy/nginx/coco-default.conf "$root/etc/nginx/conf.d/coco-default.conf"
lacks "$(cat "$calls")" "enable" "no service is turned on that somebody turned off"
check "the accounts' SSH logins have this platform's PAM service" cmp -s deploy/pam/coco-account-el "$root/etc/pam.d/coco-account"
has "$(cat "$calls")" "coco-agent new -reconcile" "the accounts' files are written again"
;;
jammy)
jammy
echo "# old" > "$root/etc/pam.d/coco-account"
eq "$(update)" "rc=0" "an update with nginx 1.18"
check "no PAM service for an OpenSSH that cannot name one" test ! -e "$root/etc/pam.d/coco-account"
eq "$(grep -cE 'ssl http2 default_server;|return 444;' "$root/etc/nginx/conf.d/coco-default.conf")" 3 "the default web server suits it"
lacks "$(cat "$root/etc/nginx/conf.d/coco-default.conf")" "ssl_reject_handshake" "without what nginx 1.18 does not know"
check "the account jail is as shipped" cmp -s deploy/jail/coco-jail "$root/usr/local/lib/coco/coco-jail"
;;
# The way back.
silent)
debian
before="$(state)"
taken_back "$(STOP=answer update)" "a panel that does not answer"
;;
silent-alma)
alma
before="$(state)"
taken_back "$(STOP=answer update)" "the same on AlmaLinux"
;;
nginx)
debian
before="$(state)"
taken_back "$(STOP=nginx update)" "a web server that refuses its configuration"
;;
restart)
debian
before="$(state)"
taken_back "$(STOP=restart update)" "a service that does not start"
;;
interrupt)
debian
before="$(state)"
taken_back "$(STOP=interrupt update)" "an update that is interrupted"
;;
refused)
for c in "debian 14 php-fpm8.4 8.4" "almalinux 9.6 php-fpm 8.3" "fedora 42 php-fpm 8.3"; do
  read -r id version fpm php <<<"$c"
  server debian-13 "$id" "$version" "$fpm" "$php"
  before="$(state)"
  eq "$(update)" "rc=1" "$id $version is refused"
  has "$(cat "$work/out")" "does not know $id $version" "$id $version: it says so"
  eq "$(state)$(cat "$calls")" "$before" "$id $version: nothing is changed or run"
done
server el-10 almalinux 10.3 php-fpm 8.4
before="$(state)"
eq "$(update)" "rc=1" "another PHP than the agent expects is refused"
has "$(cat "$work/out")" "Expected PHP 8.3" "with the reason"
eq "$(state)" "$before" "and nothing is changed"
debian
echo web-only > "$root/etc/coco/install-unfinished"
eq "$(update)" "rc=1" "so is a server whose installation has not finished"
debian
eq "$(update --nonsense)" "rc=1" "and an unknown flag"
;;
*) fail "there is no part $part" ;;
esac

if (( fails )); then echo "$fails FAILED"; exit 1; fi
echo "all passed"
