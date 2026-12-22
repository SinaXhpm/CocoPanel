#!/usr/bin/env bash
# Offline checks of deploy/platform.sh: detection, each platform's settings,
# installed packages, the jail and nginx rewrites, the PAM service of accounts'
# SSH logins, kernel package selection, the host checks and the version reading,
# with the system commands they call replaced by stubs. lab/update_sh_test.sh
# runs a whole update. Writes only to a temporary folder; needs bash and GNU sed
# (Git Bash on Windows works). Run: bash lab/platform_sh_test.sh
set -uo pipefail
cd "$(dirname "$0")/.."
. deploy/platform.sh
. deploy/lib.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
fails=0
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; fails=$((fails + 1)); }
eq() { if [[ "$1" == "$2" ]]; then pass "$3"; else fail "$3: got [$1], want [$2]"; fi; }
has() { if [[ "$1" == *"$2"* ]]; then pass "$3"; else fail "$3: [$1] lacks [$2]"; fi; }
lacks() { if [[ "$1" != *"$2"* ]]; then pass "$3"; else fail "$3: [$1] has [$2]"; fi; }

# Stubs for the commands the functions run; calls are recorded.
calls="$work/calls"
: > "$calls"
sysctl() { echo "${SYSCTL_STUB:-0}"; }
getenforce() { echo "${GETENFORCE_STUB:-Disabled}"; }
ufw() { echo "Status: ${UFW_STUB:-inactive}"; }
nginx() { echo "nginx version: nginx/${NGINX_STUB:-1.26.3}" >&2; }
systemctl() {
  echo "systemctl $*" >> "$calls"
  case "$*" in
    --version) printf 'systemd %s (%s-1)\n+PAM +AUDIT\n' "${SYSTEMD_STUB:-257}" "${SYSTEMD_STUB:-257}" ;;
    "is-active --quiet firewalld.service") return "${FIREWALLD_STUB:-3}" ;;
  esac
}
ssh() { echo "${SSH_STUB-OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.1 1 Jul 2025}" >&2; }
dpkg-query() {
  if [[ "${*: -1}" == 'linux-image-*' ]]; then printf '%b' "$DPKG_TABLE"; else echo "${DPKG_STATUS:-}"; fi
}

echo "== detection"
for c in "debian 13 debian-13" "ubuntu 22.04 ubuntu-22.04" "ubuntu 24.04 ubuntu-24.04" "ubuntu 26.04 ubuntu-26.04" \
  "almalinux 10.0 el-10" "almalinux 10.3 el-10" "rocky 10.1 el-10" "almalinux 10.12 el-10"; do
  read -r id ver want <<<"$c"
  eq "$(coco_platform "$id" "$ver")" "$want" "$id $ver is $want"
done
for c in "debian 12" "debian 14" "debian ''" "ubuntu 20.04" "ubuntu 24.10" "ubuntu 25.04" "almalinux 10" "almalinux 9.6" \
  "rocky 9.5" "rocky 10" "centos 10" "rhel 10.1" "almalinux 10.x" "ol 10.0" "fedora 42"; do
  read -r id ver <<<"$c"
  if coco_platform "$id" "$ver" >/dev/null; then fail "$id $ver is refused"; else pass "$id $ver is refused"; fi
done

echo "== Debian 13 is the installer as it was"
coco_platform_load debian-13
eq "${coco_base_pkgs[*]}" "nginx php8.4-fpm php8.4-mysql php8.4-pgsql php8.4-sqlite3 php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd php8.4-intl php8.4-bcmath openssl acl quota e2fsprogs libsqlite3-0 nftables openssh-server openssh-sftp-server openssh-client bubblewrap logrotate cron ca-certificates curl restic git bind9-dnsutils" "Debian base packages"
eq "${coco_full_pkgs[*]}" "mariadb-server postgresql pdns-server pdns-backend-sqlite3 postfix postfix-pcre postsrsd dovecot-imapd dovecot-pop3d pure-ftpd unbound dns-root-data podman uidmap passt catatonit nodejs npm gunicorn python3-venv composer unzip cargo rustc g++ make pkg-config libssl-dev" "Debian full packages"
eq "${coco_php_pkgs[*]}" "php8.4-fpm php8.4-mysql php8.4-pgsql php8.4-sqlite3 php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd php8.4-intl php8.4-bcmath" "Debian PHP packages"
eq "$coco_pkg_cmd ${coco_build_pkgs[*]} [$coco_build_path]" "apt-get install cargo rustc gcc libc6-dev pkg-config libsqlite3-dev golang-go ca-certificates []" "Debian build packages"
eq "$coco_label $coco_pkg $coco_ntp_unit $coco_logrotate $coco_web_group $coco_sftp_server" \
  "Debian apt systemd-timesyncd coco-web www-data /usr/lib/openssh/sftp-server" "Debian names"
eq "$coco_upgrade_policy $coco_reboot_marker_pkg $coco_kernel_re" "90coco-upgrades reboot-notifier ^linux-image-[a-z][a-z0-9-]*\$" "Debian maintenance"
eq "[$coco_full_blocker$coco_no_restic$coco_jail_etc$coco_panel_php]" "[]" "Debian has no blockers or extras"
eq "$coco_candidate $coco_detect_versions $coco_check_apparmor $coco_check_selinux $coco_open_firewalld $coco_warn_ufw" \
  "false false false false false false" "Debian runs no extra checks"

echo "== candidates"
# PHP in platform.sh must match PhpVersions in deploy/platform-policy.json.
policy_php() {
  awk -v want="$1" '/^  "[^"]+": \{/ { key = $1; gsub(/[":]/, "", key) }
    key == want && /"PhpVersions"/ { match($0, /[0-9]+\.[0-9]+/); print substr($0, RSTART, RLENGTH) }' deploy/platform-policy.json
}
for c in "ubuntu-22.04 8.1 no" "ubuntu-24.04 8.3 no" "ubuntu-26.04 8.5 yes" "el-10 8.3 no"; do
  read -r p php restic <<<"$c"
  coco_platform_load "$p"
  eq "$coco_php" "$php" "$p PHP"
  eq "$(policy_php "$p")" "$php" "$p PHP matches deploy/platform-policy.json"
  eq "$coco_panel_php" "$php" "$p panel default PHP"
  eq "$coco_candidate $coco_detect_versions" "true true" "$p is a candidate that reads its versions"
  has "$coco_full_blocker" "Dovecot" "$p refuses the full profile"
  eq "${#coco_full_pkgs[@]}" 0 "$p has no full packages"
  if [[ "$restic" == yes ]]; then
    has " ${coco_base_pkgs[*]} " " restic " "$p installs restic"
    eq "$coco_no_restic" "" "$p has restic"
  else
    lacks " ${coco_base_pkgs[*]} " " restic " "$p leaves restic out"
    has "$coco_no_restic" "restic" "$p says why"
  fi
  case "$p" in
    ubuntu-*)
      eq "$coco_fpm" "/usr/sbin/php-fpm$php" "$p FPM binary"
      has " ${coco_base_pkgs[*]} " " php$php-fpm php$php-cli " "$p PHP packages"
      eq "$coco_check_apparmor $coco_check_selinux $coco_open_firewalld $coco_warn_ufw" "true false false true" "$p checks"
      eq "$coco_upgrade_policy $coco_reboot_marker_pkg" "90coco-ubuntu update-notifier-common" "$p maintenance"
      eq "${coco_php_pkgs[*]}" "$(for e in fpm cli mysql pgsql sqlite3 mbstring xml curl zip gd intl bcmath; do echo "php$php-$e"; done | paste -sd ' ')" "$p PHP packages, and no others"
      # Rust 1.85 is needed; rustc is 1.75 on 22.04 and 24.04, 1.93 on 26.04.
      if [[ "$p" == ubuntu-26.04 ]]; then want="cargo rustc golang-go "; else want="cargo-1.91 rustc-1.91 golang-1.26-go /usr/lib/rust-1.91/bin:/usr/lib/go-1.26/bin"; fi
      eq "$(printf '%s\n' "${coco_build_pkgs[@]}" | grep -E '^(cargo|rustc|golang)' | paste -sd ' ') $coco_build_path" "$want" "$p build tools"
      ;;
    el-10)
      eq "$coco_fpm $coco_pkg $coco_web_group $coco_logrotate $coco_ntp_unit" "/usr/sbin/php-fpm dnf nginx coco-web-el chronyd" "EL names"
      eq "$coco_check_apparmor $coco_check_selinux $coco_open_firewalld $coco_warn_ufw" "false true true false" "EL checks"
      eq "${coco_php_pkgs[*]}" "php-fpm php-cli php-opcache php-mysqlnd php-pgsql php-pdo php-mbstring php-xml php-gd php-intl php-bcmath php-process php-pecl-zip" "EL PHP packages"
      eq "$coco_pkg_cmd ${coco_build_pkgs[*]} [$coco_build_path]" "dnf install cargo rust gcc glibc-devel pkgconf-pkg-config sqlite-devel golang ca-certificates []" "EL build packages"
      [[ -f "deploy/logrotate/$coco_logrotate" ]] && pass "EL logrotate file exists" || fail "EL logrotate file exists"
      ;;
  esac
done
coco_platform_load ubuntu-26.04
eq "$coco_ntp_unit" chrony "Ubuntu 26.04 uses chrony"
if coco_platform_load nonsense 2>/dev/null; then fail "unknown platform is refused"; else pass "unknown platform is refused"; fi

echo "== installed packages"
coco_platform_load debian-13
eq "$(DPKG_STATUS=installed coco_pkg_missing nginx curl)" "" "Debian: none is missing"
eq "$(DPKG_STATUS=config-files coco_pkg_missing nginx curl)" $'nginx\ncurl' "Debian: removed packages are missing"
coco_platform_load el-10
rpm() { [[ "$1 $2" == "-q --quiet" && "$3" == nginx ]]; }
eq "$(coco_pkg_missing nginx php-pecl-zip)" "php-pecl-zip" "EL asks RPM"
unset -f rpm
eq "$(coco_use_build_tools; echo "$PATH")" "$PATH" "EL has its build tools in the PATH"
coco_platform_load ubuntu-24.04
eq "$(coco_use_build_tools; echo "$PATH")" "/usr/lib/rust-1.91/bin:/usr/lib/go-1.26/bin:$PATH" "Ubuntu 24.04 finds its newer ones first"


echo "== home volume"
for c in "ext4 rw,noatime,nodev,nosuid,prjquota" "xfs rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,prjquota"; do
  read -r type opts <<<"$c"
  if coco_quota_volume "$type" "$opts"; then pass "$type with prjquota"; else fail "$type with prjquota"; fi
done
for c in "ext4 rw,relatime" "xfs rw,relatime,inode64,noquota" "xfs rw,inode64,usrquota,pqnoenforce" "btrfs rw,prjquota" "xfs"; do
  read -r type opts <<<"$c"
  if coco_quota_volume "$type" "$opts"; then fail "$c is refused"; else pass "$c is refused"; fi
done
coco_platform_load el-10
help="$(coco_quota_volume_help /home xfs /home)"
has "$help" "home-volume.sh xfs" "an XFS /home keeps its files"
lacks "$help" "is empty" "an XFS /home need not be empty"
help="$(coco_quota_volume_help /home xfs /)"
has "$help" "home-volume.sh disk" "an XFS system disk: a volume of its own first"
has "$help" "run grubby --update-kernel=ALL --args=rootflags=prjquota and restart" "or EL's kernel option"
coco_platform_load debian-13
has "$(coco_quota_volume_help /home xfs /)" "add rootflags=prjquota to GRUB_CMDLINE_LINUX" "Debian's kernel option"
lacks "$(coco_quota_volume_help /home ext4 /)" rootflags "ext4 needs a volume of its own"
lacks "$(coco_quota_volume_help /srv/home xfs /srv)" rootflags "neither is it for another disk"

echo "== version order"
for c in "1.18.0 1.19.4 0" "1.19.4 1.19.4 1" "1.24.0 1.19.4 1" "1.9.15 1.19.4 0" "1.19.10 1.19.4 1" "257 257 1" "255 257 0"; do
  read -r a b want <<<"$c"
  coco_version_lt "$a" "$b"
  eq "$?" "$want" "$a older than $b: $([[ $want == 0 ]] && echo yes || echo no)"
done

echo "== PAM service of accounts' SSH logins"
for c in "8.9p1 no" "9.6p1 no" "9.7p1 no" "9.8p1 yes" "9.9p1 yes" "10.0p2 yes" "10.3p1 yes" "10.4p1 no" "10.5p1 no" "10.6p1 yes" "10.10p1 yes" "11.0p1 yes"; do
  read -r v want <<<"$c"
  eq "$(SSH_STUB="OpenSSH_$v Lab-1, OpenSSL 3.5.1 1 Jul 2025"; ssh_names_pam_service && echo yes || echo no)" "$want" "OpenSSH $v can name it: $want"
done
eq "$(SSH_STUB="command not found"; ssh_names_pam_service && echo yes || echo no)" no "an unreadable version counts as no"
coco_platform_load debian-13
for p in debian-13 ubuntu-22.04 ubuntu-24.04 ubuntu-26.04; do coco_platform_load "$p"; eq "$coco_account_pam" coco-account "$p PAM file"; done
coco_platform_load el-10
eq "$coco_account_pam" coco-account-el "EL PAM file"
for f in coco-account coco-account-el; do
  ( set -e; install_account_pam "deploy/pam/$f" "$work/pam" ) && cmp -s "deploy/pam/$f" "$work/pam" && pass "$f is installed" || fail "$f is installed"
  rules=$'\n'"$(tr -d '\r' < "deploy/pam/$f" | grep -v '^#')"
  for t in auth account password; do has "$(tr -s ' ' <<<"$rules")" $'\n'"$t substack sshd" "$f: $t is sshd's" ; done
  lacks "$rules" "pam_systemd" "$f leaves logind out"
  lacks "$rules" "common-session"$'\n' "$f does not include the interactive session"
  lacks "$rules" "password-auth" "$f does not include EL's session"
  # The step that places the login must be able to refuse it, and must run
  # before the user's SELinux context is set.
  has "$(tr -s ' ' <<<"$rules")" $'\nsession required pam_exec.so quiet type=open_session /usr/local/sbin/coco-agent -pam-session\n' "$f places the login, or refuses it"
  eq "$(grep -n 'pam_exec.so\|pam_selinux.so open' <<<"$rules" | sed 's/.*pam_\([a-z]*\).so.*/\1/' | tr '\n' ' ')" "exec selinux " "$f places the login before the user's context"
done
( set -e; SSH_STUB="OpenSSH_9.6p1 Ubuntu-3ubuntu13" install_account_pam deploy/pam/coco-account "$work/pam" ) > "$work/out"
[[ ! -e "$work/pam" ]] && pass "an OpenSSH that cannot name it has no file" || fail "an OpenSSH that cannot name it has no file"
has "$(cat "$work/out")" "9.8 or later" "and the installer says so"

echo "== account jail"
jail="$(tr -d '\r' < deploy/jail/coco-jail)"
has "$jail" $'\nsftp_server=/usr/lib/openssh/sftp-server\nplatform_etc=\n' "jail ships Debian's values"
has "$jail" ' wgetrc $platform_etc; do' "jail binds the platform's /etc names read-only"
has "$jail" 'exec "$@" --new-session -- "$sftp_server"' "jail starts the platform's SFTP server"
cp deploy/jail/coco-jail "$work/jail"
coco_platform_load debian-13
( set -e; coco_configure_jail "$work/jail" ) && cmp -s deploy/jail/coco-jail "$work/jail" && pass "Debian keeps the jail as shipped" || fail "Debian keeps the jail as shipped"
coco_platform_load ubuntu-24.04
( set -e; coco_configure_jail "$work/jail" ) && cmp -s deploy/jail/coco-jail "$work/jail" && pass "Ubuntu keeps the jail as shipped" || fail "Ubuntu keeps the jail as shipped"
coco_platform_load el-10
if ( set -e; coco_configure_jail "$work/jail" ); then pass "EL jail rewrite"; else fail "EL jail rewrite"; fi
eq "$(diff <(tr -d '\r' < deploy/jail/coco-jail) <(tr -d '\r' < "$work/jail") | grep -c '^[<>]')" 4 "EL changes two lines of the jail"
has "$(cat "$work/jail")" 'sftp_server=/usr/libexec/openssh/sftp-server' "EL SFTP server"
has "$(cat "$work/jail")" 'platform_etc="bashrc crypto-policies my.cnf my.cnf.d php.d php.ini pki redhat-release system-release"' "EL /etc names"
sh -n "$work/jail" && pass "EL jail parses" || fail "EL jail parses"
cp deploy/jail/coco-jail "$work/jail2"
sed -i 's|^sftp_server=.*|sftp_server=/elsewhere|' "$work/jail2"
if ( set -e; coco_configure_jail "$work/jail2" ) 2>/dev/null; then fail "EL rewrite fails on an unexpected jail"; else pass "EL rewrite fails on an unexpected jail"; fi

echo "== old nginx default server"
# Prints coco-default.conf as the installer leaves it for platform $1 with
# nginx version $2 (empty: not read, as on Debian).
default_conf() {
  coco_platform_load "$1"
  coco_nginx_version=$2
  tr -d '\r' < deploy/nginx/coco-default.conf > "$work/default.conf"
  ( set -e; coco_nginx_compat "$work/default.conf" ) || echo "REWRITE FAILED"
  cat "$work/default.conf"
}
shipped="$(tr -d '\r' < deploy/nginx/coco-default.conf)"
eq "$(default_conf debian-13 '')" "$shipped" "Debian keeps the default server as shipped"
eq "$(default_conf el-10 1.26.3)" "$shipped" "nginx 1.26 keeps the default server as shipped"
eq "$(default_conf ubuntu-26.04 1.28.3)" "$shipped" "nginx 1.28 keeps the default server as shipped"
h2="${shipped//"    listen 443 ssl default_server;"/"    listen 443 ssl http2 default_server;"}"
h2="${h2//"    listen [::]:443 ssl default_server;"/"    listen [::]:443 ssl http2 default_server;"}"
lacks "$h2" "443 ssl default_server" "both HTTPS listen lines get http2"
eq "$(default_conf ubuntu-24.04 1.24.0)" "$h2" "nginx 1.24 turns HTTP/2 on in the default server's listen lines, as for sites"
eq "$(default_conf ubuntu-24.04 1.25.0)" "$h2" "nginx 1.25.0 still has HTTP/2 in the listen lines"
eq "$(default_conf ubuntu-24.04 1.25.1)" "$shipped" "nginx 1.25.1 has the http2 directive"
old="${h2//"    ssl_reject_handshake on;"/$'    ssl_certificate /etc/coco/management-chain.pem;\n    ssl_certificate_key /etc/coco/management-key.pem;\n    return 444;'}"
lacks "$old" ssl_reject_handshake "nginx 1.18 has no ssl_reject_handshake"
eq "$(default_conf ubuntu-22.04 1.18.0)" "$old" "nginx 1.18 answers with the server's certificate and closes"
eq "$(default_conf ubuntu-22.04 1.19.4)" "$h2" "nginx 1.19.4 has ssl_reject_handshake"
printf 'server {\n    listen 443 ssl;\n}\n' > "$work/odd.conf"
coco_platform_load ubuntu-22.04
coco_nginx_version=1.18.0
if ( set -e; coco_nginx_compat "$work/odd.conf" ); then fail "rewrite fails on an unexpected default server"; else pass "rewrite fails on an unexpected default server"; fi

echo "== guard groups and firewalld"
unit_groups="$(tr -d '\r' < deploy/systemd/coco-guard.service | grep '^SupplementaryGroups=')"
has "$unit_groups" " www-data " "the guard's unit names www-data"
coco_platform_load el-10
eq "$(coco_guard_groups)" $'[Service]\nSupplementaryGroups=\n'"${unit_groups/ www-data / nginx }" "EL guard drop-in: the unit's groups with nginx for www-data"
firewall-cmd() { echo "firewall-cmd $*" >> "$calls"; }
: > "$calls"
FIREWALLD_STUB=0 coco_open_ports > /dev/null
eq "$(grep '^firewall-cmd' "$calls")" $'firewall-cmd --permanent --add-service=http --add-service=https --add-port=2083/tcp --add-port=2087/tcp --add-port=2222/tcp\nfirewall-cmd --reload' "EL opens 80, 443, 2083, 2087 and 2222 in a running firewalld, then reloads it"
: > "$calls"
FIREWALLD_STUB=3 coco_open_ports > /dev/null
lacks "$(cat "$calls")" "firewall-cmd" "EL leaves a stopped firewalld alone"
for p in debian-13 ubuntu-24.04; do
  coco_platform_load "$p"
  : > "$calls"
  FIREWALLD_STUB=0 coco_open_ports > /dev/null
  eq "$(cat "$calls")" "" "$p does not look for firewalld"
done

echo "== kernel tracking package"
kernel() { DPKG_TABLE=$2 DPKG_STATUS=$3 coco_kernel_package "$1" 2>"$work/err"; }
coco_platform_load debian-13
eq "$(kernel 6.12.57+deb13-amd64 '' installed)" linux-image-amd64 "Debian amd64"
eq "$(kernel 6.12.57+deb13-cloud-amd64 '' installed)" linux-image-cloud-amd64 "Debian cloud"
eq "$(kernel 6.12.90+deb13.1-amd64 '' installed)" linux-image-amd64 "Debian point release"
eq "$(kernel 6.12.0-custom '' installed; echo "rc=$?")" "rc=1" "Debian custom kernel needs COCO_KERNEL_METAPACKAGE"
eq "$(kernel 6.12.57+deb13-amd64 '' '' ; echo "rc=$?")" "rc=1" "Debian kernel not from a package"
has "$(cat "$work/err")" "Set COCO_KERNEL_METAPACKAGE" "Debian message"
coco_platform_load ubuntu-24.04
table='installed\tlinux-image-6.8.0-45-generic\tlinux-modules-6.8.0-45-generic (= 6.8.0-45.45)\ninstalled\tlinux-image-generic\tlinux-image-6.8.0-45-generic, linux-firmware\nconfig-files\tlinux-image-virtual\tlinux-image-6.8.0-45-generic\n'
eq "$(kernel 6.8.0-45-generic "$table" '')" linux-image-generic "Ubuntu GA kernel"
hwe='installed\tlinux-image-generic-hwe-22.04\tlinux-image-6.8.0-45-generic, linux-firmware\ninstalled\tlinux-image-6.8.0-45-generic\tlinux-modules-6.8.0-45-generic\n'
got="$(kernel 6.8.0-45-generic "$hwe" '')"
eq "$got" linux-image-generic-hwe-22.04 "Ubuntu HWE kernel"
[[ "$got" =~ $coco_kernel_re ]] && pass "Ubuntu pattern takes dotted names" || fail "Ubuntu pattern takes dotted names"
eq "$(kernel 6.8.0-1015-aws 'installed\tlinux-image-aws\tlinux-image-unsigned-6.8.0-1015-aws (= 6.8.0-1015.16)\n' '')" linux-image-aws "Ubuntu cloud kernel"
both='installed\tlinux-image-generic\tlinux-image-6.8.0-45-generic\ninstalled\tlinux-image-virtual\tlinux-image-6.8.0-45-generic\n'
eq "$(kernel 6.8.0-45-generic "$both" ''; echo "rc=$?")" "rc=1" "two Ubuntu tracks need COCO_KERNEL_METAPACKAGE"
has "$(cat "$work/err")" "Found 2" "Ubuntu message"
eq "$(kernel 6.8.0-45-lowlatency "$table" ''; echo "rc=$?")" "rc=1" "Ubuntu flavor without a tracking package"
coco_platform_load debian-13
[[ linux-image-generic-hwe-22.04 =~ $coco_kernel_re ]] && fail "Debian pattern unchanged (no dots)" || pass "Debian pattern unchanged (no dots)"

echo "== host checks"
preflight() { coco_preflight "$1" > "$work/out" 2>&1; echo "rc=$?"; }
export SYSCTL_STUB=1 GETENFORCE_STUB=Enforcing FIREWALLD_STUB=0 UFW_STUB=active
coco_platform_load debian-13
eq "$(preflight full)$(cat "$work/out")" "rc=0" "Debian full: no new checks or output, whatever the host"
eq "$(preflight web-only)$(cat "$work/out")" "rc=0" "Debian web-only: no new checks or output"
for p in ubuntu-22.04 ubuntu-24.04 ubuntu-26.04 el-10; do
  coco_platform_load "$p"
  eq "$(preflight full)" "rc=1" "$p refuses full"
  has "$(cat "$work/out")" "The full profile is not available" "$p full message"
done
coco_platform_load ubuntu-24.04
eq "$coco_apparmor_profiles" /sys/kernel/security/apparmor/profiles "AppArmor profiles come from the kernel"
coco_apparmor_profiles="$work/profiles"
eq "$(preflight web-only)" "rc=1" "Ubuntu 24.04 with the AppArmor limit and no profile list is refused"
has "$(cat "$work/out")" "bwrap-userns-restrict" "AppArmor message names Ubuntu's profile"
printf '%s\n' 'unpriv_bwrap (enforce)' 'unprivileged_userns (enforce)' '/usr/sbin/sshd (unconfined)' > "$coco_apparmor_profiles"
eq "$(preflight web-only)" "rc=1" "Ubuntu 24.04 with the AppArmor limit and no bwrap profile is refused"
printf '%s\n' 'unpriv_bwrap (enforce)' 'bwrap (unconfined)' > "$coco_apparmor_profiles"
eq "$(preflight web-only)" "rc=0" "Ubuntu's bwrap-userns-restrict profile is accepted"
printf '%s\n' '/usr/bin/bwrap (unconfined)' > "$coco_apparmor_profiles"
eq "$(preflight web-only)" "rc=0" "a profile for /usr/bin/bwrap is accepted"
rm -f "$coco_apparmor_profiles"
SYSCTL_STUB=0
eq "$(preflight web-only)" "rc=0" "Ubuntu 24.04 without the AppArmor limit passes"
has "$(cat "$work/out")" "WARN: ufw is active" "Ubuntu warns about an active ufw"
has "$(cat "$work/out")" "restic will not be installed" "Ubuntu 24.04 notes restic"
has "$(cat "$work/out")" "candidate platform" "Ubuntu 24.04 is called a candidate"
UFW_STUB=inactive
preflight web-only >/dev/null
lacks "$(cat "$work/out")" "ufw" "inactive ufw is not mentioned"
coco_platform_load el-10
eq "$(preflight web-only)" "rc=1" "EL with SELinux enforcing is refused"
has "$(cat "$work/out")" "SELinux is enforcing" "SELinux message"
GETENFORCE_STUB=Permissive
eq "$(preflight web-only)" "rc=0" "EL with SELinux permissive passes"
has "$(cat "$work/out")" "SELinux is permissive" "SELinux mode is shown"
has "$(cat "$work/out")" "firewalld is running" "firewalld note"
FIREWALLD_STUB=3
preflight web-only >/dev/null
lacks "$(cat "$work/out")" "firewalld" "no firewalld note when it is not running"

echo "== versions after the packages"
printf '#!/bin/sh\necho "PHP ${FPM_STUB:-8.3.6} (fpm-fcgi) (built: Jan  1 2026)"\necho "Zend Engine"\n' > "$work/php-fpm"
chmod +x "$work/php-fpm"
: > "$calls"
coco_platform_load debian-13
( set -e; coco_after_packages; echo "[$coco_nginx_version][$coco_systemd_version]" ) > "$work/out" 2>&1
eq "$(cat "$work/out")$(cat "$calls")" "[][]" "Debian reads no versions and runs nothing"
coco_platform_load ubuntu-24.04
coco_fpm="$work/php-fpm"
eq "$( (set -e; NGINX_STUB='1.24.0 (Ubuntu)' SYSTEMD_STUB=255 coco_after_packages; echo "$coco_nginx_version $coco_systemd_version") 2>&1)" "1.24.0 255" "Ubuntu 24.04 versions"
eq "$( (set -e; FPM_STUB=8.1.2 coco_after_packages) >/dev/null 2>&1; echo "rc=$?")" "rc=1" "wrong PHP is refused"
eq "$( (set -e; NGINX_STUB=garbage coco_after_packages) >/dev/null 2>&1; echo "rc=$?")" "rc=1" "unreadable nginx version is refused"
lacks "$(cat "$calls")" "enable" "Ubuntu enables nothing"
coco_platform_load el-10
coco_fpm="$work/php-fpm"
: > "$calls"
eq "$( (set -e; coco_after_packages; echo "$coco_nginx_version $coco_systemd_version") 2>&1)" "1.26.3 257" "EL versions"
has "$(cat "$calls")" $'systemctl enable --now chronyd.service\nsystemctl enable nginx.service' "EL enables chronyd and nginx"
: > "$calls"
eq "$( (set -e; coco_read_versions; echo "$coco_nginx_version $coco_systemd_version") 2>&1)" "1.26.3 257" "an update reads them too"
lacks "$(cat "$calls")" "enable" "and enables nothing"

echo
if (( fails )); then echo "$fails FAILED"; exit 1; fi
echo "all passed"
