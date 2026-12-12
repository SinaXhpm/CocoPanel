#!/bin/bash
set -euo pipefail
exec > >(tee /dev/console >/var/log/adios-web-lab.log) 2>&1
trap 'rc=$?; echo ADIOS_LAB_EXIT=$rc' EXIT
cd /opt/web-lab
runuser -u nobody -- python3 -m unittest discover -v -s .
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=2 update
if [[ -f mail-maps.json ]]; then
    apt-get install -y --no-install-recommends postfix dovecot-imapd openssl pdns-server pdns-backend-bind unbound bind9-dnsutils
    apt-get install -y --no-install-recommends rspamd python3-dkim python3-dnspython
    python3 mail_dkim_live.py --disposable-guest mail-maps.json
    apt-get install -y --no-install-recommends nginx php8.4-fpm php8.4-sqlite3 roundcube-sqlite3 roundcube-core
    python3 mail_live.py mail-maps.json --quarantine --roundcube
    runuser -u unbound -- python3 mail_dns_live.py mail-maps.json
fi
if (( $# )); then
    mkdir -p /run/adios-agent-media
    mount -o ro LABEL=ADIOS_AGENT /run/adios-agent-media
    for binary in "$@"; do
        install -m 0755 "/run/adios-agent-media/$binary" "./$binary"
    done
    if [[ -x ./adios-panel ]]; then
        apt-get install -y --no-install-recommends nginx openssl
        python3 management_systemd_live.py /run/adios-agent-media/deploy "$PWD"
        umount /run/adios-agent-media
        exit 0
    fi
    umount /run/adios-agent-media
fi
apt-get install -y --no-install-recommends nginx php8.4-fpm openssl acl quota xfsprogs e2fsprogs libsqlite3-0
dpkg-query -W nginx php8.4-fpm
if [[ -x ./adios-web-access ]]; then
    export ADIOS_WEB_ACCESS="$PWD/adios-web-access"
fi
if [[ -x ./adios-fpm-plan ]]; then
    export ADIOS_FPM_PLAN="$PWD/adios-fpm-plan"
fi
python3 web_smoke.py -v
python3 quota_smoke.py
if [[ -x ./adios-quota-agent ]]; then
    panel=()
    if [[ -x ./adios-billing ]]; then panel=(./adios-billing); fi
    python3 quota_agent_live.py ./adios-quota-agent "${panel[@]}"
fi
if [[ -x ./adios-agent ]]; then
    python3 agent_live.py ./adios-agent
    python3 agent_systemd_live.py ./adios-agent
fi
