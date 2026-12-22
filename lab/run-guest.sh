#!/bin/bash
set -euo pipefail
exec > >(tee /dev/console >/var/log/coco-web-lab.log) 2>&1
trap 'rc=$?; echo COCO_LAB_EXIT=$rc' EXIT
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
    mkdir -p /run/coco-agent-media
    mount -o ro LABEL=COCO_AGENT /run/coco-agent-media
    for binary in "$@"; do
        install -m 0755 "/run/coco-agent-media/$binary" "./$binary"
    done
    if [[ -x ./coco-panel ]]; then
        apt-get install -y --no-install-recommends nginx openssl
        python3 management_systemd_live.py /run/coco-agent-media/deploy "$PWD"
        umount /run/coco-agent-media
        exit 0
    fi
    umount /run/coco-agent-media
fi
# The agent keeps accounts off the server's own services with nft.
apt-get install -y --no-install-recommends nginx php8.4-fpm openssl acl quota xfsprogs e2fsprogs libsqlite3-0 nftables
dpkg-query -W nginx php8.4-fpm
if [[ -x ./coco-web-access ]]; then
    export COCO_WEB_ACCESS="$PWD/coco-web-access"
fi
if [[ -x ./coco-fpm-plan ]]; then
    export COCO_FPM_PLAN="$PWD/coco-fpm-plan"
fi
python3 web_smoke.py -v
python3 quota_smoke.py
if [[ -x ./coco-quota-agent ]]; then
    panel=()
    if [[ -x ./coco-billing ]]; then panel=(./coco-billing); fi
    for fs in ext4 xfs; do
        COCO_LAB_FS=$fs python3 quota_agent_live.py ./coco-quota-agent "${panel[@]}"
    done
fi
if [[ -x ./coco-agent ]]; then
    for fs in ext4 xfs; do
        COCO_LAB_FS=$fs python3 agent_live.py ./coco-agent
    done
    python3 agent_systemd_live.py ./coco-agent
fi
