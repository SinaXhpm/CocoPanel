#!/bin/bash
# AdiosPanel: points Postfix at the agent's maps, Rspamd and Dovecot.
# Run by deploy/install.sh; safe to run again.
set -euo pipefail
d=/etc/postfix/adios
install -d -m 0755 "$d"
# Server-wide maps, rebuilt by adios-agent from each account's map files.
for m in _all.domains _all.vmailbox _all.valias _all.senders; do
  [[ -f "$d/$m" ]] || printf '# AdiosPanel: managed by adios-agent\n' > "$d/$m"
  postmap "hash:$d/$m"
done
# Only logged-in mail apps may relay, even from this server itself: tenant
# scripts send through sendmail, so nobody can send as another account.
# Certificates per mail hostname (SNI), rebuilt by adios-agent with
# postmap -F; the table holds private keys, so it is root-only.
[[ -f "$d/_all.sni" ]] || printf '# AdiosPanel: managed by adios-agent\n' > "$d/_all.sni"
chmod 0600 "$d/_all.sni"
postmap -F "hash:$d/_all.sni"
chmod 0600 "$d/_all.sni.db"
# Mail hostnames without their own certificate get the server's certificate
# (hostname and panel addresses), which the agent installs and renews.
postconf -e "smtpd_tls_chain_files = /etc/adios/management-key.pem, /etc/adios/management-chain.pem"
# SRS: forwarded mail keeps passing SPF at the next server, because postsrsd
# rewrites foreign envelope senders to this host (and back for bounces).
# Hosted domains keep their senders: adios-agent keeps them in
# $d/srs-exclude and restarts postsrsd when the list changes.
[[ -f "$d/srs-exclude" ]] || printf '\n' > "$d/srs-exclude"
cat > /etc/default/postsrsd <<'SRS'
# AdiosPanel: managed by deploy/mail/postfix.sh
SRS_DOMAIN="$(hostname -f)"
SRS_SECRET=/etc/postsrsd.secret
SRS_SEPARATOR==
SRS_HASHLENGTH=4
SRS_HASHMIN=4
SRS_FORWARD_PORT=10001
SRS_REVERSE_PORT=10002
RUN_AS=postsrsd
SRS_LISTEN_ADDR=127.0.0.1
CHROOT=/var/lib/postsrsd
SRS_EXCLUDE_DOMAINS="$(cat /etc/postfix/adios/srs-exclude 2>/dev/null)"
SRS
systemctl restart postsrsd.service
postconf -e \
  "sender_canonical_maps = tcp:127.0.0.1:10001" \
  "sender_canonical_classes = envelope_sender" \
  "recipient_canonical_maps = tcp:127.0.0.1:10002" \
  "recipient_canonical_classes = envelope_recipient, header_recipient"
# Outgoing mail held by the spam guard ("<address> HOLD ...").
[[ -f /etc/postfix/adios_sender_access ]] || : > /etc/postfix/adios_sender_access
postmap hash:/etc/postfix/adios_sender_access

postconf -e \
  "mydestination = localhost" \
  "virtual_mailbox_domains = hash:$d/_all.domains" \
  "virtual_mailbox_maps = hash:$d/_all.vmailbox" \
  "virtual_alias_maps = hash:$d/_all.valias" \
  "virtual_transport = lmtp:unix:private/dovecot-lmtp" \
  "smtpd_sender_login_maps = hash:$d/_all.senders" \
  "smtpd_sender_restrictions = check_sender_access hash:/etc/postfix/adios_sender_access" \
  "smtpd_relay_restrictions = permit_sasl_authenticated, defer_unauth_destination" \
  "smtpd_sasl_type = dovecot" \
  "smtpd_sasl_path = private/auth" \
  "smtpd_tls_auth_only = yes" \
  "tls_server_sni_maps = hash:$d/_all.sni" \
  "smtpd_milters = inet:127.0.0.1:11332" \
  "non_smtpd_milters = inet:127.0.0.1:11332" \
  "milter_default_action = accept" \
  "milter_protocol = 6" \
  "adios_mua_sender_restrictions = reject_sender_login_mismatch, check_sender_access hash:/etc/postfix/adios_sender_access"

# Mail apps send on 587 (STARTTLS) and 465 (TLS). They must log in, and may
# send only as addresses of their own account.
for svc in submission smtps; do
  postconf -M "$svc/inet=$svc inet n - y - - smtpd"
  postconf -P \
    "$svc/inet/syslog_name=postfix/$svc" \
    "$svc/inet/smtpd_sasl_auth_enable=yes" \
    "$svc/inet/smtpd_client_restrictions=permit_sasl_authenticated,reject" \
    "$svc/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject" \
    "$svc/inet/smtpd_sender_restrictions=\$adios_mua_sender_restrictions" \
    "$svc/inet/milter_macro_daemon_name=ORIGINATING"
done
postconf -P "submission/inet/smtpd_tls_security_level=encrypt" "smtps/inet/smtpd_tls_wrappermode=yes"
