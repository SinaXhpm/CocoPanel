#!/usr/bin/env bash
# Sets Pure-FTPd up for the panel: only the logins the panel keeps (every
# account's own and those its owner adds), each locked into its folder, over
# TLS with the server's certificate. Safe to run again; deploy/install.sh
# runs it, and so can an admin after an upgrade.
#
#   pure-ftpd.sh [PUBLIC_IPV4]   the address clients reach a server behind NAT
#
# Debian's package checks the passwords of system users instead, without
# encryption. It refuses hosting accounts for their login shell, and lets
# anybody with an ordinary one look around the whole server.
set -euo pipefail

conf=/etc/pure-ftpd/conf
auth=/etc/pure-ftpd/auth
logins=/etc/pure-ftpd/pureftpd.passwd # PureftpdPasswdFile in /etc/adios/agent.json
cert=/etc/ssl/private/pure-ftpd.pem   # FtpCertFile
public_ip="${1:-}"

if [[ -n "$public_ip" && ! "$public_ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
  echo "ERROR: give one public IPv4 address, or none." >&2
  exit 1
fi

option() { printf '%s\n' "$2" > "$conf/$1"; chmod 0644 "$conf/$1"; }

install -d -m 0755 "$conf" "$auth"
# The agent keeps the logins in this file and compiles it after each change.
[[ -f "$logins" ]] || install -m 0600 -o root -g root /dev/null "$logins"
pure-pw mkdb "$logins.pdb" -f "$logins"
option PureDB "$logins.pdb"
rm -f "$auth/65unix" "$auth/70pam"
ln -sfn ../conf/PureDB "$auth/50pure"
option UnixAuthentication no
option PAMAuthentication no
option NoAnonymous yes
option ChrootEveryone yes
option MinUID 1000
# No password crosses the network readable (1 would leave it to the client).
option TLS 2
option TLSCipherSuite 'HIGH:!aNULL:!MD5:!3DES'
# The ports the panel's firewall opens for FTP data.
option PassivePortRange '49152 65534'
option MaxClientsNumber 200
option MaxClientsPerIP 20
option MaxIdleTime 15
option DontResolve yes
# New files are 0644 and folders 0755, so the web server can read them.
option Umask '022 022'
if [[ -n "$public_ip" ]]; then
  option ForcePassiveIP "$public_ip"
else
  rm -f "$conf/ForcePassiveIP"
fi

# Key and certificate in one file; the agent writes it again whenever the
# server gets a new certificate.
if [[ -s /etc/adios/management-key.pem && -s /etc/adios/management-chain.pem ]]; then
  # An existing folder keeps its permissions: PostgreSQL reads a key in it.
  [[ -d "$(dirname "$cert")" ]] || install -d -m 0710 -o root -g root "$(dirname "$cert")"
  (umask 077 && { cat /etc/adios/management-key.pem; echo; cat /etc/adios/management-chain.pem; } > "$cert.new")
  mv -f "$cert.new" "$cert"
fi
