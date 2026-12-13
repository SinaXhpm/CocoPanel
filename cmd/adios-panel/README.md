# Unprivileged Panel Server (`adios-panel`)

`adios-panel` is the unprivileged Go web API and single-page UI server for AdiosPanel. It never runs as root and submits privileged mutations over the root agent's Unix socket (`adios-agent`).

## Features

- **Role-based authentication (`internal/panelauth`):** PBKDF2-HMAC-SHA512 passwords, RFC 6238 TOTP 2FA enrollment/verification, login rate limits with exponential backoff, per-user CIDR allowlists, strict `SameSite=Strict` + `HttpOnly` sessions, constant-time CSRF tokens, and a SHA-256 hash-chained tamper-evident audit log.
- **API & UI (`internal/panelapi` + embedded `web/`):** CSP-strict (`script-src 'self'`), zero-external-dependency UI (~15 KB JS+CSS) supporting cPanel/DirectAdmin terminology search (`Addon Domains`, `Domain Pointers`, `MultiPHP`, `Zone Editor`, `WHMCS`), pre-migration snapshots, domain/DNS management, WHMCS server pairing, and audit verification.
- **Isolation:** Can serve directly over TLS (`MinVersion: TLSv1.2`) on port `2087`/`2083` or behind management nginx via `-systemd-socket` (`X-Adios-Client-IP`).

## Bootstrapping and running

```sh
go build -o adios-panel ./cmd/adios-panel
ADIOS_PANEL_PASSWORD='StrongAdminPassword!1' ./adios-panel bootstrap \
  -state /var/lib/adios-panel -username admin -role admin -owner root
./adios-panel serve -state /var/lib/adios-panel \
  -listen 127.0.0.1:2087 -cert /etc/adios/panel-chain.pem -key /etc/adios/panel-key.pem \
  -agent-socket /run/adios-agent.sock -identity-dir /var/lib/adios-account-id
```

## Export account metadata

Run the command as the panel state owner. It writes a gzip-compressed tar archive
to standard output. Choose `cpanel` or `directadmin` for the target layout.

```sh
adios-panel export-metadata -account alice -format cpanel > cpmove-alice.tar.gz
adios-panel export-metadata -account alice -format directadmin > user.seller.alice.tar.gz
```

The archive contains account identity, owner, plan, suspension status, primary
and additional domain names, and mail forwarding rules. Additional domains are
exported as addon domains. Website files, mailbox contents, databases, and
credentials require separate backups.

## SMTP aggregate report delivery

The `ingest-mail-report` subcommand reads one MIME message from standard input.
Configure a Postfix pipe transport in `master.cf` under the unprivileged panel
service user that owns the panel state directory.

```text
adios-report unix - n n - 2 pipe
  user=adios-panel argv=/usr/local/bin/adios-panel ingest-mail-report -account=${nexthop} -recipient=${recipient}
```

Set `adios-report_destination_recipient_limit = 1` in `main.cf`. Add both
addresses to the hosted domain's accepted recipients and route them through
the site's existing Postfix transport map. For account `alice`, the map entries
look like this.

```text
dmarc@example.test   adios-report:alice
tlsrpt@example.test  adios-report:alice
```

Rebuild any indexed maps and reload Postfix after changing its configuration.
The collector checks the envelope address against the managed account and the
domain in the report. It accepts a single XML or JSON report, including gzip
or single-file ZIP attachments, with limits of 2 MiB per message and 1 MiB per
expanded report. Permanent input errors exit with code 65 and storage failures
exit with code 75 for deferred delivery.
