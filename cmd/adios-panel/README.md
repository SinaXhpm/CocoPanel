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
