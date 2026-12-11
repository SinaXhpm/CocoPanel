# AdiosPanel Implementation & Verification Tasks

> Tracks active engineering, security, isolation, migration, and central email management work alongside the full phase roadmap in [PROMPT.md](PROMPT.md).

## 1. Isolation, Quotas & Resource Enforcement (Core + Agent + Panel)
- [x] **Multi-PHP aggregate memory budget:** Enforce shared per-account PHP pool limits via `PlanPolicy::php_max_children_for_pools` so concurrent PHP versions cannot overcommit `PhpBudgetMiB`.
- [x] **CPU / RAM / I/O / Storage isolation:** Render systemd slice & `user-<uid>.slice.d` limits, nginx `limit_conn_status 508` entry-process caps, `adios-system.slice.d` `MemoryMin` host tuning (`ApplyHostTuning`), MariaDB/PostgreSQL tuning + `sysctl`, database size & read-only write-lock quota enforcement (`EnforceDbQuota`), and bounded symlink-safe rootless Podman container overlay usage (`measure_dir_bytes_bounded`).
- [x] **Services & Containers UI controls:** Expose DB provisioning, DB quota write-lock, rootless Podman deployment, admin host auto-tuning, account lifecycle actions, SSL/TLS installation, SSH/SFTP keys, sandboxed cron jobs, `nftables` firewall, and resource monitoring (`GET /api/v1/monitoring`) in the web UI.
- [x] **Debian 13 installer & systemd units (`deploy/`):** One-command [install.sh](deploy/install.sh) with OS/RAM/disk/ext4-`prjquota`/FQDN/port/time-sync pre-flight checks refusing over existing services, hardened systemd slices/sockets/services (`deploy/systemd/*`), independent management nginx listener (`deploy/nginx/adios-management.conf`), and initial §13 auto-tuning.
- [x] **Go control-plane compilation & unit tests (`go 1.26.11`):** Installed verified Go toolchain on Windows and verified `go test ./...` + Linux `GOOS=linux GOARCH=amd64` cross-compilation cleanly.
- [x] **Linux agent functional verification:** Both `lab/agent_live.py` and `lab/agent_systemd_live.py` passed on Debian 13, including systemd socket activation, tenant cgroup settings, sandbox checks and suspend/resume.
- [ ] **Isolation under sustained load:** Measure tenant and neighboring-site behavior under resource contention and verify the host recovery budgets.
- [x] **Management recovery on Debian 13:** The deployed management nginx and systemd sockets served an authenticated administrator session on 2087 while customer nginx was stopped. The WHM package-list and DirectAdmin login-test endpoints accepted scoped credentials on 2087 and 2222. The customer web worker could not connect to any management backend socket. See `lab/management_systemd_live.py`.

## 2. cPanel / DirectAdmin Migration & Billing Sync
- [x] **Hostile-archive parser & pre-migration backups:** Classify cPanel/DirectAdmin archives safely (`adios-agent-core::{backup,migrate,export}`), support `VACUUM INTO` + DB/DNS snapshots (`create-snapshot` / `-snapshot`), rewrite BIND zones with cutover TTLs, and map legacy PHP/FTP/mailbox hashes + DB grants cleanly.
- [x] **WHMCS official API pairing & SQLite hardening:** Harden billing & panel stores (`WAL`, `secure_delete=ON`, `VACUUM INTO`) and add HTTPS/redirect-guarded `WHMCSConnector` sync.
- [ ] **Licensed source-panel round trips:** Verify live WHMCS + licensed cPanel/DirectAdmin import/export round-trip acceptance tests.

## 3. Central Email Management System & Simple/Auto Deliverability Diagnose (Core, Non-Plugin)
- [x] **Email Deliverability Simple / Auto-Diagnose Tool (Core + API + UI):**
  - Automatic one-click domain health score (`0–100`) and troubleshooter scenarios ("Can't send", "Mail goes to spam", "Can't receive", "Mail app can't log in", "Mailbox full", "Suspected outgoing spam").
  - Checks `MX`, `SPF` (duplicate check + 10-DNS-lookup limit), `DKIM`, `DMARC`, `MTA-STS`, `TLS-RPT`, service subdomains (`mail.`, `webmail.`, `autodiscover.`, `autoconfig.`), `PTR` reverse DNS, mail ports (`25/465/587/993`), TLS validity, RBL status, and live `postqueue -j` / quota state.
  - Plain-English explanations, host DKIM key generation/retrieval (`ensure-dkim-key`), and **One-Click Auto-Fix DNS** zone synthesis (`diagnose_mail_deliverability` + `build_deliverability_autofix_zone` -> `diagnose-mail` / `configure-dns-zone`).
- [x] **Central Email Management System (MailScanner-style Frontend, Built into Core — Not a Plugin):**
  - Unified multi-tenant Mail Log, Quarantine Inspector, and Postfix Queue Manager scoped strictly by RBAC (`admin` sees whole host, `reseller` sees owned accounts, `user` sees own account domains).
  - Plain-English remote SMTP reply & bounce translator (`explain_smtp_reply` for Gmail/Microsoft `550 5.7.26`, `421` rate limits, RBL blocks, quota errors, missing PTR).
  - Quarantine release/delete, one-click Ham/Spam training (`train-ham` / `train-spam`), queue hold/release/flush actions, and incremental mailbox/forwarder sync (`manage-mail-entry`) that preserves existing Dovecot password hashes without storing secrets in SQLite.
- [x] **Outgoing Spam Check, DMARC / TLS-RPT Collector & Compromised-Sender Protection:**
  - Pre-send Outgoing Spam & Alignment Checker (`SPF` + `DKIM` + `DMARC` alignment, content risk rules, URL/shortener scan, PHP originating script attribution, hourly rate headroom).
  - Built-in **DMARC & TLS-RPT Collector** (`parse_dmarc_aggregate_xml`, `parse_tls_rpt_json`, `POST /api/v1/email/reports`) surfacing domain pass/fail delivery analytics.
  - Per-account outbound hourly caps, compromised-account auto-hold, and Postfix sender-policy + Rspamd per-account config generation (`ConfigureMailPolicy`, `MailQueueAction`, `DiagnoseMail`).
  - Easy Mode Spam Slider (`Relaxed` / `Balanced` / `Strict`) with Greylisting & Outbound Auto-Hold toggles, plus Advanced rule thresholds and allow/block lists.
- [ ] **Live Debian 13 Mail Stack Integration Tests:** Run end-to-end Postfix 3.10 + Dovecot + Rspamd + Unbound + PowerDNS + Roundcube round-trip tests on Debian 13 guest (live DKIM signing, quarantine release, Rspamd learning, and live SMTP/HTTP collector ingestion).
- [x] **Local SMTP-to-IMAP delivery:** Postfix 3.10.13 accepted a message for an alias generated by the Rust renderer and delivered it to the target Maildir. Dovecot 2.4.1 authenticated both fixture users, returned the original message to its recipient, and returned an empty inbox to the second user. See `lab/mail_fixture.rs` and `lab/mail_live.py`.
- [x] **Mail DNS on Debian 13** — PowerDNS 4.9.20 served the Rust-generated zone. Unbound 1.26.2 resolved all eight expected answers, including the nameserver address, MX destination, SPF, DKIM public key, DMARC and TLS reporting policy. [Live DNS test](lab/mail_dns_live.py)
- [x] **Live Rspamd training** — On Debian 13, the agent rejected a request for the wrong tenant domain, then trained Rspamd on two synthetic messages held by Postfix. The Redis-backed `BAYES_HAM` and `BAYES_SPAM` learned counters each increased from 0 to 1. [Debian training test](lab/mail_training_live.py)
