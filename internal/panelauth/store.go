package panelauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	RoleAdmin    = "admin"
	RoleReseller = "reseller"
	RoleUser     = "user"
)

type User struct {
	Username    string `json:"username"`
	Role        string `json:"role"`
	Owner       string `json:"owner"`
	TOTPEnabled bool   `json:"totp_enabled"`
	AllowCIDR   string `json:"allow_cidr,omitempty"`
}

type Session struct {
	Username     string `json:"username"`
	Role         string `json:"role"`
	Owner        string `json:"owner"`
	CSRFToken    string `json:"csrf_token"`
	TOTPVerified bool   `json:"totp_verified"`
	SourceIP     string `json:"source_ip"`
	ExpiresAt    int64  `json:"expires_at"`
	// MFASetupRequired is set for admins and resellers who have not turned on
	// TOTP. Such a session may only set up 2FA, read its own identity and log out.
	MFASetupRequired bool `json:"mfa_setup_required"`
	// Via names who opened this session with a login link ("log in as").
	Via string `json:"via,omitempty"`
	// APIToken: the request carried an API token, not a session cookie.
	// ReadOnly tokens may only read.
	APIToken bool `json:"api_token,omitempty"`
	ReadOnly bool `json:"read_only,omitempty"`
}

type AuditEntry struct {
	Seq       int64  `json:"seq"`
	Timestamp int64  `json:"timestamp"`
	Actor     string `json:"actor"`
	Role      string `json:"role"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	SourceIP  string `json:"source_ip"`
	Status    string `json:"status"`
	PrevHash  string `json:"prev_hash"`
	EntryHash string `json:"entry_hash"`
}

type ManagedAccount struct {
	Account   string `json:"account"`
	Owner     string `json:"owner"`
	Domain    string `json:"domain"`
	Plan      string `json:"plan"`
	Shell     string `json:"shell"`
	Suspended bool   `json:"suspended"`
	Domains   string `json:"domains_json"`
	Databases string `json:"databases_json"`
	DNSZones  string `json:"dns_zones_json"`
	Gen       int64  `json:"generation"`
}

type Store struct {
	db  *sql.DB
	box *secretBox
}

var (
	ErrUnauthorized   = errors.New("invalid credentials")
	ErrRateLimited    = errors.New("too many failed login attempts; retry later")
	ErrTOTPRequired   = errors.New("TOTP 2FA verification required")
	ErrAuditCorrupted = errors.New("audit hash chain integrity failure")
)

func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("panel state directory required")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("panel state directory must be private (0700)")
	}
	dbPath := filepath.Join(abs, "panel.sqlite3")
	if filepath.VolumeName(dbPath) != "" {
		dbPath = "/" + filepath.ToSlash(dbPath)
	}
	u := url.URL{Scheme: "file", Path: dbPath}
	// In the address, so that every connection of the pool has them: Exec
	// would set them on one.
	settings := url.Values{"_txlock": {"immediate"}, "_pragma": {
		"busy_timeout(5000)", "synchronous(FULL)", "foreign_keys(ON)", "secure_delete(ON)",
		"temp_store(MEMORY)", "cache_size(-2048)", // 8 MiB for all four
	}}
	db, err := sql.Open("sqlite", u.String()+"?"+settings.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	var mode string
	if err = db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		db.Close()
		return nil, fmt.Errorf("cannot enable SQLite WAL mode (%s)", mode)
	}
	_, err = db.Exec(`
	CREATE TABLE IF NOT EXISTS users (
	  username TEXT PRIMARY KEY, role TEXT NOT NULL, owner TEXT NOT NULL,
	  password_hash TEXT NOT NULL, totp_secret TEXT NOT NULL DEFAULT '',
	  totp_enabled INTEGER NOT NULL DEFAULT 0, allow_cidr TEXT NOT NULL DEFAULT '',
	  failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
	  created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS sessions (
	  digest BLOB PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL,
	  owner TEXT NOT NULL, csrf_token TEXT NOT NULL, totp_verified INTEGER NOT NULL,
	  source_ip TEXT NOT NULL, expires_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS api_tokens (
	  digest BLOB PRIMARY KEY, name TEXT NOT NULL, username TEXT NOT NULL,
	  role TEXT NOT NULL, owner TEXT NOT NULL, scopes TEXT NOT NULL,
	  allow_cidr TEXT NOT NULL, expires_at INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX IF NOT EXISTS api_tokens_name ON api_tokens(username, name);
	CREATE TABLE IF NOT EXISTS login_links (
	  digest BLOB PRIMARY KEY, username TEXT NOT NULL, created_by TEXT NOT NULL,
	  expires_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS password_resets (
	  digest BLOB PRIMARY KEY, username TEXT NOT NULL, expires_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS usage_samples (
	  account TEXT NOT NULL, ts INTEGER NOT NULL, cpu_usec INTEGER NOT NULL,
	  mem_bytes INTEGER NOT NULL, io_read INTEGER NOT NULL, io_write INTEGER NOT NULL,
	  pids INTEGER NOT NULL, disk_bytes INTEGER NOT NULL, traffic_bytes INTEGER NOT NULL,
	  PRIMARY KEY(account, ts)
	);
	CREATE TABLE IF NOT EXISTS host_samples (
	  ts INTEGER PRIMARY KEY, load1 REAL NOT NULL, tasks INTEGER NOT NULL,
	  cpus INTEGER NOT NULL, cpu_busy INTEGER NOT NULL, cpu_total INTEGER NOT NULL,
	  mem_used INTEGER NOT NULL, mem_total INTEGER NOT NULL, swap_used INTEGER NOT NULL,
	  net_rx INTEGER NOT NULL, net_tx INTEGER NOT NULL, mail_queue INTEGER NOT NULL,
	  disk_percent INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS mail_routes (
	  domain TEXT PRIMARY KEY, account TEXT NOT NULL, mode TEXT NOT NULL,
	  effective TEXT NOT NULL, checked_at INTEGER NOT NULL, note TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS account_addresses (
	  account TEXT PRIMARY KEY, ipv4 TEXT NOT NULL, public_ipv4 TEXT NOT NULL,
	  ipv6 TEXT NOT NULL, mail INTEGER NOT NULL, state_json TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS managed_accounts (
	  account TEXT PRIMARY KEY, owner TEXT NOT NULL, domain TEXT NOT NULL,
	  plan TEXT NOT NULL, shell TEXT NOT NULL, suspended INTEGER NOT NULL DEFAULT 0,
	  domains_json TEXT NOT NULL DEFAULT '[]', databases_json TEXT NOT NULL DEFAULT '[]',
	  dns_zones_json TEXT NOT NULL DEFAULT '[]', generation INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS migration_runs (
	  run_id TEXT PRIMARY KEY, actor TEXT NOT NULL, account TEXT NOT NULL,
	  source_product TEXT NOT NULL, status TEXT NOT NULL,
	  snapshot_id TEXT NOT NULL, report_json TEXT NOT NULL, updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS audit_log (
	  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
	  actor TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL,
	  target TEXT NOT NULL, source_ip TEXT NOT NULL, status TEXT NOT NULL,
	  prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS mailboxes (
	  email TEXT PRIMARY KEY, account TEXT NOT NULL, owner TEXT NOT NULL,
	  domain TEXT NOT NULL, quota_mib INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'active',
	  sent_hour INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS mail_forwarders (
	  account TEXT NOT NULL, owner TEXT NOT NULL, source TEXT NOT NULL,
	  destinations_json TEXT NOT NULL, updated_at INTEGER NOT NULL,
	  PRIMARY KEY(account, source)
	);
	CREATE TABLE IF NOT EXISTS mail_policies (
	  account TEXT PRIMARY KEY, owner TEXT NOT NULL, spam_preset TEXT NOT NULL,
	  greylist INTEGER NOT NULL, quarantine_tenths INTEGER NOT NULL, reject_tenths INTEGER NOT NULL,
	  outbound_hourly_limit INTEGER NOT NULL, outbound_hold INTEGER NOT NULL,
	  dkim_selector TEXT NOT NULL, allowlist_json TEXT NOT NULL, blocklist_json TEXT NOT NULL,
	  updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS mail_filters (
	  email TEXT PRIMARY KEY, account TEXT NOT NULL, filters_json TEXT NOT NULL,
	  updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS alerts (
	  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, severity TEXT NOT NULL,
	  title TEXT NOT NULL, detail TEXT NOT NULL, opened_at INTEGER NOT NULL,
	  last_seen INTEGER NOT NULL, last_notified INTEGER NOT NULL,
	  resolved_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS alerts_open ON alerts(key) WHERE resolved_at = 0;
	CREATE TABLE IF NOT EXISTS web_disks (
	  username TEXT PRIMARY KEY, account TEXT NOT NULL, name TEXT NOT NULL,
	  digest BLOB NOT NULL, folder TEXT NOT NULL, read_only INTEGER NOT NULL,
	  created_at INTEGER NOT NULL, last_used INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS backup_uploads (
	  id TEXT PRIMARY KEY, account TEXT NOT NULL, username TEXT NOT NULL,
	  name TEXT NOT NULL, size INTEGER NOT NULL,
	  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS tls_certs (
	  domain TEXT PRIMARY KEY, account TEXT NOT NULL, source TEXT NOT NULL,
	  ca TEXT NOT NULL DEFAULT '', names_json TEXT NOT NULL DEFAULT '[]',
	  not_before INTEGER NOT NULL DEFAULT 0, not_after INTEGER NOT NULL DEFAULT 0,
	  renew_at INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL,
	  last_error TEXT NOT NULL DEFAULT '', warned INTEGER NOT NULL DEFAULT 0,
	  cert_id TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS mail_events (
	  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
	  account TEXT NOT NULL, owner TEXT NOT NULL, domain TEXT NOT NULL,
	  direction TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT NOT NULL,
	  subject TEXT NOT NULL, status TEXT NOT NULL, spam_score REAL NOT NULL,
	  rules_json TEXT NOT NULL, smtp_reply TEXT NOT NULL, diagnosis_hint TEXT NOT NULL,
	  source_script TEXT NOT NULL, queue_id TEXT NOT NULL, quarantine_state TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS dmarc_reports (
	  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
	  account TEXT NOT NULL, owner TEXT NOT NULL, domain TEXT NOT NULL,
	  report_kind TEXT NOT NULL, org_name TEXT NOT NULL, report_id TEXT NOT NULL,
	  total_count INTEGER NOT NULL, pass_count INTEGER NOT NULL, fail_count INTEGER NOT NULL,
	  summary_json TEXT NOT NULL,
	  UNIQUE(domain, report_kind, report_id)
	);
	CREATE TABLE IF NOT EXISTS acme_dns_records (
	  id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT NOT NULL, provider TEXT NOT NULL,
	  zone_id TEXT NOT NULL, record_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
	  content TEXT NOT NULL, created_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS upstream_blocks (
	  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, account TEXT NOT NULL,
	  zone_id TEXT NOT NULL, source TEXT NOT NULL, site TEXT NOT NULL, mode TEXT NOT NULL,
	  note TEXT NOT NULL, remote_id TEXT NOT NULL DEFAULT '', until INTEGER NOT NULL,
	  created_at INTEGER NOT NULL, UNIQUE(kind, account, zone_id, source)
	);
	CREATE TABLE IF NOT EXISTS login_networks (
	  username TEXT NOT NULL, network TEXT NOT NULL, last_seen INTEGER NOT NULL,
	  noticed_at INTEGER NOT NULL DEFAULT 0,
	  PRIMARY KEY(username, network)
	);
	CREATE TABLE IF NOT EXISTS alert_notices (
	  alert_id INTEGER NOT NULL, username TEXT NOT NULL, severity TEXT NOT NULL,
	  told_at INTEGER NOT NULL,
	  PRIMARY KEY(alert_id, username)
	);
	CREATE TABLE IF NOT EXISTS alert_mails (
	  username TEXT NOT NULL, sent_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS sub_logins (
	  kind TEXT NOT NULL, name TEXT NOT NULL, account TEXT NOT NULL,
	  password_hash TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0,
	  failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
	  updated_at INTEGER NOT NULL,
	  PRIMARY KEY(kind, name)
	);
	CREATE UNIQUE INDEX IF NOT EXISTS sub_logins_enabled ON sub_logins(name) WHERE enabled = 1;
	CREATE TABLE IF NOT EXISTS dnssec_rollovers (
	  domain TEXT PRIMARY KEY, account TEXT NOT NULL, created INTEGER NOT NULL,
	  ksk_wanted INTEGER NOT NULL DEFAULT 0, state_json TEXT NOT NULL DEFAULT '{}',
	  updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS firewall_profiles (
	  name TEXT PRIMARY KEY, spec_json TEXT NOT NULL,
	  updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL
	);` + brandTables)
	if err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "users", "email", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "sessions", "via", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "tls_certs", "wildcard", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "backup_uploads", "dest", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "users", "last_totp_step", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "users", "alert_mail", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "alerts", "account", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "alerts", "owner_title", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	if err = addColumnIfMissing(db, "alerts", "owner_detail", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, err
	}
	for _, counter := range []string{"limit_cpu", "limit_memory", "limit_killed", "limit_processes", "limit_requests", "mail_sent"} {
		// -1: an older release did not count it.
		if err = addColumnIfMissing(db, "usage_samples", counter, "INTEGER NOT NULL DEFAULT -1"); err != nil {
			db.Close()
			return nil, err
		}
	}
	if err = migratePasskeys(db); err != nil {
		db.Close()
		return nil, err
	}
	if err = migrateAI(db); err != nil {
		db.Close()
		return nil, err
	}
	key, err := loadSecretKey(abs)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("panel secrets key: %w", err)
	}
	box, err := newSecretBox(key)
	if err != nil {
		db.Close()
		return nil, err
	}
	st := &Store{db: db, box: box}
	if err = st.checkSecretKey(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err = st.sealLegacySecrets(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return st, nil
}

// addColumnIfMissing upgrades tables created by older releases.
func addColumnIfMissing(db *sql.DB, table, column, decl string) error {
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?", table, column).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, decl))
	return err
}

const keyCheckPlain = "coco-panel-secrets-key-check"

// checkSecretKey makes sure this process holds the key the database was
// sealed with. A process started with another key (for example a command run
// outside systemd while the service uses credentials) stops here instead of
// sealing secrets that the service could never open.
func (s *Store) checkSecretKey(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS panel_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"); err != nil {
		return err
	}
	var stored string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key='secrets_check'").Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		sealed, err := s.box.seal(keyCheckPlain, "meta:secrets_check")
		if err != nil {
			return err
		}
		_, err = s.db.ExecContext(ctx, "INSERT INTO panel_meta(key, value) VALUES('secrets_check', ?)", sealed)
		return err
	}
	if err != nil {
		return err
	}
	if got, err := s.box.open(stored, "meta:secrets_check"); err != nil || got != keyCheckPlain {
		return errors.New("panel secrets key does not match this database")
	}
	return nil
}

// sealLegacySecrets encrypts TOTP secrets stored in plain text by older releases.
func (s *Store) sealLegacySecrets(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "SELECT username, totp_secret FROM users WHERE totp_secret <> '' AND substr(totp_secret,1,5) <> ?", sealedPrefix)
	if err != nil {
		return err
	}
	type pending struct{ user, secret string }
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.user, &p.secret); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, p)
	}
	rows.Close()
	for _, p := range todo {
		sealed, err := s.box.seal(p.secret, totpAAD(p.user))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE users SET totp_secret=? WHERE username=?", sealed, p.user); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) totpSecret(username, stored string) (string, error) {
	return s.box.open(stored, totpAAD(username))
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) BackupTo(ctx context.Context, dest string) error {
	if dest == "" || strings.ContainsAny(dest, "\x00\n\r") {
		return errors.New("invalid backup destination path")
	}
	abs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "VACUUM INTO ?", abs)
	return err
}

func validRole(role string) bool {
	return role == RoleAdmin || role == RoleReseller || role == RoleUser
}

func (s *Store) CreateUser(ctx context.Context, username, role, owner, password, allowCIDR string) (string, error) {
	if username == "" || !validRole(role) || owner == "" {
		return "", errors.New("username, role and owner required")
	}
	// Names with @ belong to mailbox and FTP logins.
	if strings.ContainsRune(username, '@') {
		return "", errors.New("a login name cannot contain @")
	}
	if allowCIDR != "" {
		if _, err := netip.ParsePrefix(allowCIDR); err != nil {
			return "", errors.New("invalid allow CIDR")
		}
	}
	pwHash, err := HashPanelPassword(password)
	if err != nil {
		return "", err
	}
	totpSecret, err := GenerateTOTPSecret()
	if err != nil {
		return "", err
	}
	sealed, err := s.box.seal(totpSecret, totpAAD(username))
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO users(username,role,owner,password_hash,totp_secret,totp_enabled,allow_cidr,created_at)
		VALUES(?,?,?,?,?,0,?,?)`,
		username, role, owner, pwHash, sealed, allowCIDR, time.Now().Unix(),
	)
	if err != nil {
		return "", err
	}
	_ = s.AppendAudit(ctx, "system", RoleAdmin, "create-panel-user", username, "127.0.0.1", "ok")
	return totpSecret, nil
}

func (s *Store) EnableTOTP(ctx context.Context, username, code string) error {
	var stored string
	var lastStep int64
	if err := s.db.QueryRowContext(ctx, "SELECT totp_secret, last_totp_step FROM users WHERE username=?", username).Scan(&stored, &lastStep); err != nil {
		return err
	}
	secret, err := s.totpSecret(username, stored)
	if err != nil {
		return err
	}
	step, ok := MatchTOTP(secret, code, time.Now())
	if !ok || step <= lastStep {
		return errors.New("invalid TOTP verification code")
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE users SET totp_enabled=1, last_totp_step=? WHERE username=?", step, username); err != nil {
		return err
	}
	return s.AppendAudit(ctx, username, RoleUser, "enable-totp", username, "local", "ok")
}

// SetupTOTP rotates a pending TOTP secret and returns its otpauth:// URI when
// 2FA is not yet active. The app shows the code under issuer.
func (s *Store) SetupTOTP(ctx context.Context, username, issuer string) (string, error) {
	var enabled int
	if err := s.db.QueryRowContext(ctx, "SELECT totp_enabled FROM users WHERE username=?", username).Scan(&enabled); err != nil {
		return "", err
	}
	if enabled == 1 {
		return "", errors.New("TOTP 2FA is already enabled on this account")
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return "", err
	}
	sealed, err := s.box.seal(secret, totpAAD(username))
	if err != nil {
		return "", err
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE users SET totp_secret=? WHERE username=? AND totp_enabled=0", sealed, username); err != nil {
		return "", err
	}
	return TOTPURI(issuer, username, secret), nil
}

// lockoutSeconds is how long a login stays locked after this many failed
// passwords in a row: from the fifth, 30 seconds, doubling up to 8 minutes.
func lockoutSeconds(fails int) int64 {
	if fails < 5 {
		return 0
	}
	return 30 << min(fails-5, 4)
}

func ipAllowed(cidrStr string, peer netip.Addr) bool {
	if cidrStr == "" {
		return true
	}
	p, err := netip.ParsePrefix(cidrStr)
	return err == nil && p.Contains(peer.Unmap())
}

// Login authenticates password + TOTP (enforcing lockouts & CIDR allowlists) and mints a Session + CSRF token.
func (s *Store) Login(ctx context.Context, username, password, totpCode string, peer netip.Addr, now time.Time) (string, Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, err
	}
	defer tx.Rollback()

	var role, owner, pwHash, storedTOTP, allowCIDR string
	var totpEnabled, failedAttempts int
	var lockedUntil, lastStep int64
	err = tx.QueryRowContext(ctx, `
		SELECT role,owner,password_hash,totp_secret,totp_enabled,allow_cidr,failed_attempts,locked_until,last_totp_step
		FROM users WHERE username=?`, username).
		Scan(&role, &owner, &pwHash, &storedTOTP, &totpEnabled, &allowCIDR, &failedAttempts, &lockedUntil, &lastStep)
	if err != nil {
		_ = tx.Rollback()
		// Take as long as a real password check, so usernames cannot be probed by timing.
		burnPasswordCheck(password)
		_ = s.AppendAudit(ctx, username, "unknown", "login", username, peer.String(), "denied-unknown")
		return "", Session{}, ErrUnauthorized
	}

	if lockedUntil > now.Unix() {
		return "", Session{}, ErrRateLimited
	}
	if !ipAllowed(allowCIDR, peer) {
		_ = tx.Rollback()
		_ = s.AppendAudit(ctx, username, role, "login", username, peer.String(), "denied-cidr")
		return "", Session{}, ErrUnauthorized
	}

	if !VerifyPanelPassword(password, pwHash) {
		nextFails := failedAttempts + 1
		lockSecs := lockoutSeconds(nextFails)
		var nextLock int64
		if lockSecs > 0 {
			nextLock = now.Unix() + lockSecs
		}
		_, _ = tx.ExecContext(ctx, "UPDATE users SET failed_attempts=?, locked_until=? WHERE username=?", nextFails, nextLock, username)
		_ = tx.Commit()
		_ = s.AppendAudit(ctx, username, role, "login", username, peer.String(), "denied-password")
		if lockSecs > 0 {
			return "", Session{}, ErrRateLimited
		}
		return "", Session{}, ErrUnauthorized
	}

	if role == RoleUser && accountSuspended(ctx, tx, username) {
		_ = tx.Rollback()
		_ = s.AppendAudit(ctx, username, role, "login", username, peer.String(), "denied-suspended")
		return "", Session{}, ErrAccountSuspended
	}

	// Admins and resellers must use 2FA. Until they turn it on, their
	// session can only set it up.
	totpOK := totpEnabled == 0 && role == RoleUser
	if totpEnabled == 1 {
		secret, err := s.totpSecret(username, storedTOTP)
		if err != nil {
			return "", Session{}, err
		}
		step, ok := MatchTOTP(secret, totpCode, now)
		if totpCode == "" || !ok || step <= lastStep {
			_ = tx.Rollback()
			_ = s.AppendAudit(ctx, username, role, "login", username, peer.String(), "denied-totp")
			return "", Session{}, ErrTOTPRequired
		}
		if _, err = tx.ExecContext(ctx, "UPDATE users SET last_totp_step=? WHERE username=?", step, username); err != nil {
			return "", Session{}, err
		}
		totpOK = true
	}
	if NeedsRehash(pwHash) {
		if upgraded, err := HashPanelPassword(password); err == nil {
			if _, err = tx.ExecContext(ctx, "UPDATE users SET password_hash=? WHERE username=?", upgraded, username); err != nil {
				return "", Session{}, err
			}
		}
	}

	if _, err = tx.ExecContext(ctx, "UPDATE users SET failed_attempts=0, locked_until=0 WHERE username=?", username); err != nil {
		return "", Session{}, err
	}
	rawToken, sess, err := newSession(ctx, tx, username, role, owner, "", totpOK, peer, now)
	if err != nil {
		return "", Session{}, err
	}
	if err = tx.Commit(); err != nil {
		return "", Session{}, err
	}
	_ = s.AppendAudit(ctx, username, role, "login", username, peer.String(), "ok")
	return rawToken, sess, nil
}

// MarkSessionVerified upgrades a session after its user turns on 2FA.
func (s *Store) MarkSessionVerified(ctx context.Context, rawToken string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET totp_verified=1 WHERE digest=?", DigestToken(rawToken))
	return err
}

func (s *Store) ValidateSession(ctx context.Context, rawToken string, now time.Time) (Session, error) {
	var sess Session
	var totpInt int
	err := s.db.QueryRowContext(ctx, `
		SELECT username,role,owner,csrf_token,totp_verified,source_ip,expires_at,via
		FROM sessions WHERE digest=? AND expires_at>?`, DigestToken(rawToken), now.Unix()).
		Scan(&sess.Username, &sess.Role, &sess.Owner, &sess.CSRFToken, &totpInt, &sess.SourceIP, &sess.ExpiresAt, &sess.Via)
	if err != nil {
		return Session{}, ErrUnauthorized
	}
	sess.TOTPVerified = totpInt == 1
	sess.MFASetupRequired = !sess.TOTPVerified
	return sess, nil
}

func (s *Store) Logout(ctx context.Context, rawToken string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE digest=?", DigestToken(rawToken))
	return err
}

func (s *Store) VerifyCSRF(sess Session, supplied string) bool {
	if sess.CSRFToken == "" || supplied == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sess.CSRFToken), []byte(supplied)) == 1
}

func computeAuditHash(seq int64, ts int64, actor, role, action, target, ip, status, prev string) string {
	payload := fmt.Sprintf("%d|%d|%s|%s|%s|%s|%s|%s|%s", seq, ts, actor, role, action, target, ip, status, prev)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// AppendAudit records a tamper-evident SHA-256 hash-chained audit entry.
func (s *Store) AppendAudit(ctx context.Context, actor, role, action, target, sourceIP, status string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var prevHash string
	var nextSeq int64 = 1
	err = tx.QueryRowContext(ctx, "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").Scan(&nextSeq, &prevHash)
	if errors.Is(err, sql.ErrNoRows) {
		prevHash = strings.Repeat("0", 64)
		nextSeq = 1
	} else if err != nil {
		return err
	} else {
		nextSeq++
	}
	ts := time.Now().Unix()
	entryHash := computeAuditHash(nextSeq, ts, actor, role, action, target, sourceIP, status, prevHash)
	if _, err = tx.ExecContext(ctx, `
		INSERT INTO audit_log(seq,ts,actor,role,action,target,source_ip,status,prev_hash,entry_hash)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		nextSeq, ts, actor, role, action, target, sourceIP, status, prevHash, entryHash,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifyAuditChain walks the entire audit_log and detects any modification, gap, or reordering.
func (s *Store) VerifyAuditChain(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT seq,ts,actor,role,action,target,source_ip,status,prev_hash,entry_hash FROM audit_log ORDER BY seq ASC")
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	expectedPrev := strings.Repeat("0", 64)
	var expectedSeq int64 = 1
	count := 0
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.Seq, &e.Timestamp, &e.Actor, &e.Role, &e.Action, &e.Target, &e.SourceIP, &e.Status, &e.PrevHash, &e.EntryHash); err != nil {
			return count, err
		}
		if e.Seq != expectedSeq || e.PrevHash != expectedPrev {
			return count, ErrAuditCorrupted
		}
		want := computeAuditHash(e.Seq, e.Timestamp, e.Actor, e.Role, e.Action, e.Target, e.SourceIP, e.Status, e.PrevHash)
		if subtle.ConstantTimeCompare([]byte(want), []byte(e.EntryHash)) != 1 {
			return count, ErrAuditCorrupted
		}
		expectedPrev = e.EntryHash
		expectedSeq++
		count++
	}
	return count, rows.Err()
}

// CountRecentAudit counts successful audit entries by one actor for one action since a time.
func (s *Store) CountRecentAudit(ctx context.Context, actor, action string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE actor=? AND action=? AND status='ok' AND ts>=?",
		actor, action, since.Unix()).Scan(&n)
	return n, err
}

// CountRecentDenied counts an actor's refused attempts at action since a time.
func (s *Store) CountRecentDenied(ctx context.Context, actor, action string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE actor=? AND action=? AND status='denied' AND ts>=?",
		actor, action, since.Unix()).Scan(&n)
	return n, err
}

// CountRecentAttempts counts an actor's audit entries for action since a
// time, whatever their status.
func (s *Store) CountRecentAttempts(ctx context.Context, actor, action string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM audit_log WHERE actor=? AND action=? AND ts>=?",
		actor, action, since.Unix()).Scan(&n)
	return n, err
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, "SELECT seq,ts,actor,role,action,target,source_ip,status,prev_hash,entry_hash FROM audit_log ORDER BY seq DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.Seq, &e.Timestamp, &e.Actor, &e.Role, &e.Action, &e.Target, &e.SourceIP, &e.Status, &e.PrevHash, &e.EntryHash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UpsertManagedAccount(ctx context.Context, acct ManagedAccount) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO managed_accounts(account,owner,domain,plan,shell,suspended,domains_json,databases_json,dns_zones_json,generation)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(account) DO UPDATE SET
			owner=excluded.owner, domain=excluded.domain, plan=excluded.plan, shell=excluded.shell,
			suspended=excluded.suspended, domains_json=excluded.domains_json,
			databases_json=excluded.databases_json, dns_zones_json=excluded.dns_zones_json,
			generation=max(managed_accounts.generation, excluded.generation)`,
		acct.Account, acct.Owner, acct.Domain, acct.Plan, acct.Shell, boolToInt(acct.Suspended),
		acct.Domains, acct.Databases, acct.DNSZones, acct.Gen,
	)
	return err
}

// UseGeneration notes that a request number is used up; numbers only grow.
func (s *Store) UseGeneration(ctx context.Context, account string, gen int64) error {
	_, err := s.db.ExecContext(ctx, "UPDATE managed_accounts SET generation=? WHERE account=? AND generation<?", gen, account, gen)
	return err
}

func (s *Store) GetManagedAccount(ctx context.Context, account string) (ManagedAccount, error) {
	return getManagedAccount(ctx, s.db, account)
}

func getManagedAccount(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, account string) (ManagedAccount, error) {
	var a ManagedAccount
	var susp int
	err := db.QueryRowContext(ctx, "SELECT account,owner,domain,plan,shell,suspended,domains_json,databases_json,dns_zones_json,generation FROM managed_accounts WHERE account=?", account).
		Scan(&a.Account, &a.Owner, &a.Domain, &a.Plan, &a.Shell, &susp, &a.Domains, &a.Databases, &a.DNSZones, &a.Gen)
	a.Suspended = susp == 1
	return a, err
}

func (s *Store) ListManagedAccounts(ctx context.Context, role, ownerFilter string) ([]ManagedAccount, error) {
	var rows *sql.Rows
	var err error
	if role == RoleAdmin {
		rows, err = s.db.QueryContext(ctx, "SELECT account,owner,domain,plan,shell,suspended,domains_json,databases_json,dns_zones_json,generation FROM managed_accounts ORDER BY account")
	} else if role == RoleReseller {
		rows, err = s.db.QueryContext(ctx, "SELECT account,owner,domain,plan,shell,suspended,domains_json,databases_json,dns_zones_json,generation FROM managed_accounts WHERE owner=? ORDER BY account", ownerFilter)
	} else if role == RoleUser {
		rows, err = s.db.QueryContext(ctx, "SELECT account,owner,domain,plan,shell,suspended,domains_json,databases_json,dns_zones_json,generation FROM managed_accounts WHERE account=? ORDER BY account", ownerFilter)
	} else {
		// Mailbox and FTP logins manage no account.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ManagedAccount
	for rows.Next() {
		var a ManagedAccount
		var susp int
		if err := rows.Scan(&a.Account, &a.Owner, &a.Domain, &a.Plan, &a.Shell, &susp, &a.Domains, &a.Databases, &a.DNSZones, &a.Gen); err != nil {
			return nil, err
		}
		a.Suspended = susp == 1
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountManagedAccounts returns how many accounts there are, and how many
// of them are suspended.
func (s *Store) CountManagedAccounts(ctx context.Context) (total, suspended int, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(suspended), 0) FROM managed_accounts").Scan(&total, &suspended)
	return total, suspended, err
}

// accountTables keep things under an account's name that nobody needs once
// the account is gone. The name can then be used again, by another customer,
// who must find none of them.
var accountTables = []string{
	"mailboxes", "mail_forwarders", "mail_filters", "mail_policies", "mail_events", "dmarc_reports",
	"mail_routes", "tls_certs", "dnssec_rollovers", "usage_samples",
}

// DeleteManagedAccount removes an account and what is in accountTables under
// its name. What needs more than a deletion (sessions, files, rules at a DNS
// host) is the caller's: see TestDeletedAccountLeavesNothing for the list.
func (s *Store) DeleteManagedAccount(ctx context.Context, account string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range append([]string{"managed_accounts"}, accountTables...) {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE account=?", account); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ForgetDeletedAccounts removes, once per database, what accounts and logins
// deleted by an older release left behind.
func (s *Store) ForgetDeletedAccounts(ctx context.Context) error {
	const done = "deleted_accounts_forgotten"
	if v, err := s.GetMeta(ctx, done); err != nil || v != "" {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var queries []string
	for _, table := range accountTables {
		queries = append(queries, "DELETE FROM "+table+" WHERE account NOT IN (SELECT account FROM managed_accounts)")
	}
	for _, q := range append(queries,
		"DELETE FROM password_resets WHERE username NOT IN (SELECT username FROM users)",
		"DELETE FROM ai_conversations WHERE username NOT IN (SELECT username FROM users)",
		"DELETE FROM ai_messages WHERE conversation NOT IN (SELECT id FROM ai_conversations)",
		"DELETE FROM ai_actions WHERE conversation NOT IN (SELECT id FROM ai_conversations)",
	) {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.SetMeta(ctx, done, "1")
}

func (s *Store) SaveMigrationRun(ctx context.Context, runID, actor, account, product, status, snapshotID, reportJSON string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO migration_runs(run_id,actor,account,source_product,status,snapshot_id,report_json,updated_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(run_id) DO UPDATE SET status=excluded.status, report_json=excluded.report_json, updated_at=excluded.updated_at`,
		runID, actor, account, product, status, snapshotID, reportJSON, time.Now().Unix(),
	)
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
