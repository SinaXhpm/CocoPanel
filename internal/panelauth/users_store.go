package panelauth

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Logins share one namespace with the server's Linux users: an account's
// login has the account's name, as on cPanel.

var (
	ErrUserExists       = errors.New("this login name is already taken")
	ErrUnknownUser      = errors.New("unknown login")
	ErrAccountSuspended = errors.New("this account is suspended; contact your hosting provider")
	ErrTokenReadOnly    = errors.New("this API token is read-only")
)

var loginNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ValidLoginName accepts the names Linux accounts may have here: a
// lowercase letter, then lowercase letters, digits or underscores, at most
// 32 bytes.
func ValidLoginName(name string) bool { return loginNameRe.MatchString(name) }

// UserInfo is a login without its secrets.
type UserInfo struct {
	Username  string `json:"username"`
	Role      string `json:"role"`
	Owner     string `json:"owner"`
	TwoFactor bool   `json:"two_factor"`
	Passkeys  int    `json:"passkeys"`
	AllowCIDR string `json:"allow_cidr"`
	Locked    bool   `json:"locked"`
	CreatedAt int64  `json:"created_at"`
	// Email receives password resets and notices about the login's accounts.
	Email string `json:"email"`
	// AlertMail: resellers and account owners get mail about their
	// accounts' problems unless they turned it off.
	AlertMail bool `json:"alert_mail"`
}

const userColumns = "username, role, owner, totp_enabled, allow_cidr, locked_until, created_at, email, alert_mail, " +
	"(SELECT COUNT(*) FROM passkeys WHERE passkeys.username=users.username)"

func scanUser(row interface{ Scan(...any) error }, now time.Time) (UserInfo, error) {
	var u UserInfo
	var totp, alertMail int
	var lockedUntil int64
	if err := row.Scan(&u.Username, &u.Role, &u.Owner, &totp, &u.AllowCIDR, &lockedUntil, &u.CreatedAt, &u.Email, &alertMail, &u.Passkeys); err != nil {
		return u, err
	}
	u.TwoFactor, u.Locked, u.AlertMail = totp == 1, lockedUntil > now.Unix(), alertMail == 1
	return u, nil
}

// GetUser returns one login.
func (s *Store) GetUser(ctx context.Context, username string) (UserInfo, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE username=?", username), time.Now())
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrUnknownUser
	}
	return u, err
}

// ListUsers returns the logins with this owner, or all when owner is "".
func (s *Store) ListUsers(ctx context.Context, owner string) ([]UserInfo, error) {
	q, args := "SELECT "+userColumns+" FROM users", []any{}
	if owner != "" {
		q, args = q+" WHERE owner=?", append(args, owner)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY role, username", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	out := []UserInfo{}
	for rows.Next() {
		u, err := scanUser(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountAdmins returns how many admin logins exist.
func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role=?", RoleAdmin).Scan(&n)
	return n, err
}

// CheckUserPassword tells whether password is the login's password. It
// takes as long for unknown logins, so names cannot be probed by timing.
func (s *Store) CheckUserPassword(ctx context.Context, username, password string) bool {
	var hash string
	if err := s.db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE username=?", username).Scan(&hash); err != nil {
		burnPasswordCheck(password)
		return false
	}
	return VerifyPanelPassword(password, hash)
}

// SetUserPassword changes a login's password, clears its lockout, and ends
// its other sessions; keepToken (the caller's own session) stays, and so do
// its passkeys.
func (s *Store) SetUserPassword(ctx context.Context, username, password, keepToken string) error {
	hash, err := HashPanelPassword(password)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, "UPDATE users SET password_hash=?, failed_attempts=0, locked_until=0 WHERE username=?", hash, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownUser
	}
	return s.RevokeSessions(ctx, username, keepToken)
}

// RevokeSessions ends a login's sessions, except keepToken's.
func (s *Store) RevokeSessions(ctx context.Context, username, keepToken string) error {
	if keepToken != "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE username=? AND digest<>?", username, DigestToken(keepToken))
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE username=?", username)
	return err
}

// deletedLogins has the AI use of logins that are gone, so that it still
// counts for the server but not for a later login of the same name. No login
// can have this name.
const deletedLogins = "(deleted)"

// DeleteUser removes a login with its sessions, passkeys, API tokens, login
// links, password resets, conversations with the assistant, the networks it
// signed in from, and what it was told about alerts. A reseller's branding
// goes with their last login.
func (s *Store) DeleteUser(ctx context.Context, username string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "DELETE FROM users WHERE username=?", username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownUser
	}
	for _, q := range []string{
		"DELETE FROM sessions WHERE username=?",
		"DELETE FROM passkeys WHERE username=?",
		"DELETE FROM api_tokens WHERE username=?",
		"DELETE FROM login_links WHERE username=?",
		"DELETE FROM password_resets WHERE username=?",
		"DELETE FROM ai_conversations WHERE username=?",
		`INSERT INTO ai_usage(username, month, requests, input, output, cache_write, cache_read, units)
			SELECT '` + deletedLogins + `', month, requests, input, output, cache_write, cache_read, units
			FROM ai_usage WHERE username=? ` + addAIUsage,
		"DELETE FROM ai_usage WHERE username=?",
		"DELETE FROM login_networks WHERE username=?",
		"DELETE FROM alert_notices WHERE username=?",
		"DELETE FROM alert_mails WHERE username=?",
	} {
		if _, err := tx.ExecContext(ctx, q, username); err != nil {
			return err
		}
	}
	var left int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM users WHERE role=? AND owner=?", RoleReseller, username).Scan(&left); err != nil {
		return err
	}
	if left == 0 {
		if err := deleteBrand(ctx, tx, username); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ResetTOTP turns a login's 2FA off with a fresh pending secret, removes its
// passkeys and ends its sessions: whoever has its lost phone gets in with
// neither. Admins and resellers must set 2FA up again at their next login.
func (s *Store) ResetTOTP(ctx context.Context, username string) error {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return err
	}
	sealed, err := s.box.seal(secret, totpAAD(username))
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE users SET totp_secret=?, totp_enabled=0 WHERE username=?", sealed, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownUser
	}
	for _, q := range []string{"DELETE FROM passkeys WHERE username=?", "DELETE FROM sessions WHERE username=?"} {
		if _, err := tx.ExecContext(ctx, q, username); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UnlockUser clears a login's lockout after failed passwords.
func (s *Store) UnlockUser(ctx context.Context, username string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE users SET failed_attempts=0, locked_until=0 WHERE username=?", username)
	return err
}

// SetAllowCIDR limits where a login may be used from ("" allows anywhere).
func (s *Store) SetAllowCIDR(ctx context.Context, username, cidr string) error {
	if cidr != "" {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return errors.New("invalid allow CIDR")
		}
	}
	res, err := s.db.ExecContext(ctx, "UPDATE users SET allow_cidr=? WHERE username=?", cidr, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownUser
	}
	return nil
}

// UpsertAccountLogin gives an account's owner a login with the account's
// name, or sets its password and owner when the login exists. A reseller
// or admin login with that name is never touched.
func (s *Store) UpsertAccountLogin(ctx context.Context, account, owner, password string) error {
	u, err := s.GetUser(ctx, account)
	switch {
	case errors.Is(err, ErrUnknownUser):
		_, err = s.CreateUser(ctx, account, RoleUser, owner, password, "")
		return err
	case err != nil:
		return err
	case u.Role != RoleUser:
		return ErrUserExists
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE users SET owner=? WHERE username=?", owner, account); err != nil {
		return err
	}
	return s.SetUserPassword(ctx, account, password, "")
}

// SetAccountLoginHash gives an account moved from another server its panel
// login with the password it had there (its SHA-512 crypt hash, as in
// /etc/shadow), as UpsertAccountLogin does with a password. The first
// sign-in replaces the hash with the panel's own.
func (s *Store) SetAccountLoginHash(ctx context.Context, account, owner, hash string) error {
	if !IsSHA512Crypt(hash) {
		return errors.New("the panel cannot check a password with this hash")
	}
	// A password nobody knows until the hash takes its place.
	placeholder, err := RandomToken(32)
	if err != nil {
		return err
	}
	if err := s.UpsertAccountLogin(ctx, account, owner, placeholder); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE users SET password_hash=? WHERE username=? AND role=?", hash, account, RoleUser)
	return err
}

// accountSuspended tells whether a user login's account is suspended.
func accountSuspended(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, username string) bool {
	var suspended int
	err := q.QueryRowContext(ctx, "SELECT suspended FROM managed_accounts WHERE account=?", username).Scan(&suspended)
	return err == nil && suspended == 1
}

// newSession stores a session for a login and returns its raw token.
func newSession(ctx context.Context, tx *sql.Tx, username, role, owner, via string, totpOK bool, peer netip.Addr, now time.Time) (string, Session, error) {
	rawToken, err := RandomToken(32)
	if err != nil {
		return "", Session{}, err
	}
	csrf, err := RandomToken(24)
	if err != nil {
		return "", Session{}, err
	}
	exp := now.Add(8 * time.Hour).Unix()
	if _, err = tx.ExecContext(ctx, `
		INSERT INTO sessions(digest,username,role,owner,csrf_token,totp_verified,source_ip,expires_at,via)
		VALUES(?,?,?,?,?,?,?,?,?)`,
		DigestToken(rawToken), username, role, owner, csrf, boolToInt(totpOK), peer.Unmap().String(), exp, via,
	); err != nil {
		return "", Session{}, err
	}
	return rawToken, Session{
		Username: username, Role: role, Owner: owner, CSRFToken: csrf,
		TOTPVerified: totpOK, SourceIP: peer.Unmap().String(), ExpiresAt: exp,
		MFASetupRequired: !totpOK, Via: via,
	}, nil
}

// One-time login links let an admin or reseller open a login's panel
// ("log in as"), and billing systems sign their customers in. A link works
// once, within a minute, from an address the login allows.

const loginLinkTTL = time.Minute

// CreateLoginLink returns a one-time token for username, made by createdBy.
func (s *Store) CreateLoginLink(ctx context.Context, username, createdBy string, now time.Time) (string, error) {
	if _, err := s.GetUser(ctx, username); err != nil {
		return "", err
	}
	raw, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM login_links WHERE expires_at<=?", now.Unix()); err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO login_links(digest, username, created_by, expires_at) VALUES(?,?,?,?)",
		DigestToken(raw), username, createdBy, now.Add(loginLinkTTL).Unix())
	if err != nil {
		return "", err
	}
	return raw, nil
}

// UseLoginLink spends a login link and opens a session for its login. The
// session counts as 2FA-verified: the link's maker verified theirs.
func (s *Store) UseLoginLink(ctx context.Context, raw string, peer netip.Addr, now time.Time) (string, Session, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, err
	}
	defer tx.Rollback()
	var username, createdBy string
	var exp int64
	digest := DigestToken(raw)
	err = tx.QueryRowContext(ctx, "SELECT username, created_by, expires_at FROM login_links WHERE digest=?", digest).Scan(&username, &createdBy, &exp)
	if err != nil {
		return "", Session{}, ErrUnauthorized
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM login_links WHERE digest=?", digest); err != nil {
		return "", Session{}, err
	}
	if exp <= now.Unix() {
		_ = tx.Commit()
		return "", Session{}, ErrUnauthorized
	}
	var role, owner, allowCIDR string
	if err := tx.QueryRowContext(ctx, "SELECT role, owner, allow_cidr FROM users WHERE username=?", username).Scan(&role, &owner, &allowCIDR); err != nil {
		_ = tx.Commit()
		return "", Session{}, ErrUnauthorized
	}
	if !ipAllowed(allowCIDR, peer) {
		_ = tx.Commit()
		_ = s.AppendAudit(ctx, username, role, "login-link", username, peer.String(), "denied-cidr")
		return "", Session{}, ErrUnauthorized
	}
	if role == RoleUser && accountSuspended(ctx, tx, username) {
		_ = tx.Commit()
		return "", Session{}, ErrAccountSuspended
	}
	tok, sess, err := newSession(ctx, tx, username, role, owner, createdBy, true, peer, now)
	if err != nil {
		return "", Session{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", Session{}, err
	}
	_ = s.AppendAudit(ctx, username, role, "login-link", username, peer.String(), "ok by "+createdBy)
	return tok, sess, nil
}

// API tokens act as their login, from scripts and other systems. Only the
// SHA-256 digest is stored; the token is shown once.

const apiTokenPrefix = "coco_"

// APIToken describes one token without the token itself.
type APIToken struct {
	Name      string `json:"name"`
	ReadOnly  bool   `json:"read_only"`
	AllowCIDR string `json:"allow_cidr"`
	ExpiresAt int64  `json:"expires_at"`
}

// MaxAPITokens is how many tokens one login may have.
const MaxAPITokens = 20

var tokenNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// CreateAPIToken makes a token for a login and returns it.
func (s *Store) CreateAPIToken(ctx context.Context, username, name string, readOnly bool, allowCIDR string, expires time.Time) (string, error) {
	if !tokenNameRe.MatchString(name) {
		return "", errors.New("a token name is 1 to 64 letters, digits, spaces, dots, dashes or underscores")
	}
	if allowCIDR != "" {
		if _, err := netip.ParsePrefix(allowCIDR); err != nil {
			return "", errors.New("invalid allow CIDR")
		}
	}
	var role, owner string
	if err := s.db.QueryRowContext(ctx, "SELECT role, owner FROM users WHERE username=?", username).Scan(&role, &owner); err != nil {
		return "", ErrUnknownUser
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM api_tokens WHERE username=? AND expires_at<=?", username, time.Now().Unix()); err != nil {
		return "", err
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM api_tokens WHERE username=?", username).Scan(&n); err != nil {
		return "", err
	}
	if n >= MaxAPITokens {
		return "", errors.New("too many API tokens; revoke one first")
	}
	rnd, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	raw := apiTokenPrefix + rnd
	scopes := "all"
	if readOnly {
		scopes = "read"
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO api_tokens(digest, name, username, role, owner, scopes, allow_cidr, expires_at)
		VALUES(?,?,?,?,?,?,?,?)`, DigestToken(raw), name, username, role, owner, scopes, allowCIDR, expires.Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "", errors.New("a token with this name already exists")
		}
		return "", err
	}
	return raw, nil
}

// ListAPITokens returns a login's tokens.
func (s *Store) ListAPITokens(ctx context.Context, username string) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, scopes, allow_cidr, expires_at FROM api_tokens WHERE username=? ORDER BY name", username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		var scopes string
		if err := rows.Scan(&t.Name, &scopes, &t.AllowCIDR, &t.ExpiresAt); err != nil {
			return nil, err
		}
		t.ReadOnly = scopes == "read"
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken deletes one of a login's tokens.
func (s *Store) RevokeAPIToken(ctx context.Context, username, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM api_tokens WHERE username=? AND name=?", username, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no such token")
	}
	return nil
}

// LoginToken is one login's token, for expiry warnings.
type LoginToken struct {
	Username string
	APIToken
}

// ListAllAPITokens returns every login's tokens.
func (s *Store) ListAllAPITokens(ctx context.Context) ([]LoginToken, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT username, name, scopes, allow_cidr, expires_at FROM api_tokens ORDER BY username, name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoginToken
	for rows.Next() {
		var t LoginToken
		var scopes string
		if err := rows.Scan(&t.Username, &t.Name, &scopes, &t.AllowCIDR, &t.ExpiresAt); err != nil {
			return nil, err
		}
		t.ReadOnly = scopes == "read"
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAllAPITokens deletes every token of a login.
func (s *Store) RevokeAllAPITokens(ctx context.Context, username string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM api_tokens WHERE username=?", username)
	return err
}

// ValidateAPIToken returns the session a token stands for. The login's
// own address allow-list applies too, and a suspended account's tokens stop.
func (s *Store) ValidateAPIToken(ctx context.Context, raw string, peer netip.Addr, now time.Time) (Session, error) {
	if !strings.HasPrefix(raw, apiTokenPrefix) || len(raw) > 128 {
		return Session{}, ErrUnauthorized
	}
	var username, role, owner, scopes, tokenCIDR, userCIDR string
	var exp int64
	err := s.db.QueryRowContext(ctx, `SELECT t.username, u.role, u.owner, t.scopes, t.allow_cidr, u.allow_cidr, t.expires_at
		FROM api_tokens t JOIN users u ON u.username = t.username WHERE t.digest=?`, DigestToken(raw)).
		Scan(&username, &role, &owner, &scopes, &tokenCIDR, &userCIDR, &exp)
	if err != nil || exp <= now.Unix() || !ipAllowed(tokenCIDR, peer) || !ipAllowed(userCIDR, peer) {
		return Session{}, ErrUnauthorized
	}
	if role == RoleUser && accountSuspended(ctx, s.db, username) {
		return Session{}, ErrAccountSuspended
	}
	return Session{
		Username: username, Role: role, Owner: owner, TOTPVerified: true,
		SourceIP: peer.Unmap().String(), ExpiresAt: exp,
		APIToken: true, ReadOnly: scopes == "read",
	}, nil
}

// SetUserEmail sets a login's contact address ("" removes it).
func (s *Store) SetUserEmail(ctx context.Context, username, email string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE users SET email=? WHERE username=?", email, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownUser
	}
	return nil
}

// SetAlertMail turns a login's mail about its accounts' problems on or off.
func (s *Store) SetAlertMail(ctx context.Context, username string, on bool) error {
	res, err := s.db.ExecContext(ctx, "UPDATE users SET alert_mail=? WHERE username=?", boolToInt(on), username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUnknownUser
	}
	return nil
}

// Password resets: a token mailed to the login's address, valid half an
// hour, usable once.

const resetTTL = 30 * time.Minute

// CreatePasswordReset returns a reset token for a login.
func (s *Store) CreatePasswordReset(ctx context.Context, username string, now time.Time) (string, error) {
	raw, err := RandomToken(32)
	if err != nil {
		return "", err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM password_resets WHERE expires_at<=? OR username=?", now.Unix(), username); err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO password_resets(digest, username, expires_at) VALUES(?,?,?)",
		DigestToken(raw), username, now.Add(resetTTL).Unix())
	return raw, err
}

// UsePasswordReset spends a reset token and returns its login.
func (s *Store) UsePasswordReset(ctx context.Context, raw string, now time.Time) (string, error) {
	digest := DigestToken(raw)
	var username string
	var exp int64
	if err := s.db.QueryRowContext(ctx, "SELECT username, expires_at FROM password_resets WHERE digest=?", digest).Scan(&username, &exp); err != nil {
		return "", ErrUnauthorized
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM password_resets WHERE digest=?", digest); err != nil {
		return "", err
	}
	if exp <= now.Unix() {
		return "", ErrUnauthorized
	}
	return username, nil
}
