package panelauth

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// Mailbox and FTP logins: a mailbox or an FTP account may sign in to the
// panel with its own address and password once its account's owner turns
// that on. Such a session sees only its own mailbox or folder (the panel's
// route allowlist keeps it there), and stops working as soon as the
// mailbox, the FTP account, the account or the switch goes.
//
// The panel keeps an Argon2id copy of the password whenever it sets the
// mailbox's or FTP account's password itself, so a login can be turned on
// later without asking for it again.

const (
	RoleMailbox = "mailbox"
	RoleFTP     = "ftp"
)

// IsSubRole tells whether a role is a mailbox's or an FTP account's login.
func IsSubRole(role string) bool { return role == RoleMailbox || role == RoleFTP }

var (
	// ErrNoSubLogin: no mailbox or FTP login with this name is on. The
	// name may still be an ordinary login.
	ErrNoSubLogin = errors.New("no mailbox or FTP login with this name")
	// ErrSubLoginTaken: another panel login has the name.
	ErrSubLoginTaken = errors.New("another panel login already uses this name")
	// ErrSubLoginNoPassword: the panel never set this password, so it has
	// nothing to check a sign-in against.
	ErrSubLoginNoPassword = errors.New("set the password once in the panel (8 to 512 characters) before turning its login on")
)

// SubLogin describes a mailbox's or FTP account's panel login, without its
// password.
type SubLogin struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Account string `json:"account"`
	Enabled bool   `json:"enabled"`
	// HasPassword: the panel set the password and kept a copy, so the login
	// can be turned on.
	HasPassword bool  `json:"has_password"`
	Locked      bool  `json:"locked"`
	UpdatedAt   int64 `json:"updated_at"`
}

// SetSubLoginPassword keeps the panel's copy of a mailbox's or FTP account's
// password, called whenever the panel sets that password. A password panel
// logins cannot have (8 to 512 bytes) is not kept and turns the login off;
// so does a name that now belongs to another account. The login's sessions
// end, except keepToken's.
func (s *Store) SetSubLoginPassword(ctx context.Context, kind, name, account, password, keepToken string) error {
	hash := ""
	if h, err := HashPanelPassword(password); err == nil {
		hash = h
	}
	return s.setSubLoginHash(ctx, kind, name, account, hash, keepToken)
}

// SetSubLoginHash keeps the password of a mailbox or FTP account that came
// from another server, as its SHA-512 crypt hash, so its login can be
// turned on without setting the password again. Another hash is not kept,
// as for a password the panel cannot use.
func (s *Store) SetSubLoginHash(ctx context.Context, kind, name, account, hash string) error {
	if !IsSHA512Crypt(hash) {
		hash = ""
	}
	return s.setSubLoginHash(ctx, kind, name, account, hash, "")
}

func (s *Store) setSubLoginHash(ctx context.Context, kind, name, account, hash, keepToken string) error {
	name = strings.ToLower(name)
	if !IsSubRole(kind) || name == "" || account == "" {
		return errors.New("kind, name and account required")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sub_logins(kind, name, account, password_hash, enabled, failed_attempts, locked_until, updated_at)
		VALUES(?,?,?,?,0,0,0,?)
		ON CONFLICT(kind, name) DO UPDATE SET
			enabled = CASE WHEN sub_logins.account = excluded.account AND excluded.password_hash <> ''
				THEN sub_logins.enabled ELSE 0 END,
			account = excluded.account, password_hash = excluded.password_hash,
			failed_attempts = 0, locked_until = 0, updated_at = excluded.updated_at`,
		kind, name, account, hash, time.Now().Unix())
	if err != nil {
		return err
	}
	return s.revokeSubSessions(ctx, kind, name, keepToken)
}

// SetSubLoginEnabled turns a mailbox's or FTP account's panel login on or
// off. Turning it on needs a name like name@domain that no other panel login
// uses, and the panel's copy of the password; turning it off ends the
// login's sessions.
func (s *Store) SetSubLoginEnabled(ctx context.Context, kind, name, account string, on bool) error {
	name = strings.ToLower(name)
	if !IsSubRole(kind) {
		return errors.New("kind is mailbox or ftp")
	}
	if !on {
		if _, err := s.db.ExecContext(ctx, "UPDATE sub_logins SET enabled=0, updated_at=? WHERE kind=? AND name=? AND account=?",
			time.Now().Unix(), kind, name, account); err != nil {
			return err
		}
		return s.revokeSubSessions(ctx, kind, name, "")
	}
	if at := strings.IndexByte(name, '@'); at <= 0 || at == len(name)-1 {
		return errors.New("only names like name@domain can sign in to the panel")
	}
	if _, err := s.GetUser(ctx, name); err == nil {
		return ErrSubLoginTaken
	}
	res, err := s.db.ExecContext(ctx, `UPDATE sub_logins SET enabled=1, failed_attempts=0, locked_until=0, updated_at=?
		WHERE kind=? AND name=? AND account=? AND password_hash <> ''`, time.Now().Unix(), kind, name, account)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrSubLoginTaken
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSubLoginNoPassword
	}
	return nil
}

// SubLogin signs a mailbox or FTP account in with its own password, with
// the lockouts of other logins. A name without such a login turned on gives
// ErrNoSubLogin before any password check, so the caller can try it as an
// ordinary login and every attempt costs one hash either way. The session
// counts as 2FA-verified: mail and FTP take the same password without one.
func (s *Store) SubLogin(ctx context.Context, name, password string, peer netip.Addr, now time.Time) (string, Session, error) {
	name = strings.ToLower(name)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, err
	}
	defer tx.Rollback()
	var kind, account, hash string
	var fails int
	var lockedUntil int64
	err = tx.QueryRowContext(ctx, "SELECT kind, account, password_hash, failed_attempts, locked_until FROM sub_logins WHERE name=? AND enabled=1", name).
		Scan(&kind, &account, &hash, &fails, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return "", Session{}, ErrNoSubLogin
	}
	if err != nil {
		return "", Session{}, err
	}
	if lockedUntil > now.Unix() {
		return "", Session{}, ErrRateLimited
	}
	if !VerifyPanelPassword(password, hash) {
		fails++
		lock := lockoutSeconds(fails)
		var until int64
		if lock > 0 {
			until = now.Unix() + lock
		}
		_, _ = tx.ExecContext(ctx, "UPDATE sub_logins SET failed_attempts=?, locked_until=? WHERE kind=? AND name=?", fails, until, kind, name)
		_ = tx.Commit()
		_ = s.AppendAudit(ctx, name, kind, "login", name, peer.String(), "denied-password")
		if lock > 0 {
			return "", Session{}, ErrRateLimited
		}
		return "", Session{}, ErrUnauthorized
	}
	if accountSuspended(ctx, tx, account) {
		_ = tx.Rollback()
		_ = s.AppendAudit(ctx, name, kind, "login", name, peer.String(), "denied-suspended")
		return "", Session{}, ErrAccountSuspended
	}
	if NeedsRehash(hash) {
		if upgraded, err := HashPanelPassword(password); err == nil {
			if _, err = tx.ExecContext(ctx, "UPDATE sub_logins SET password_hash=? WHERE kind=? AND name=?", upgraded, kind, name); err != nil {
				return "", Session{}, err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE sub_logins SET failed_attempts=0, locked_until=0 WHERE kind=? AND name=?", kind, name); err != nil {
		return "", Session{}, err
	}
	tok, sess, err := newSession(ctx, tx, name, kind, account, "", true, peer, now)
	if err != nil {
		return "", Session{}, err
	}
	if err = tx.Commit(); err != nil {
		return "", Session{}, err
	}
	_ = s.AppendAudit(ctx, name, kind, "login", name, peer.String(), "ok")
	return tok, sess, nil
}

// CheckSubLoginPassword tells whether password is a mailbox's or FTP
// account's password, as the panel last set it. It takes as long for
// unknown names.
func (s *Store) CheckSubLoginPassword(ctx context.Context, kind, name, password string) bool {
	var hash string
	if err := s.db.QueryRowContext(ctx, "SELECT password_hash FROM sub_logins WHERE kind=? AND name=?", kind, strings.ToLower(name)).Scan(&hash); err != nil || hash == "" {
		burnPasswordCheck(password)
		return false
	}
	return VerifyPanelPassword(password, hash)
}

// ActiveSubLoginAccount returns the account of a mailbox or FTP login that
// may still use the panel: the login is on and belongs to account, which
// exists and is not suspended, and a mailbox is still the account's. The
// panel checks the rest (the mail domain, the plan's file manager).
func (s *Store) ActiveSubLoginAccount(ctx context.Context, kind, name, account string) (ManagedAccount, error) {
	var of string
	var enabled int
	err := s.db.QueryRowContext(ctx, "SELECT account, enabled FROM sub_logins WHERE kind=? AND name=?", kind, name).Scan(&of, &enabled)
	if err != nil || enabled != 1 || of != account {
		return ManagedAccount{}, ErrUnauthorized
	}
	acct, err := getManagedAccount(ctx, s.db, account)
	if err != nil || acct.Suspended {
		return ManagedAccount{}, ErrUnauthorized
	}
	if kind == RoleMailbox {
		var owner string
		if err := s.db.QueryRowContext(ctx, "SELECT account FROM mailboxes WHERE email=?", name).Scan(&owner); err != nil || owner != account {
			return ManagedAccount{}, ErrUnauthorized
		}
	}
	return acct, nil
}

// ListSubLogins returns one account's mailbox and FTP logins, or every
// account's for "".
func (s *Store) ListSubLogins(ctx context.Context, account string) ([]SubLogin, error) {
	q, args := "SELECT kind, name, account, enabled, password_hash <> '', locked_until, updated_at FROM sub_logins", []any{}
	if account != "" {
		q, args = q+" WHERE account=?", append(args, account)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY account, kind, name", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().Unix()
	out := []SubLogin{}
	for rows.Next() {
		var l SubLogin
		var enabled, hasPw int
		var lockedUntil int64
		if err := rows.Scan(&l.Kind, &l.Name, &l.Account, &enabled, &hasPw, &lockedUntil, &l.UpdatedAt); err != nil {
			return nil, err
		}
		l.Enabled, l.HasPassword, l.Locked = enabled == 1, hasPw == 1, lockedUntil > now
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteSubLogin forgets a mailbox's or FTP account's panel login and ends
// its sessions.
func (s *Store) DeleteSubLogin(ctx context.Context, kind, name string) error {
	name = strings.ToLower(name)
	if _, err := s.db.ExecContext(ctx, "DELETE FROM sub_logins WHERE kind=? AND name=?", kind, name); err != nil {
		return err
	}
	return s.revokeSubSessions(ctx, kind, name, "")
}

// DeleteSubLogins forgets an account's mailbox and FTP logins of one kind,
// or of both for "", and ends their sessions.
func (s *Store) DeleteSubLogins(ctx context.Context, account, kind string) error {
	kinds := []string{RoleMailbox, RoleFTP}
	if kind != "" {
		kinds = []string{kind}
	}
	for _, k := range kinds {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM sub_logins WHERE account=? AND kind=?", account, k); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE owner=? AND role=?", account, k); err != nil {
			return err
		}
	}
	return nil
}

// RevokeAccountSubSessions ends the sessions of an account's mailbox and
// FTP logins.
func (s *Store) RevokeAccountSubSessions(ctx context.Context, account string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE owner=? AND role IN (?, ?)", account, RoleMailbox, RoleFTP)
	return err
}

// RevokeSubLoginSessions ends every session of one mailbox or FTP login.
func (s *Store) RevokeSubLoginSessions(ctx context.Context, kind, name string) error {
	return s.revokeSubSessions(ctx, kind, strings.ToLower(name), "")
}

func (s *Store) revokeSubSessions(ctx context.Context, kind, name, keepToken string) error {
	if keepToken != "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE username=? AND role=? AND digest<>?", name, kind, DigestToken(keepToken))
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE username=? AND role=?", name, kind)
	return err
}
