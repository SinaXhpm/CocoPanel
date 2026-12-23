package panelauth

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Passkeys (WebAuthn). A login adds one in the panel and then signs in with
// it instead of its password and 2FA code: the device proves that it holds
// the key and that it checked its owner's fingerprint, face or PIN. The
// checks are github.com/go-webauthn/webauthn's; this file keeps the keys and
// decides who gets a session.
//
// A passkey belongs to the host name it was made under, and browsers offer
// it only there. The library also checks the address of the page that asked:
// it must be the panel's own, port included, so neither another site nor
// another program on the same host can pass a sign-in on.
//
// Between the two steps of adding or using a passkey the browser holds the
// challenge, sealed with the panel's key. So asking for a challenge stores
// nothing here, and only the ones that led to something are remembered, to
// refuse them a second time.

const (
	// MaxPasskeys is how many passkeys one login may have.
	MaxPasskeys = 20
	// passkeyTTL is how long the browser has between the two steps.
	passkeyTTL = 5 * time.Minute

	passkeySignInAAD = "passkey-sign-in"
)

var (
	ErrPasskeyHost    = errors.New("passkeys need the panel opened by its host name, not by an IP address")
	ErrPasskeyExpired = errors.New("this took too long; start again")
	ErrPasskeyRefused = errors.New("this passkey was not accepted")
	ErrPasskeyExists  = errors.New("this passkey is already added")
	ErrPasskeyLimit   = errors.New("too many passkeys; remove one first")
	ErrPasskeyName    = errors.New("a passkey name is 1 to 64 letters, digits, spaces, dots, dashes or underscores")
	ErrUnknownPasskey = errors.New("unknown passkey")
)

// PasskeySite is where the browser has the panel open.
type PasskeySite struct {
	// Host is the panel's host name, without the port.
	Host string
	// Origins are the addresses the panel answers at under that name, such
	// as https://server.example.com:2083.
	Origins []string
	// Name is what the browser calls the panel when it adds a passkey.
	// Empty: CocoPanel.
	Name string
}

// Passkey describes one passkey of a login.
type Passkey struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// Host is the host name it works under.
	Host       string `json:"host"`
	CreatedAt  int64  `json:"created_at"`
	LastUsedAt int64  `json:"last_used_at"`
}

// migratePasskeys creates the tables. passkey_handle is what a passkey calls
// its login: random, so it says nothing about the name, and new when a login
// is deleted and another one made with its name.
func migratePasskeys(db *sql.DB) error {
	if _, err := db.Exec(`
	CREATE TABLE IF NOT EXISTS passkeys (
	  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
	  rp_id TEXT NOT NULL, credential_id BLOB NOT NULL, name TEXT NOT NULL,
	  record TEXT NOT NULL, created_at INTEGER NOT NULL,
	  last_used_at INTEGER NOT NULL DEFAULT 0,
	  UNIQUE(rp_id, credential_id)
	);
	CREATE INDEX IF NOT EXISTS passkeys_login ON passkeys(username);
	CREATE TABLE IF NOT EXISTS passkey_spent (
	  digest BLOB PRIMARY KEY, expires_at INTEGER NOT NULL
	);`); err != nil {
		return err
	}
	return addColumnIfMissing(db, "users", "passkey_handle", "BLOB NOT NULL DEFAULT x''")
}

func (p PasskeySite) relyingParty() (*webauthn.WebAuthn, error) {
	w, err := webauthn.New(&webauthn.Config{
		RPID: p.Host, RPDisplayName: cmp.Or(p.Name, "CocoPanel"), RPOrigins: p.Origins,
		// The make of the device does not matter here, so do not ask for it.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			// The key knows its login, so signing in needs no name.
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			// Having the device is one factor; its owner's fingerprint, face
			// or PIN is the other. Without it a passkey would be only one.
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Timeout: passkeyTTL},
			Registration: webauthn.TimeoutConfig{Timeout: passkeyTTL},
		},
	})
	if err != nil || p.Host == "" {
		return nil, ErrPasskeyHost
	}
	return w, nil
}

// passkeyUser is a login as the library sees it.
type passkeyUser struct {
	name   string
	handle []byte
	keys   []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.handle }
func (u passkeyUser) WebAuthnName() string                       { return u.name }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.keys }

// passkeyCeremony is what the browser keeps, sealed, between the two steps.
type passkeyCeremony struct {
	Expires int64                `json:"expires"`
	Session webauthn.SessionData `json:"session"`
}

func (s *Store) sealCeremony(sess *webauthn.SessionData, aad string, now time.Time) (string, error) {
	b, err := json.Marshal(passkeyCeremony{Expires: now.Add(passkeyTTL).Unix(), Session: *sess})
	if err != nil {
		return "", err
	}
	return s.box.seal(string(b), aad)
}

func (s *Store) openCeremony(sealed, aad string, site PasskeySite, now time.Time) (passkeyCeremony, error) {
	var c passkeyCeremony
	plain, err := s.openSealed(sealed, aad)
	if err != nil || json.Unmarshal([]byte(plain), &c) != nil || c.Expires <= now.Unix() || c.Session.RelyingPartyID != site.Host {
		return passkeyCeremony{}, ErrPasskeyExpired
	}
	return c, nil
}

// openSealed opens only what this panel sealed. The box itself passes other
// values through, for secrets from before sealing; here one could be a
// challenge or a key that somebody made up.
func (s *Store) openSealed(stored, aad string) (string, error) {
	if !strings.HasPrefix(stored, sealedPrefix) {
		return "", errors.New("not a sealed value")
	}
	return s.box.open(stored, aad)
}

// spend remembers a challenge until it expires, and reports whether this was
// its first use.
func (c passkeyCeremony) spend(ctx context.Context, tx *sql.Tx, now time.Time) (bool, error) {
	if _, err := tx.ExecContext(ctx, "DELETE FROM passkey_spent WHERE expires_at<=?", now.Unix()); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO passkey_spent(digest, expires_at) VALUES(?,?) ON CONFLICT(digest) DO NOTHING",
		DigestToken(c.Session.Challenge), c.Expires)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// The record of a key is sealed and bound to its login, host name and ID, so
// that writing to the database is not enough to give a login another key.
func passkeyAAD(username, host string, credentialID []byte) string {
	return "passkey:" + username + ":" + host + ":" + string(credentialID)
}

func (s *Store) sealPasskey(username, host string, c webauthn.Credential) (string, error) {
	// None was asked for, so there is no statement about the device to keep.
	c.Attestation = webauthn.CredentialAttestation{}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return s.box.seal(string(b), passkeyAAD(username, host, c.ID))
}

func (s *Store) openPasskey(username, host string, credentialID []byte, record string) (webauthn.Credential, error) {
	var c webauthn.Credential
	plain, err := s.openSealed(record, passkeyAAD(username, host, credentialID))
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal([]byte(plain), &c); err != nil {
		return c, err
	}
	if !bytes.Equal(c.ID, credentialID) {
		return c, errors.New("the record is another passkey's")
	}
	return c, nil
}

// passkeyLogin returns a login with its passkeys for a host name.
func (s *Store) passkeyLogin(ctx context.Context, username, host string) (passkeyUser, error) {
	u := passkeyUser{name: username}
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return u, err
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE users SET passkey_handle=? WHERE username=? AND length(passkey_handle)=0", fresh, username); err != nil {
		return u, err
	}
	err := s.db.QueryRowContext(ctx, "SELECT passkey_handle FROM users WHERE username=?", username).Scan(&u.handle)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrUnknownUser
	}
	if err != nil {
		return u, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT credential_id, record FROM passkeys WHERE username=? AND rp_id=?", username, host)
	if err != nil {
		return u, err
	}
	defer rows.Close()
	for rows.Next() {
		var id []byte
		var record string
		if err := rows.Scan(&id, &record); err != nil {
			return u, err
		}
		c, err := s.openPasskey(username, host, id, record)
		if err != nil {
			return u, err
		}
		u.keys = append(u.keys, c)
	}
	return u, rows.Err()
}

// StartAddPasskey returns what the browser needs to make a passkey for a
// login, and the sealed challenge to send back with it.
func (s *Store) StartAddPasskey(ctx context.Context, username string, site PasskeySite, now time.Time) (*protocol.PublicKeyCredentialCreationOptions, string, error) {
	w, err := site.relyingParty()
	if err != nil {
		return nil, "", err
	}
	if n, err := s.countPasskeys(ctx, s.db, username); err != nil {
		return nil, "", err
	} else if n >= MaxPasskeys {
		return nil, "", ErrPasskeyLimit
	}
	u, err := s.passkeyLogin(ctx, username, site.Host)
	if err != nil {
		return nil, "", err
	}
	made, sess, err := w.BeginRegistration(u,
		// A device that has one already says so instead of making another.
		webauthn.WithExclusions(webauthn.Credentials(u.keys).CredentialDescriptors()),
		webauthn.WithCredentialParameters(webauthn.CredentialParametersRecommendedL3()),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()))
	if err != nil {
		return nil, "", err
	}
	sealed, err := s.sealCeremony(sess, passkeyAddAAD(username), now)
	if err != nil {
		return nil, "", err
	}
	return &made.Response, sealed, nil
}

func passkeyAddAAD(username string) string { return "passkey-add:" + username }

func (s *Store) countPasskeys(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, username string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM passkeys WHERE username=?", username).Scan(&n)
	return n, err
}

// ValidPasskeyName accepts the names API tokens may have.
func ValidPasskeyName(name string) bool { return tokenNameRe.MatchString(name) }

// AddPasskey checks the browser's answer to StartAddPasskey and keeps the
// new passkey.
func (s *Store) AddPasskey(ctx context.Context, username, name string, site PasskeySite, ceremony string, answer []byte, now time.Time) (Passkey, error) {
	if !ValidPasskeyName(name) {
		return Passkey{}, ErrPasskeyName
	}
	w, err := site.relyingParty()
	if err != nil {
		return Passkey{}, err
	}
	c, err := s.openCeremony(ceremony, passkeyAddAAD(username), site, now)
	if err != nil {
		return Passkey{}, err
	}
	u, err := s.passkeyLogin(ctx, username, site.Host)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return Passkey{}, ErrPasskeyRefused
	}
	key, err := w.CreateCredential(u, c.Session, parsed)
	if err != nil {
		return Passkey{}, ErrPasskeyRefused
	}
	record, err := s.sealPasskey(username, site.Host, *key)
	if err != nil {
		return Passkey{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Passkey{}, err
	}
	defer tx.Rollback()
	if first, err := c.spend(ctx, tx, now); err != nil {
		return Passkey{}, err
	} else if !first {
		return Passkey{}, ErrPasskeyExpired
	}
	if n, err := s.countPasskeys(ctx, tx, username); err != nil {
		return Passkey{}, err
	} else if n >= MaxPasskeys {
		return Passkey{}, ErrPasskeyLimit
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO passkeys(username, rp_id, credential_id, name, record, created_at)
		SELECT username, ?, ?, ?, ?, ? FROM users WHERE username=? AND passkey_handle=?
		ON CONFLICT(rp_id, credential_id) DO NOTHING`,
		site.Host, key.ID, name, record, now.Unix(), username, u.handle)
	if err != nil {
		return Passkey{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Passkey{}, err
	} else if n == 0 {
		return Passkey{}, ErrPasskeyExists
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Passkey{}, err
	}
	return Passkey{ID: id, Name: name, Host: site.Host, CreatedAt: now.Unix()}, tx.Commit()
}

// ListPasskeys returns a login's passkeys, oldest first.
func (s *Store) ListPasskeys(ctx context.Context, username string) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, rp_id, created_at, last_used_at FROM passkeys WHERE username=? ORDER BY id", username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		var p Passkey
		if err := rows.Scan(&p.ID, &p.Name, &p.Host, &p.CreatedAt, &p.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RenamePasskey gives a login's passkey another name.
func (s *Store) RenamePasskey(ctx context.Context, username string, id int64, name string) error {
	if !ValidPasskeyName(name) {
		return ErrPasskeyName
	}
	return s.changePasskey(ctx, "UPDATE passkeys SET name=? WHERE username=? AND id=?", name, username, id)
}

// DeletePasskey removes a login's passkey. Sessions opened with it go on.
func (s *Store) DeletePasskey(ctx context.Context, username string, id int64) error {
	return s.changePasskey(ctx, "DELETE FROM passkeys WHERE username=? AND id=?", username, id)
}

func (s *Store) changePasskey(ctx context.Context, q string, args ...any) error {
	res, err := s.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrUnknownPasskey
	}
	return nil
}

// StartPasskeyLogin returns what the browser needs to ask for any passkey it
// has for the panel, and the sealed challenge to send back with the answer.
// It is the same for everyone, so it tells nothing about logins.
func (s *Store) StartPasskeyLogin(site PasskeySite, now time.Time) (*protocol.PublicKeyCredentialRequestOptions, string, error) {
	w, err := site.relyingParty()
	if err != nil {
		return nil, "", err
	}
	ask, sess, err := w.BeginDiscoverableLogin()
	if err != nil {
		return nil, "", err
	}
	sealed, err := s.sealCeremony(sess, passkeySignInAAD, now)
	if err != nil {
		return nil, "", err
	}
	return &ask.Response, sealed, nil
}

// PasskeyLogin checks the browser's answer to StartPasskeyLogin and opens a
// session for the passkey's login. The session counts as 2FA-verified. The
// login's allowed addresses and its account's suspension apply as with a
// password. A lock after wrong passwords does not: there is nothing to guess
// here, and whoever keeps guessing cannot lock the owner out this way.
// With an error, the session holds only the name of the login, if known.
func (s *Store) PasskeyLogin(ctx context.Context, site PasskeySite, ceremony string, answer []byte, peer netip.Addr, now time.Time) (string, Session, error) {
	w, err := site.relyingParty()
	if err != nil {
		return "", Session{}, err
	}
	c, err := s.openCeremony(ceremony, passkeySignInAAD, site, now)
	if err != nil {
		return "", Session{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return "", Session{}, ErrPasskeyRefused
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", Session{}, err
	}
	defer tx.Rollback()
	var id int64
	var role, owner, allowCIDR, record string
	u := passkeyUser{}
	err = tx.QueryRowContext(ctx, `
		SELECT p.id, p.record, u.username, u.role, u.owner, u.allow_cidr, u.passkey_handle
		FROM passkeys p JOIN users u ON u.username=p.username
		WHERE p.rp_id=? AND p.credential_id=?`, site.Host, parsed.RawID).
		Scan(&id, &record, &u.name, &role, &owner, &allowCIDR, &u.handle)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", Session{}, err
	}
	which := "passkey " + strconv.FormatInt(id, 10)
	refuse := func(status string, answer error) (string, Session, error) {
		_ = tx.Rollback()
		_ = s.AppendAudit(ctx, u.name, role, "login", which, peer.String(), status)
		return "", Session{Username: u.name}, answer
	}
	if err != nil {
		// No login can have this name.
		u.name, role, which = "-", "unknown", "passkey"
		return refuse("denied-unknown", ErrPasskeyRefused)
	}
	key, err := s.openPasskey(u.name, site.Host, parsed.RawID, record)
	if err != nil {
		return refuse("denied-passkey", ErrPasskeyRefused)
	}
	u.keys = []webauthn.Credential{key}
	_, used, err := w.ValidatePasskeyLogin(func(_, _ []byte) (webauthn.User, error) { return u, nil }, c.Session, parsed)
	if err != nil {
		return refuse("denied-passkey", ErrPasskeyRefused)
	}
	if used.Authenticator.CloneWarning {
		// The device counts its uses, and this one is behind: there is a
		// second copy of a key that should not have any.
		return refuse("denied-passkey-copy", ErrPasskeyRefused)
	}
	if !ipAllowed(allowCIDR, peer) {
		return refuse("denied-cidr", ErrPasskeyRefused)
	}
	if role == RoleUser && accountSuspended(ctx, tx, u.name) {
		return refuse("denied-suspended", ErrAccountSuspended)
	}
	if first, err := c.spend(ctx, tx, now); err != nil {
		return "", Session{}, err
	} else if !first {
		return refuse("denied-passkey-replay", ErrPasskeyRefused)
	}
	if record, err = s.sealPasskey(u.name, site.Host, *used); err != nil {
		return "", Session{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE passkeys SET record=?, last_used_at=? WHERE id=?", record, now.Unix(), id); err != nil {
		return "", Session{}, err
	}
	tok, sess, err := newSession(ctx, tx, u.name, role, owner, "", true, peer, now)
	if err != nil {
		return "", Session{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", Session{}, err
	}
	_ = s.AppendAudit(ctx, u.name, role, "login", which, peer.String(), "ok")
	return tok, sess, nil
}
