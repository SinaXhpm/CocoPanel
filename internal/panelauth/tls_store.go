package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// EABKey links this server's ACME account to an account on a CA's website.
type EABKey struct {
	KID     string `json:"kid"`
	HMACKey string `json:"hmac_key"`
}

// ACMESettings are the server-wide automatic certificate settings.
type ACMESettings struct {
	Enabled bool `json:"enabled"`
	// Order lists CA IDs; the first that issues wins.
	Order []string `json:"order"`
	// EAB keys per CA. Stored sealed and never returned to the browser.
	EAB map[string]EABKey `json:"-"`
}

type storedACME struct {
	Enabled   bool              `json:"enabled"`
	Order     []string          `json:"order"`
	EABSealed map[string]string `json:"eab_sealed,omitempty"`
}

func eabAAD(ca string) string         { return "meta:acme_eab:" + ca }
func acmeAccountAAD(ca string) string { return "meta:acme_account:" + ca }

// GetACMESettings returns the saved settings. A new server issues
// automatically from Let's Encrypt, which needs no EAB key.
func (s *Store) GetACMESettings(ctx context.Context) (ACMESettings, error) {
	out := ACMESettings{Enabled: true, Order: []string{"letsencrypt"}, EAB: map[string]EABKey{}}
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key='acme_settings'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var st storedACME
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return out, err
	}
	out.Enabled, out.Order = st.Enabled, st.Order
	if out.Order == nil {
		out.Order = []string{}
	}
	for ca, sealed := range st.EABSealed {
		plain, err := s.box.open(sealed, eabAAD(ca))
		if err != nil {
			return out, err
		}
		var k EABKey
		if err := json.Unmarshal([]byte(plain), &k); err != nil {
			return out, err
		}
		out.EAB[ca] = k
	}
	return out, nil
}

// SaveACMESettings stores the settings, sealing every EAB key.
func (s *Store) SaveACMESettings(ctx context.Context, a ACMESettings) error {
	st := storedACME{Enabled: a.Enabled, Order: a.Order, EABSealed: map[string]string{}}
	for ca, k := range a.EAB {
		plain, err := json.Marshal(k)
		if err != nil {
			return err
		}
		sealed, err := s.box.seal(string(plain), eabAAD(ca))
		if err != nil {
			return err
		}
		st.EABSealed[ca] = sealed
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO panel_meta(key, value) VALUES('acme_settings', ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(raw))
	return err
}

// GetACMEAccountKey returns this server's ACME account key at a CA as PEM,
// or "" when there is none yet.
func (s *Store) GetACMEAccountKey(ctx context.Context, ca string) (string, error) {
	var sealed string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key=?", "acme_account:"+ca).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return s.box.open(sealed, acmeAccountAAD(ca))
}

// SaveACMEAccountKey stores an ACME account key, sealed.
func (s *Store) SaveACMEAccountKey(ctx context.Context, ca, keyPEM string) error {
	sealed, err := s.box.seal(keyPEM, acmeAccountAAD(ca))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO panel_meta(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, "acme_account:"+ca, sealed)
	return err
}

// TLSCert is what the panel knows about a domain's certificate. The
// certificate itself lives with the agent; the private key never touches
// the panel's database.
type TLSCert struct {
	Domain    string   `json:"domain"`
	Account   string   `json:"account"`
	Source    string   `json:"source"` // acme or custom
	CA        string   `json:"ca,omitempty"`
	Names     []string `json:"names"`
	NotBefore int64    `json:"not_before,omitempty"`
	NotAfter  int64    `json:"not_after,omitempty"`
	RenewAt   int64    `json:"renew_at,omitempty"`
	State     string   `json:"state"` // ok, issuing, failed
	LastError string   `json:"last_error,omitempty"`
	// Wildcard certificates also cover *.<domain>; they are checked over
	// DNS (DNS-01), so the domain's DNS zone must be hosted here, or at
	// an outside DNS host (Cloudflare, DigitalOcean, Linode or Hetzner) with
	// the account's token.
	Wildcard bool `json:"wildcard"`
	Warned   bool `json:"-"`
	// CertID identifies the certificate for the CA's renewal hints (RFC 9773).
	CertID    string `json:"-"`
	UpdatedAt int64  `json:"updated_at"`
}

const tlsCertColumns = "domain, account, source, ca, names_json, not_before, not_after, renew_at, state, last_error, warned, cert_id, updated_at, wildcard"

func scanTLSCert(row interface{ Scan(...any) error }) (TLSCert, error) {
	var c TLSCert
	var names string
	var warned, wildcard int
	if err := row.Scan(&c.Domain, &c.Account, &c.Source, &c.CA, &names, &c.NotBefore, &c.NotAfter,
		&c.RenewAt, &c.State, &c.LastError, &warned, &c.CertID, &c.UpdatedAt, &wildcard); err != nil {
		return c, err
	}
	c.Warned, c.Wildcard = warned != 0, wildcard != 0
	if err := json.Unmarshal([]byte(names), &c.Names); err != nil || c.Names == nil {
		c.Names = []string{}
	}
	return c, nil
}

// GetTLSCert returns a domain's certificate record.
func (s *Store) GetTLSCert(ctx context.Context, domain string) (TLSCert, bool, error) {
	c, err := scanTLSCert(s.db.QueryRowContext(ctx, "SELECT "+tlsCertColumns+" FROM tls_certs WHERE domain=?", strings.ToLower(domain)))
	if errors.Is(err, sql.ErrNoRows) {
		return c, false, nil
	}
	return c, err == nil, err
}

// ListTLSCerts returns the records of one account, or of all when account is "".
func (s *Store) ListTLSCerts(ctx context.Context, account string) ([]TLSCert, error) {
	q, args := "SELECT "+tlsCertColumns+" FROM tls_certs", []any{}
	if account != "" {
		q, args = q+" WHERE account=?", append(args, account)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY domain", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TLSCert{}
	for rows.Next() {
		c, err := scanTLSCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveTLSCert stores a domain's certificate record.
func (s *Store) SaveTLSCert(ctx context.Context, c TLSCert) error {
	if c.Names == nil {
		c.Names = []string{}
	}
	names, err := json.Marshal(c.Names)
	if err != nil {
		return err
	}
	warned, wildcard := 0, 0
	if c.Warned {
		warned = 1
	}
	if c.Wildcard {
		wildcard = 1
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO tls_certs(`+tlsCertColumns+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(domain) DO UPDATE SET account=excluded.account, source=excluded.source, ca=excluded.ca,
		  names_json=excluded.names_json, not_before=excluded.not_before, not_after=excluded.not_after,
		  renew_at=excluded.renew_at, state=excluded.state, last_error=excluded.last_error,
		  warned=excluded.warned, cert_id=excluded.cert_id, updated_at=excluded.updated_at,
		  wildcard=excluded.wildcard`,
		strings.ToLower(c.Domain), c.Account, c.Source, c.CA, string(names), c.NotBefore, c.NotAfter,
		c.RenewAt, c.State, c.LastError, warned, c.CertID, time.Now().Unix(), wildcard)
	return err
}

// DeleteTLSCert forgets a domain's certificate record.
func (s *Store) DeleteTLSCert(ctx context.Context, domain string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM tls_certs WHERE domain=?", strings.ToLower(domain))
	return err
}

// HostCert is the server's own certificate: its hostname and the panel
// addresses. The key lives with the agent only.
type HostCert struct {
	// Extra names the admin added, such as the panel's address. The
	// server's hostname comes first and is not stored.
	Extra []string `json:"extra_names"`
	// Names the current certificate covers, and names left out because
	// they do not point to this server.
	Names     []string `json:"names"`
	Skipped   []string `json:"skipped,omitempty"`
	CA        string   `json:"ca,omitempty"`
	NotBefore int64    `json:"not_before,omitempty"`
	NotAfter  int64    `json:"not_after,omitempty"`
	RenewAt   int64    `json:"renew_at,omitempty"`
	State     string   `json:"state"` // none, issuing, ok, failed
	LastError string   `json:"last_error,omitempty"`
	CertID    string   `json:"-"`
	// Gen is the agent generation of the last install request. A failed
	// request still uses its generation up (the agent journals it first).
	Gen       int64 `json:"-"`
	UpdatedAt int64 `json:"updated_at,omitempty"`
}

type storedHostCert struct {
	HostCert
	CertID string `json:"cert_id,omitempty"`
	Gen    int64  `json:"gen"`
}

// GetHostCert returns the server certificate's record.
func (s *Store) GetHostCert(ctx context.Context) (HostCert, error) {
	raw, err := s.GetMeta(ctx, "host_cert")
	if err != nil || raw == "" {
		return HostCert{Extra: []string{}, Names: []string{}, State: "none"}, err
	}
	var st storedHostCert
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return HostCert{}, err
	}
	h := st.HostCert
	h.CertID, h.Gen = st.CertID, st.Gen
	if h.Extra == nil {
		h.Extra = []string{}
	}
	if h.Names == nil {
		h.Names = []string{}
	}
	return h, nil
}

// SaveHostCert stores the server certificate's record.
func (s *Store) SaveHostCert(ctx context.Context, h HostCert) error {
	h.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(storedHostCert{HostCert: h, CertID: h.CertID, Gen: h.Gen})
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, "host_cert", string(raw))
}
