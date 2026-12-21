package panelauth

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// DNSProviders are the DNS hosts outside this server whose API the panel
// can use for DNS-01 checks, with an account's own token.
var DNSProviders = []string{"cloudflare", "digitalocean", "linode", "hetzner"}

// DNSToken is an account's API token at an outside DNS host, used for
// DNS-01 checks of domains whose DNS is there. The token is stored sealed,
// bound to the account and the host, and never returned to the browser.
type DNSToken struct {
	Token string `json:"-"`
	// Zones the token could reach that hold the account's domains, and
	// those domains, as found when the token was saved.
	Zones     []string `json:"zones"`
	Domains   []string `json:"domains"`
	UpdatedAt int64    `json:"updated_at"`
}

type storedDNSToken struct {
	DNSToken
	TokenSealed string `json:"token_sealed"`
}

// dnsTokenKey is the meta key of an account's token at a provider.
// Cloudflare came first and keeps the key it had.
func dnsTokenKey(provider, account string) (string, error) {
	switch {
	case !slices.Contains(DNSProviders, provider):
		return "", errors.New("unknown DNS provider")
	case provider == "cloudflare":
		return "cloudflare:" + account, nil
	}
	return "dns_token:" + provider + ":" + account, nil
}

// GetDNSToken returns an account's token at a provider; ok is false when
// none is saved.
func (s *Store) GetDNSToken(ctx context.Context, provider, account string) (DNSToken, bool, error) {
	key, err := dnsTokenKey(provider, account)
	if err != nil {
		return DNSToken{}, false, err
	}
	raw, err := s.GetMeta(ctx, key)
	if err != nil || raw == "" {
		return DNSToken{}, false, err
	}
	var st storedDNSToken
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return DNSToken{}, false, err
	}
	out := st.DNSToken
	if out.Token, err = s.box.open(st.TokenSealed, "meta:"+key); err != nil {
		return DNSToken{}, false, err
	}
	if out.Token == "" {
		return DNSToken{}, false, nil
	}
	if out.Zones == nil {
		out.Zones = []string{}
	}
	if out.Domains == nil {
		out.Domains = []string{}
	}
	return out, true, nil
}

// SaveDNSToken stores an account's token at a provider, sealed.
func (s *Store) SaveDNSToken(ctx context.Context, provider, account string, c DNSToken) error {
	key, err := dnsTokenKey(provider, account)
	if err != nil {
		return err
	}
	if c.Token == "" {
		return errors.New("no DNS token to save")
	}
	sealed, err := s.box.seal(c.Token, "meta:"+key)
	if err != nil {
		return err
	}
	c.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(storedDNSToken{DNSToken: c, TokenSealed: sealed})
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, key, string(raw))
}

// DeleteDNSToken forgets an account's token at a provider.
func (s *Store) DeleteDNSToken(ctx context.Context, provider, account string) error {
	key, err := dnsTokenKey(provider, account)
	if err != nil {
		return err
	}
	return s.DeleteMeta(ctx, key)
}

// ACMEDNSRecord is a DNS-01 check record the panel adds at a DNS host
// outside this server. It is noted before it is added, so a record left
// behind by a crash or a restart is still found and removed later.
type ACMEDNSRecord struct {
	ID       int64
	Account  string
	Provider string // one of DNSProviders
	// ZoneID is the zone's ID at the provider: its name at DigitalOcean and
	// Hetzner, the domain's number at Linode.
	ZoneID string
	// RecordID is "" until the DNS host confirmed the record.
	RecordID string
	Name     string
	Content  string
	Created  int64
}

// AddACMEDNSRecord notes a record and returns its row ID. Created defaults
// to now.
func (s *Store) AddACMEDNSRecord(ctx context.Context, r ACMEDNSRecord) (int64, error) {
	if r.Created == 0 {
		r.Created = time.Now().Unix()
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO acme_dns_records(account, provider, zone_id, record_id, name, content, created_at)
		VALUES(?,?,?,?,?,?,?)`, r.Account, r.Provider, r.ZoneID, r.RecordID, r.Name, r.Content, r.Created)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetACMEDNSRecordID stores the ID the DNS host gave a noted record.
func (s *Store) SetACMEDNSRecordID(ctx context.Context, id int64, recordID string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE acme_dns_records SET record_id=? WHERE id=?", recordID, id)
	return err
}

// DeleteACMEDNSRecord forgets one noted record.
func (s *Store) DeleteACMEDNSRecord(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM acme_dns_records WHERE id=?", id)
	return err
}

// DeleteACMEDNSRecords forgets the noted records of an account at one
// provider, or at every provider when provider is "".
func (s *Store) DeleteACMEDNSRecords(ctx context.Context, account, provider string) error {
	q, args := "DELETE FROM acme_dns_records WHERE account=?", []any{account}
	if provider != "" {
		q, args = q+" AND provider=?", append(args, provider)
	}
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

// ListACMEDNSRecords returns the noted records of one account, or of all
// when account is "", oldest first.
func (s *Store) ListACMEDNSRecords(ctx context.Context, account string) ([]ACMEDNSRecord, error) {
	q, args := "SELECT id, account, provider, zone_id, record_id, name, content, created_at FROM acme_dns_records", []any{}
	if account != "" {
		q, args = q+" WHERE account=?", append(args, account)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ACMEDNSRecord
	for rows.Next() {
		var r ACMEDNSRecord
		if err := rows.Scan(&r.ID, &r.Account, &r.Provider, &r.ZoneID, &r.RecordID, &r.Name, &r.Content, &r.Created); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
