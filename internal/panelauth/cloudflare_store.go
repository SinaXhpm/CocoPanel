package panelauth

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// CloudflareToken is an account's Cloudflare API token, used for DNS-01
// checks of domains whose DNS is at Cloudflare. The token is stored sealed,
// bound to the account, and never returned to the browser.
type CloudflareToken struct {
	Token string `json:"-"`
	// Zones the token could reach that hold the account's domains, and
	// those domains, as found when the token was saved.
	Zones     []string `json:"zones"`
	Domains   []string `json:"domains"`
	UpdatedAt int64    `json:"updated_at"`
}

type storedCloudflare struct {
	CloudflareToken
	TokenSealed string `json:"token_sealed"`
}

func cloudflareKey(account string) string { return "cloudflare:" + account }
func cloudflareAAD(account string) string { return "meta:cloudflare:" + account }

// GetCloudflareToken returns an account's token; ok is false when none is
// saved.
func (s *Store) GetCloudflareToken(ctx context.Context, account string) (CloudflareToken, bool, error) {
	raw, err := s.GetMeta(ctx, cloudflareKey(account))
	if err != nil || raw == "" {
		return CloudflareToken{}, false, err
	}
	var st storedCloudflare
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return CloudflareToken{}, false, err
	}
	out := st.CloudflareToken
	if out.Token, err = s.box.open(st.TokenSealed, cloudflareAAD(account)); err != nil {
		return CloudflareToken{}, false, err
	}
	if out.Token == "" {
		return CloudflareToken{}, false, nil
	}
	if out.Zones == nil {
		out.Zones = []string{}
	}
	if out.Domains == nil {
		out.Domains = []string{}
	}
	return out, true, nil
}

// SaveCloudflareToken stores an account's token, sealed.
func (s *Store) SaveCloudflareToken(ctx context.Context, account string, c CloudflareToken) error {
	if c.Token == "" {
		return errors.New("no Cloudflare token to save")
	}
	sealed, err := s.box.seal(c.Token, cloudflareAAD(account))
	if err != nil {
		return err
	}
	c.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(storedCloudflare{CloudflareToken: c, TokenSealed: sealed})
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, cloudflareKey(account), string(raw))
}

// DeleteCloudflareToken forgets an account's token.
func (s *Store) DeleteCloudflareToken(ctx context.Context, account string) error {
	return s.DeleteMeta(ctx, cloudflareKey(account))
}

// ACMEDNSRecord is a DNS-01 check record the panel adds at a DNS host
// outside this server. It is noted before it is added, so a record left
// behind by a crash or a restart is still found and removed later.
type ACMEDNSRecord struct {
	ID       int64
	Account  string
	Provider string // cloudflare
	ZoneID   string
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

// DeleteACMEDNSRecords forgets every noted record of an account.
func (s *Store) DeleteACMEDNSRecords(ctx context.Context, account string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM acme_dns_records WHERE account=?", account)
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
