package panelauth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// FirewallProfile is a named firewall setting an admin switches to with one
// click. The agent checks the spec whenever it is applied; the panel keeps
// it as the agent's JSON.
type FirewallProfile struct {
	Name      string `json:"name"`
	SpecJSON  string `json:"-"`
	UpdatedAt int64  `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

// MaxFirewallProfiles bounds the saved profiles.
const MaxFirewallProfiles = 32

var (
	ErrNoFirewallProfile    = errors.New("no firewall profile with this name")
	ErrFirewallProfileName  = errors.New("profile names have 1 to 64 characters, without control characters or outer spaces")
	ErrTooManyFirewallProfs = errors.New("at most 32 firewall profiles can be saved")
)

// ValidFirewallProfileName is the agent's rule for labels
// (firewall::validate_label).
func ValidFirewallProfileName(name string) bool {
	n := utf8.RuneCountInString(name)
	if n == 0 || n > 64 || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	return !strings.ContainsFunc(name, unicode.IsControl)
}

func (s *Store) ListFirewallProfiles(ctx context.Context) ([]FirewallProfile, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT name, spec_json, updated_at, updated_by FROM firewall_profiles ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FirewallProfile
	for rows.Next() {
		var p FirewallProfile
		if err := rows.Scan(&p.Name, &p.SpecJSON, &p.UpdatedAt, &p.UpdatedBy); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetFirewallProfile(ctx context.Context, name string) (FirewallProfile, error) {
	p := FirewallProfile{Name: name}
	err := s.db.QueryRowContext(ctx, "SELECT spec_json, updated_at, updated_by FROM firewall_profiles WHERE name=?", name).
		Scan(&p.SpecJSON, &p.UpdatedAt, &p.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return FirewallProfile{}, ErrNoFirewallProfile
	}
	return p, err
}

// SaveFirewallProfile adds a profile or replaces the one of the same name.
func (s *Store) SaveFirewallProfile(ctx context.Context, p FirewallProfile) error {
	if !ValidFirewallProfileName(p.Name) {
		return ErrFirewallProfileName
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var others int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM firewall_profiles WHERE name<>?", p.Name).Scan(&others); err != nil {
		return err
	}
	if others >= MaxFirewallProfiles {
		return ErrTooManyFirewallProfs
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO firewall_profiles(name, spec_json, updated_at, updated_by) VALUES(?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET spec_json=excluded.spec_json, updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		p.Name, p.SpecJSON, p.UpdatedAt, p.UpdatedBy); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteFirewallProfile(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM firewall_profiles WHERE name=?", name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoFirewallProfile
	}
	return nil
}
