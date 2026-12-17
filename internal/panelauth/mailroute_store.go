package panelauth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// MailRoute is how one domain's mail is routed (cPanel's "Email Routing").
type MailRoute struct {
	Domain  string `json:"domain"`
	Account string `json:"account"`
	// Mode: auto (follow the domain's MX), local or remote.
	Mode string `json:"mode"`
	// Effective: local or remote, as the agent applies it.
	Effective string `json:"effective"`
	CheckedAt int64  `json:"checked_at,omitempty"`
	// Note says why auto chose what it did.
	Note string `json:"note,omitempty"`
}

// DefaultMailRoute is a domain's route before anyone set one.
func DefaultMailRoute(domain, account string) MailRoute {
	return MailRoute{Domain: domain, Account: account, Mode: "auto", Effective: "local"}
}

// GetMailRoute returns a domain's stored route.
func (s *Store) GetMailRoute(ctx context.Context, domain string) (MailRoute, bool, error) {
	var r MailRoute
	err := s.db.QueryRowContext(ctx, "SELECT domain, account, mode, effective, checked_at, note FROM mail_routes WHERE domain=?",
		strings.ToLower(domain)).Scan(&r.Domain, &r.Account, &r.Mode, &r.Effective, &r.CheckedAt, &r.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// SaveMailRoute stores a domain's route.
func (s *Store) SaveMailRoute(ctx context.Context, r MailRoute) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO mail_routes(domain, account, mode, effective, checked_at, note) VALUES(?,?,?,?,?,?)
		ON CONFLICT(domain) DO UPDATE SET account=excluded.account, mode=excluded.mode, effective=excluded.effective,
		  checked_at=excluded.checked_at, note=excluded.note`,
		strings.ToLower(r.Domain), r.Account, r.Mode, r.Effective, r.CheckedAt, r.Note)
	return err
}

// DeleteMailRoute forgets a domain's route.
func (s *Store) DeleteMailRoute(ctx context.Context, domain string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM mail_routes WHERE domain=?", strings.ToLower(domain))
	return err
}

// ListMailRoutes returns every stored route.
func (s *Store) ListMailRoutes(ctx context.Context) ([]MailRoute, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT domain, account, mode, effective, checked_at, note FROM mail_routes ORDER BY domain")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MailRoute
	for rows.Next() {
		var r MailRoute
		if err := rows.Scan(&r.Domain, &r.Account, &r.Mode, &r.Effective, &r.CheckedAt, &r.Note); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
