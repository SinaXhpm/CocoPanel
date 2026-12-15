package panelauth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// GetMailFilters returns a mailbox's stored filters as JSON ("" when none).
func (s *Store) GetMailFilters(ctx context.Context, email string) (string, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT filters_json FROM mail_filters WHERE email=?", strings.ToLower(email)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return raw, err
}

// SaveMailFilters stores a mailbox's filters; empty JSON removes them.
func (s *Store) SaveMailFilters(ctx context.Context, account, email, filtersJSON string) error {
	email = strings.ToLower(email)
	if filtersJSON == "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM mail_filters WHERE email=?", email)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO mail_filters(email, account, filters_json, updated_at) VALUES(?,?,?,?)
		ON CONFLICT(email) DO UPDATE SET account=excluded.account, filters_json=excluded.filters_json, updated_at=excluded.updated_at`,
		email, account, filtersJSON, time.Now().Unix())
	return err
}
