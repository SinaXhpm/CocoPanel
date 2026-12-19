package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// DNSSECRollover is where a signed zone's key rollover stands. The panel
// drives the rollovers (internal/panelapi/dnssecroll.go); the keys live
// with the agent, in PowerDNS.
type DNSSECRollover struct {
	Domain  string `json:"domain"`
	Account string `json:"account"`
	// KSKWanted asks for a rollover of the key with the SEP flag, whose new
	// DS record the owner gives the registrar.
	KSKWanted bool `json:"ksk_wanted"`
	DNSSECRolloverState
	UpdatedAt int64 `json:"updated_at"`
	// Created tells a row apart from one made after it for the same zone,
	// so a slow rollover step never writes over a zone signed again.
	Created int64 `json:"-"`
}

// DNSSECRolloverState is what the rollover driver writes.
type DNSSECRolloverState struct {
	// Kind is "zsk" or "ksk" during a rollover, "" between rollovers.
	Kind string `json:"kind"`
	// Phase: publish (adding the new key), published (waiting for caches
	// to have it), active (it signs; the old key waits to leave), and for
	// a KSK retired (the old key stopped signing).
	Phase  string `json:"phase,omitempty"`
	OldKey uint32 `json:"old_key,omitempty"`
	NewKey uint32 `json:"new_key,omitempty"`
	// Before are the key ids before the new key was added, to find it
	// after an interrupted step.
	Before []uint32 `json:"before,omitempty"`
	OldDS  []string `json:"old_ds,omitempty"`
	NewDS  []string `json:"new_ds,omitempty"`
	// StepAt is when the last key change was made.
	StepAt      int64 `json:"step_at,omitempty"`
	ActivatedAt int64 `json:"activated_at,omitempty"`
	// DSSeenAt is when the parent was first seen serving the new DS.
	DSSeenAt int64 `json:"ds_seen_at,omitempty"`
	// NextAt is when the zone is looked at again.
	NextAt int64 `json:"next_at,omitempty"`
	// ZSKSince is when the zone's ZSK began to sign.
	ZSKSince int64 `json:"zsk_since"`
	// Stale are keys taken out of the DNSKEY records whose DS the parent
	// may still serve; they are removed once it has not for two days.
	Stale     []StaleDNSSECKey `json:"stale,omitempty"`
	LastError string           `json:"last_error,omitempty"`
}

// StaleDNSSECKey is a retired key with the SEP flag.
type StaleDNSSECKey struct {
	ID uint32   `json:"id"`
	DS []string `json:"ds"`
	// GoneAt is when the parent was first seen without its DS.
	GoneAt int64 `json:"gone_at,omitempty"`
}

// DNSSECRolloverSettings are the server-wide rollover settings. Turned
// off, no new ZSK rollover starts by itself; those under way finish, and
// owners may still ask for a KSK rollover.
type DNSSECRolloverSettings struct {
	Enabled bool `json:"enabled"`
	ZSKDays int  `json:"zsk_days"`
}

const dnssecRolloverColumns = "domain, account, created, ksk_wanted, state_json, updated_at"

func scanDNSSECRollover(row interface{ Scan(...any) error }) (DNSSECRollover, error) {
	var r DNSSECRollover
	var ksk int
	var state string
	if err := row.Scan(&r.Domain, &r.Account, &r.Created, &ksk, &state, &r.UpdatedAt); err != nil {
		return r, err
	}
	r.KSKWanted = ksk != 0
	if err := json.Unmarshal([]byte(state), &r.DNSSECRolloverState); err != nil {
		return r, err
	}
	return r, nil
}

// GetDNSSECRollover returns a signed zone's rollover.
func (s *Store) GetDNSSECRollover(ctx context.Context, domain string) (DNSSECRollover, bool, error) {
	r, err := scanDNSSECRollover(s.db.QueryRowContext(ctx, "SELECT "+dnssecRolloverColumns+" FROM dnssec_rollovers WHERE domain=?", strings.ToLower(domain)))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// ListDNSSECRollovers returns the rollovers of one account's zones, or of
// all when account is "".
func (s *Store) ListDNSSECRollovers(ctx context.Context, account string) ([]DNSSECRollover, error) {
	q, args := "SELECT "+dnssecRolloverColumns+" FROM dnssec_rollovers", []any{}
	if account != "" {
		q, args = q+" WHERE account=?", append(args, account)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY domain", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DNSSECRollover{}
	for rows.Next() {
		r, err := scanDNSSECRollover(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// EnsureDNSSECRollover starts following a zone signed now, unless it is
// followed already for the same account. Its ZSK counts as new.
func (s *Store) EnsureDNSSECRollover(ctx context.Context, domain, account string, now time.Time) error {
	state, err := json.Marshal(DNSSECRolloverState{ZSKSince: now.Unix()})
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO dnssec_rollovers(`+dnssecRolloverColumns+`) VALUES(?,?,?,0,?,?)
		ON CONFLICT(domain) DO UPDATE SET account=excluded.account, created=excluded.created,
		  ksk_wanted=0, state_json=excluded.state_json, updated_at=excluded.updated_at
		WHERE dnssec_rollovers.account <> excluded.account`,
		strings.ToLower(domain), account, now.UnixNano(), string(state), now.Unix())
	return err
}

// SaveDNSSECRollover stores the driver's state of a zone that is still
// the row it read; clearKSK also takes back the owner's request. It
// reports whether the row was still there.
func (s *Store) SaveDNSSECRollover(ctx context.Context, r DNSSECRollover, clearKSK bool) (bool, error) {
	state, err := json.Marshal(r.DNSSECRolloverState)
	if err != nil {
		return false, err
	}
	q := "UPDATE dnssec_rollovers SET state_json=?, updated_at=?"
	if clearKSK {
		q += ", ksk_wanted=0"
	}
	res, err := s.db.ExecContext(ctx, q+" WHERE domain=? AND created=?", string(state), time.Now().Unix(), strings.ToLower(r.Domain), r.Created)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RequestDNSSECKSKRollover asks for a KSK rollover of an account's zone,
// to start at the next round. It reports whether the zone is followed for
// that account.
func (s *Store) RequestDNSSECKSKRollover(ctx context.Context, domain, account string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE dnssec_rollovers SET ksk_wanted=1, state_json=json_remove(state_json, '$.next_at'),
		updated_at=? WHERE domain=? AND account=?`, time.Now().Unix(), strings.ToLower(domain), account)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DeleteDNSSECRollover stops following a zone. With created set, only the
// row read then goes, not one made since.
func (s *Store) DeleteDNSSECRollover(ctx context.Context, domain string, created int64) error {
	q, args := "DELETE FROM dnssec_rollovers WHERE domain=?", []any{strings.ToLower(domain)}
	if created != 0 {
		q, args = q+" AND created=?", append(args, created)
	}
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

// GetDNSSECRolloverSettings returns the saved settings: by default, a ZSK
// rolls every 90 days.
func (s *Store) GetDNSSECRolloverSettings(ctx context.Context) (DNSSECRolloverSettings, error) {
	out := DNSSECRolloverSettings{Enabled: true, ZSKDays: 90}
	raw, err := s.GetMeta(ctx, "dnssec_rollover")
	if err != nil || raw == "" {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return DNSSECRolloverSettings{Enabled: true, ZSKDays: 90}, err
	}
	return out, nil
}

// SaveDNSSECRolloverSettings stores the settings.
func (s *Store) SaveDNSSECRolloverSettings(ctx context.Context, set DNSSECRolloverSettings) error {
	raw, err := json.Marshal(set)
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, "dnssec_rollover", string(raw))
}
