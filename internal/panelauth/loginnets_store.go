package panelauth

import (
	"context"
	"net/netip"
	"time"
)

// The networks each login signed in from with its password, for login
// alerts. A network is an IPv4 /24 or an IPv6 /64, so a new address from
// the same provider line does not count as new.

const (
	// A network counts as known for this long after its last sign-in.
	loginNetworkKnown = 90 * 24 * time.Hour
	maxLoginNetworks  = 50
	// Notices per login per hour; more new networks are still recorded.
	loginNoticesPerHour = 3
)

// LoginNetwork is the IPv4 /24 or IPv6 /64 of an address.
func LoginNetwork(ip netip.Addr) string {
	ip = ip.Unmap()
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return ip.String()
	}
	return p.String()
}

// NoteLoginNetwork records a password sign-in of username from peer. It
// tells whether the login's owner should hear of it: the login signed in
// before, not from this network in the last 90 days, and fewer than three
// notices went out for it in the last hour. A login's first sign-in only
// records. Each login keeps its 50 most recent networks.
func (s *Store) NoteLoginNetwork(ctx context.Context, username string, peer netip.Addr, now time.Time) (bool, error) {
	network := LoginNetwork(peer)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	known := now.Add(-loginNetworkKnown).Unix()
	var seen, recent, noticed int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(network=? AND last_seen>=?), 0),
		COALESCE(SUM(noticed_at>?), 0) FROM login_networks WHERE username=?`,
		network, known, now.Add(-time.Hour).Unix(), username).Scan(&seen, &recent, &noticed)
	if err != nil {
		return false, err
	}
	notice := seen > 0 && recent == 0 && noticed < loginNoticesPerHour
	var noticedAt int64
	if notice {
		noticedAt = now.Unix()
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO login_networks(username, network, last_seen, noticed_at) VALUES(?,?,?,?)
		ON CONFLICT(username, network) DO UPDATE SET last_seen=excluded.last_seen,
		noticed_at=MAX(noticed_at, excluded.noticed_at)`, username, network, now.Unix(), noticedAt); err != nil {
		return false, err
	}
	// Old networks go; the one just used stays, so the login is never
	// taken for one that has not signed in before.
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_networks WHERE username=? AND (last_seen<? OR network NOT IN
		(SELECT network FROM login_networks WHERE username=? ORDER BY last_seen DESC, network LIMIT ?))`,
		username, known, username, maxLoginNetworks); err != nil {
		return false, err
	}
	return notice, tx.Commit()
}
