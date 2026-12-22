package panelauth

import (
	"context"
	"time"
)

// UpstreamBlock is a block the panel asked for outside this server: an IP
// Access rule in an account's zone at Cloudflare (Kind UpstreamCloudflare),
// or an address given to the administrator's null-route script (Kind
// UpstreamNullRoute, no Account and ZoneID). It is noted before it is asked
// for, so one left behind by a crash or a restart is still found and
// removed later.
type UpstreamBlock struct {
	ID      int64
	Kind    string
	Account string
	ZoneID  string
	// Source is an IPv4 address or an IPv6 /64, as the guard writes it.
	Source string
	// Site is set for a block the guard holds for that site only.
	Site string
	Mode string
	// Note is the text of the rule at Cloudflare, different for each.
	Note string
	// RemoteID is "" until the other side confirmed the block.
	RemoteID string
	Until    int64
	Created  int64
}

const (
	UpstreamCloudflare = "cloudflare"
	UpstreamNullRoute  = "null-route"
)

// AddUpstreamBlock notes a block and returns its row ID. Created defaults
// to now.
func (s *Store) AddUpstreamBlock(ctx context.Context, b UpstreamBlock) (int64, error) {
	if b.Created == 0 {
		b.Created = time.Now().Unix()
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO upstream_blocks(kind, account, zone_id, source, site, mode, note, remote_id, until, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, b.Kind, b.Account, b.ZoneID, b.Source, b.Site, b.Mode, b.Note, b.RemoteID, b.Until, b.Created)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateUpstreamBlock stores what may change about a noted block: its site,
// its end, and the ID the other side gave it.
func (s *Store) UpdateUpstreamBlock(ctx context.Context, b UpstreamBlock) error {
	_, err := s.db.ExecContext(ctx, "UPDATE upstream_blocks SET site=?, until=?, remote_id=? WHERE id=?", b.Site, b.Until, b.RemoteID, b.ID)
	return err
}

// DeleteUpstreamBlock forgets one noted block.
func (s *Store) DeleteUpstreamBlock(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM upstream_blocks WHERE id=?", id)
	return err
}

// ListUpstreamBlocks returns the noted blocks of one kind and account,
// oldest first.
func (s *Store) ListUpstreamBlocks(ctx context.Context, kind, account string) ([]UpstreamBlock, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, account, zone_id, source, site, mode, note, remote_id, until, created_at
		FROM upstream_blocks WHERE kind=? AND account=? ORDER BY id`, kind, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UpstreamBlock
	for rows.Next() {
		var b UpstreamBlock
		if err := rows.Scan(&b.ID, &b.Kind, &b.Account, &b.ZoneID, &b.Source, &b.Site, &b.Mode, &b.Note, &b.RemoteID, &b.Until, &b.Created); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
