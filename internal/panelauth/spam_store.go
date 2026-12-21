package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// SpamFilterSettings are the server-wide spam filter settings: public
// blocklists and the admin's allow and block lists.
type SpamFilterSettings struct {
	// DQSKey is the Spamhaus Data Query Service key. It is stored sealed and
	// never returned to the browser; DQSKeySet tells whether one is saved.
	// DQSKeyGen counts changes of the key, so the blocklist checks notice a
	// new key without keeping it.
	DQSKey      string   `json:"-"`
	DQSKeySet   bool     `json:"spamhaus_dqs_key_set"`
	DQSKeyGen   int64    `json:"-"`
	ExtraLists  []string `json:"extra_blocklists"`
	GlobalAllow []string `json:"global_allow"`
	GlobalBlock []string `json:"global_block"`
	Gen         int64    `json:"generation"`
	UpdatedAt   int64    `json:"updated_at"`
}

type storedSpamFilter struct {
	DQSSealed   string   `json:"dqs_sealed,omitempty"`
	DQSKeyGen   int64    `json:"dqs_key_gen,omitempty"`
	ExtraLists  []string `json:"extra_blocklists"`
	GlobalAllow []string `json:"global_allow"`
	GlobalBlock []string `json:"global_block"`
	Gen         int64    `json:"generation"`
	UpdatedAt   int64    `json:"updated_at"`
}

const spamFilterAAD = "meta:spam_filter_dqs"

// GetSpamFilter returns the saved settings, or empty ones.
func (s *Store) GetSpamFilter(ctx context.Context) (SpamFilterSettings, error) {
	out := SpamFilterSettings{ExtraLists: []string{}, GlobalAllow: []string{}, GlobalBlock: []string{}}
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key='spam_filter'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var st storedSpamFilter
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return out, err
	}
	key, err := s.box.open(st.DQSSealed, spamFilterAAD)
	if err != nil {
		return out, err
	}
	out.DQSKey, out.DQSKeySet = key, key != ""
	out.Gen, out.UpdatedAt, out.DQSKeyGen = st.Gen, st.UpdatedAt, st.DQSKeyGen
	for _, l := range []struct {
		dst *[]string
		src []string
	}{{&out.ExtraLists, st.ExtraLists}, {&out.GlobalAllow, st.GlobalAllow}, {&out.GlobalBlock, st.GlobalBlock}} {
		if l.src != nil {
			*l.dst = l.src
		}
	}
	return out, nil
}

// SaveSpamFilter stores the settings, sealing the DQS key.
func (s *Store) SaveSpamFilter(ctx context.Context, f SpamFilterSettings) error {
	sealed, err := s.box.seal(f.DQSKey, spamFilterAAD)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(storedSpamFilter{
		DQSSealed: sealed, DQSKeyGen: f.DQSKeyGen, ExtraLists: f.ExtraLists, GlobalAllow: f.GlobalAllow, GlobalBlock: f.GlobalBlock,
		Gen: f.Gen, UpdatedAt: time.Now().Unix(),
	})
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO panel_meta(key, value) VALUES('spam_filter', ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(raw))
	return err
}
