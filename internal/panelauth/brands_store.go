package panelauth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Brand is how the panel presents itself: its name, colours, pictures and
// whom to ask for help. The server has one (owner ""), and each reseller
// may have one of their own for their customers.
type Brand struct {
	Owner string `json:"-"`
	Name  string `json:"name"`
	// Color marks buttons and links, as #rrggbb; ColorDark does on a dark
	// page. Empty: the panel's own.
	Color        string `json:"color"`
	ColorDark    string `json:"color_dark"`
	SupportURL   string `json:"support_url"`
	SupportEmail string `json:"support_email"`
	// PanelHost is the name a reseller's customers open the panel under.
	PanelHost string `json:"-"`
	// Images holds the digest of each picture, by kind.
	Images map[string]string `json:"-"`
}

// The kinds of pictures a brand can have.
const (
	BrandLogo = "logo"
	BrandIcon = "icon"
)

var (
	ErrNoBrand        = errors.New("there is no branding yet; give it a name first")
	ErrBrandHostTaken = errors.New("other branding already uses this panel address")
)

const brandTables = `
	CREATE TABLE IF NOT EXISTS brands (
	  owner TEXT PRIMARY KEY, panel_host TEXT NOT NULL DEFAULT '',
	  settings_json TEXT NOT NULL, updated_at INTEGER NOT NULL
	);
	CREATE UNIQUE INDEX IF NOT EXISTS brands_host ON brands(panel_host) WHERE panel_host <> '';
	CREATE TABLE IF NOT EXISTS brand_images (
	  owner TEXT NOT NULL, kind TEXT NOT NULL, type TEXT NOT NULL,
	  digest TEXT NOT NULL, data BLOB NOT NULL,
	  PRIMARY KEY(owner, kind)
	);
	CREATE INDEX IF NOT EXISTS brand_images_digest ON brand_images(digest);`

// GetBrand returns an owner's branding; false when there is none.
func (s *Store) GetBrand(ctx context.Context, owner string) (Brand, bool, error) {
	return s.readBrand(ctx, "owner", owner)
}

// BrandByHost returns the branding whose panel address is host.
func (s *Store) BrandByHost(ctx context.Context, host string) (Brand, bool, error) {
	if host == "" {
		return Brand{}, false, nil
	}
	return s.readBrand(ctx, "panel_host", host)
}

func (s *Store) readBrand(ctx context.Context, column, value string) (Brand, bool, error) {
	var b Brand
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT owner, panel_host, settings_json FROM brands WHERE "+column+"=?", value).
		Scan(&b.Owner, &b.PanelHost, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return Brand{}, false, nil
	}
	if err != nil {
		return Brand{}, false, err
	}
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return Brand{}, false, err
	}
	rows, err := s.db.QueryContext(ctx, "SELECT kind, digest FROM brand_images WHERE owner=?", b.Owner)
	if err != nil {
		return Brand{}, false, err
	}
	defer rows.Close()
	b.Images = map[string]string{}
	for rows.Next() {
		var kind, digest string
		if err := rows.Scan(&kind, &digest); err != nil {
			return Brand{}, false, err
		}
		b.Images[kind] = digest
	}
	return b, true, rows.Err()
}

// SaveBrand stores an owner's branding, all but its pictures.
func (s *Store) SaveBrand(ctx context.Context, b Brand) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO brands(owner, panel_host, settings_json, updated_at) VALUES(?,?,?,?)
		ON CONFLICT(owner) DO UPDATE SET panel_host=excluded.panel_host,
			settings_json=excluded.settings_json, updated_at=excluded.updated_at`,
		b.Owner, b.PanelHost, string(raw), time.Now().Unix())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrBrandHostTaken
	}
	return err
}

// DeleteBrand removes an owner's branding with its pictures.
func (s *Store) DeleteBrand(ctx context.Context, owner string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := deleteBrand(ctx, tx, owner); err != nil {
		return err
	}
	return tx.Commit()
}

func deleteBrand(ctx context.Context, tx *sql.Tx, owner string) error {
	for _, q := range []string{"DELETE FROM brands WHERE owner=?", "DELETE FROM brand_images WHERE owner=?"} {
		if _, err := tx.ExecContext(ctx, q, owner); err != nil {
			return err
		}
	}
	return nil
}

// SetBrandImage stores a picture of a brand that exists and returns its
// digest, which is also its address: a new picture has a new one.
func (s *Store) SetBrandImage(ctx context.Context, owner, kind, contentType string, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	res, err := s.db.ExecContext(ctx, `INSERT INTO brand_images(owner, kind, type, digest, data)
		SELECT owner, ?, ?, ?, ? FROM brands WHERE owner=?
		ON CONFLICT(owner, kind) DO UPDATE SET type=excluded.type, digest=excluded.digest, data=excluded.data`,
		kind, contentType, digest, data, owner)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrNoBrand
	}
	return digest, nil
}

func (s *Store) DeleteBrandImage(ctx context.Context, owner, kind string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM brand_images WHERE owner=? AND kind=?", owner, kind)
	return err
}

// BrandImage returns a picture by its digest; false when no brand has it.
func (s *Store) BrandImage(ctx context.Context, digest string) (contentType string, data []byte, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT type, data FROM brand_images WHERE digest=? LIMIT 1", digest).Scan(&contentType, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	return contentType, data, err == nil, err
}
