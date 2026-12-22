package panelauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// MetaWithPrefix returns every small value whose key starts with prefix,
// by the rest of the key.
func (s *Store) MetaWithPrefix(ctx context.Context, prefix string) (map[string]string, error) {
	// substr counts characters, not bytes.
	rows, err := s.db.QueryContext(ctx, "SELECT key, value FROM panel_meta WHERE substr(key, 1, ?) = ?", utf8.RuneCountInString(prefix), prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k[len(prefix):]] = v
	}
	return out, rows.Err()
}

// WebDisk is a login for the Web Disk (WebDAV): one device or person, with
// its own password, limited to a folder and, if wanted, to reading.
type WebDisk struct {
	Username  string `json:"username"`
	Account   string `json:"-"`
	Name      string `json:"name"`
	Folder    string `json:"folder"` // "" is the whole home
	ReadOnly  bool   `json:"read_only"`
	CreatedAt int64  `json:"created_at"`
	LastUsed  int64  `json:"last_used"`
}

// MaxWebDisks is how many logins one account may have.
const MaxWebDisks = 20

var errNoWebDisk = errors.New("no such Web Disk login")

// webDiskPassword makes a password of 100 random bits, in groups that are
// easy to type into a phone or a television.
func webDiskPassword() (string, error) {
	raw := make([]byte, 13)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))[:20]
	return s[:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:], nil
}

// webDiskDigest forgives the dashes, spaces and capitals people add. The
// password is random and long, so a fast digest is as good as a slow one.
func webDiskDigest(password string) []byte {
	return DigestToken("webdisk:" + strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(password)))
}

// AddWebDisk makes a login and returns its password, which is shown once.
func (s *Store) AddWebDisk(ctx context.Context, d WebDisk) (string, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM web_disks WHERE account=?", d.Account).Scan(&n); err != nil {
		return "", err
	}
	if n >= MaxWebDisks {
		return "", errors.New("this account has all the Web Disk logins it may have; delete one first")
	}
	pw, err := webDiskPassword()
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO web_disks(username, account, name, digest, folder, read_only, created_at) VALUES(?,?,?,?,?,?,?)",
		d.Username, d.Account, d.Name, webDiskDigest(pw), d.Folder, boolToInt(d.ReadOnly), time.Now().Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "PRIMARY") {
			return "", errors.New("there is already a Web Disk login with this name")
		}
		return "", err
	}
	return pw, nil
}

// ListWebDisks returns an account's logins.
func (s *Store) ListWebDisks(ctx context.Context, account string) ([]WebDisk, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT username, account, name, folder, read_only, created_at, last_used FROM web_disks WHERE account=? ORDER BY username", account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WebDisk{}
	for rows.Next() {
		var d WebDisk
		if err := rows.Scan(&d.Username, &d.Account, &d.Name, &d.Folder, &d.ReadOnly, &d.CreatedAt, &d.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetWebDisk changes a login's folder and access.
func (s *Store) SetWebDisk(ctx context.Context, account, username, folder string, readOnly bool) error {
	return s.oneWebDisk(s.db.ExecContext(ctx, "UPDATE web_disks SET folder=?, read_only=? WHERE account=? AND username=?",
		folder, boolToInt(readOnly), account, username))
}

// NewWebDiskPassword replaces a login's password and returns the new one.
func (s *Store) NewWebDiskPassword(ctx context.Context, account, username string) (string, error) {
	pw, err := webDiskPassword()
	if err != nil {
		return "", err
	}
	return pw, s.oneWebDisk(s.db.ExecContext(ctx, "UPDATE web_disks SET digest=? WHERE account=? AND username=?", webDiskDigest(pw), account, username))
}

// DeleteWebDisk removes a login; with an empty username, all of the
// account's.
func (s *Store) DeleteWebDisk(ctx context.Context, account, username string) error {
	if username == "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM web_disks WHERE account=?", account)
		return err
	}
	return s.oneWebDisk(s.db.ExecContext(ctx, "DELETE FROM web_disks WHERE account=? AND username=?", account, username))
}

func (s *Store) oneWebDisk(res interface{ RowsAffected() (int64, error) }, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNoWebDisk
	}
	return nil
}

// CheckWebDisk returns the login a name and password belong to.
func (s *Store) CheckWebDisk(ctx context.Context, username, password string) (WebDisk, bool) {
	var d WebDisk
	var digest []byte
	given := webDiskDigest(password)
	err := s.db.QueryRowContext(ctx, "SELECT username, account, name, folder, read_only, created_at, last_used, digest FROM web_disks WHERE username=?", username).
		Scan(&d.Username, &d.Account, &d.Name, &d.Folder, &d.ReadOnly, &d.CreatedAt, &d.LastUsed, &digest)
	if err != nil || subtle.ConstantTimeCompare(given, digest) != 1 {
		return WebDisk{}, false
	}
	return d, true
}

// ExportWebDisks returns an account's logins with the digests of their
// passwords, for its backups.
func (s *Store) ExportWebDisks(ctx context.Context, account string) ([]WebDisk, [][]byte, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT username, account, name, folder, read_only, created_at, last_used, digest FROM web_disks WHERE account=? ORDER BY username", account)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var list []WebDisk
	var digests [][]byte
	for rows.Next() {
		var d WebDisk
		var digest []byte
		if err := rows.Scan(&d.Username, &d.Account, &d.Name, &d.Folder, &d.ReadOnly, &d.CreatedAt, &d.LastUsed, &digest); err != nil {
			return nil, nil, err
		}
		list, digests = append(list, d), append(digests, digest)
	}
	return list, digests, rows.Err()
}

// RestoreWebDisk puts back a login of a backup with its password's digest.
// A login of the same name is changed; a new one counts against
// MaxWebDisks. A name that is another account's is refused.
func (s *Store) RestoreWebDisk(ctx context.Context, d WebDisk, digest []byte) error {
	if len(digest) != 32 {
		return errors.New("the login's password is not valid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owner string
	err = tx.QueryRowContext(ctx, "SELECT account FROM web_disks WHERE username=?", d.Username).Scan(&owner)
	switch {
	case err == nil && owner != d.Account:
		return errors.New("another account has a Web Disk login of this name")
	case err == nil:
		_, err = tx.ExecContext(ctx, "UPDATE web_disks SET name=?, digest=?, folder=?, read_only=? WHERE username=?",
			d.Name, digest, d.Folder, boolToInt(d.ReadOnly), d.Username)
	case errors.Is(err, sql.ErrNoRows):
		var n int
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM web_disks WHERE account=?", d.Account).Scan(&n); err != nil {
			return err
		}
		if n >= MaxWebDisks {
			return errors.New("this account has all the Web Disk logins it may have")
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO web_disks(username, account, name, digest, folder, read_only, created_at) VALUES(?,?,?,?,?,?,?)",
			d.Username, d.Account, d.Name, digest, d.Folder, boolToInt(d.ReadOnly), time.Now().Unix())
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// TouchWebDisk notes when a login was last used.
func (s *Store) TouchWebDisk(ctx context.Context, username string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, "UPDATE web_disks SET last_used=? WHERE username=?", now.Unix(), username)
	return err
}
