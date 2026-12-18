package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// BackupUpload is a backup file being uploaded in chunks. The bytes received
// so far are the size of the partial file on disk, not a number kept here,
// so a crash can never make the two disagree.
type BackupUpload struct {
	ID        string `json:"id"`
	Account   string `json:"account"`
	Username  string `json:"username"`
	Name      string `json:"name"` // the file name the user chose, for display
	Size      int64  `json:"size"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
	// Dest is where a file manager upload goes in the account's home;
	// empty for a backup.
	Dest string `json:"dest,omitempty"`
}

const uploadColumns = "id, account, username, name, size, created_at, updated_at, dest"

func scanUpload(row interface{ Scan(...any) error }) (BackupUpload, error) {
	var u BackupUpload
	err := row.Scan(&u.ID, &u.Account, &u.Username, &u.Name, &u.Size, &u.CreatedAt, &u.UpdatedAt, &u.Dest)
	return u, err
}

// CreateBackupUpload records a new upload.
func (s *Store) CreateBackupUpload(ctx context.Context, u BackupUpload) error {
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, "INSERT INTO backup_uploads("+uploadColumns+") VALUES(?,?,?,?,?,?,?,?)",
		u.ID, u.Account, u.Username, u.Name, u.Size, now, now, u.Dest)
	return err
}

// GetBackupUpload returns one upload.
func (s *Store) GetBackupUpload(ctx context.Context, id string) (BackupUpload, bool, error) {
	u, err := scanUpload(s.db.QueryRowContext(ctx, "SELECT "+uploadColumns+" FROM backup_uploads WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return u, false, nil
	}
	return u, err == nil, err
}

// ListBackupUploads returns unfinished uploads: of one account, or all when
// account is "".
func (s *Store) ListBackupUploads(ctx context.Context, account string) ([]BackupUpload, error) {
	q, args := "SELECT "+uploadColumns+" FROM backup_uploads", []any{}
	if account != "" {
		q, args = q+" WHERE account=?", append(args, account)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY created_at", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackupUpload{}
	for rows.Next() {
		u, err := scanUpload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// TouchBackupUpload marks an upload as active now.
func (s *Store) TouchBackupUpload(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE backup_uploads SET updated_at=? WHERE id=?", time.Now().Unix(), id)
	return err
}

// DeleteBackupUpload forgets an upload.
func (s *Store) DeleteBackupUpload(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM backup_uploads WHERE id=?", id)
	return err
}

// UploadSettings say who may upload backups and how large they may be.
type UploadSettings struct {
	// UsersMayUpload lets account owners (role user) upload backups of
	// their own account. Admins and resellers always may.
	UsersMayUpload bool `json:"users_may_upload"`
	UserMaxGiB     int  `json:"user_max_gib"`
	MaxGiB         int  `json:"max_gib"`
}

// GetUploadSettings returns the saved settings, or defaults: users may
// not upload, 10 GiB for users, 200 GiB otherwise.
func (s *Store) GetUploadSettings(ctx context.Context) (UploadSettings, error) {
	out := UploadSettings{UserMaxGiB: 10, MaxGiB: 200}
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key='backup_upload_settings'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal([]byte(raw), &out)
}

// SaveUploadSettings stores the settings.
func (s *Store) SaveUploadSettings(ctx context.Context, u UploadSettings) error {
	raw, err := json.Marshal(u)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO panel_meta(key, value) VALUES('backup_upload_settings', ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(raw))
	return err
}
