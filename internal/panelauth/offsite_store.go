package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// OffsiteSettings are the scheduled off-server backup settings. The S3
// secret key and the repository password are stored sealed and never
// returned to the browser, except the password through the audited
// recovery endpoint.
type OffsiteSettings struct {
	Enabled      bool   `json:"enabled"`
	Kind         string `json:"kind"` // local, sftp, s3, or "" for none
	Path         string `json:"path"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	Endpoint     string `json:"endpoint"`
	Bucket       string `json:"bucket"`
	Region       string `json:"region"`
	AccessKey    string `json:"access_key"`
	SecretKey    string `json:"-"`
	SecretKeySet bool   `json:"secret_key_set"`
	Password     string `json:"-"`
	PasswordSet  bool   `json:"password_set"`
	ServerName   string `json:"server_name"`
	Time         string `json:"time"`
	KeepDaily    int    `json:"keep_daily"`
	KeepWeekly   int    `json:"keep_weekly"`
	KeepMonthly  int    `json:"keep_monthly"`
	CPUPercent   int    `json:"cpu_percent"`
	// Gen is the agent generation of the last attempt, saved even when the
	// agent refused it: the agent records an attempt before running it.
	Gen       int64 `json:"generation"`
	UpdatedAt int64 `json:"updated_at"`
}

type storedOffsite struct {
	OffsiteSettings
	SecretSealed   string `json:"secret_sealed,omitempty"`
	PasswordSealed string `json:"password_sealed,omitempty"`
}

const (
	offsiteSecretAAD   = "meta:offsite_secret_key"
	offsitePasswordAAD = "meta:offsite_password"
)

// GetOffsite returns the saved settings, or defaults: off, daily at 02:30,
// 7 daily, 4 weekly and 6 monthly backups kept, half a core.
func (s *Store) GetOffsite(ctx context.Context) (OffsiteSettings, error) {
	out := OffsiteSettings{Time: "02:30", KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 6, CPUPercent: 50}
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key='offsite_backup'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var st storedOffsite
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return out, err
	}
	out = st.OffsiteSettings
	if out.SecretKey, err = s.box.open(st.SecretSealed, offsiteSecretAAD); err != nil {
		return out, err
	}
	if out.Password, err = s.box.open(st.PasswordSealed, offsitePasswordAAD); err != nil {
		return out, err
	}
	out.SecretKeySet, out.PasswordSet = out.SecretKey != "", out.Password != ""
	return out, nil
}

// SaveOffsite stores the settings, sealing the secret key and password.
func (s *Store) SaveOffsite(ctx context.Context, o OffsiteSettings) error {
	st := storedOffsite{OffsiteSettings: o}
	var err error
	if st.SecretSealed, err = s.box.seal(o.SecretKey, offsiteSecretAAD); err != nil {
		return err
	}
	if st.PasswordSealed, err = s.box.seal(o.Password, offsitePasswordAAD); err != nil {
		return err
	}
	st.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO panel_meta(key, value) VALUES('offsite_backup', ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(raw))
	return err
}
