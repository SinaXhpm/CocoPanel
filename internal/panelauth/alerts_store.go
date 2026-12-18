package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Alert is one problem the panel noticed. At most one alert per key is open
// (ResolvedAt 0); a problem that comes back opens a new one.
type Alert struct {
	ID           int64  `json:"id"`
	Key          string `json:"key"`
	Severity     string `json:"severity"` // warning, high, critical
	Title        string `json:"title"`
	Detail       string `json:"detail,omitempty"`
	OpenedAt     int64  `json:"opened_at"`
	LastSeen     int64  `json:"last_seen"`
	LastNotified int64  `json:"last_notified"`
	ResolvedAt   int64  `json:"resolved_at,omitempty"`
}

const alertColumns = "id, key, severity, title, detail, opened_at, last_seen, last_notified, resolved_at"

func (s *Store) queryAlerts(ctx context.Context, where string, args ...any) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+alertColumns+" FROM alerts WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.Key, &a.Severity, &a.Title, &a.Detail, &a.OpenedAt, &a.LastSeen, &a.LastNotified, &a.ResolvedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OpenAlerts returns the open alerts, oldest first.
func (s *Store) OpenAlerts(ctx context.Context) ([]Alert, error) {
	return s.queryAlerts(ctx, "resolved_at = 0 ORDER BY opened_at, id")
}

// ResolvedAlertsSince returns alerts resolved at or after a time, newest first.
func (s *Store) ResolvedAlertsSince(ctx context.Context, since int64) ([]Alert, error) {
	return s.queryAlerts(ctx, "resolved_at >= ? AND resolved_at > 0 ORDER BY resolved_at DESC LIMIT 200", since)
}

// InsertAlert opens an alert and returns its ID.
func (s *Store) InsertAlert(ctx context.Context, a Alert) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO alerts(key, severity, title, detail, opened_at, last_seen, last_notified)
		VALUES(?,?,?,?,?,?,?)`, a.Key, a.Severity, a.Title, a.Detail, a.OpenedAt, a.LastSeen, a.LastNotified)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateAlert stores what changed in an open alert.
func (s *Store) UpdateAlert(ctx context.Context, a Alert) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET severity=?, title=?, detail=?, last_seen=?, last_notified=?, resolved_at=?
		WHERE id=?`, a.Severity, a.Title, a.Detail, a.LastSeen, a.LastNotified, a.ResolvedAt, a.ID)
	return err
}

// PruneAlerts forgets alerts resolved before a time.
func (s *Store) PruneAlerts(ctx context.Context, before int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM alerts WHERE resolved_at > 0 AND resolved_at < ?", before)
	return err
}

// AlertSettings say where alerts go and when they fire. The SMTP password,
// Telegram token and webhook secret are stored sealed and never returned.
type AlertSettings struct {
	Enabled bool     `json:"enabled"`
	Emails  []string `json:"emails"`
	// MailVia is "server" (this server's mail system) or "smtp".
	MailVia         string `json:"mail_via"`
	SMTPHost        string `json:"smtp_host"`
	SMTPPort        int    `json:"smtp_port"`
	SMTPSecurity    string `json:"smtp_security"` // starttls, tls or none
	SMTPUser        string `json:"smtp_user"`
	SMTPPassword    string `json:"-"`
	SMTPPasswordSet bool   `json:"smtp_password_set"`
	SMTPFrom        string `json:"smtp_from"`
	TelegramToken   string `json:"-"`
	TelegramSet     bool   `json:"telegram_token_set"`
	TelegramChat    string `json:"telegram_chat"`
	WebhookURL      string `json:"webhook_url"`
	WebhookSecret   string `json:"-"`
	WebhookSecSet   bool   `json:"webhook_secret_set"`
	DailySummary    bool   `json:"daily_summary"`
	SummaryHour     int    `json:"summary_hour"`
	DiskWarn        int    `json:"disk_warn"`
	DiskHigh        int    `json:"disk_high"`
	DiskCritical    int    `json:"disk_critical"`
	MailQueueMax    int    `json:"mail_queue_max"`
	ReminderHours   int    `json:"reminder_hours"`
}

type storedAlertSettings struct {
	AlertSettings
	SMTPSealed     string `json:"smtp_sealed,omitempty"`
	TelegramSealed string `json:"telegram_sealed,omitempty"`
	WebhookSealed  string `json:"webhook_sealed,omitempty"`
}

const (
	alertSMTPAAD     = "meta:alert_smtp_password"
	alertTelegramAAD = "meta:alert_telegram_token"
	alertWebhookAAD  = "meta:alert_webhook_secret"
)

// DefaultAlertSettings: on, mail through this server, disk alerts at 80, 90
// and 95%, a reminder each day for what is still wrong.
func DefaultAlertSettings() AlertSettings {
	return AlertSettings{Enabled: true, Emails: []string{}, MailVia: "server", SMTPPort: 587, SMTPSecurity: "starttls",
		SummaryHour: 8, DiskWarn: 80, DiskHigh: 90, DiskCritical: 95, MailQueueMax: 500, ReminderHours: 24}
}

// GetAlertSettings returns the saved settings, or the defaults.
func (s *Store) GetAlertSettings(ctx context.Context) (AlertSettings, error) {
	out := DefaultAlertSettings()
	var raw string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key='alert_settings'").Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	st := storedAlertSettings{AlertSettings: out}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return out, err
	}
	out = st.AlertSettings
	if out.Emails == nil {
		out.Emails = []string{}
	}
	for _, f := range []struct {
		dst    *string
		sealed string
		aad    string
	}{{&out.SMTPPassword, st.SMTPSealed, alertSMTPAAD}, {&out.TelegramToken, st.TelegramSealed, alertTelegramAAD}, {&out.WebhookSecret, st.WebhookSealed, alertWebhookAAD}} {
		if *f.dst, err = s.box.open(f.sealed, f.aad); err != nil {
			return out, err
		}
	}
	out.SMTPPasswordSet, out.TelegramSet, out.WebhookSecSet = out.SMTPPassword != "", out.TelegramToken != "", out.WebhookSecret != ""
	return out, nil
}

// SaveAlertSettings stores the settings, sealing the secrets.
func (s *Store) SaveAlertSettings(ctx context.Context, a AlertSettings) error {
	st := storedAlertSettings{AlertSettings: a}
	var err error
	for _, f := range []struct {
		dst   *string
		plain string
		aad   string
	}{{&st.SMTPSealed, a.SMTPPassword, alertSMTPAAD}, {&st.TelegramSealed, a.TelegramToken, alertTelegramAAD}, {&st.WebhookSealed, a.WebhookSecret, alertWebhookAAD}} {
		if *f.dst, err = s.box.seal(f.plain, f.aad); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO panel_meta(key, value) VALUES('alert_settings', ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(raw))
	return err
}

// GetMeta and SetMeta keep small values such as the last summary's day.
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM panel_meta WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO panel_meta(key, value) VALUES(?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (s *Store) DeleteMeta(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM panel_meta WHERE key=?", key)
	return err
}
