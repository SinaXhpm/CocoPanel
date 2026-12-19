package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"unicode/utf8"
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
	// Account is the account the problem belongs to, "" for the server's
	// own. Its owner and its reseller see it too; OwnerTitle and
	// OwnerDetail say it to the owner.
	Account     string `json:"account,omitempty"`
	OwnerTitle  string `json:"-"`
	OwnerDetail string `json:"-"`
}

const alertColumns = "id, key, severity, title, detail, opened_at, last_seen, last_notified, resolved_at, account, owner_title, owner_detail"

// alertAccount stores an alert's account only while that account exists,
// so an alert written while its account is terminated never reaches a later
// account of the same name.
const alertAccount = "COALESCE((SELECT account FROM managed_accounts WHERE account=?), '')"

func (s *Store) queryAlerts(ctx context.Context, where string, args ...any) ([]Alert, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+alertColumns+" FROM alerts WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Alert{}
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.Key, &a.Severity, &a.Title, &a.Detail, &a.OpenedAt, &a.LastSeen, &a.LastNotified, &a.ResolvedAt,
			&a.Account, &a.OwnerTitle, &a.OwnerDetail); err != nil {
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

// ResolvedAccountAlertsSince returns the alerts of these accounts resolved
// at or after a time, newest first.
func (s *Store) ResolvedAccountAlertsSince(ctx context.Context, since int64, accounts []string) ([]Alert, error) {
	if len(accounts) == 0 {
		return []Alert{}, nil
	}
	names, err := json.Marshal(accounts)
	if err != nil {
		return nil, err
	}
	return s.queryAlerts(ctx, `resolved_at >= ? AND resolved_at > 0 AND account <> ''
		AND account IN (SELECT value FROM json_each(?)) ORDER BY resolved_at DESC, id DESC LIMIT 200`, since, string(names))
}

// InsertAlert opens an alert and returns its ID.
func (s *Store) InsertAlert(ctx context.Context, a Alert) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO alerts(key, severity, title, detail, opened_at, last_seen, last_notified,
		account, owner_title, owner_detail) VALUES(?,?,?,?,?,?,?,`+alertAccount+`,?,?)`,
		a.Key, a.Severity, a.Title, a.Detail, a.OpenedAt, a.LastSeen, a.LastNotified, a.Account, a.OwnerTitle, a.OwnerDetail)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateAlert stores what changed in an open alert.
func (s *Store) UpdateAlert(ctx context.Context, a Alert) error {
	_, err := s.db.ExecContext(ctx, `UPDATE alerts SET severity=?, title=?, detail=?, last_seen=?, last_notified=?, resolved_at=?,
		account=`+alertAccount+`, owner_title=?, owner_detail=? WHERE id=?`,
		a.Severity, a.Title, a.Detail, a.LastSeen, a.LastNotified, a.ResolvedAt, a.Account, a.OwnerTitle, a.OwnerDetail, a.ID)
	return err
}

// PruneAlerts forgets alerts resolved before a time, what logins were told
// about alerts that are gone, and mails counted before that time.
func (s *Store) PruneAlerts(ctx context.Context, before int64) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM alerts WHERE resolved_at > 0 AND resolved_at < ?", before); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM alert_notices WHERE alert_id NOT IN (SELECT id FROM alerts)"); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM alert_mails WHERE sent_at < ?", before)
	return err
}

// AlertNotice is what a login was last told about an alert: its severity
// then, and when.
type AlertNotice struct {
	AlertID  int64
	Username string
	Severity string
	ToldAt   int64
}

// AlertNotices returns what every login was told.
func (s *Store) AlertNotices(ctx context.Context) ([]AlertNotice, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT alert_id, username, severity, told_at FROM alert_notices ORDER BY username, alert_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertNotice
	for rows.Next() {
		var n AlertNotice
		if err := rows.Scan(&n.AlertID, &n.Username, &n.Severity, &n.ToldAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// NoticedSolvedAlerts returns the solved alerts some login was told about
// and not yet told solved.
func (s *Store) NoticedSolvedAlerts(ctx context.Context) ([]Alert, error) {
	return s.queryAlerts(ctx, "resolved_at > 0 AND id IN (SELECT alert_id FROM alert_notices) ORDER BY resolved_at, id")
}

// SaveAlertNotices stores what a login was told (set) and forgets its
// notices of the alerts in drop. A mailedAt above 0 also counts a mail to
// the login then; counts older than an hour before it go.
func (s *Store) SaveAlertNotices(ctx context.Context, username string, set []AlertNotice, drop []int64, mailedAt int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, n := range set {
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_notices(alert_id, username, severity, told_at) VALUES(?,?,?,?)
			ON CONFLICT(alert_id, username) DO UPDATE SET severity=excluded.severity, told_at=excluded.told_at`,
			n.AlertID, username, n.Severity, n.ToldAt); err != nil {
			return err
		}
	}
	for _, id := range drop {
		if _, err := tx.ExecContext(ctx, "DELETE FROM alert_notices WHERE alert_id=? AND username=?", id, username); err != nil {
			return err
		}
	}
	if mailedAt > 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM alert_mails WHERE username=? AND sent_at<=?", username, mailedAt-3600); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO alert_mails(username, sent_at) VALUES(?,?)", username, mailedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AlertMailsSince counts the mails a login got about alerts after a time.
func (s *Store) AlertMailsSince(ctx context.Context, username string, since int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM alert_mails WHERE username=? AND sent_at>?", username, since).Scan(&n)
	return n, err
}

// DetachAccountAlerts takes an account's alerts, open and solved, away from
// it and forgets what logins were told about them, as when the account is
// terminated: nobody but the admins sees them any more.
func (s *Store) DetachAccountAlerts(ctx context.Context, account string) error {
	if account == "" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM alert_notices WHERE alert_id IN (SELECT id FROM alerts WHERE account=?)", account); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE alerts SET account='', owner_title='', owner_detail='' WHERE account=?", account); err != nil {
		return err
	}
	return tx.Commit()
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

// MetaWithPrefix returns the values whose keys start with prefix, by key.
func (s *Store) MetaWithPrefix(ctx context.Context, prefix string) (map[string]string, error) {
	// substr counts characters.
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
		out[k] = v
	}
	return out, rows.Err()
}
