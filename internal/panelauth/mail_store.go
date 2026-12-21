package panelauth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type MailboxRecord struct {
	Email     string `json:"email"`
	Account   string `json:"account"`
	Owner     string `json:"owner"`
	Domain    string `json:"domain"`
	QuotaMiB  uint32 `json:"quota_mib"`
	Status    string `json:"status"`
	SentHour  uint32 `json:"sent_hour"`
	UpdatedAt int64  `json:"updated_at"`
}

type MailForwarderRecord struct {
	Account      string   `json:"account"`
	Owner        string   `json:"owner"`
	Source       string   `json:"source"`
	Destinations []string `json:"destinations"`
	UpdatedAt    int64    `json:"updated_at"`
}

type MailPolicyRecord struct {
	Account             string   `json:"account"`
	Owner               string   `json:"owner"`
	SpamPreset          string   `json:"spam_preset"`
	Greylist            bool     `json:"greylist"`
	QuarantineTenths    uint16   `json:"quarantine_tenths"`
	RejectTenths        uint16   `json:"reject_tenths"`
	OutboundHourlyLimit uint32   `json:"outbound_hourly_limit"`
	OutboundHold        bool     `json:"outbound_hold"`
	DkimSelector        string   `json:"dkim_selector"`
	Allowlist           []string `json:"allowlist"`
	Blocklist           []string `json:"blocklist"`
	UpdatedAt           int64    `json:"updated_at"`
}

type MailEventRecord struct {
	ID              int64    `json:"id"`
	Timestamp       int64    `json:"timestamp"`
	Account         string   `json:"account"`
	Owner           string   `json:"owner"`
	Domain          string   `json:"domain"`
	Direction       string   `json:"direction"`
	Sender          string   `json:"sender"`
	Recipient       string   `json:"recipient"`
	Subject         string   `json:"subject"`
	Status          string   `json:"status"`
	SpamScore       float64  `json:"spam_score"`
	Rules           []string `json:"rules"`
	SMTPReply       string   `json:"smtp_reply"`
	DiagnosisHint   string   `json:"diagnosis_hint"`
	SourceScript    string   `json:"source_script"`
	QueueID         string   `json:"queue_id"`
	QuarantineState string   `json:"quarantine_state"`
}

func scopeFilterClause(role, ownerOrAccount string) (string, []any) {
	switch role {
	case RoleAdmin:
		return "1=1", nil
	case RoleReseller:
		return "owner=?", []any{ownerOrAccount}
	case RoleUser:
		return "account=?", []any{ownerOrAccount}
	default:
		// Mailbox and FTP logins, and any role added later, see nothing.
		return "0=1", nil
	}
}

func DefaultMailPolicy(account, owner string) MailPolicyRecord {
	return MailPolicyRecord{
		Account:             account,
		Owner:               owner,
		SpamPreset:          "balanced",
		Greylist:            true,
		QuarantineTenths:    75,
		RejectTenths:        120,
		OutboundHourlyLimit: 200,
		OutboundHold:        false,
		DkimSelector:        "default",
		Allowlist:           []string{},
		Blocklist:           []string{},
		UpdatedAt:           time.Now().Unix(),
	}
}

func (s *Store) UpsertMailbox(ctx context.Context, m MailboxRecord) error {
	if m.Email == "" || m.Account == "" || m.Owner == "" || m.Domain == "" {
		return errors.New("mailbox email, account, owner, and domain required")
	}
	if m.Status == "" {
		m.Status = "active"
	}
	now := time.Now().Unix()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO mailboxes(email,account,owner,domain,quota_mib,status,sent_hour,updated_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(email) DO UPDATE SET
			quota_mib=excluded.quota_mib, status=excluded.status,
			sent_hour=excluded.sent_hour, updated_at=excluded.updated_at`,
		strings.ToLower(m.Email), m.Account, m.Owner, strings.ToLower(m.Domain), m.QuotaMiB, m.Status, m.SentHour, now,
	)
	return err
}

func (s *Store) DeleteMailbox(ctx context.Context, account, email string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM mailboxes WHERE account=? AND email=?", account, strings.ToLower(email))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("mailbox not found")
	}
	return nil
}

func (s *Store) ListMailboxes(ctx context.Context, role, filter, accountFilter string) ([]MailboxRecord, error) {
	where, args := scopeFilterClause(role, filter)
	query := "SELECT email,account,owner,domain,quota_mib,status,sent_hour,updated_at FROM mailboxes WHERE " + where
	if accountFilter != "" {
		query += " AND account=?"
		args = append(args, accountFilter)
	}
	query += " ORDER BY domain, email"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MailboxRecord, 0)
	for rows.Next() {
		var r MailboxRecord
		if err := rows.Scan(&r.Email, &r.Account, &r.Owner, &r.Domain, &r.QuotaMiB, &r.Status, &r.SentHour, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpsertMailForwarder(ctx context.Context, f MailForwarderRecord) error {
	if f.Account == "" || f.Owner == "" || f.Source == "" || len(f.Destinations) == 0 {
		return errors.New("forwarder account, owner, source, and destinations required")
	}
	destJSON, err := json.Marshal(f.Destinations)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO mail_forwarders(account,owner,source,destinations_json,updated_at)
		VALUES(?,?,?,?,?)
		ON CONFLICT(account,source) DO UPDATE SET
			destinations_json=excluded.destinations_json, updated_at=excluded.updated_at`,
		f.Account, f.Owner, strings.ToLower(f.Source), string(destJSON), time.Now().Unix(),
	)
	return err
}

func (s *Store) DeleteMailForwarder(ctx context.Context, account, source string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM mail_forwarders WHERE account=? AND source=?", account, strings.ToLower(source))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("forwarder not found")
	}
	return nil
}

func (s *Store) ListMailForwarders(ctx context.Context, role, filter, accountFilter string) ([]MailForwarderRecord, error) {
	where, args := scopeFilterClause(role, filter)
	query := "SELECT account,owner,source,destinations_json,updated_at FROM mail_forwarders WHERE " + where
	if accountFilter != "" {
		query += " AND account=?"
		args = append(args, accountFilter)
	}
	query += " ORDER BY source"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return readMailForwarders(rows)
}

func readMailForwarders(rows *sql.Rows) ([]MailForwarderRecord, error) {
	defer rows.Close()
	out := make([]MailForwarderRecord, 0)
	for rows.Next() {
		var r MailForwarderRecord
		var destRaw string
		if err := rows.Scan(&r.Account, &r.Owner, &r.Source, &destRaw, &r.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(destRaw), &r.Destinations); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AccountExportMetadata reads account identity and routing at one database revision.
func (s *Store) AccountExportMetadata(ctx context.Context, account string) (ManagedAccount, []MailForwarderRecord, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ManagedAccount{}, nil, err
	}
	defer tx.Rollback()
	acct, err := getManagedAccount(ctx, tx, account)
	if err != nil {
		return ManagedAccount{}, nil, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT account,owner,source,destinations_json,updated_at FROM mail_forwarders WHERE account=? AND owner=? ORDER BY source", account, acct.Owner)
	if err != nil {
		return ManagedAccount{}, nil, err
	}
	routes, err := readMailForwarders(rows)
	return acct, routes, err
}

func (s *Store) UpsertMailPolicy(ctx context.Context, p MailPolicyRecord) error {
	if p.Account == "" || p.Owner == "" {
		return errors.New("account and owner required for mail policy")
	}
	if p.SpamPreset == "" {
		p.SpamPreset = "balanced"
	}
	if p.DkimSelector == "" {
		p.DkimSelector = "default"
	}
	if p.Allowlist == nil {
		p.Allowlist = []string{}
	}
	if p.Blocklist == nil {
		p.Blocklist = []string{}
	}
	allowJSON, err := json.Marshal(p.Allowlist)
	if err != nil {
		return err
	}
	blockJSON, err := json.Marshal(p.Blocklist)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO mail_policies(
			account,owner,spam_preset,greylist,quarantine_tenths,reject_tenths,
			outbound_hourly_limit,outbound_hold,dkim_selector,allowlist_json,blocklist_json,updated_at
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(account) DO UPDATE SET
			spam_preset=excluded.spam_preset, greylist=excluded.greylist,
			quarantine_tenths=excluded.quarantine_tenths, reject_tenths=excluded.reject_tenths,
			outbound_hourly_limit=excluded.outbound_hourly_limit, outbound_hold=excluded.outbound_hold,
			dkim_selector=excluded.dkim_selector, allowlist_json=excluded.allowlist_json,
			blocklist_json=excluded.blocklist_json, updated_at=excluded.updated_at`,
		p.Account, p.Owner, p.SpamPreset, boolToInt(p.Greylist), p.QuarantineTenths, p.RejectTenths,
		p.OutboundHourlyLimit, boolToInt(p.OutboundHold), p.DkimSelector, string(allowJSON), string(blockJSON), time.Now().Unix(),
	)
	return err
}

func (s *Store) GetMailPolicy(ctx context.Context, account, owner string) (MailPolicyRecord, error) {
	var p MailPolicyRecord
	var grey, hold int
	var allowRaw, blockRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT account,owner,spam_preset,greylist,quarantine_tenths,reject_tenths,
		       outbound_hourly_limit,outbound_hold,dkim_selector,allowlist_json,blocklist_json,updated_at
		FROM mail_policies WHERE account=?`, account).
		Scan(&p.Account, &p.Owner, &p.SpamPreset, &grey, &p.QuarantineTenths, &p.RejectTenths,
			&p.OutboundHourlyLimit, &hold, &p.DkimSelector, &allowRaw, &blockRaw, &p.UpdatedAt)
	if err == sql.ErrNoRows {
		return DefaultMailPolicy(account, owner), nil
	}
	if err != nil {
		return MailPolicyRecord{}, err
	}
	p.Greylist = grey == 1
	p.OutboundHold = hold == 1
	_ = json.Unmarshal([]byte(allowRaw), &p.Allowlist)
	_ = json.Unmarshal([]byte(blockRaw), &p.Blocklist)
	return p, nil
}

func (s *Store) ListMailPolicies(ctx context.Context, role, filter string) ([]MailPolicyRecord, error) {
	where, args := scopeFilterClause(role, filter)
	rows, err := s.db.QueryContext(ctx, `
		SELECT account,owner,spam_preset,greylist,quarantine_tenths,reject_tenths,
		       outbound_hourly_limit,outbound_hold,dkim_selector,allowlist_json,blocklist_json,updated_at
		FROM mail_policies WHERE `+where+" ORDER BY account", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MailPolicyRecord, 0)
	for rows.Next() {
		var p MailPolicyRecord
		var grey, hold int
		var allowRaw, blockRaw string
		if err := rows.Scan(&p.Account, &p.Owner, &p.SpamPreset, &grey, &p.QuarantineTenths, &p.RejectTenths,
			&p.OutboundHourlyLimit, &hold, &p.DkimSelector, &allowRaw, &blockRaw, &p.UpdatedAt); err != nil {
			return nil, err
		}
		p.Greylist = grey == 1
		p.OutboundHold = hold == 1
		_ = json.Unmarshal([]byte(allowRaw), &p.Allowlist)
		_ = json.Unmarshal([]byte(blockRaw), &p.Blocklist)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) RecordMailEvent(ctx context.Context, ev MailEventRecord) (int64, error) {
	if ev.Rules == nil {
		ev.Rules = []string{}
	}
	rulesJSON, err := json.Marshal(ev.Rules)
	if err != nil {
		return 0, err
	}
	ts := ev.Timestamp
	if ts == 0 {
		ts = time.Now().Unix()
	}
	if ev.QuarantineState == "" {
		ev.QuarantineState = "none"
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO mail_events(
			ts,account,owner,domain,direction,sender,recipient,subject,status,
			spam_score,rules_json,smtp_reply,diagnosis_hint,source_script,queue_id,quarantine_state
		) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ts, ev.Account, ev.Owner, strings.ToLower(ev.Domain), ev.Direction,
		strings.ToLower(ev.Sender), strings.ToLower(ev.Recipient), ev.Subject, ev.Status,
		ev.SpamScore, string(rulesJSON), ev.SMTPReply, ev.DiagnosisHint,
		ev.SourceScript, ev.QueueID, ev.QuarantineState,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) GetMailEvent(ctx context.Context, id int64) (MailEventRecord, error) {
	var r MailEventRecord
	var rulesRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT id,ts,account,owner,domain,direction,sender,recipient,subject,status,
		       spam_score,rules_json,smtp_reply,diagnosis_hint,source_script,queue_id,quarantine_state
		FROM mail_events WHERE id=?`, id).
		Scan(&r.ID, &r.Timestamp, &r.Account, &r.Owner, &r.Domain, &r.Direction, &r.Sender, &r.Recipient,
			&r.Subject, &r.Status, &r.SpamScore, &rulesRaw, &r.SMTPReply, &r.DiagnosisHint,
			&r.SourceScript, &r.QueueID, &r.QuarantineState)
	if err != nil {
		return MailEventRecord{}, err
	}
	_ = json.Unmarshal([]byte(rulesRaw), &r.Rules)
	return r, nil
}

func (s *Store) UpdateMailEventState(ctx context.Context, id int64, status, quarantineState string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE mail_events SET status=?, quarantine_state=? WHERE id=?", status, quarantineState, id)
	return err
}

// ConfirmMailQueueAction records the acknowledged queue action and its account generation together.
func (s *Store) ConfirmMailQueueAction(ctx context.Context, ev MailEventRecord, generation int64, label string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	updates := []struct {
		query string
		args  []any
	}{
		{"UPDATE managed_accounts SET generation=max(generation,?) WHERE account=? AND owner=?", []any{generation, ev.Account, ev.Owner}},
		{`UPDATE mail_events SET quarantine_state=?,
			status=CASE WHEN ?='released' AND status IN ('quarantined','held') THEN 'queued' ELSE status END
			WHERE id=? AND account=? AND owner=? AND queue_id=?`, []any{label, label, ev.ID, ev.Account, ev.Owner, ev.QueueID}},
	}
	for _, u := range updates {
		result, err := tx.ExecContext(ctx, u.query, u.args...)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("mail queue action record changed")
		}
	}
	return tx.Commit()
}

func (s *Store) ListMailEvents(ctx context.Context, role, filter, accountFilter, domainFilter, direction, status, search string, limit int) ([]MailEventRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	where, args := scopeFilterClause(role, filter)
	var b strings.Builder
	b.WriteString(`SELECT id,ts,account,owner,domain,direction,sender,recipient,subject,status,
		       spam_score,rules_json,smtp_reply,diagnosis_hint,source_script,queue_id,quarantine_state
		FROM mail_events WHERE `)
	b.WriteString(where)
	if accountFilter != "" {
		b.WriteString(" AND account=?")
		args = append(args, accountFilter)
	}
	if domainFilter != "" {
		b.WriteString(" AND domain=?")
		args = append(args, strings.ToLower(domainFilter))
	}
	if direction != "" {
		b.WriteString(" AND direction=?")
		args = append(args, direction)
	}
	if status != "" {
		b.WriteString(" AND status=?")
		args = append(args, status)
	}
	if search != "" {
		pat := "%" + strings.ToLower(strings.TrimSpace(search)) + "%"
		b.WriteString(" AND (LOWER(sender) LIKE ? OR LOWER(recipient) LIKE ? OR LOWER(subject) LIKE ? OR LOWER(source_script) LIKE ?)")
		args = append(args, pat, pat, pat, pat)
	}
	b.WriteString(" ORDER BY ts DESC, id DESC LIMIT ?")
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MailEventRecord, 0)
	for rows.Next() {
		var r MailEventRecord
		var rulesRaw string
		if err := rows.Scan(&r.ID, &r.Timestamp, &r.Account, &r.Owner, &r.Domain, &r.Direction, &r.Sender, &r.Recipient,
			&r.Subject, &r.Status, &r.SpamScore, &rulesRaw, &r.SMTPReply, &r.DiagnosisHint,
			&r.SourceScript, &r.QueueID, &r.QuarantineState); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(rulesRaw), &r.Rules)
		out = append(out, r)
	}
	return out, rows.Err()
}

type DomainReportRecord struct {
	ID         int64  `json:"id"`
	Timestamp  int64  `json:"timestamp"`
	Account    string `json:"account"`
	Owner      string `json:"owner"`
	Domain     string `json:"domain"`
	ReportKind string `json:"report_kind"` // dmarc, tls-rpt
	OrgName    string `json:"org_name"`
	ReportID   string `json:"report_id"`
	TotalCount int64  `json:"total_count"`
	PassCount  int64  `json:"pass_count"`
	FailCount  int64  `json:"fail_count"`
	Summary    string `json:"summary_json"`
}

func (s *Store) SaveDomainReport(ctx context.Context, rec DomainReportRecord) error {
	if rec.Account == "" || rec.Owner == "" || rec.Domain == "" || rec.ReportKind == "" || rec.OrgName == "" || rec.ReportID == "" {
		return errors.New("report account, owner, domain, kind, org_name, and report_id required")
	}
	ts := rec.Timestamp
	if ts == 0 {
		ts = time.Now().Unix()
	}
	if rec.Summary == "" {
		rec.Summary = "{}"
	}
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO dmarc_reports(ts,account,owner,domain,report_kind,org_name,report_id,total_count,pass_count,fail_count,summary_json)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(domain,report_kind,report_id) DO UPDATE SET
			ts=excluded.ts, org_name=excluded.org_name, total_count=excluded.total_count,
			pass_count=excluded.pass_count, fail_count=excluded.fail_count, summary_json=excluded.summary_json
		WHERE dmarc_reports.account=excluded.account AND dmarc_reports.owner=excluded.owner`,
		ts, rec.Account, rec.Owner, strings.ToLower(rec.Domain), rec.ReportKind, rec.OrgName, rec.ReportID,
		rec.TotalCount, rec.PassCount, rec.FailCount, rec.Summary,
	)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return errors.New("report ID belongs to another account")
	}
	return err
}

func (s *Store) ListDomainReports(ctx context.Context, role, filter, domainFilter string, limit int) ([]DomainReportRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	where, args := scopeFilterClause(role, filter)
	query := `SELECT id,ts,account,owner,domain,report_kind,org_name,report_id,total_count,pass_count,fail_count,summary_json
		FROM dmarc_reports WHERE ` + where
	if domainFilter != "" {
		query += " AND domain=?"
		args = append(args, strings.ToLower(domainFilter))
	}
	query += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DomainReportRecord, 0)
	for rows.Next() {
		var r DomainReportRecord
		if err := rows.Scan(&r.ID, &r.Timestamp, &r.Account, &r.Owner, &r.Domain, &r.ReportKind, &r.OrgName, &r.ReportID, &r.TotalCount, &r.PassCount, &r.FailCount, &r.Summary); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
