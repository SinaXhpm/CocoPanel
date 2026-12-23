package panelauth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"time"
)

// The AI assistant's settings, conversations, approvals and usage. The
// provider's API key and the proxy's password are sealed and never returned.
// Conversations are sealed too: they hold what the assistant read from
// accounts (files, logs, mail), so a copied database or backup does not show
// them.

// AISettings are the server's settings for the assistant.
type AISettings struct {
	Enabled bool   `json:"enabled"`
	Model   string `json:"model"`
	Effort  string `json:"effort"`
	// BaseURL is the provider's API address; "" is Anthropic's.
	BaseURL string `json:"base_url"`
	// ProxyURL is an HTTP or SOCKS5 proxy for reaching the provider;
	// ProxyShown is the same without its password (HidePassword).
	ProxyURL   string `json:"-"`
	ProxyShown string `json:"proxy_url"`
	APIKey     string `json:"-"`
	APIKeySet  bool   `json:"api_key_set"`
	// Access is what each role may use: off, read or change.
	Access map[string]string `json:"access"`
	// MonthlyUnits limits each login of a role per calendar month (UTC), in
	// units of one uncached input token; 0 is no limit.
	MonthlyUnits map[string]int64 `json:"monthly_units"`
	// ServerMonthlyUnits limits all logins together; 0 is no limit.
	ServerMonthlyUnits int64 `json:"server_monthly_units"`
	// RetentionDays deletes conversations nobody touched for this long.
	RetentionDays int   `json:"retention_days"`
	UpdatedAt     int64 `json:"updated_at"`
}

// DefaultAISettings: off until an admin adds a key; every role may ask for
// changes (each one needs that person's approval); about 8 USD a month per
// account and 20 per reseller at Claude Opus 5.5's price, 200 for the server.
func DefaultAISettings() AISettings {
	return AISettings{
		Model:  "claude-opus-5-5",
		Effort: "medium",
		Access: map[string]string{RoleAdmin: "change", RoleReseller: "change", RoleUser: "change"},
		MonthlyUnits: map[string]int64{
			RoleAdmin: 0, RoleReseller: 5_000_000, RoleUser: 2_000_000,
		},
		ServerMonthlyUnits: 50_000_000,
		RetentionDays:      30,
	}
}

type storedAISettings struct {
	AISettings
	KeySealed string `json:"key_sealed,omitempty"`
	// ProxySealed is the proxy's whole address when it has a password.
	ProxySealed string `json:"proxy_sealed,omitempty"`
}

const (
	aiKeyAAD   = "meta:ai_api_key"
	aiProxyAAD = "meta:ai_proxy_url"
)

// HiddenPassword stands in for the password of an address that is shown.
const HiddenPassword = "xxxxx"

// HidePassword returns an address with HiddenPassword for its password, if
// it has one.
func HidePassword(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if _, ok := u.User.Password(); !ok {
		return raw
	}
	u.User = url.UserPassword(u.User.Username(), HiddenPassword)
	return u.String()
}

// GetAISettings returns the saved settings, or the defaults.
func (s *Store) GetAISettings(ctx context.Context) (AISettings, error) {
	out := DefaultAISettings()
	raw, err := s.GetMeta(ctx, "ai_settings")
	if err != nil || raw == "" {
		return out, err
	}
	st := storedAISettings{AISettings: out}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return out, err
	}
	out = st.AISettings
	if out.APIKey, err = s.box.open(st.KeySealed, aiKeyAAD); err != nil {
		return out, err
	}
	out.APIKeySet = out.APIKey != ""
	// An older release stored the address with its password.
	out.ProxyURL = out.ProxyShown
	if st.ProxySealed != "" {
		if out.ProxyURL, err = s.box.open(st.ProxySealed, aiProxyAAD); err != nil {
			return out, err
		}
	}
	out.ProxyShown = HidePassword(out.ProxyURL)
	return out, nil
}

// SaveAISettings stores the settings, sealing the key and the proxy's
// password.
func (s *Store) SaveAISettings(ctx context.Context, a AISettings) error {
	st := storedAISettings{AISettings: a}
	var err error
	if st.KeySealed, err = s.box.seal(a.APIKey, aiKeyAAD); err != nil {
		return err
	}
	st.APIKeySet = a.APIKey != ""
	st.ProxyShown = HidePassword(a.ProxyURL)
	if st.ProxyShown != a.ProxyURL {
		if st.ProxySealed, err = s.box.seal(a.ProxyURL, aiProxyAAD); err != nil {
			return err
		}
	}
	st.UpdatedAt = time.Now().Unix()
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, "ai_settings", string(raw))
}

// AIConversation is one chat of a login with the assistant.
type AIConversation struct {
	ID       string `json:"id"`
	Username string `json:"-"`
	Role     string `json:"-"`
	Title    string `json:"title"`
	// Status is idle, running or waiting (for approvals).
	Status string `json:"status"`
	// Note says why the last turn ended early, if it did.
	Note      string `json:"note,omitempty"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

// AIMessage is one message of a conversation as the provider's API takes
// it (JSON).
type AIMessage struct {
	Seq       int64  `json:"seq"`
	Role      string `json:"role"`
	Content   string `json:"-"`
	CreatedAt int64  `json:"created_at"`
}

// AIAction is one tool call of the assistant: a read that ran, or a change
// that waits for approval, ran, failed or was declined.
type AIAction struct {
	ID           string `json:"id"`
	Conversation string `json:"conversation"`
	// MsgSeq is the assistant message that made the call.
	MsgSeq    int64  `json:"message"`
	ToolUseID string `json:"-"`
	Tool      string `json:"tool"`
	Kind      string `json:"kind"` // read or change
	// Call is the panel API call that runs (JSON), fixed when proposed.
	Call    string `json:"-"`
	Summary string `json:"summary"`
	// Preview shows what a change will do (a diff), for the approval.
	Preview string `json:"preview,omitempty"`
	// Status: pending, done, failed, declined or expired.
	Status string `json:"status"`
	// Result is what the model got back.
	Result    string `json:"-"`
	IsError   bool   `json:"-"`
	CreatedAt int64  `json:"created_at"`
	DecidedAt int64  `json:"decided_at,omitempty"`
}

// AIUsage counts a login's use of the assistant in one month.
type AIUsage struct {
	Requests   int64 `json:"requests"`
	Input      int64 `json:"input_tokens"`
	Output     int64 `json:"output_tokens"`
	CacheWrite int64 `json:"cache_write_tokens"`
	CacheRead  int64 `json:"cache_read_tokens"`
	Units      int64 `json:"units"`
}

var ErrAINotFound = errors.New("no such conversation")

// migrateAI makes the assistant's tables.
func migrateAI(db *sql.DB) error {
	_, err := db.Exec(`
	CREATE TABLE IF NOT EXISTS ai_conversations (
	  id TEXT PRIMARY KEY, username TEXT NOT NULL, role TEXT NOT NULL,
	  title TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
	  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS ai_conversations_user ON ai_conversations(username, updated_at);
	CREATE TABLE IF NOT EXISTS ai_messages (
	  conversation TEXT NOT NULL REFERENCES ai_conversations(id) ON DELETE CASCADE,
	  seq INTEGER NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL,
	  created_at INTEGER NOT NULL, PRIMARY KEY(conversation, seq)
	);
	CREATE TABLE IF NOT EXISTS ai_actions (
	  id TEXT PRIMARY KEY,
	  conversation TEXT NOT NULL REFERENCES ai_conversations(id) ON DELETE CASCADE,
	  msg_seq INTEGER NOT NULL, tool_use_id TEXT NOT NULL, tool TEXT NOT NULL, kind TEXT NOT NULL,
	  call TEXT NOT NULL, summary TEXT NOT NULL, preview TEXT NOT NULL, status TEXT NOT NULL,
	  result TEXT NOT NULL DEFAULT '', is_error INTEGER NOT NULL DEFAULT 0,
	  created_at INTEGER NOT NULL, decided_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS ai_actions_conversation ON ai_actions(conversation, msg_seq);
	CREATE TABLE IF NOT EXISTS ai_usage (
	  username TEXT NOT NULL, month TEXT NOT NULL,
	  requests INTEGER NOT NULL DEFAULT 0, input INTEGER NOT NULL DEFAULT 0,
	  output INTEGER NOT NULL DEFAULT 0, cache_write INTEGER NOT NULL DEFAULT 0,
	  cache_read INTEGER NOT NULL DEFAULT 0, units INTEGER NOT NULL DEFAULT 0,
	  PRIMARY KEY(username, month)
	);`)
	return err
}

// NewAIID is a random id for conversations and actions.
func NewAIID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) CreateAIConversation(ctx context.Context, c AIConversation) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO ai_conversations(id, username, role, title, status, note, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?)`, c.ID, c.Username, c.Role, c.Title, c.Status, c.Note, c.CreatedAt, c.UpdatedAt)
	return err
}

const aiConvColumns = "id, username, role, title, status, note, created_at, updated_at"

func scanAIConversation(row interface{ Scan(...any) error }) (AIConversation, error) {
	var c AIConversation
	err := row.Scan(&c.ID, &c.Username, &c.Role, &c.Title, &c.Status, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

func (s *Store) GetAIConversation(ctx context.Context, id string) (AIConversation, error) {
	c, err := scanAIConversation(s.db.QueryRowContext(ctx, "SELECT "+aiConvColumns+" FROM ai_conversations WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrAINotFound
	}
	return c, err
}

// ListAIConversations returns a login's conversations, newest first.
func (s *Store) ListAIConversations(ctx context.Context, username string, limit int) ([]AIConversation, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+aiConvColumns+" FROM ai_conversations WHERE username=? ORDER BY updated_at DESC, id LIMIT ?", username, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIConversation{}
	for rows.Next() {
		c, err := scanAIConversation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetAIConversationState changes the status and note, and the title when
// one is given.
func (s *Store) SetAIConversationState(ctx context.Context, id, status, note, title string) error {
	q, args := "UPDATE ai_conversations SET status=?, note=?, updated_at=?", []any{status, note, time.Now().Unix()}
	if title != "" {
		q, args = q+", title=?", append(args, title)
	}
	_, err := s.db.ExecContext(ctx, q+" WHERE id=?", append(args, id)...)
	return err
}

// ResetRunningAI marks conversations that were running when the panel
// stopped; their last turn did not finish.
func (s *Store) ResetRunningAI(ctx context.Context) error {
	if s.db == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `UPDATE ai_conversations SET status='idle', note='the panel restarted while the assistant was working'
		WHERE status='running'`)
	return err
}

func (s *Store) DeleteAIConversation(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM ai_conversations WHERE id=?", id)
	return err
}

func aiMsgAAD(conv string, seq int64) string {
	return "ai-msg:" + conv + ":" + strconv.FormatInt(seq, 10)
}

// AppendAIMessage adds a message after the last one and returns its number.
func (s *Store) AppendAIMessage(ctx context.Context, conv, role, content string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var seq int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq), 0) + 1 FROM ai_messages WHERE conversation=?", conv).Scan(&seq); err != nil {
		return 0, err
	}
	sealed, err := s.box.seal(content, aiMsgAAD(conv, seq))
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	if _, err := tx.ExecContext(ctx, "INSERT INTO ai_messages(conversation, seq, role, content, created_at) VALUES(?,?,?,?,?)",
		conv, seq, role, sealed, now); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE ai_conversations SET updated_at=? WHERE id=?", now, conv); err != nil {
		return 0, err
	}
	return seq, tx.Commit()
}

// ReplaceAIMessage changes the last message of a conversation, which no
// answer of the model came after yet (a user turn that gets more blocks).
func (s *Store) ReplaceAIMessage(ctx context.Context, conv string, seq int64, content string) error {
	sealed, err := s.box.seal(content, aiMsgAAD(conv, seq))
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE ai_messages SET content=? WHERE conversation=? AND seq=?
		AND seq=(SELECT MAX(seq) FROM ai_messages WHERE conversation=?)`, sealed, conv, seq, conv)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("only the last message can be changed")
	}
	return nil
}

// AIMessages returns a conversation's messages from seq after+1 on.
func (s *Store) AIMessages(ctx context.Context, conv string, after int64) ([]AIMessage, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT seq, role, content, created_at FROM ai_messages WHERE conversation=? AND seq>? ORDER BY seq", conv, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIMessage{}
	for rows.Next() {
		var m AIMessage
		var sealed string
		if err := rows.Scan(&m.Seq, &m.Role, &sealed, &m.CreatedAt); err != nil {
			return nil, err
		}
		if m.Content, err = s.box.open(sealed, aiMsgAAD(conv, m.Seq)); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func aiActAAD(id, field string) string { return "ai-act:" + id + ":" + field }

// AddAIAction records a tool call.
func (s *Store) AddAIAction(ctx context.Context, a AIAction) error {
	call, err := s.box.seal(a.Call, aiActAAD(a.ID, "call"))
	if err != nil {
		return err
	}
	preview, err := s.box.seal(a.Preview, aiActAAD(a.ID, "preview"))
	if err != nil {
		return err
	}
	result, err := s.box.seal(a.Result, aiActAAD(a.ID, "result"))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO ai_actions(id, conversation, msg_seq, tool_use_id, tool, kind, call, summary,
		preview, status, result, is_error, created_at, decided_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.Conversation, a.MsgSeq, a.ToolUseID, a.Tool, a.Kind, call, a.Summary, preview, a.Status, result,
		boolInt(a.IsError), a.CreatedAt, a.DecidedAt)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// AIActions returns a conversation's tool calls, those of one assistant
// message when msgSeq > 0.
func (s *Store) AIActions(ctx context.Context, conv string, msgSeq int64) ([]AIAction, error) {
	q, args := `SELECT id, conversation, msg_seq, tool_use_id, tool, kind, call, summary, preview, status, result, is_error,
		created_at, decided_at FROM ai_actions WHERE conversation=?`, []any{conv}
	if msgSeq > 0 {
		q, args = q+" AND msg_seq=?", append(args, msgSeq)
	}
	rows, err := s.db.QueryContext(ctx, q+" ORDER BY msg_seq, created_at, rowid", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIAction{}
	for rows.Next() {
		var a AIAction
		var isErr int
		if err := rows.Scan(&a.ID, &a.Conversation, &a.MsgSeq, &a.ToolUseID, &a.Tool, &a.Kind, &a.Call, &a.Summary,
			&a.Preview, &a.Status, &a.Result, &isErr, &a.CreatedAt, &a.DecidedAt); err != nil {
			return nil, err
		}
		a.IsError = isErr == 1
		for field, p := range map[string]*string{"call": &a.Call, "preview": &a.Preview, "result": &a.Result} {
			if *p, err = s.box.open(*p, aiActAAD(a.ID, field)); err != nil {
				return nil, err
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecideAIAction moves a pending action to a new status, once: it reports
// false when the action was no longer pending.
func (s *Store) DecideAIAction(ctx context.Context, id, status string) (bool, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE ai_actions SET status=?, decided_at=? WHERE id=? AND status='pending'",
		status, time.Now().Unix(), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// FinishAIAction stores what a change returned.
func (s *Store) FinishAIAction(ctx context.Context, id, status, result string, isError bool) error {
	sealed, err := s.box.seal(result, aiActAAD(id, "result"))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE ai_actions SET status=?, result=?, is_error=? WHERE id=?", status, sealed, boolInt(isError), id)
	return err
}

// addAIUsage adds to what a login already used in a month.
const addAIUsage = `ON CONFLICT(username, month) DO UPDATE SET requests=requests+excluded.requests,
		input=input+excluded.input, output=output+excluded.output, cache_write=cache_write+excluded.cache_write,
		cache_read=cache_read+excluded.cache_read, units=units+excluded.units`

// AddAIUsage counts one answer of the provider.
func (s *Store) AddAIUsage(ctx context.Context, username, month string, u AIUsage) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO ai_usage(username, month, requests, input, output, cache_write, cache_read, units)
		VALUES(?,?,?,?,?,?,?,?) `+addAIUsage,
		username, month, u.Requests, u.Input, u.Output, u.CacheWrite, u.CacheRead, u.Units)
	return err
}

// GetAIUsage returns a login's use in a month.
func (s *Store) GetAIUsage(ctx context.Context, username, month string) (AIUsage, error) {
	var u AIUsage
	err := s.db.QueryRowContext(ctx, `SELECT requests, input, output, cache_write, cache_read, units FROM ai_usage
		WHERE username=? AND month=?`, username, month).Scan(&u.Requests, &u.Input, &u.Output, &u.CacheWrite, &u.CacheRead, &u.Units)
	if errors.Is(err, sql.ErrNoRows) {
		return u, nil
	}
	return u, err
}

// AIUsageByLogin returns every login's use in a month, and the total.
func (s *Store) AIUsageByLogin(ctx context.Context, month string) (map[string]AIUsage, AIUsage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT username, requests, input, output, cache_write, cache_read, units FROM ai_usage
		WHERE month=?`, month)
	if err != nil {
		return nil, AIUsage{}, err
	}
	defer rows.Close()
	out, total := map[string]AIUsage{}, AIUsage{}
	for rows.Next() {
		var name string
		var u AIUsage
		if err := rows.Scan(&name, &u.Requests, &u.Input, &u.Output, &u.CacheWrite, &u.CacheRead, &u.Units); err != nil {
			return nil, total, err
		}
		out[name] = u
		total.Requests += u.Requests
		total.Input += u.Input
		total.Output += u.Output
		total.CacheWrite += u.CacheWrite
		total.CacheRead += u.CacheRead
		total.Units += u.Units
	}
	return out, total, rows.Err()
}

// PruneAI deletes conversations untouched since before, those of logins
// that are gone, all but the newest keep of each login, and usage older
// than two years.
func (s *Store) PruneAI(ctx context.Context, before time.Time, keep int) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM ai_conversations WHERE updated_at < ? AND status != 'running'", before.Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM ai_conversations WHERE username NOT IN (SELECT username FROM users)"); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM ai_conversations WHERE status != 'running' AND id IN (
		SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY username ORDER BY updated_at DESC, id) AS n
		FROM ai_conversations) WHERE n > ?)`, keep); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM ai_usage WHERE month < ?", time.Now().UTC().AddDate(-2, 0, 0).Format("2006-01"))
	return err
}

// LoginActive says whether a login still exists with this role and, for an
// account's own login, is not suspended: a running assistant stops acting
// for a login that lost its rights.
func (s *Store) LoginActive(ctx context.Context, username, role string) error {
	var stored string
	err := s.db.QueryRowContext(ctx, "SELECT role FROM users WHERE username=?", username).Scan(&stored)
	if err != nil || stored != role {
		return ErrUnauthorized
	}
	if role == RoleUser && accountSuspended(ctx, s.db, username) {
		return ErrAccountSuspended
	}
	return nil
}
