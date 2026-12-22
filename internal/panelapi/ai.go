package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/coco-panel/cocopanel/internal/panelai"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The AI assistant for admins, resellers and account owners
// (/api/v1/ai...). It works only through the panel's own API, as the
// person who chats: it sees what they may see and nothing else, every
// change it proposes waits for their approval, and an admin decides who
// may use it, how much, and with which provider key. See ai_run.go for a
// turn, internal/panelai for the tools.

func (s *Server) registerAIRoutes() {
	s.route("GET /api/v1/ai", s.withSession(false, s.handleAIStatus))
	s.route("GET /api/v1/ai/settings", s.withSession(false, s.handleGetAISettings))
	s.route("POST /api/v1/ai/settings", s.withSession(true, s.handleSetAISettings))
	s.route("POST /api/v1/ai/settings/check", s.withSession(true, s.handleCheckAISettings))
	s.route("GET /api/v1/ai/usage", s.withSession(false, s.handleAIUsage))
	s.route("GET /api/v1/ai/conversations", s.withSession(false, s.aiChat(s.handleListAIConversations)))
	s.route("POST /api/v1/ai/conversations", s.withSession(true, s.aiChat(s.handleNewAIConversation)))
	s.route("GET /api/v1/ai/conversations/{id}", s.withSession(false, s.aiChat(s.handleGetAIConversation)))
	s.route("DELETE /api/v1/ai/conversations/{id}", s.withSession(true, s.aiChat(s.handleDeleteAIConversation)))
	s.route("POST /api/v1/ai/conversations/{id}/messages", s.withSession(true, s.aiChat(s.handleAIMessage)))
	s.route("POST /api/v1/ai/conversations/{id}/actions/{action}", s.withSession(true, s.aiChat(s.handleAIDecision)))
	s.route("POST /api/v1/ai/conversations/{id}/stop", s.withSession(true, s.aiChat(s.handleStopAI)))
}

// aiChat keeps conversations for people signed in to the panel: an API
// token or root's command line has no one to approve changes.
func (s *Server) aiChat(next authedHandler) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sess panelauth.Session, token string) {
		if sess.APIToken || isLocalRoot(r.Context()) {
			writeErr(w, http.StatusForbidden, "the AI assistant is for people signed in to the panel")
			return
		}
		s.ai.init()
		next(w, r, sess, token)
	}
}

const aiNotice = "Your messages, and what the assistant reads to answer them (such as files, logs and mail of the account), " +
	"go to Anthropic, the provider of the AI model. Passwords and keys are masked first. Changes run only after you approve them."

// GET /api/v1/ai: whether this login may use the assistant, how, and how
// much of its monthly budget is left.
func (s *Server) handleAIStatus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	st, err := s.cfg.Auth.GetAISettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
		return
	}
	out := map[string]any{"ok": true, "enabled": false}
	access, _, why := s.aiAvailable(r.Context(), sess, st)
	if why != "" {
		out["reason"] = why
		writeJSON(w, http.StatusOK, out)
		return
	}
	month := aiMonth(time.Now())
	u, _ := s.cfg.Auth.GetAIUsage(r.Context(), sess.Username, month)
	out["enabled"], out["access"], out["model"], out["provider"], out["notice"] = true, access, st.Model, "Anthropic", aiNotice
	out["usage"] = map[string]any{"month": month, "units": u.Units, "limit": st.MonthlyUnits[sess.Role]}
	if why := s.aiBudgetLeft(r.Context(), st, sess); why != "" {
		out["reason"] = why
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/ai/settings (admin): the settings, without the key.
func (s *Server) handleGetAISettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return
	}
	st, err := s.cfg.Auth.GetAISettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": st, "default_model": panelai.DefaultModel,
		"efforts": panelai.Efforts, "access_levels": []string{panelai.AccessOff, panelai.AccessRead, panelai.AccessChange}})
}

var aiRoles = []string{panelauth.RoleAdmin, panelauth.RoleReseller, panelauth.RoleUser}

// POST /api/v1/ai/settings (admin): changes the fields given. An empty
// api_key keeps the saved one, for the same server only; clear_api_key
// removes it. A proxy_url as the settings show it, with the password hidden,
// keeps the saved password.
func (s *Server) handleSetAISettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return
	}
	var body struct {
		Enabled            *bool             `json:"enabled"`
		Model              *string           `json:"model"`
		Effort             *string           `json:"effort"`
		BaseURL            *string           `json:"base_url"`
		ProxyURL           *string           `json:"proxy_url"`
		APIKey             string            `json:"api_key"`
		ClearAPIKey        bool              `json:"clear_api_key"`
		Access             map[string]string `json:"access"`
		MonthlyUnits       map[string]int64  `json:"monthly_units"`
		ServerMonthlyUnits *int64            `json:"server_monthly_units"`
		RetentionDays      *int              `json:"retention_days"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid AI settings: "+err.Error())
		return
	}
	st, err := s.cfg.Auth.GetAISettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
		return
	}
	old := st
	bad := func(msg string) { writeErr(w, http.StatusBadRequest, msg) }
	if body.Enabled != nil {
		st.Enabled = *body.Enabled
	}
	if body.Model != nil {
		if m := strings.TrimSpace(*body.Model); !panelai.ValidModel(m) {
			bad("the model must be a Claude model id such as " + panelai.DefaultModel)
			return
		} else {
			st.Model = m
		}
	}
	if body.Effort != nil {
		if !slices.Contains(panelai.Efforts, *body.Effort) {
			bad("effort must be one of low, medium, high, xhigh, max, or empty for the model's default")
			return
		}
		st.Effort = *body.Effort
	}
	if body.BaseURL != nil {
		u := strings.TrimRight(strings.TrimSpace(*body.BaseURL), "/")
		if err := panelai.CheckURL(u, false); err != nil {
			bad("base_url: " + err.Error())
			return
		}
		st.BaseURL = u
	}
	if body.ProxyURL != nil {
		u := strings.TrimSpace(*body.ProxyURL)
		if err := panelai.CheckURL(u, true); err != nil {
			bad("proxy_url: " + err.Error())
			return
		}
		if u != st.ProxyShown {
			if strings.Contains(u, ":"+panelauth.HiddenPassword+"@") {
				bad("proxy_url: for another address, give the proxy's password again")
				return
			}
			st.ProxyURL = u
		}
	}
	if body.BaseURL != nil || body.ProxyURL != nil {
		if err := panelai.CheckRoute(st.BaseURL, st.ProxyURL); err != nil {
			bad("proxy_url: " + err.Error())
			return
		}
	}
	switch key := strings.TrimSpace(body.APIKey); {
	case body.ClearAPIKey && key != "":
		bad("give a new api_key or clear_api_key, not both")
		return
	case body.ClearAPIKey:
		st.APIKey = ""
	case key != "":
		if len(key) < 20 || len(key) > 512 || strings.IndexFunc(key, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			bad("that does not look like an API key")
			return
		}
		st.APIKey = key
	case st.APIKey != "" && !panelai.SameServer(st.BaseURL, old.BaseURL):
		// The saved key was given for one server and goes to no other.
		bad("base_url: for another server, give the API key again or remove it")
		return
	}
	for role, level := range body.Access {
		if !slices.Contains(aiRoles, role) {
			bad("access names the roles admin, reseller and user")
			return
		}
		if level != panelai.AccessOff && level != panelai.AccessRead && level != panelai.AccessChange {
			bad("access is off, read or change")
			return
		}
		st.Access = cloneMap(st.Access)
		st.Access[role] = level
	}
	for role, units := range body.MonthlyUnits {
		if !slices.Contains(aiRoles, role) || units < 0 {
			bad("monthly_units names the roles admin, reseller and user, with 0 or more units (0: no limit)")
			return
		}
		st.MonthlyUnits = cloneMap(st.MonthlyUnits)
		st.MonthlyUnits[role] = units
	}
	if body.ServerMonthlyUnits != nil {
		if *body.ServerMonthlyUnits < 0 {
			bad("server_monthly_units must be 0 (no limit) or more")
			return
		}
		st.ServerMonthlyUnits = *body.ServerMonthlyUnits
	}
	if body.RetentionDays != nil {
		if *body.RetentionDays < 1 || *body.RetentionDays > 365 {
			bad("retention_days must be 1 to 365")
			return
		}
		st.RetentionDays = *body.RetentionDays
	}
	if st.Enabled && st.APIKey == "" {
		bad("add an API key before turning the assistant on")
		return
	}
	if err := s.cfg.Auth.SaveAISettings(r.Context(), st); err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot save the AI settings")
		return
	}
	if st.Enabled != old.Enabled || st.APIKey != old.APIKey || st.BaseURL != old.BaseURL || st.ProxyURL != old.ProxyURL {
		s.ai.cutRequests()
	}
	st.APIKeySet, st.ProxyShown = st.APIKey != "", panelauth.HidePassword(st.ProxyURL)
	host := func(raw, none string) string {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			return u.Host
		}
		return none
	}
	target := fmt.Sprintf("enabled=%t model=%s access=%s/%s/%s key=%s address=%s proxy=%s", st.Enabled, st.Model, st.Access[panelauth.RoleAdmin],
		st.Access[panelauth.RoleReseller], st.Access[panelauth.RoleUser], map[bool]string{true: "changed", false: "kept"}[body.APIKey != "" || body.ClearAPIKey],
		host(st.BaseURL, "default"), host(st.ProxyURL, "none"))
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "ai-settings", target, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": st})
}

func cloneMap[V any](m map[string]V) map[string]V {
	out := maps.Clone(m)
	if out == nil {
		out = map[string]V{}
	}
	return out
}

// POST /api/v1/ai/settings/check (admin): asks the provider about the
// model with the saved key, which costs nothing.
func (s *Server) handleCheckAISettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return
	}
	link := s.ai.providerLink()
	st, err := s.cfg.Auth.GetAISettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
		return
	}
	if st.APIKey == "" {
		writeErr(w, http.StatusBadRequest, "there is no API key yet")
		return
	}
	client, err := panelai.NewClient(panelai.ClientConfig{APIKey: st.APIKey, BaseURL: st.BaseURL, ProxyURL: st.ProxyURL, Timeout: 20 * time.Second})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	defer context.AfterFunc(link, cancel)()
	if err := panelai.CheckKey(ctx, client, st.Model); err != nil {
		if link.Err() != nil {
			writeErr(w, http.StatusConflict, "the settings changed during the check; check again")
			return
		}
		writeErr(w, http.StatusBadGateway, panelai.ExplainError(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "model": st.Model})
}

var monthRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}$`)

// GET /api/v1/ai/usage?month=YYYY-MM: an admin sees every login's use and
// the total; others their own.
func (s *Server) handleAIUsage(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	month := r.URL.Query().Get("month")
	if month == "" {
		month = aiMonth(time.Now())
	}
	if !monthRe.MatchString(month) {
		writeErr(w, http.StatusBadRequest, "month is YYYY-MM")
		return
	}
	st, err := s.cfg.Auth.GetAISettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
		return
	}
	if sess.Role != panelauth.RoleAdmin {
		u, err := s.cfg.Auth.GetAIUsage(r.Context(), sess.Username, month)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "cannot read the usage")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "month": month, "usage": u, "limit": st.MonthlyUnits[sess.Role]})
		return
	}
	logins, total, err := s.cfg.Auth.AIUsageByLogin(r.Context(), month)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the usage")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "month": month, "logins": logins, "total": total,
		"limits": st.MonthlyUnits, "server_limit": st.ServerMonthlyUnits})
}

// ownConversation loads a conversation of this login; others' do not exist.
func (s *Server) ownConversation(w http.ResponseWriter, r *http.Request, sess panelauth.Session) (panelauth.AIConversation, bool) {
	c, err := s.cfg.Auth.GetAIConversation(r.Context(), r.PathValue("id"))
	if err != nil || c.Username != sess.Username {
		writeErr(w, http.StatusNotFound, "no such conversation")
		return c, false
	}
	return c, true
}

// GET /api/v1/ai/conversations: this login's conversations, newest first.
func (s *Server) handleListAIConversations(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	list, err := s.cfg.Auth.ListAIConversations(r.Context(), sess.Username, aiKeepPerLogin)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the conversations")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "conversations": list})
}

// POST /api/v1/ai/conversations {text}: a new conversation; with text, the
// assistant starts on it at once.
func (s *Server) handleNewAIConversation(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, 6*aiTextLimit+1024, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	st, err := s.cfg.Auth.GetAISettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
		return
	}
	if _, _, why := s.aiAvailable(r.Context(), sess, st); why != "" {
		writeErr(w, http.StatusForbidden, why)
		return
	}
	now := time.Now()
	_ = s.cfg.Auth.PruneAI(r.Context(), now.AddDate(0, 0, -max(st.RetentionDays, 1)), aiKeepPerLogin-1)
	c := panelauth.AIConversation{ID: panelauth.NewAIID(), Username: sess.Username, Role: sess.Role,
		Title: "New conversation", Status: "idle", CreatedAt: now.Unix(), UpdatedAt: now.Unix()}
	if err := s.cfg.Auth.CreateAIConversation(r.Context(), c); err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot save the conversation")
		return
	}
	if strings.TrimSpace(body.Text) == "" {
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "conversation": c})
		return
	}
	s.aiSend(w, r, sess, c, body.Text)
}

// POST /api/v1/ai/conversations/{id}/messages {text}: the next message. A
// message while changes wait for approval declines those not approved yet.
func (s *Server) handleAIMessage(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	c, ok := s.ownConversation(w, r, sess)
	if !ok {
		return
	}
	var body struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, 6*aiTextLimit+1024, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.aiSend(w, r, sess, c, body.Text)
}

func aiTitle(text string) string {
	t := strings.Join(strings.Fields(text), " ")
	if len(t) > 80 {
		t = t[:80]
		for !utf8.ValidString(t) {
			t = t[:len(t)-1]
		}
		t += "…"
	}
	return t
}

// aiSend adds the person's message and starts a turn.
func (s *Server) aiSend(w http.ResponseWriter, r *http.Request, sess panelauth.Session, c panelauth.AIConversation, text string) {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		writeErr(w, http.StatusBadRequest, "write a message")
		return
	case len(text) > aiTextLimit || !utf8.ValidString(text) || strings.ContainsRune(text, 0):
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("a message is plain text of at most %d KiB", aiTextLimit>>10))
		return
	}
	ctx := r.Context()
	st, err := s.cfg.Auth.GetAISettings(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
		return
	}
	if _, _, why := s.aiAvailable(ctx, sess, st); why != "" {
		writeErr(w, http.StatusForbidden, why)
		return
	}
	if why := s.aiBudgetLeft(ctx, st, sess); why != "" {
		writeErr(w, http.StatusTooManyRequests, why)
		return
	}

	s.ai.mu.Lock()
	defer s.ai.mu.Unlock()
	switch {
	case s.ai.running[c.ID] != nil:
		writeErr(w, http.StatusConflict, "the assistant is still working on this conversation")
		return
	case s.ai.byLogin[sess.Username] != "":
		writeErr(w, http.StatusConflict, "the assistant is working in another of your conversations; wait for it or stop it")
		return
	case len(s.ai.running) >= aiMaxRuns:
		writeErr(w, http.StatusServiceUnavailable, "the assistant is busy on this server; try again in a minute")
		return
	}
	now := time.Now()
	recent := slices.DeleteFunc(s.ai.recent[sess.Username], func(t time.Time) bool { return now.Sub(t) > aiRateWindow })
	if len(recent) >= aiRateMax {
		s.ai.recent[sess.Username] = recent
		writeErr(w, http.StatusTooManyRequests, "too many messages in a short time; wait a few minutes")
		return
	}
	c, err = s.cfg.Auth.GetAIConversation(ctx, c.ID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such conversation")
		return
	}
	msgs, err := s.cfg.Auth.AIMessages(ctx, c.ID, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the conversation")
		return
	}
	if len(msgs) >= aiMaxMessages {
		writeErr(w, http.StatusConflict, "this conversation is long; start a new one")
		return
	}
	userText := anthropic.NewBetaTextBlock(text)
	var resume int64
	var extra []anthropic.BetaContentBlockParamUnion
	if open := openCalls(msgs); open > 0 {
		// The model's last answer asked for tools. When changes wait for
		// approval, those still waiting are declined and the approved ones
		// run. Otherwise the turn was cut short (the panel stopped): nothing
		// of it runs any more. The message follows the calls' results.
		resume = open
		actions, err := s.cfg.Auth.AIActions(ctx, c.ID, resume)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "cannot read the waiting changes")
			return
		}
		for _, a := range actions {
			switch {
			case a.Status == "pending":
				if ok, _ := s.cfg.Auth.DecideAIAction(ctx, a.ID, "declined"); ok {
					_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ai-decline", aiAuditTarget(a), peerIP(r).String(), "ok")
				}
			case a.Status == "approved" && c.Status != "waiting":
				_ = s.cfg.Auth.FinishAIAction(ctx, a.ID, "failed", "The panel stopped before this change ran; it was not made.", true)
			}
		}
		extra = []anthropic.BetaContentBlockParamUnion{userText}
	} else if _, err := s.aiAppend(ctx, c.ID, anthropic.NewBetaUserMessage(userText)); err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot save the message")
		return
	}
	s.ai.recent[sess.Username] = append(recent, now)
	title := ""
	if len(msgs) == 0 {
		title = aiTitle(text)
	}
	if err := s.cfg.Auth.SetAIConversationState(ctx, c.ID, "running", "", title); err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot save the conversation")
		return
	}
	s.aiStartLocked(principalOf(r, sess), c.ID, resume, extra)
	c.Status, c.Note = "running", ""
	if title != "" {
		c.Title = title
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "conversation": c})
}

// openCalls is the last message when it is an answer of the model that
// asked for tools whose results are not stored yet; 0 otherwise.
func openCalls(msgs []panelauth.AIMessage) int64 {
	if len(msgs) == 0 || msgs[len(msgs)-1].Role != "assistant" {
		return 0
	}
	last := msgs[len(msgs)-1]
	var p struct {
		Content []struct {
			Type string `json:"type"`
		} `json:"content"`
	}
	if json.Unmarshal([]byte(last.Content), &p) != nil {
		return 0
	}
	for _, b := range p.Content {
		if b.Type == "tool_use" {
			return last.Seq
		}
	}
	return 0
}

// POST /api/v1/ai/conversations/{id}/actions/{action} {approve}: the
// person's answer to a change. When none of the answer's changes wait any
// more, the approved ones run and the assistant goes on.
func (s *Server) handleAIDecision(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	c, ok := s.ownConversation(w, r, sess)
	if !ok {
		return
	}
	var body struct {
		Approve bool `json:"approve"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "send {\"approve\": true} or {\"approve\": false}")
		return
	}
	ctx := r.Context()
	s.ai.mu.Lock()
	defer s.ai.mu.Unlock()
	if s.ai.running[c.ID] != nil {
		writeErr(w, http.StatusConflict, "the assistant is still working on this conversation")
		return
	}
	actions, err := s.cfg.Auth.AIActions(ctx, c.ID, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the conversation")
		return
	}
	i := slices.IndexFunc(actions, func(a panelauth.AIAction) bool { return a.ID == r.PathValue("action") })
	if i < 0 || actions[i].Kind != "change" {
		writeErr(w, http.StatusNotFound, "no such change")
		return
	}
	a := actions[i]
	if a.Status != "pending" {
		writeErr(w, http.StatusConflict, "this change was already "+a.Status)
		return
	}
	status, ip := "declined", peerIP(r).String()
	switch {
	case time.Since(time.Unix(a.CreatedAt, 0)) > aiApprovalTTL:
		status = "expired"
	case body.Approve:
		st, err := s.cfg.Auth.GetAISettings(ctx)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "cannot read the AI settings")
			return
		}
		if _, _, why := s.aiAvailable(ctx, sess, st); why != "" {
			writeErr(w, http.StatusForbidden, why)
			return
		}
		status = "approved"
	}
	if ok, err := s.cfg.Auth.DecideAIAction(ctx, a.ID, status); err != nil || !ok {
		writeErr(w, http.StatusConflict, "this change was already decided")
		return
	}
	if status == "declined" {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ai-decline", aiAuditTarget(a), ip, "ok")
	}
	pending := 0
	for _, o := range actions {
		if o.MsgSeq == a.MsgSeq && o.ID != a.ID && o.Status == "pending" {
			pending++
		}
	}
	if pending > 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "decision": status, "status": "waiting", "pending": pending})
		return
	}
	if err := s.cfg.Auth.SetAIConversationState(ctx, c.ID, "running", "", ""); err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot save the conversation")
		return
	}
	// The turn goes on even when the server is busy or the login has
	// another turn running: the person has been asked and answered.
	s.aiStartLocked(principalOf(r, sess), c.ID, a.MsgSeq, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "decision": status, "status": "running"})
}

// aiItem is one piece of a conversation as the panel shows it.
type aiItem struct {
	Seq  int64  `json:"seq"`
	Role string `json:"role"`
	// Type is text, progress (a short note between tool calls) or tool.
	Type   string `json:"type"`
	Text   string `json:"text,omitempty"`
	Tool   string `json:"tool,omitempty"`
	Action string `json:"action,omitempty"`
}

func aiItems(msgs []panelauth.AIMessage, actions []panelauth.AIAction) []aiItem {
	byUse := map[string]string{}
	for _, a := range actions {
		byUse[a.ToolUseID] = a.ID
	}
	items := []aiItem{}
	for _, m := range msgs {
		var p struct {
			Content []struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Thinking string `json:"thinking"`
				ID       string `json:"id"`
				Name     string `json:"name"`
			} `json:"content"`
		}
		if json.Unmarshal([]byte(m.Content), &p) != nil {
			continue
		}
		for _, b := range p.Content {
			switch {
			case b.Type == "text" && strings.TrimSpace(b.Text) != "":
				items = append(items, aiItem{Seq: m.Seq, Role: m.Role, Type: "text", Text: b.Text})
			case b.Type == "thinking" && m.Role == "assistant" && strings.TrimSpace(b.Thinking) != "":
				items = append(items, aiItem{Seq: m.Seq, Role: m.Role, Type: "progress", Text: b.Thinking})
			case b.Type == "tool_use":
				items = append(items, aiItem{Seq: m.Seq, Role: m.Role, Type: "tool", Tool: b.Name, Action: byUse[b.ID]})
			}
		}
	}
	return items
}

// GET /api/v1/ai/conversations/{id}?after=SEQ&wait=SECONDS: the
// conversation from message after+1 on, its tool calls and the changes
// waiting for approval. With wait, a running turn is waited for up to that
// many seconds (at most 25) first.
func (s *Server) handleGetAIConversation(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	c, ok := s.ownConversation(w, r, sess)
	if !ok {
		return
	}
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	if wait, _ := strconv.Atoi(q.Get("wait")); wait > 0 {
		s.ai.mu.Lock()
		run := s.ai.running[c.ID]
		s.ai.mu.Unlock()
		if run != nil {
			t := time.NewTimer(time.Duration(min(wait, 25)) * time.Second)
			select {
			case <-run.done:
			case <-t.C:
			case <-r.Context().Done():
			}
			t.Stop()
		}
		if c, ok = s.ownConversation(w, r, sess); !ok {
			return
		}
	}
	msgs, err := s.cfg.Auth.AIMessages(r.Context(), c.ID, max(after, 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the conversation")
		return
	}
	actions, err := s.cfg.Auth.AIActions(r.Context(), c.ID, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot read the conversation")
		return
	}
	last := after
	if len(msgs) > 0 {
		last = msgs[len(msgs)-1].Seq
	}
	pending := []panelauth.AIAction{}
	for _, a := range actions {
		if a.Status == "pending" {
			pending = append(pending, a)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "conversation": c, "items": aiItems(msgs, actions),
		"actions": actions, "pending": pending, "last_seq": last, "approval_ttl_seconds": int(aiApprovalTTL / time.Second)})
}

// DELETE /api/v1/ai/conversations/{id}
func (s *Server) handleDeleteAIConversation(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	c, ok := s.ownConversation(w, r, sess)
	if !ok {
		return
	}
	s.ai.mu.Lock()
	running := s.ai.running[c.ID] != nil
	s.ai.mu.Unlock()
	if running {
		writeErr(w, http.StatusConflict, "stop the assistant first")
		return
	}
	if err := s.cfg.Auth.DeleteAIConversation(r.Context(), c.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot delete the conversation")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/v1/ai/conversations/{id}/stop: ends a running turn.
func (s *Server) handleStopAI(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	c, ok := s.ownConversation(w, r, sess)
	if !ok {
		return
	}
	s.ai.mu.Lock()
	run := s.ai.running[c.ID]
	s.ai.mu.Unlock()
	if run != nil {
		run.cancel()
		select {
		case <-run.done:
		case <-time.After(10 * time.Second):
		}
	}
	c, err := s.cfg.Auth.GetAIConversation(r.Context(), c.ID)
	if err != nil && !errors.Is(err, panelauth.ErrAINotFound) {
		writeErr(w, http.StatusInternalServerError, "cannot read the conversation")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "conversation": c})
}
