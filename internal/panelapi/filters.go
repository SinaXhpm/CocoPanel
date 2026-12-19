package panelapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Mailbox filters and autoreply. The agent turns them into the mailbox's
// Sieve script and checks every value; the panel keeps a copy to show them.

// mailboxAccount finds the account of a mailbox the session may manage.
func (s *Server) mailboxAccount(w http.ResponseWriter, r *http.Request, sess panelauth.Session, email string) (panelauth.ManagedAccount, string, bool) {
	email = strings.ToLower(strings.TrimSpace(email))
	boxes, _ := s.cfg.Auth.ListMailboxes(r.Context(), sess.Role, scopeFilterForSession(sess), "")
	i := slices.IndexFunc(boxes, func(m panelauth.MailboxRecord) bool { return strings.EqualFold(m.Email, email) })
	if i < 0 {
		writeErr(w, http.StatusNotFound, "no such mailbox in your accounts")
		return panelauth.ManagedAccount{}, "", false
	}
	acct, ok := s.managedAccountFor(w, r, sess, boxes[i].Account)
	return acct, email, ok
}

// GET /api/v1/email/filters?email=ADDRESS
func (s *Server) handleGetFilters(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	_, email, ok := s.mailboxAccount(w, r, sess, r.URL.Query().Get("email"))
	if !ok {
		return
	}
	raw, err := s.cfg.Auth.GetMailFilters(r.Context(), email)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the filters")
		return
	}
	filters := agentclient.MailFilters{Rules: []agentclient.FilterRule{}}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &filters)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "email": email, "filters": filters})
}

// POST /api/v1/email/filters {email, filters: {Rules: [...], Autoreply: {...}}}
func (s *Server) handleSetFilters(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Email   string                  `json:"email"`
		Filters agentclient.MailFilters `json:"filters"`
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid filters")
		return
	}
	if acct, email, ok := s.mailboxAccount(w, r, sess, body.Email); ok {
		s.saveMailFilters(w, r, sess, acct, email, body.Filters)
	}
}

// saveMailFilters gives a mailbox these filters through the agent, keeps a
// copy and answers the request.
func (s *Server) saveMailFilters(w http.ResponseWriter, r *http.Request, sess panelauth.Session, acct panelauth.ManagedAccount, email string, f agentclient.MailFilters) {
	if f.Rules == nil {
		f.Rules = []agentclient.FilterRule{}
	}
	if len(f.Rules) > 50 {
		writeErr(w, http.StatusBadRequest, "a mailbox can have at most 50 rules")
		return
	}
	if f.Autoreply != nil && f.Autoreply.Days == 0 {
		f.Autoreply.Days = 1
	}
	ip := peerIP(r).String()
	if _, err := s.applyNextGen(r, &acct, func(gen int64) any {
		return agentclient.ConfigureMailFiltersRequest{Action: "configure-mail-filters", Account: acct.Account, Owner: acct.Owner, Email: email, Filters: f, Generation: gen}
	}); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-filters", email, ip, "failed")
		// The agent's reason names the rule and what is wrong with it.
		writeErr(w, http.StatusBadRequest, "the filters were not saved: "+err.Error())
		return
	}
	stored := ""
	if len(f.Rules) > 0 || (f.Autoreply != nil && f.Autoreply.Enabled) {
		b, _ := json.Marshal(f)
		stored = string(b)
	}
	if err := s.cfg.Auth.SaveMailFilters(r.Context(), acct.Account, email, stored); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not store the filters")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-filters", email, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "email": email, "filters": f})
}
