package panelapi

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Copying a mailbox from another provider into one here, as cPanel's mail
// import does.
//
// The panel only passes the old server's login through to the agent, which
// writes it to a root-only settings file and hands that to Dovecot. The
// password is never stored here, never logged and never audited: the audit
// entry names the mailbox and the old server, nothing else.

const maxImportFolder = 255

// POST /api/v1/email/import starts the copy and answers with the job's name.
func (s *Server) handleStartMailImport(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account        string `json:"account"`
		Email          string `json:"email"`
		Host           string `json:"host"`
		Port           uint16 `json:"port"`
		Security       string `json:"security"`
		User           string `json:"user"`
		Password       string `json:"password"`
		Folder         string `json:"folder"`
		AllowUntrusted bool   `json:"allow_untrusted"`
		Force          bool   `json:"force"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, addr, ok := s.importMailbox(w, r, sess, body.Account, body.Email)
	if !ok {
		return
	}
	host := strings.ToLower(strings.TrimSpace(body.Host))
	user := strings.TrimSpace(body.User)
	security := strings.ToLower(strings.TrimSpace(body.Security))
	if security == "" {
		security = "imaps"
	}
	folder := strings.TrimSpace(body.Folder)
	switch {
	case host == "" || strings.ContainsAny(host, " /@:"):
		writeErr(w, http.StatusBadRequest, "name the old mail server")
		return
	case user == "" || body.Password == "":
		writeErr(w, http.StatusBadRequest, "the old mailbox needs a login and a password")
		return
	case security != "imaps" && security != "starttls" && security != "plain":
		writeErr(w, http.StatusBadRequest, "the connection must be imaps, starttls or plain")
		return
	case len(folder) > maxImportFolder:
		writeErr(w, http.StatusBadRequest, "the folder name is too long")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	nextGen := acct.Gen + 1
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.MailImportRequest{
		Action: "import-mail", Account: acct.Account, Owner: acct.Owner, Email: addr,
		Spec: agentclient.MailImportSpec{
			Host: host, Port: body.Port, Security: security, User: user,
			Password: body.Password, Folder: folder, AllowUntrusted: body.AllowUntrusted,
		},
		Force: body.Force, Generation: nextGen,
	})
	// The audit trail records which mailbox was filled from which server.
	// The login and its password are left out on purpose.
	result := "ok"
	if err != nil {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-import",
		addr+" from "+host, peerIP(r).String(), result)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	acct.Gen = nextGen
	_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
	out := map[string]any{}
	_ = json.Unmarshal(resp.Details, &out)
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/email/import?account= lists this account's imports, running
// and recently finished.
func (s *Server) handleMailImportStatus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.resolveScopedAccount(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.MailImportStatusRequest{
		Action: "mail-import-status", Account: acct.Account, Owner: acct.Owner,
		Generation: acct.Gen,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the mail imports")
		return
	}
	var got struct {
		Imports []map[string]any `json:"imports"`
	}
	_ = json.Unmarshal(resp.Details, &got)
	if got.Imports == nil {
		got.Imports = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "imports": got.Imports})
}

// importMailbox resolves the account and checks the mailbox is one of its
// own. A local part holding Dovecot's master separator is refused here as
// it is for webmail sign-on: it would name a login, not a mailbox.
func (s *Server) importMailbox(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account, email string) (panelauth.ManagedAccount, string, bool) {
	acct, ok := s.resolveScopedAccount(w, r, sess, account)
	if !ok {
		return acct, "", false
	}
	if acct.Suspended {
		writeErr(w, http.StatusForbidden, "the account is suspended")
		return acct, "", false
	}
	addr := strings.ToLower(strings.TrimSpace(email))
	local, domain, found := strings.Cut(addr, "@")
	if !found || local == "" || strings.Contains(local, "*") || !domainBelongsToAccount(acct, domain) {
		writeErr(w, http.StatusForbidden, "mailbox must belong to account")
		return acct, "", false
	}
	return acct, addr, true
}
