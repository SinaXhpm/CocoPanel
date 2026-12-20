package panelapi

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Single sign-on from the panel into webmail.
//
// The panel stores only Dovecot's hash of a mailbox password, so it cannot
// log the mailbox in itself. It asks the agent for a ticket instead: the
// agent leaves the address and one server-wide master password where
// webmail alone can read them, and answers with the ticket's name. The name
// is all the browser carries, it works once, and it expires in seconds.
func (s *Server) handleWebmailSso(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Email   string `json:"email"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	if acct.Suspended {
		writeErr(w, http.StatusForbidden, "the account is suspended")
		return
	}
	addr := strings.ToLower(strings.TrimSpace(body.Email))
	local, domain, found := strings.Cut(addr, "@")
	if !found || local == "" || strings.Contains(local, "*") || !domainBelongsToAccount(acct, domain) {
		writeErr(w, http.StatusForbidden, "mailbox must belong to account")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	nextGen := acct.Gen + 1
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.WebmailSsoTicketRequest{
		Action: "webmail-sso-ticket", Account: acct.Account, Owner: acct.Owner,
		Email: addr, Generation: nextGen,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not open webmail for this mailbox")
		return
	}
	acct.Gen = nextGen
	_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
	var got struct {
		Ticket           string `json:"Ticket"`
		ExpiresInSeconds int    `json:"ExpiresInSeconds"`
	}
	if err := json.Unmarshal(resp.Details, &got); err != nil || got.Ticket == "" {
		writeErr(w, http.StatusBadGateway, "could not open webmail for this mailbox")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "expires_in": got.ExpiresInSeconds,
		"url": webmailURL(r.Host, got.Ticket),
	})
}

// webmailURL sends the browser to webmail on the same host it is already
// talking to, on the webmail port. Keeping the host means the certificate
// it has already accepted stays the right one.
func webmailURL(reqHost, ticket string) string {
	host := reqHost
	if h, _, err := net.SplitHostPort(reqHost); err == nil {
		host = h
	}
	if host == "" {
		host = "localhost"
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host + ":2096/?_adios_sso=" + ticket
}
