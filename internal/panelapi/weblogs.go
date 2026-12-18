package panelapi

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// An account's web logs and visitor statistics, for its owner, reseller
// and admins. The agent reads them as the account's own user.

// GET /api/v1/logs?account=&kind=access|error|php&lines=
func (s *Server) handleAccountLogs(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "error"
	}
	if kind != "access" && kind != "error" && kind != "php" {
		writeErr(w, http.StatusBadRequest, "kind must be access, error or php")
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 {
		lines = 200
	}
	if d, ok := s.systemCall(w, r, agentclient.AccountLogsRequest{
		Action: "account-logs", Account: acct.Account, Owner: acct.Owner, Kind: kind, Lines: uint32(min(lines, 1000)), Generation: acct.Gen,
	}); ok {
		writeDetails(w, d)
	}
}

// GET /api/v1/stats?account=&domain=: requests, visitors and bytes per day,
// top pages and referring sites, and status codes, from the last two
// access logs (about two days; older ones are compressed).
func (s *Server) handleAccountStats(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))), ".")
	if domain != "" && !slices.Contains(accountDomainList(acct), domain) {
		writeErr(w, http.StatusBadRequest, "the domain does not belong to this account")
		return
	}
	days := 0
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 400 {
			writeErr(w, http.StatusBadRequest, "days must be 1 to 400")
			return
		}
		days = n
	}
	if d, ok := s.systemCall(w, r, agentclient.AccountStatsRequest{
		Action: "account-stats", Account: acct.Account, Owner: acct.Owner, Domain: domain, Days: days, Generation: acct.Gen,
	}); ok {
		writeDetails(w, d)
	}
}
