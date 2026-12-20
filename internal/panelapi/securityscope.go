package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// What a reseller or an account may see of the server's security record.
//
// The guard watches the whole server, so its counters, its ban list and most
// of its records are about other tenants. An account is shown only what names
// something of its own: its login, the logins made from it, its domains and
// the addresses under them. A record that names nothing at all, or something
// of the server's, is shown to admins only.

// The guard records incidents for the whole server, so an account's own are a
// small part of them and have to be picked out here. 2000 is as many as the
// guard will hand over at once, and asking for fewer would only hide the
// account's older ones behind other tenants' newer ones.
const guardIncidentScan = 2000

// accountNames returns the account's login and its domains, lower-cased.
func accountNames(acct panelauth.ManagedAccount) (string, []string) {
	name := strings.ToLower(strings.TrimSpace(acct.Account))
	clean := func(d string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	}
	var domains []string
	if d := clean(acct.Domain); d != "" {
		domains = append(domains, d)
	}
	var extras []string
	if err := json.Unmarshal([]byte(acct.Domains), &extras); err == nil {
		for _, d := range extras {
			if d = clean(d); d != "" {
				domains = append(domains, d)
			}
		}
	}
	return name, domains
}

// securityIndex holds every login and every domain on the server against the
// account that owns it. A guard record names one login or one host, and both
// can be another account's, so deciding whose a record is needs all of them:
// `alice_wp` is a database user of `alice` only while no account goes by that
// name, and `shop.alice.example` is alice's only while nobody else holds it.
type securityIndex struct {
	accounts map[string]bool   // login -> exists
	domains  map[string]string // domain -> the account that holds it
}

func (s *Server) securityIndex(ctx context.Context) (securityIndex, error) {
	// Server-wide on purpose: the caller's own scope was already checked, and
	// the other accounts are read only to keep their names out of the answer.
	rows, err := s.cfg.Auth.ListManagedAccounts(ctx, panelauth.RoleAdmin, "")
	if err != nil {
		return securityIndex{}, err
	}
	idx := securityIndex{
		accounts: make(map[string]bool, len(rows)),
		domains:  make(map[string]string, len(rows)),
	}
	for _, a := range rows {
		name, domains := accountNames(a)
		if name == "" {
			continue
		}
		idx.accounts[name] = true
		for _, d := range domains {
			idx.domains[d] = name
		}
	}
	return idx, nil
}

// accountForTarget names the account a guard record is about, or "" when it is
// about the server itself or about nothing the panel knows.
func accountForTarget(target string, idx securityIndex) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return ""
	}
	// A Dovecot master login is `<address>*<master user>`; the mailbox it
	// stands for is the part in front of the separator.
	if addr, _, found := strings.Cut(t, "*"); found {
		t = addr
	}
	if idx.accounts[t] {
		return t
	}
	if at := strings.LastIndex(t, "@"); at >= 0 {
		// A mailbox, or another login written as an address: whoever holds
		// the host holds the address.
		t = t[at+1:]
	} else if under := strings.LastIndex(t, "_"); under > 0 {
		// A login made from an account: database users and FTP sub-accounts
		// are `<account>_<something>`. The longest account name that fits
		// wins, so a login only ever counts for one account.
		for i := under; i > 0; i = strings.LastIndex(t[:i], "_") {
			if idx.accounts[t[:i]] {
				return t[:i]
			}
		}
		return ""
	}
	// A site: the account that holds the host, or the nearest parent of it,
	// so a subdomain counts for whoever holds it rather than for the parent.
	for d := t; ; {
		if a, ok := idx.domains[d]; ok {
			return a
		}
		dot := strings.Index(d, ".")
		if dot < 0 {
			return ""
		}
		d = d[dot+1:]
	}
}

// filterByTarget keeps the guard records whose `target` names this account, in
// the order the guard gave them (oldest first). The records are passed through
// as they came, so the guard stays the one place that decides what a record
// says, and it already reduces every name it prints to printable ASCII.
func filterByTarget(raw json.RawMessage, account string, idx securityIndex) []json.RawMessage {
	var all []json.RawMessage
	_ = json.Unmarshal(raw, &all)
	mine := make([]json.RawMessage, 0, len(all))
	if account == "" {
		return mine
	}
	for _, rec := range all {
		var head struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(rec, &head); err != nil {
			continue
		}
		if accountForTarget(head.Target, idx) == account {
			mine = append(mine, rec)
		}
	}
	return mine
}

// countReasons tallies the records by the guard's reason, for a summary that
// does not need the records themselves.
func countReasons(records []json.RawMessage) map[string]int {
	out := map[string]int{}
	for _, rec := range records {
		var head struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(rec, &head); err == nil && head.Reason != "" {
			out[head.Reason]++
		}
	}
	return out
}

// securityScope resolves the account whose security record the caller asked
// for, and the index the records are matched against. A user has exactly one
// account and need not name it; a reseller or an admin has to say which.
func (s *Server) securityScope(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) (string, securityIndex, bool) {
	if account == "" {
		if sess.Role != panelauth.RoleUser {
			writeErr(w, http.StatusBadRequest, "name an account")
			return "", securityIndex{}, false
		}
		account = sess.Username
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, account)
	if !ok {
		return "", securityIndex{}, false
	}
	idx, err := s.securityIndex(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load accounts")
		return "", securityIndex{}, false
	}
	name, _ := accountNames(acct)
	return name, idx, true
}

// accountSecurityOverview answers `GET /api/v1/security/overview?account=`:
// the response on the caller's own address, the account's own incidents with a
// tally by reason, and which of its names are under attack now.
func (s *Server) accountSecurityOverview(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) {
	name, idx, ok := s.securityScope(w, r, sess, account)
	if !ok {
		return
	}
	ctx := r.Context()
	ip := peerIP(r)
	look, err := s.guard(ctx, map[string]any{"op": "lookup", "ip": ip.String()})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	inc, err := s.guard(ctx, map[string]any{"op": "incidents", "since": 0, "limit": guardIncidentScan})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	att, err := s.guard(ctx, map[string]any{"op": "attacked"})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	mine := filterByTarget(inc["incidents"], name, idx)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"scope":     "account",
		"account":   name,
		"ip":        ip.String(),
		"decision":  look["decision"],
		"incidents": mine,
		"by_reason": countReasons(mine),
		"attacked":  filterByTarget(att["attacked"], name, idx),
	})
}

// accountSecurityIncidents answers `GET /api/v1/security/incidents?account=`
// with that account's own incidents, newest kept.
func (s *Server) accountSecurityIncidents(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) {
	name, idx, ok := s.securityScope(w, r, sess, account)
	if !ok {
		return
	}
	q := r.URL.Query()
	since, _ := strconv.ParseUint(q.Get("since"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	out, err := s.guard(r.Context(), map[string]any{"op": "incidents", "since": since, "limit": guardIncidentScan})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	mine := filterByTarget(out["incidents"], name, idx)
	if len(mine) > limit {
		mine = mine[len(mine)-limit:]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "account": name, "incidents": mine,
	})
}
