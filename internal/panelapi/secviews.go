package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/coco-panel/cocopanel/internal/guardclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Security views for resellers and account owners. The guard knows
// addresses, login names and website names, not accounts, so the panel maps
// each incident to the account it is aimed at whenever it reads them: a
// login name that is an account (SSH, FTP, panel), an FTP login made from
// one, a mail or FTP address on an account's domain (also through a mail
// master login), or one of its websites, subdomains included. What maps to
// no account, or to more than one, stays with the admins.

// maxGuardIncidents is the most incidents the guard returns at once.
const maxGuardIncidents = 2000

// guardIncident holds the fields of a guard record the panel reads.
type guardIncident struct {
	Kind     string     `json:"kind"`
	At       int64      `json:"at"`
	Reason   string     `json:"reason"`
	Family   string     `json:"family"`
	Source   string     `json:"source"`
	Target   string     `json:"target"`
	Response *guardStep `json:"response"`
	Host     string     `json:"host"`
	Account  string     `json:"account"`
	// Via is set when Source came through Cloudflare: "visitor", or "edge"
	// when Source is Cloudflare's own address. The response is then the
	// target site's only.
	Via string `json:"via"`
}

type guardStep struct {
	Step string `json:"step"`
	Secs int64  `json:"secs"`
}

// accountIndex finds accounts by name and by domain.
type accountIndex struct {
	accounts map[string]panelauth.ManagedAccount
	// domains maps each domain of each account to it; "" when two accounts
	// list the same name.
	domains map[string]string
}

func (s *Server) loadAccountIndex(ctx context.Context) (accountIndex, error) {
	rows, err := s.cfg.Auth.ListManagedAccounts(ctx, panelauth.RoleAdmin, "")
	if err != nil {
		return accountIndex{}, err
	}
	ix := accountIndex{accounts: map[string]panelauth.ManagedAccount{}, domains: map[string]string{}}
	for _, a := range rows {
		ix.accounts[a.Account] = a
		for _, d := range accountDomainList(a) {
			if d = normDomain(d); d == "" {
				continue
			}
			if prev, seen := ix.domains[d]; seen && prev != a.Account {
				ix.domains[d] = ""
				continue
			}
			ix.domains[d] = a.Account
		}
	}
	return ix, nil
}

func normDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// accountFor names the account an incident is aimed at, or "".
func (ix accountIndex) accountFor(in guardIncident) string {
	switch in.Kind {
	case "auth":
		return ix.target(in.Family, in.Target)
	case "waf":
		return ix.site(in.Host)
	case "php":
		return ix.login(in.Account)
	}
	return ""
}

// target maps a login name or website the guard saw for a service family.
func (ix accountIndex) target(family, t string) string {
	// The guard cuts names at 64 characters; a cut one may be anyone's.
	if t == "" || len(t) >= 64 {
		return ""
	}
	switch family {
	case "ssh", "panel":
		return ix.login(t)
	case "ftp":
		if strings.Contains(t, "@") {
			return ix.address(t)
		}
		return ix.madeFrom(t)
	case "mail", "webmail":
		// A Dovecot master login is <address>*<master user>; it stands for
		// the address in front.
		if addr, _, master := strings.Cut(t, "*"); master {
			t = addr
		}
		return ix.address(t)
	case "cms-login", "xmlrpc":
		return ix.site(t)
	}
	return ""
}

func (ix accountIndex) login(name string) string {
	if _, ok := ix.accounts[name]; ok {
		return name
	}
	return ""
}

// madeFrom maps an FTP login: an account's own name, or a login made from
// it as other panels make them, <account>_<more>. The longest account name
// that begins it wins, so a login counts for one account only.
func (ix accountIndex) madeFrom(name string) string {
	if acct := ix.login(name); acct != "" {
		return acct
	}
	for i := strings.LastIndexByte(name, '_'); i > 0; i = strings.LastIndexByte(name[:i], '_') {
		if acct := ix.login(name[:i]); acct != "" {
			return acct
		}
	}
	return ""
}

// address maps user@domain by its domain, as site does.
func (ix accountIndex) address(a string) string {
	at := strings.LastIndexByte(a, '@')
	if at < 1 {
		return ""
	}
	return ix.site(a[at+1:])
}

// site maps a website name to the account that lists it, or else to the
// account of its nearest parent domain: www.alice.example and
// shop.alice.example are alice.example's unless another account lists them.
// A name two accounts list maps to none, and so do the names under it.
func (ix accountIndex) site(host string) string {
	for d := normDomain(host); d != ""; _, d, _ = strings.Cut(d, ".") {
		if acct, ok := ix.domains[d]; ok {
			return acct
		}
	}
	return ""
}

// secScope is what one caller may see of the guard's data.
type secScope struct {
	sess panelauth.Session
	ix   accountIndex
	only string // ?account=
}

// securityScope returns nil for an admin's view of the whole server, or
// the caller's accounts (one with ?account=, which admins may use too).
func (s *Server) securityScope(w http.ResponseWriter, r *http.Request, sess panelauth.Session) (*secScope, bool) {
	q := r.URL.Query()
	if sess.Role == panelauth.RoleAdmin && !q.Has("account") {
		return nil, true
	}
	sc := &secScope{sess: sess}
	if q.Has("account") {
		name := q.Get("account")
		if !panelauth.ValidLoginName(name) {
			writeErr(w, http.StatusBadRequest, "invalid account name")
			return nil, false
		}
		acct, ok := s.managedAccountFor(w, r, sess, name)
		if !ok {
			return nil, false
		}
		sc.only = acct.Account
	}
	ix, err := s.loadAccountIndex(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read accounts")
		return nil, false
	}
	sc.ix = ix
	return sc, true
}

func (sc *secScope) sees(account string) bool {
	if account == "" {
		return false
	}
	if sc.only != "" {
		return account == sc.only
	}
	a, ok := sc.ix.accounts[account]
	return ok && canManageAccount(sc.sess, a)
}

func decodeList(raw json.RawMessage) ([]json.RawMessage, error) {
	var list []json.RawMessage
	if len(raw) == 0 {
		return list, nil
	}
	err := json.Unmarshal(raw, &list)
	return list, err
}

// withAccount adds the account a guard record is aimed at.
func withAccount(raw json.RawMessage, account string) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	m["account"], _ = json.Marshal(account)
	return m, true
}

// incidents keeps the records aimed at the scope's accounts, oldest first.
func (sc *secScope) incidents(raw json.RawMessage) ([]map[string]json.RawMessage, error) {
	recs, err := decodeList(raw)
	if err != nil {
		return nil, err
	}
	out := []map[string]json.RawMessage{}
	for _, one := range recs {
		var in guardIncident
		if json.Unmarshal(one, &in) != nil {
			continue
		}
		if acct := sc.ix.accountFor(in); sc.sees(acct) {
			if m, ok := withAccount(one, acct); ok {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// guardBlock is a row of the guard's list of active responses.
type guardBlock struct {
	Source string `json:"source"`
	// Site is set when it holds for one site behind Cloudflare; Via is as
	// in guardIncident.
	Site string `json:"site"`
	Via  string `json:"via"`
	// The source is on the guard's allow list, or Cloudflare's own.
	Trusted    bool `json:"trusted"`
	Cloudflare bool `json:"cloudflare"`
	Decision   *struct {
		Step   guardStep `json:"step"`
		Family string    `json:"family"`
		Reason string    `json:"reason"`
		Until  int64     `json:"until"`
	} `json:"decision"`
}

func (b guardBlock) key() string {
	d := b.Decision
	return blockKey(b.Source, b.Site, d.Family, d.Reason, d.Step.Step, d.Step.Secs, d.Until)
}

func blockKey(source, site, family, reason, step string, secs, until int64) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d", source, site, family, reason, step, secs, until)
}

// causes maps the block each login incident set, as guardBlock.key names
// it, to the account the incident was aimed at, for the accounts sees
// accepts: same address, service, reason and step, ending when that
// response ends, and the same site for one that holds for a single site.
func (ix accountIndex) causes(rawIncidents json.RawMessage, sees func(string) bool) (map[string]string, error) {
	recs, err := decodeList(rawIncidents)
	if err != nil {
		return nil, err
	}
	cause := map[string]string{}
	for _, one := range recs {
		var in guardIncident
		if json.Unmarshal(one, &in) != nil || in.Kind != "auth" || in.Source == "" || in.Response == nil {
			continue
		}
		if acct := ix.accountFor(in); sees(acct) {
			site := ""
			if in.Via != "" {
				site = in.Target
			}
			cause[blockKey(in.Source, site, in.Family, in.Reason, in.Response.Step, in.Response.Secs, in.At+in.Response.Secs)] = acct
		}
	}
	return cause, nil
}

// active keeps the blocks that incidents aimed at the scope's accounts set.
func (sc *secScope) active(rawActive, rawIncidents json.RawMessage) ([]map[string]json.RawMessage, error) {
	cause, err := sc.ix.causes(rawIncidents, sc.sees)
	if err != nil {
		return nil, err
	}
	list, err := decodeList(rawActive)
	if err != nil {
		return nil, err
	}
	out := []map[string]json.RawMessage{}
	for _, one := range list {
		var b guardBlock
		if json.Unmarshal(one, &b) != nil || b.Decision == nil {
			continue
		}
		if acct, ok := cause[b.key()]; ok {
			if m, ok := withAccount(one, acct); ok {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// attacked keeps the scope's logins and websites under a distributed attack.
func (sc *secScope) attacked(raw json.RawMessage) ([]map[string]json.RawMessage, error) {
	list, err := decodeList(raw)
	if err != nil {
		return nil, err
	}
	out := []map[string]json.RawMessage{}
	for _, one := range list {
		var a struct {
			Family string `json:"family"`
			Target string `json:"target"`
		}
		if json.Unmarshal(one, &a) != nil {
			continue
		}
		if acct := sc.ix.target(a.Family, a.Target); sc.sees(acct) {
			if m, ok := withAccount(one, acct); ok {
				out = append(out, m)
			}
		}
	}
	return out, nil
}

// guardIncidents asks for the newest incidents since a time, oldest first.
// Large WAF records can pass the client's reply limit; it then asks for
// fewer.
func (s *Server) guardIncidents(ctx context.Context, since uint64, limit int) (json.RawMessage, error) {
	for {
		out, err := s.guard(ctx, map[string]any{"op": "incidents", "since": since, "limit": limit})
		if errors.Is(err, guardclient.ErrReplyTooLarge) && limit > 100 {
			limit /= 4
			continue
		}
		if err != nil {
			return nil, err
		}
		return out["incidents"], nil
	}
}

// incidentQuery reads ?since= (Unix seconds) and ?limit= (1 to 2000,
// default 200).
func incidentQuery(w http.ResponseWriter, q url.Values) (uint64, int, bool) {
	var since uint64
	limit := 200
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "since must be a Unix time in seconds")
			return 0, 0, false
		}
		since = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxGuardIncidents {
			writeErr(w, http.StatusBadRequest, "limit must be 1 to 2000")
			return 0, 0, false
		}
		limit = n
	}
	return since, limit, true
}
