package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// WHM API 1 functions for administrators' own scripts and the command line
// (whmapi1), next to the billing ones in billing/whm.go: the server's
// services, load and lists, and running UAPI for an account. The credential
// and the answer's form are the same.

// whmCall is one call by an admin, a reseller or the server's root.
type whmCall struct {
	innerCaller
	sess panelauth.Session
	args url.Values
}

type whmFunction struct {
	admin bool // for admins only
	run   func(c *whmCall) (any, error)
}

var whmFunctions map[string]whmFunction

func init() { // the list names itself (applist)
	whmFunctions = map[string]whmFunction{
		"applist":                          {false, whmAppList},
		"cpanel":                           {false, whmCpanel},
		"gethostname":                      {false, whmHostname},
		"getdomainowner":                   {false, whmDomainOwner},
		"list_users":                       {false, whmListUsers},
		"listresellers":                    {true, whmListResellers},
		"listsuspended":                    {false, whmListSuspended},
		"restartservice":                   {true, whmRestartService},
		"servicestatus":                    {true, whmServiceStatus},
		"start_autossl_check_for_one_user": {false, whmAutoSSL},
		"systemloadavg":                    {true, whmLoadAverage},
		"uapi_cpanel":                      {false, whmUAPI},
	}
}

// whmBillingFunctions are the ones billing/whm.go answers.
var whmBillingFunctions = []string{"accountsummary", "changepackage", "create_user_session", "createacct", "domainuserdata", "dumpzone",
	"listaccts", "listpkgs", "listzones", "passwd", "removeacct", "resellerstats", "showbw", "suspendacct", "unsuspendacct", "version"}

// WHMFunctions lists the WHM API functions this server answers.
func WHMFunctions() []string {
	return slices.Sorted(slices.Values(slices.Concat(whmBillingFunctions, slices.Collect(maps.Keys(whmFunctions)))))
}

// serveWHMExtra answers /json-api/<function> for the functions above.
func (s *Server) serveWHMExtra(w http.ResponseWriter, r *http.Request, name string, f whmFunction) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := &whmCall{innerCaller: innerCaller{s: s, r: r}}
	if isLocalRoot(r.Context()) {
		c.sess = localRootSession()
	} else {
		var err error
		if c.sess, c.token, err = s.tokenSession(r, "whm"); err != nil {
			writeAPIError(w, err)
			return
		}
	}
	if c.sess.Role != panelauth.RoleAdmin && (f.admin || c.sess.Role != panelauth.RoleReseller) {
		writeErr(w, http.StatusForbidden, "this login may not use "+name)
		return
	}
	var data any
	args, err := parseArgs(w, r)
	if err == nil {
		c.args = args
		data, err = f.run(c)
	}
	meta := map[string]any{"command": name, "version": 1, "result": yes(err == nil), "reason": "OK"}
	out := map[string]any{"metadata": meta}
	if err != nil {
		meta["reason"] = err.Error()
	} else if name == "cpanel" {
		writeJSON(w, http.StatusOK, data) // answers in UAPI's own form
		return
	} else if data != nil {
		out["data"] = data
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *whmCall) need(name string) (string, error) {
	v := strings.TrimSpace(c.args.Get(name))
	if v == "" {
		return "", errors.New("the parameter " + name + " is missing")
	}
	return v, nil
}

// accounts are those the caller manages.
func (c *whmCall) accounts() ([]panelauth.ManagedAccount, error) {
	return c.s.cfg.Auth.ListManagedAccounts(c.r.Context(), c.sess.Role, c.sess.Owner)
}

func (c *whmCall) account(name string) (panelauth.ManagedAccount, error) {
	acct, err := c.s.cfg.Auth.GetManagedAccount(c.r.Context(), name)
	if err != nil || !canManageAccount(c.sess, acct) {
		return acct, errors.New("there is no account " + name)
	}
	return acct, nil
}

func whmAppList(*whmCall) (any, error) { return map[string]any{"app": WHMFunctions()}, nil }

func whmHostname(c *whmCall) (any, error) {
	name, err := c.s.serverFQDN(c.r.Context())
	if err != nil {
		return nil, err
	}
	return map[string]any{"hostname": name}, nil
}

func whmLoadAverage(c *whmCall) (any, error) {
	resp, err := c.s.cfg.ApplyAgent(c.r.Context(), c.s.cfg.AgentSocket, agentclient.HostRequest{Action: "host-health", Owner: "root", Generation: 1})
	if err != nil {
		return nil, errors.New("the server does not answer; try again in a moment")
	}
	var h struct {
		Stats struct {
			Load1  float64 `json:"load1"`
			Load5  float64 `json:"load5"`
			Load15 float64 `json:"load15"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(resp.Details, &h); err != nil {
		return nil, errors.New("the server's answer cannot be read")
	}
	return map[string]any{"one": h.Stats.Load1, "five": h.Stats.Load5, "fifteen": h.Stats.Load15}, nil
}

func whmListSuspended(c *whmCall) (any, error) {
	rows, err := c.accounts()
	out := []any{}
	for _, a := range rows {
		if a.Suspended {
			out = append(out, map[string]any{"user": a.Account, "owner": a.Owner, "domain": a.Domain})
		}
	}
	return map[string]any{"account": out}, err
}

func whmListUsers(c *whmCall) (any, error) {
	rows, err := c.accounts()
	out := []string{}
	if c.sess.Role == panelauth.RoleAdmin {
		out = append(out, "root")
	}
	for _, a := range rows {
		out = append(out, a.Account)
	}
	return map[string]any{"users": out}, err
}

func whmListResellers(c *whmCall) (any, error) {
	logins, err := c.s.cfg.Auth.ListUsers(c.r.Context(), "")
	out := []string{}
	for _, u := range logins {
		if u.Role == panelauth.RoleReseller {
			out = append(out, u.Username)
		}
	}
	return map[string]any{"reseller": out}, err
}

func whmDomainOwner(c *whmCall) (any, error) {
	domain, err := c.need("domain")
	if err != nil {
		return nil, err
	}
	rows, err := c.accounts()
	if err != nil {
		return nil, err
	}
	for _, a := range rows {
		if slices.Contains(accountDomainList(a), strings.ToLower(domain)) {
			return map[string]any{"user": a.Account}, nil
		}
	}
	return map[string]any{"user": nil}, nil
}

// Services

// whmServices are the names administrators know the services by, and what
// does the job on this server.
var whmServices = map[string]string{
	"apache": "nginx", "apache2": "nginx", "httpd": "nginx", "nginx": "nginx", "web": "nginx",
	"exim": "postfix", "mail": "postfix", "postfix": "postfix", "smtp": "postfix",
	"dovecot": "dovecot", "imap": "dovecot", "lmtp": "dovecot", "pop": "dovecot", "pop3": "dovecot",
	"bind": "pdns", "dns": "pdns", "named": "pdns", "nsd": "pdns", "pdns": "pdns", "powerdns": "pdns",
	"mariadb": "mariadb", "mysql": "mariadb", "mysqld": "mariadb",
	"postgres": "postgresql", "postgresql": "postgresql",
	"ftp": "pure-ftpd", "ftpd": "pure-ftpd", "ftpserver": "pure-ftpd", "pure-ftpd": "pure-ftpd", "pureftpd": "pure-ftpd",
	"rspamd": "rspamd", "spamassassin": "rspamd", "spamd": "rspamd",
	"cpdavd": "radicale", "radicale": "radicale",
	"cpsrvd": "adios-management-nginx", "directadmin": "adios-management-nginx",
	"cphulkd": "adios-guard", "brute_force_monitor": "adios-guard", "adios-guard": "adios-guard",
	"cron": "cron", "crond": "cron", "ssh": "ssh", "sshd": "ssh",
}

// WHMServiceNames lists the names whmServices knows.
func WHMServiceNames() []string { return slices.Sorted(maps.Keys(whmServices)) }

type serviceState struct {
	Unit    string `json:"unit"`
	Load    string `json:"load"`
	Active  string `json:"active"`
	Running bool   `json:"-"`
}

func (c *whmCall) services() ([]serviceState, error) {
	var l struct {
		Services []serviceState `json:"services"`
	}
	err := c.do("GET", "/api/v1/system/services", nil, &l)
	for i := range l.Services {
		l.Services[i].Running = l.Services[i].Active == "active"
	}
	return l.Services, err
}

func whmServiceStatus(c *whmCall) (any, error) {
	list, err := c.services()
	if err != nil {
		return nil, err
	}
	want := strings.ToLower(strings.TrimSpace(c.args.Get("service")))
	if unit, known := whmServices[want]; known {
		want = unit
	}
	out := []any{}
	for _, s := range list {
		name := strings.TrimSuffix(s.Unit, ".service")
		if want != "" && want != name {
			continue
		}
		there := yes(s.Load != "not-found")
		out = append(out, map[string]any{"name": name, "display_name": name, "installed": there, "enabled": there, "monitored": there, "running": yes(s.Running)})
	}
	if want != "" && len(out) == 0 {
		return nil, errors.New("there is no service " + want)
	}
	return map[string]any{"service": out}, nil
}

func whmRestartService(c *whmCall) (any, error) {
	name, err := c.need("service")
	if err != nil {
		return nil, err
	}
	unit, known := whmServices[strings.ToLower(name)]
	if !known {
		return nil, errors.New("there is no service " + name + "; these names work: " + strings.Join(WHMServiceNames(), ", "))
	}
	if err := c.do("POST", "/api/v1/system/services", map[string]any{"unit": unit + ".service", "action": "restart"}, nil); err != nil {
		return nil, err
	}
	return map[string]any{"service": name, "unit": unit + ".service"}, nil
}

// UAPI for an account

// uapiFor runs a UAPI function for one of the caller's accounts.
func (c *whmCall) uapiFor(user, module, function string, args url.Values) (map[string]any, error) {
	acct, err := c.account(user)
	if err != nil {
		return nil, err
	}
	if module == "" || function == "" {
		return nil, errors.New("the module and the function are missing")
	}
	return uapiEnvelope(module, function, c.s.runUAPI(c.innerCaller, acct, module, function, args)), nil
}

// without copies the arguments that do not start with prefix.
func (c *whmCall) without(prefix string) url.Values {
	out := url.Values{}
	for k, v := range c.args {
		if !strings.HasPrefix(k, prefix) && k != "api.version" {
			out[k] = v
		}
	}
	return out
}

func whmUAPI(c *whmCall) (any, error) {
	res, err := c.uapiFor(c.args.Get("cpanel.user"), c.args.Get("cpanel.module"), c.args.Get("cpanel.function"), c.without("cpanel."))
	if err != nil {
		return nil, err
	}
	return map[string]any{"uapi": res["result"]}, nil
}

// whmCpanel is the older way to call an account's functions through WHM.
// Only UAPI (version 3) exists here.
func whmCpanel(c *whmCall) (any, error) {
	if c.args.Get("cpanel_jsonapi_apiversion") != "3" {
		return nil, errors.New("only UAPI is supported: use cpanel_jsonapi_apiversion=3")
	}
	return c.uapiFor(c.args.Get("cpanel_jsonapi_user"), c.args.Get("cpanel_jsonapi_module"), c.args.Get("cpanel_jsonapi_func"), c.without("cpanel_jsonapi_"))
}

func whmAutoSSL(c *whmCall) (any, error) {
	user, err := c.need("username")
	if err != nil {
		return nil, err
	}
	acct, err := c.account(user)
	if err != nil {
		return nil, err
	}
	res := c.s.runUAPI(c.innerCaller, acct, "SSL", "start_autossl_check", url.Values{})
	if res.Status == 0 {
		return nil, errors.New(strings.Join(res.Errors, "; "))
	}
	return map[string]any{"username": acct.Account, "messages": res.Messages}, nil
}

// Old addresses of the two panels, such as a bookmarked
// /cpsess1234567890/frontend/jupiter/index.html or a billing system's
// "log in to cPanel" button, open this panel instead of an error page.

func oldPanelPath(p string) bool {
	if rest, ok := strings.CutPrefix(p, "/cpsess"); ok {
		digits, _, _ := strings.Cut(rest, "/")
		return digits != "" && strings.Trim(digits, "0123456789") == ""
	}
	switch strings.TrimSuffix(p, "/") {
	case "/login", "/logout", "/cpanel", "/whm", "/frontend", "/scripts", "/scripts2", "/evo", "/CMD_LOGIN", "/CMD_LOGOUT":
		return true
	}
	return strings.HasPrefix(p, "/frontend/") || strings.HasPrefix(p, "/scripts/") || strings.HasPrefix(p, "/scripts2/") || strings.HasPrefix(p, "/evo/")
}

// compatHandler serves the addresses other panels have, or returns nil for
// the panel's own.
func (s *Server) compatHandler(p string) http.Handler {
	if strings.HasPrefix(p, uapiPrefix) {
		return http.HandlerFunc(s.serveUAPI)
	}
	if name, ok := strings.CutPrefix(p, "/json-api/"); ok {
		if f, ok := whmFunctions[name]; ok {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveWHMExtra(w, r, name, f) })
		}
	}
	if oldPanelPath(p) {
		// A password posted here is not read: it has to be typed into the
		// panel's own page, with the second factor.
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusSeeOther)
		})
	}
	return nil
}

// localBilling is the billing service of root on this server.
func (s *Server) localBilling(ctx context.Context) *panelBilling {
	if !isLocalRoot(ctx) {
		return nil
	}
	return &panelBilling{s: s, sess: localRootSession(), ip: "127.0.0.1"}
}
