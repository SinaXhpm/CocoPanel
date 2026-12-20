package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// compatEnv is a panel with the account alice, whose agent keeps databases
// and FTP logins like the real one.
type compatEnv struct {
	t    *testing.T
	auth *panelauth.Store
	h    http.Handler
	mu   sync.Mutex
	sent []map[string]any
	dbs  []map[string]any
	off  string // features the plan leaves out, as JSON
}

func newCompatEnv(t *testing.T) *compatEnv {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	e := &compatEnv{t: t, auth: auth, off: "[]"}
	for _, u := range []struct{ name, role, owner string }{{"boss", panelauth.RoleAdmin, "root"}, {"seller1", panelauth.RoleReseller, "seller1"}} {
		sec, err := auth.CreateUser(ctx, u.name, u.role, u.owner, "Password-1234!", "")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := panelauth.ComputeTOTP(sec, time.Now())
		if err := auth.EnableTOTP(ctx, u.name, code); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2", Suspended: true}} {
		a.Domain, a.Plan, a.Shell, a.Gen = a.Account+".example.test", "starter", "sftp", 3
		a.Domains = `["shop-` + a.Account + `.example.test"]`
		if err := auth.UpsertManagedAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := auth.UpsertAccountLogin(ctx, a.Account, a.Owner, "Password-1234!"); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock", ApplyAgent: e.agent,
		LocalIPs:  func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} },
		ReserveID: func(context.Context, string, string, string) (uint32, uint32, error) { return 40030, 100030, nil },
		ReadUsage: func(context.Context) ([]byte, error) {
			return []byte(`[{"user":"alice","disk_used_bytes":1572864,"disk_limit_mib":2048}]`), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = srv.Handler()
	return e
}

func (e *compatEnv) agent(_ context.Context, _ string, req any) (agentclient.Response, error) {
	b, _ := json.Marshal(req)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sent = append(e.sent, m)
	details := func(v any) (agentclient.Response, error) {
		raw, _ := json.Marshal(v)
		return agentclient.Response{OK: true, Details: raw}, nil
	}
	switch m["Action"] {
	case "list-plans":
		return details(map[string]any{"plans": map[string]any{"starter": map[string]any{"DiskMiB": 2048, "MaxDomains": 5, "DisabledFeatures": json.RawMessage(e.off)}}})
	case "host-health":
		return details(map[string]any{"fqdn": "web1.example.test", "stats": map[string]any{"load1": 0.5, "load5": 0.25, "load15": 0.1}})
	case "service-status", "service-action":
		return details(map[string]any{"services": []any{
			map[string]any{"unit": "nginx.service", "load": "loaded", "active": "active"},
			map[string]any{"unit": "postfix.service", "load": "loaded", "active": "failed"},
		}})
	case "account-details":
		return details(map[string]any{"home": "/home/alice", "plan": "starter", "shell": "sftp", "php_versions": []string{"8.3", "8.4"}, "databases": e.dbs,
			"limits": map[string]any{"MaxDatabases": 5},
			"domains": []any{
				map[string]any{"domain": "alice.example.test", "kind": "main", "docroot": "public_html", "php_version": "8.4", "has_tls": true, "force_https": true},
				map[string]any{"domain": "shop-alice.example.test", "kind": "addon", "docroot": "shop", "php_version": "8.3"},
				map[string]any{"domain": "old.example.test", "kind": "alias", "docroot": "public_html"},
			}})
	case "provision-database":
		db := map[string]any{"engine": m["Engine"], "db_name": m["DbName"], "db_user": m["DbUser"], "host": m["Host"]}
		for _, have := range e.dbs {
			if have["db_name"] == m["DbName"] {
				db = nil
			}
		}
		if db != nil {
			e.dbs = append(e.dbs, db)
		}
	case "drop-database":
		e.dbs = nil
	}
	return agentclient.Response{OK: true, Account: &agentclient.AccountSummary{Account: "x", Status: "active"}}, nil
}

// last is the newest agent request of an action.
func (e *compatEnv) last(action string) map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := len(e.sent) - 1; i >= 0; i-- {
		if e.sent[i]["Action"] == action {
			return e.sent[i]
		}
	}
	return nil
}

// token makes an API token and returns "login:token".
func (e *compatEnv) token(login string, readOnly bool) string {
	raw, err := e.auth.CreateAPIToken(context.Background(), login, "t"+time.Now().Format("150405.000000000"), readOnly, "", time.Now().Add(time.Hour))
	if err != nil {
		e.t.Fatal(err)
	}
	return login + ":" + raw
}

// call sends a compatible request. With local it comes from the server's
// root, acting for an account when as names one.
func (e *compatEnv) call(path, authorization, as string, local bool, form url.Values) (int, map[string]any) {
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "198.51.100.7:4321"
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	if as != "" {
		r.Header.Set(ActAsHeader, as)
	}
	if local {
		r.RemoteAddr = "127.0.0.1:0"
		r = r.WithContext(WithLocalRoot(r.Context()))
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// uapi runs a function as root for alice and fails the test when it fails.
func (e *compatEnv) uapi(function string, args ...string) any {
	e.t.Helper()
	data, errs := e.tryUAPI(function, args...)
	if errs != "" {
		e.t.Fatalf("%s: %s", function, errs)
	}
	return data
}

func (e *compatEnv) tryUAPI(function string, args ...string) (any, string) {
	e.t.Helper()
	form := url.Values{}
	for i := 0; i < len(args); i += 2 {
		form.Set(args[i], args[i+1])
	}
	code, out := e.call("/execute/"+strings.Replace(function, "::", "/", 1), "", "alice", true, form)
	if code != 200 {
		e.t.Fatalf("%s: HTTP %d %v", function, code, out)
	}
	for _, key := range []string{"data", "errors", "messages", "metadata", "warnings"} {
		if _, there := out[key]; !there {
			e.t.Fatalf("%s: the answer has no %s", function, key)
		}
	}
	if out["status"] == float64(1) {
		return out["data"], ""
	}
	list, _ := out["errors"].([]any)
	if len(list) != 1 {
		e.t.Fatalf("%s: no reason: %v", function, out)
	}
	return nil, list[0].(string)
}

func js(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestUAPIForAccountOwners(t *testing.T) {
	e := newCompatEnv(t)
	if got := js(e.uapi("DomainInfo::list_domains")); got != `{"addon_domains":["shop-alice.example.test"],"main_domain":"alice.example.test","parked_domains":["old.example.test"],"sub_domains":[]}` {
		t.Error(got)
	}
	d := e.uapi("DomainInfo::single_domain_data", "domain", "Shop-Alice.example.test").(map[string]any)
	if d["documentroot"] != "/home/alice/shop" || d["type"] != "addon_domain" || d["phpversion"] != "ea-php83" {
		t.Error(d)
	}
	if _, why := e.tryUAPI("DomainInfo::single_domain_data", "domain", "bob.example.test"); why == "" {
		t.Error("another account's domain was shown")
	}
	if got := js(e.uapi("LangPHP::php_get_installed_versions")); got != `{"versions":["ea-php83","ea-php84"]}` {
		t.Error(got)
	}

	// Mailboxes: the local part alone means the main domain, quotas stay
	// when the password changes, and adding one twice is refused.
	if got := e.uapi("Email::add_pop", "email", "info", "password", "Mail-Password-1", "quota", "250"); got != "info+alice.example.test" {
		t.Error(got)
	}
	if _, why := e.tryUAPI("Email::add_pop", "email", "info@alice.example.test", "password", "Mail-Password-2"); !strings.Contains(why, "already exists") {
		t.Error(why)
	}
	e.uapi("Email::passwd_pop", "email", "info", "domain", "alice.example.test", "password", "Mail-Password-3")
	if m := e.last("manage-mail-entry"); m["QuotaMiB"] != float64(250) {
		t.Errorf("the quota changed with the password: %v", m)
	}
	if got := e.uapi("Email::get_pop_quota", "email", "info"); got != float64(250) {
		t.Error(got)
	}
	if got := js(e.uapi("Email::list_pops")); !strings.Contains(got, `"email":"info@alice.example.test"`) {
		t.Error(got)
	}
	e.uapi("Email::delete_pop", "email", "info")
	if got := js(e.uapi("Email::list_pops")); got != "[]" {
		t.Error(got)
	}

	// Forwarders: each call adds or removes one destination.
	e.uapi("Email::add_forwarder", "domain", "alice.example.test", "email", "sales", "fwdopt", "fwd", "fwdemail", "a@x.test")
	e.uapi("Email::add_forwarder", "domain", "alice.example.test", "email", "sales", "fwdemail", "b@x.test")
	if got := e.uapi("Email::list_forwarders").([]any); len(got) != 2 {
		t.Error(got)
	}
	e.uapi("Email::delete_forwarder", "address", "sales@alice.example.test", "forwarder", "a@x.test")
	if got := js(e.uapi("Email::list_forwarders", "domain", "alice.example.test")); !strings.Contains(got, `"forward":"b@x.test"`) || strings.Contains(got, "a@x.test") {
		t.Error(got)
	}
	e.uapi("Email::delete_forwarder", "address", "sales@alice.example.test", "forwarder", "b@x.test")
	if got := js(e.uapi("Email::list_forwarders")); got != "[]" {
		t.Error(got)
	}

	// The three calls every installer script makes, with one name for both.
	e.uapi("Mysql::create_database", "name", "alice_wp")
	e.uapi("Mysql::create_user", "name", "alice_wp", "password", "a-long-database-password")
	if m := e.last("provision-database"); m["Secret"] != "a-long-database-password" || m["DbUser"] != "alice_wp" {
		t.Error(m)
	}
	e.uapi("Mysql::set_privileges_on_database", "user", "alice_wp", "database", "alice_wp", "privileges", "ALL PRIVILEGES")
	if got := js(e.uapi("Mysql::list_databases")); got != `[{"database":"alice_wp","users":["alice_wp"]}]` {
		t.Error(got)
	}
	// Another user name cannot work here, and says so.
	if _, why := e.tryUAPI("Mysql::create_user", "name", "alice_other", "password", "a-long-database-password"); !strings.Contains(why, "same name") {
		t.Error(why)
	}
	if _, why := e.tryUAPI("Mysql::set_privileges_on_database", "user", "alice_other", "database", "alice_wp", "privileges", "ALL"); !strings.Contains(why, "alice_wp") {
		t.Error(why)
	}
	e.uapi("Mysql::delete_database", "name", "alice_wp")
	e.uapi("Mysql::delete_user", "name", "alice_wp") // gone with the database

	e.uapi("SubDomain::addsubdomain", "domain", "blog", "rootdomain", "alice.example.test", "dir", "/home/alice/blog")
	if m := e.last("add-domain"); m["Domain"] != "blog.alice.example.test" || m["Kind"] != "subdomain" || m["DocrootRel"] != "blog" {
		t.Error(m)
	}
	// A certificate goes in without changing the redirect to HTTPS.
	e.uapi("SSL::install_ssl", "domain", "alice.example.test", "cert", "CERT", "key", "KEY", "cabundle", "CHAIN")
	if m := e.last("install-tls-certificate"); m["CertPem"] != "CERT\nCHAIN\n" || m["ForceHttps"] != true {
		t.Error(m)
	}
	q := e.uapi("Quota::get_quota_info").(map[string]any)
	if q["megabytes_used"] != "1.50" || q["megabyte_limit"] != "2048.00" || q["under_megabyte_limit"] != float64(1) {
		t.Error(q)
	}
	if got := js(e.uapi("Variables::get_user_information", "name", "domain")); got != `{"domain":"alice.example.test"}` {
		t.Error(got)
	}
	if _, why := e.tryUAPI("Email::no_such_thing"); !strings.Contains(why, "does not exist") {
		t.Error(why)
	}
}

func TestUAPICredentials(t *testing.T) {
	e := newCompatEnv(t)
	const path = "/execute/DomainInfo/list_domains"
	pair := e.token("alice", false)
	if code, out := e.call(path, "cpanel "+pair, "", false, nil); code != 200 || out["status"] != float64(1) {
		t.Fatal(code, out)
	}
	_, token, _ := strings.Cut(pair, ":")
	for name, c := range map[string]struct{ auth, as string }{
		"no credential":                           {"", ""},
		"a wrong token":                           {"cpanel alice:adios_wrong", ""},
		"a token under another name":              {"cpanel bob:" + token, ""},
		"the header that only root may use":       {"", "alice"},
		"root's own words from the network":       {"whm root:local", "alice"},
		"a suspended account":                     {"cpanel bob:adios_x", ""},
		"a reseller's token":                      {"cpanel " + e.token("seller1", false), ""},
		"a reseller naming one of their accounts": {"cpanel " + e.token("seller1", false), "alice"},
	} {
		if code, out := e.call(path, c.auth, c.as, false, nil); code != 401 && code != 403 {
			t.Errorf("%s: HTTP %d %v", name, code, out)
		}
	}
	// The header does not make a token act for somebody else either.
	if _, out := e.call(path, "cpanel "+pair, "bob", false, nil); !strings.Contains(js(out), "alice.example.test") {
		t.Error(out)
	}
	// A read-only token reads only.
	ro := "cpanel " + e.token("alice", true)
	if _, out := e.call("/execute/Email/list_pops", ro, "", false, nil); out["status"] != float64(1) {
		t.Error(out)
	}
	if _, out := e.call("/execute/Email/add_pop", ro, "", false, url.Values{"email": {"x"}, "password": {"Mail-Password-1"}}); out["status"] != float64(0) || e.last("manage-mail-entry") != nil {
		t.Error("a read-only token changed something", out)
	}
}

func TestUAPIFollowsThePlansFeatures(t *testing.T) {
	e := newCompatEnv(t)
	e.off = `["api-tokens"]`
	if code, out := e.call("/execute/DomainInfo/list_domains", "cpanel "+e.token("alice", false), "", false, nil); code != 403 {
		t.Error(code, out)
	}
	// Root may still act for the account.
	if _, why := e.tryUAPI("DomainInfo::list_domains"); why != "" {
		t.Error(why)
	}
}

func TestWHMFunctionsForAdministrators(t *testing.T) {
	e := newCompatEnv(t)
	admin, seller := "whm "+e.token("boss", false), "whm "+e.token("seller1", false)
	data := func(auth, function string, args url.Values) (string, string) {
		t.Helper()
		if args == nil {
			args = url.Values{}
		}
		args.Set("api.version", "1")
		code, out := e.call("/json-api/"+function, auth, "", false, args)
		meta, _ := out["metadata"].(map[string]any)
		if code != 200 || meta == nil {
			return "", js(out)
		}
		if meta["result"] != float64(1) {
			return "", meta["reason"].(string)
		}
		return js(out["data"]), ""
	}
	for _, c := range []struct {
		auth, function string
		args           url.Values
		want           string
	}{
		{admin, "gethostname", nil, `{"hostname":"web1.example.test"}`},
		{admin, "systemloadavg", nil, `{"fifteen":0.1,"five":0.25,"one":0.5}`},
		{admin, "listresellers", nil, `{"reseller":["seller1"]}`},
		{admin, "list_users", nil, `{"users":["root","alice","bob"]}`},
		{seller, "list_users", nil, `{"users":["alice"]}`},
		{admin, "listsuspended", nil, `{"account":[{"domain":"bob.example.test","owner":"seller2","user":"bob"}]}`},
		{seller, "listsuspended", nil, `{"account":[]}`},
		{admin, "getdomainowner", url.Values{"domain": {"Shop-Bob.example.test"}}, `{"user":"bob"}`},
		{seller, "getdomainowner", url.Values{"domain": {"shop-bob.example.test"}}, `{"user":null}`},
	} {
		if got, why := data(c.auth, c.function, c.args); got != c.want {
			t.Errorf("%s: %s %s", c.function, got, why)
		}
	}
	if got, _ := data(admin, "servicestatus", url.Values{"service": {"httpd"}}); !strings.Contains(got, `"name":"nginx"`) || !strings.Contains(got, `"running":1`) || strings.Contains(got, "postfix") {
		t.Error(got)
	}
	if _, why := data(admin, "restartservice", url.Values{"service": {"exim"}}); why != "" || e.last("service-action")["Unit"] != "postfix.service" {
		t.Error(why, e.last("service-action"))
	}
	if _, why := data(admin, "restartservice", url.Values{"service": {"../x"}}); !strings.Contains(why, "there is no service") {
		t.Error(why)
	}
	// A reseller runs UAPI for their own accounts and nothing for the server.
	run := url.Values{"cpanel.user": {"alice"}, "cpanel.module": {"DomainInfo"}, "cpanel.function": {"list_domains"}}
	if got, why := data(seller, "uapi_cpanel", run); !strings.Contains(got, "shop-alice.example.test") {
		t.Error(got, why)
	}
	run.Set("cpanel.user", "bob")
	if _, why := data(seller, "uapi_cpanel", run); !strings.Contains(why, "no account bob") {
		t.Error(why)
	}
	for _, function := range []string{"restartservice", "servicestatus", "listresellers", "systemloadavg"} {
		if got, why := data(seller, function, url.Values{"service": {"httpd"}}); got != "" || !strings.Contains(why, "may not use") {
			t.Errorf("%s by a reseller: %s %s", function, got, why)
		}
	}
	if got, why := data("whm "+e.token("alice", false), "list_users", nil); got != "" {
		t.Error("an account's token used WHM", got, why)
	}
	code, out := e.call("/json-api/cpanel", seller, "", false, url.Values{"cpanel_jsonapi_user": {"alice"}, "cpanel_jsonapi_apiversion": {"3"},
		"cpanel_jsonapi_module": {"DomainInfo"}, "cpanel_jsonapi_func": {"single_domain_data"}, "domain": {"alice.example.test"}})
	if code != 200 || !strings.Contains(js(out["result"]), "/home/alice/public_html") {
		t.Error(code, out)
	}
	// Both lists of functions are real ones.
	for _, f := range whmBillingFunctions {
		if _, why := data(admin, f, nil); strings.Contains(why, "Unsupported command") {
			t.Errorf("%s is listed but does not exist", f)
		}
	}
}

func TestRootOnTheServerNeedsNoToken(t *testing.T) {
	e := newCompatEnv(t)
	form := func(kv ...string) url.Values {
		v := url.Values{"api.version": {"1"}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	code, out := e.call("/json-api/listaccts", "whm root:local", "", true, form())
	if code != 200 || !strings.Contains(js(out), "alice") || !strings.Contains(js(out), "bob") {
		t.Fatal(code, out)
	}
	// The same words from the network are a wrong login.
	for _, path := range []string{"/json-api/listaccts", "/json-api/list_users", "/json-api/createacct"} {
		if code, out := e.call(path, "whm root:local", "", false, form()); code != 401 {
			t.Errorf("%s from the network: HTTP %d %v", path, code, out)
		}
	}
	// Root sees why something failed; others get the general answer.
	_, out = e.call("/json-api/suspendacct", "whm root:local", "", true, form("user", "nobody"))
	if !strings.Contains(js(out), "unknown account") {
		t.Error(out)
	}
	_, out = e.call("/json-api/suspendacct", "whm "+e.token("boss", false), "", false, form("user", "nobody"))
	if !strings.Contains(js(out), "Account operation failed") {
		t.Error(out)
	}
	// A login link for an admin, which the panel refuses to everybody else.
	link := func(local bool, auth string) int {
		r := httptest.NewRequest("POST", "/api/v1/users/login-link", strings.NewReader(`{"username":"boss"}`))
		r.RemoteAddr = "127.0.0.1:0"
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if local {
			r = r.WithContext(WithLocalRoot(r.Context()))
		}
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w.Code
	}
	if code := link(true, ""); code != 200 {
		t.Error("whmlogin:", code)
	}
	if code := link(false, ""); code != 401 {
		t.Error("without a credential:", code)
	}
	_, token, _ := strings.Cut(e.token("boss", false), ":")
	if code := link(false, "Bearer "+token); code != 403 {
		t.Error("an admin's token:", code)
	}
	entries, err := e.auth.ListAudit(context.Background(), 50)
	if err != nil || !strings.Contains(js(entries), `"actor":"root"`) {
		t.Error("root's changes are not in the audit log", err)
	}
}

func TestOldPanelAddresses(t *testing.T) {
	e := newCompatEnv(t)
	for path, want := range map[string]bool{
		"/cpsess1234567890/frontend/jupiter/index.html": true, "/cpsess1234567890": true, "/login/": true, "/login": true,
		"/frontend/paper_lantern/mail/pops.html": true, "/scripts5/wwwacct": false, "/scripts2/listaccts": true, "/CMD_LOGIN": true, "/evo/": true,
		"/cpsess": false, "/cpsessabc/": false, "/loginx": false, "/api/v1/health": false, "/": false, "/app.js": false, "/CMD_API_SHOW_USERS": false,
	} {
		if got := oldPanelPath(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
	r := httptest.NewRequest("POST", "/login/?user=alice&pass=secret", strings.NewReader("user=alice&pass=secret"))
	r.RemoteAddr = "198.51.100.7:4321"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	if w.Code != 303 || w.Header().Get("Location") != "/" || len(w.Result().Cookies()) != 0 {
		t.Error(w.Code, w.Header())
	}
}
