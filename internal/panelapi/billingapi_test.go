package panelapi

import (
	"context"
	"encoding/json"
	"errors"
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

// billingEnv is a panel whose agent knows two plans and the hostname.
type billingEnv struct {
	*loginEnv
	srv *Server
}

func newBillingEnv(t *testing.T) *billingEnv {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	le := &loginEnv{auth: auth, secrets: map[string]string{}}
	for _, u := range []struct{ name, role, owner string }{{"root", panelauth.RoleAdmin, "root"}, {"seller1", panelauth.RoleReseller, "seller1"}} {
		sec, _ := auth.CreateUser(ctx, u.name, u.role, u.owner, "Password-1234!", "")
		code, _ := panelauth.ComputeTOTP(sec, time.Now())
		if err := auth.EnableTOTP(ctx, u.name, code); err != nil {
			t.Fatal(err)
		}
		le.secrets[u.name] = sec
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "bob", Owner: "seller2"}, {Account: "erin", Owner: "seller1"}} {
		a.Domain, a.Plan, a.Shell, a.Gen, a.Domains = a.Account+".example.test", "starter", "sftp", 3, `["shop-`+a.Account+`.example.test"]`
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	var mu sync.Mutex
	srv, err := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock",
		LocalIPs:  func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("203.0.113.10")} },
		ReserveID: func(context.Context, string, string, string) (uint32, uint32, error) { return 40030, 100030, nil },
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			mu.Lock()
			le.sent = append(le.sent, m)
			mu.Unlock()
			switch m["Action"] {
			case "list-plans":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{"DiskMiB":2048,"MaxDomains":3,"MaxDatabases":5,"MaxFtpAccounts":2,"MaxMailboxes":10},"pro":{"DiskMiB":0,"MaxDomains":20,"MaxDatabases":50,"MaxFtpAccounts":20,"MaxMailboxes":100}}}`)}, nil
			case "host-health":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"fqdn":"web1.example.test","hostname":"web1"}`)}, nil
			case "configure-dnssec", "dnssec-ds":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"ds":["erin.example.test. IN DS 49900 13 2 4bf0ff32"]}`)}, nil
			case "create-default-zone":
				if m["Domain"] == "taken.example.test" {
					return agentclient.Response{}, errors.New("the domain already has a DNS zone here")
				}
			}
			return agentclient.Response{OK: true, Account: &agentclient.AccountSummary{Account: "x", Status: "active"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	le.h = srv.Handler()
	return &billingEnv{loginEnv: le, srv: srv}
}

// whm calls the WHM API as login with token.
func (e *billingEnv) whm(login, token, cmd string, args url.Values) (int, map[string]any) {
	if args == nil {
		args = url.Values{}
	}
	args.Set("api.version", "1")
	r := httptest.NewRequest("GET", "/json-api/"+cmd+"?"+args.Encode(), nil)
	r.RemoteAddr = here
	r.Header.Set("Authorization", "whm "+login+":"+token)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func whmOK(out map[string]any) bool {
	md, _ := out["metadata"].(map[string]any)
	return md != nil && md["result"] == float64(1)
}

// da calls the DirectAdmin API as login with token.
func (e *billingEnv) da(login, token, method, cmd string, form url.Values) (int, url.Values) {
	var r *http.Request
	if method == "POST" {
		r = httptest.NewRequest("POST", "/CMD_"+cmd, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest("GET", "/CMD_"+cmd+"?"+form.Encode(), nil)
	}
	r.RemoteAddr = here
	r.SetBasicAuth(login, token)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	v, _ := url.ParseQuery(w.Body.String())
	return w.Code, v
}

func TestWHMAPIForBilling(t *testing.T) {
	e := newBillingEnv(t)
	ctx := context.Background()
	seller := e.signIn(t, "seller1")
	_, out := seller.do("POST", "/api/v1/tokens", map[string]any{"name": "whmcs"})
	tok := out["token"].(string)

	// Packages come from the agent's plans.
	code, out := e.whm("seller1", tok, "listpkgs", nil)
	pkgs, _ := out["data"].(map[string]any)["pkg"].([]any)
	if code != 200 || !whmOK(out) || len(pkgs) != 2 {
		t.Fatalf("listpkgs: %d %v", code, out)
	}
	if p := pkgs[1].(map[string]any); p["name"] != "starter" || p["QUOTA"] != float64(2048) || p["MAXPOP"] != float64(10) {
		t.Fatalf("starter: %v", p)
	}
	if p := pkgs[0].(map[string]any); p["name"] != "pro" || p["QUOTA"] != "unlimited" {
		t.Fatalf("pro: %v", p)
	}

	// createacct makes the account in the panel, with its login.
	code, out = e.whm("seller1", tok, "createacct", url.Values{"username": {"frank"}, "domain": {"frank.example.test"}, "plan": {"starter"}, "password": {"Frank-pass-1"}, "contactemail": {"owner@example.test"}})
	if code != 200 || !whmOK(out) || out["data"].(map[string]any)["ip"] != "203.0.113.10" {
		t.Fatalf("createacct: %d %v", code, out)
	}
	acct, err := e.auth.GetManagedAccount(ctx, "frank")
	if err != nil || acct.Owner != "seller1" || acct.Plan != "starter" {
		t.Fatalf("panel account: %+v %v", acct, err)
	}
	if c := e.calls("create-account"); len(c) != 1 || c[0]["Owner"] != "seller1" {
		t.Fatalf("agent create: %v", c)
	}
	if code, _ := e.tryLogin("frank", "Frank-pass-1", here); code != 200 {
		t.Fatalf("the new account cannot sign in: %d", code)
	}
	if u, _ := e.auth.GetUser(ctx, "frank"); u.Email != "owner@example.test" {
		t.Fatalf("contactemail must become the login's address: %+v", u)
	}

	// listaccts shows the reseller's accounts only.
	_, out = e.whm("seller1", tok, "listaccts", nil)
	accts := out["data"].(map[string]any)["acct"].([]any)
	names := []string{}
	for _, a := range accts {
		names = append(names, a.(map[string]any)["user"].(string))
	}
	if strings.Join(names, ",") != "erin,frank" {
		t.Fatalf("listaccts: %v", names)
	}

	// The account lifecycle.
	for _, step := range []struct {
		cmd  string
		args url.Values
		want string
	}{
		{"suspendacct", url.Values{"user": {"frank"}, "reason": {"unpaid"}}, "suspend-account"},
		{"unsuspendacct", url.Values{"user": {"frank"}}, "resume-account"},
		{"changepackage", url.Values{"user": {"frank"}, "pkg": {"pro"}}, "change-plan"},
		{"passwd", url.Values{"user": {"frank"}, "password": {"Frank-pass-2"}}, "set-password"},
	} {
		if code, out := e.whm("seller1", tok, step.cmd, step.args); code != 200 || !whmOK(out) || len(e.calls(step.want)) != 1 {
			t.Fatalf("%s: %d %v", step.cmd, code, out)
		}
	}
	if acct, _ := e.auth.GetManagedAccount(ctx, "frank"); acct.Plan != "pro" || acct.Suspended {
		t.Fatalf("after the steps: %+v", acct)
	}
	if code, _ := e.tryLogin("frank", "Frank-pass-2", here); code != 200 {
		t.Fatal("passwd did not reach the login")
	}

	// Single sign-on: a one-time link to the user's panel.
	_, out = e.whm("seller1", tok, "create_user_session", url.Values{"user": {"frank"}, "service": {"cpaneld"}})
	link, _ := out["data"].(map[string]any)["url"].(string)
	if !strings.HasPrefix(link, "https://web1.example.test:2083/api/v1/auth/link?t=") {
		t.Fatalf("session url: %v", out)
	}
	req := httptest.NewRequest("GET", strings.TrimPrefix(link, "https://web1.example.test:2083"), nil)
	req.RemoteAddr = here
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || len(rec.Result().Cookies()) == 0 {
		t.Fatalf("open session: %d", rec.Code)
	}
	if _, out := e.whm("seller1", tok, "create_user_session", url.Values{"user": {"bob"}, "service": {"cpaneld"}}); whmOK(out) {
		t.Fatal("a session for another reseller's account")
	}

	// Another reseller's account and wrong credentials are refused.
	if _, out := e.whm("seller1", tok, "suspendacct", url.Values{"user": {"bob"}}); whmOK(out) {
		t.Fatal("suspended another reseller's account")
	}
	if code, _ := e.whm("root", tok, "listaccts", nil); code != 401 {
		t.Fatalf("a token used with another login name: %d", code)
	}
	if code, _ := e.whm("seller1", "adios_wrong", "listaccts", nil); code != 401 {
		t.Fatalf("a wrong token: %d", code)
	}
	_, out = seller.do("POST", "/api/v1/tokens", map[string]any{"name": "reader", "read_only": true})
	ro := out["token"].(string)
	if code, out := e.whm("seller1", ro, "listaccts", nil); code != 200 || !whmOK(out) {
		t.Fatal("read-only listaccts")
	}
	if code, _ := e.whm("seller1", ro, "suspendacct", url.Values{"user": {"frank"}}); code != 401 {
		t.Fatalf("a read-only token suspended: %d", code)
	}

	// removeacct deletes the account and its login.
	if _, out := e.whm("seller1", tok, "removeacct", url.Values{"user": {"frank"}}); !whmOK(out) {
		t.Fatalf("removeacct: %v", out)
	}
	if _, err := e.auth.GetUser(ctx, "frank"); err == nil {
		t.Fatal("the login outlived the account")
	}
}

func TestDirectAdminAPIForBilling(t *testing.T) {
	e := newBillingEnv(t)
	ctx := context.Background()
	seller := e.signIn(t, "seller1")
	_, out := seller.do("POST", "/api/v1/tokens", map[string]any{"name": "blesta"})
	tok := out["token"].(string)

	if code, v := e.da("seller1", tok, "GET", "API_LOGIN_TEST", url.Values{}); code != 200 || v.Get("error") != "0" {
		t.Fatalf("login test: %d %v", code, v)
	}
	code, v := e.da("seller1", tok, "POST", "API_ACCOUNT_USER", url.Values{"action": {"create"}, "username": {"gina"}, "passwd": {"Gina-pass-1"}, "passwd2": {"Gina-pass-1"}, "domain": {"gina.example.test"}, "package": {"starter"}, "email": {"owner@example.test"}, "notify": {"no"}})
	if code != 200 || v.Get("error") != "0" {
		t.Fatalf("create: %d %v", code, v)
	}
	if code, _ := e.tryLogin("gina", "Gina-pass-1", here); code != 200 {
		t.Fatal("the DirectAdmin-made account cannot sign in")
	}
	_, v = e.da("seller1", tok, "GET", "API_SHOW_USERS", url.Values{})
	if got := strings.Join(v["list[]"], ","); got != "erin,gina" {
		t.Fatalf("users: %s", got)
	}
	if _, v := e.da("seller1", tok, "POST", "API_SELECT_USERS", url.Values{"select0": {"gina"}, "dosuspend": {"yes"}}); v.Get("error") != "0" {
		t.Fatalf("suspend: %v", v)
	}
	if acct, _ := e.auth.GetManagedAccount(ctx, "gina"); !acct.Suspended {
		t.Fatal("not suspended")
	}
	if _, v := e.da("seller1", tok, "POST", "API_SELECT_USERS", url.Values{"select0": {"gina"}, "delete": {"yes"}, "confirmed": {"Confirm"}}); v.Get("error") != "0" {
		t.Fatalf("delete: %v", v)
	}
	if _, err := e.auth.GetManagedAccount(ctx, "gina"); err == nil {
		t.Fatal("not deleted")
	}
	if code, _ := e.da("seller1", "adios_wrong", "GET", "API_SHOW_USERS", url.Values{}); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
}
