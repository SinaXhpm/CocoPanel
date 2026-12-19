package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The exact JSON the panel sends; the agent's protocol tests parse it too.
const (
	goFTPAddJSON      = `{"Action":"manage-ftp-entry","Account":"alice","Owner":"seller1","EntryAction":"add","Login":"deploy@alice.example","PasswordHash":"$6$rounds=10000$abcdefgh$hash","RelHome":"public_html/shop","QuotaMiB":500,"Generation":12}`
	goFTPDeleteJSON   = `{"Action":"manage-ftp-entry","Account":"alice","Owner":"seller1","EntryAction":"delete","Login":"deploy@alice.example","Generation":13}`
	goFTPPasswordJSON = `{"Action":"manage-ftp-entry","Account":"alice","Owner":"seller1","EntryAction":"set-password","Login":"deploy@alice.example","PasswordHash":"$6$x$y","Generation":14}`
	goListFTPJSON     = `{"Action":"list-ftp","Account":"alice","Owner":"seller1","Generation":12}`
	goFTPFileOpJSON   = `{"Action":"file-op","Account":"alice","Owner":"seller1","Op":"list","Path":"site","FtpLogin":"deploy@alice.example","Generation":12}`
)

func TestFTPRequestsWireFormat(t *testing.T) {
	entry := func(action, hash string, gen int64) agentclient.ManageFTPEntryRequest {
		return agentclient.ManageFTPEntryRequest{Action: "manage-ftp-entry", Account: "alice", Owner: "seller1",
			EntryAction: action, Login: "deploy@alice.example", PasswordHash: hash, Generation: gen}
	}
	add := entry("add", "$6$rounds=10000$abcdefgh$hash", 12)
	add.RelHome, add.QuotaMiB = "public_html/shop", 500
	for _, c := range []struct {
		req  any
		want string
	}{
		{add, goFTPAddJSON},
		{entry("delete", "", 13), goFTPDeleteJSON},
		{entry("set-password", "$6$x$y", 14), goFTPPasswordJSON},
		{agentclient.ListFTPRequest{Action: "list-ftp", Account: "alice", Owner: "seller1", Generation: 12}, goListFTPJSON},
		{agentclient.FileOpRequest{Action: "file-op", Account: "alice", Owner: "seller1", Op: "list", Path: "site",
			FtpLogin: "deploy@alice.example", Generation: 12}, goFTPFileOpJSON},
	} {
		if got, _ := json.Marshal(c.req); string(got) != c.want {
			t.Errorf("wire format changed:\n got %s\nwant %s", got, c.want)
		}
	}
}

const subPassword = "Sub-login-pass-1"

// subEnv is a panel whose fake agent keeps FTP accounts and plans.
type subEnv struct {
	*certEnv
	fmu   sync.Mutex
	ftp   map[string][]agentclient.FTPEntry
	plans string
	// refuse makes the agent refuse requests with this Action.
	refuse string
}

func newSubEnv(t *testing.T) *subEnv {
	e := &subEnv{certEnv: newCertEnv(t, Config{}), ftp: map[string][]agentclient.FTPEntry{},
		plans: `{"plans":{"starter":{"MaxFtpAccounts":2,"DisabledFeatures":[]}}}`}
	acct, _ := e.auth.GetManagedAccount(context.Background(), "alice")
	acct.Domains = `["shop.example.test"]`
	_ = e.auth.UpsertManagedAccount(context.Background(), acct)
	e.hook = e.agent
	return e
}

func (e *subEnv) agent(req map[string]any) (agentclient.Response, error) {
	e.fmu.Lock()
	defer e.fmu.Unlock()
	account, _ := req["Account"].(string)
	if req["Action"] == e.refuse {
		return agentclient.Response{}, errFake
	}
	switch req["Action"] {
	case "list-plans":
		return agentclient.Response{OK: true, Details: json.RawMessage(e.plans)}, nil
	case "list-ftp":
		d, _ := json.Marshal(map[string]any{"ftp": e.ftp[account]})
		return agentclient.Response{OK: true, Details: d}, nil
	case "manage-ftp-entry":
		login, _ := req["Login"].(string)
		switch req["EntryAction"] {
		case "add":
			folder, _ := req["RelHome"].(string)
			quota, _ := req["QuotaMiB"].(float64)
			e.ftp[account] = append(e.ftp[account], agentclient.FTPEntry{Login: login, Folder: folder, QuotaMiB: uint64(quota)})
		case "delete":
			e.ftp[account] = slices.DeleteFunc(e.ftp[account], func(f agentclient.FTPEntry) bool { return f.Login == login })
		}
	case "configure-ftp":
		e.ftp[account] = nil
	case "file-op":
		if req["Op"] == "usage" {
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"path":"x","bytes":5242880,"files":12,"truncated":false}`)}, nil
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{"entries":[]}`)}, nil
	}
	return agentclient.Response{OK: true}, nil
}

var errFake = errors.New("refused by the fake agent")

// setPlans changes the plans the fake agent gives, and forgets the
// panel's copy.
func (e *subEnv) setPlans(plans string) {
	e.fmu.Lock()
	e.plans = plans
	e.fmu.Unlock()
	e.srv.plans.mu.Lock()
	e.srv.plans.plans = nil
	e.srv.plans.mu.Unlock()
}

func (e *subEnv) setRefuse(action string) {
	e.fmu.Lock()
	e.refuse = action
	e.fmu.Unlock()
}

// last is the newest agent request with this Action.
func (e *subEnv) last(t *testing.T, action string) map[string]any {
	t.Helper()
	all := e.actions(action)
	if len(all) == 0 {
		t.Fatalf("the agent got no %s", action)
	}
	return all[len(all)-1]
}

// signIn tries a sign-in and gives its status, and a client when it worked.
func signIn(t *testing.T, h http.Handler, user, pass string) (int, *testClient) {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest("POST", "/api/v1/auth/login", &buf)
	req.RemoteAddr = "203.0.113.5:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out struct {
		CSRF  string `json:"csrf_token"`
		Role  string `json:"role"`
		Owner string `json:"owner"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 {
		return rec.Code, nil
	}
	if out.Owner != "" {
		t.Fatalf("%s's sign-in shows an owner: %s", user, rec.Body.String())
	}
	return rec.Code, &testClient{t: t, h: h, cookie: rec.Result().Cookies()[0], csrf: out.CSRF}
}

func (e *subEnv) turnOn(t *testing.T, c *testClient, kind, name string, on bool) {
	t.Helper()
	if code, out := c.do("POST", "/api/v1/sublogins", map[string]any{"account": "alice", "kind": kind, "name": name, "enabled": on}); code != 200 {
		t.Fatalf("turn %s %s %v: %d %v", kind, name, on, code, out)
	}
}

func (e *subEnv) logins(t *testing.T, c *testClient) map[string]map[string]any {
	t.Helper()
	code, out := c.do("GET", "/api/v1/sublogins?account=alice", nil)
	if code != 200 {
		t.Fatalf("list logins: %d %v", code, out)
	}
	got := map[string]map[string]any{}
	for _, l := range out["logins"].([]any) {
		m := l.(map[string]any)
		got[m["kind"].(string)+" "+m["name"].(string)] = m
	}
	return got
}

func gone(t *testing.T, c *testClient, what string) {
	t.Helper()
	if code, _ := c.do("GET", "/api/v1/auth/me", nil); code != 401 {
		t.Fatalf("%s: the session still works (%d)", what, code)
	}
}

func TestSubLoginsReachOnlyTheirRoutes(t *testing.T) {
	e := newSubEnv(t)
	h := e.srv.Handler()
	if code, out := e.alice.do("POST", "/api/v1/email/mailbox", map[string]any{"action": "create", "account": "alice",
		"email": "info@alice.example.test", "password": subPassword}); code != 201 {
		t.Fatalf("mailbox: %d %v", code, out)
	}
	if code, out := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "add",
		"login": "deploy@alice.example.test", "password": subPassword, "folder": "site"}); code != 200 {
		t.Fatalf("ftp: %d %v", code, out)
	}
	e.turnOn(t, e.alice, panelauth.RoleMailbox, "info@alice.example.test", true)
	e.turnOn(t, e.alice, panelauth.RoleFTP, "deploy@alice.example.test", true)
	_, box := signIn(t, h, "info@alice.example.test", subPassword)
	_, ftp := signIn(t, h, "deploy@alice.example.test", subPassword)
	if box == nil || ftp == nil {
		t.Fatal("sign-ins failed")
	}

	// Endpoints outside the session check, which a session changes nothing for.
	public := []string{
		"GET /api/v1/health", "POST /api/v1/auth/login", "GET /api/v1/auth/link",
		"POST /api/v1/auth/reset/request", "POST /api/v1/auth/reset",
		"GET /api/v1/terminal/ws", "POST /api/v1/git/hook/{account}/{id}/{key}",
	}
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	if len(e.srv.routes) < 130 {
		t.Fatalf("only %d routes listed", len(e.srv.routes))
	}
	walked := 0
	for _, pattern := range e.srv.routes {
		if slices.Contains(public, pattern) {
			continue
		}
		method, path, _ := strings.Cut(pattern, " ")
		path = wildcard.ReplaceAllString(path, "x")
		for _, c := range []struct {
			role   string
			client *testClient
		}{{panelauth.RoleMailbox, box}, {panelauth.RoleFTP, ftp}} {
			if subRouteAllowed(c.role, pattern) {
				continue
			}
			walked++
			if code, out := c.client.do(method, path, map[string]any{"account": "alice"}); code != 403 || out["error"] != errSubRoute {
				t.Errorf("%s as a %s login: %d %v", pattern, c.role, code, out)
			}
		}
	}
	if walked < 2*(len(e.srv.routes)-len(public)-len(subLoginRoutes)) {
		t.Fatalf("walked %d routes", walked)
	}
	for pattern := range subLoginRoutes {
		if !slices.Contains(e.srv.routes, pattern) {
			t.Errorf("the allowlist names %s, which is no route", pattern)
		}
	}
	// The billing APIs, metrics and the terminal's socket take no sessions.
	for _, path := range []string{"/json-api/listaccts?api.version=1", "/CMD_API_SHOW_USERS", metricsPath, "/api/v1/terminal/ws"} {
		for _, c := range []*testClient{box, ftp} {
			if code, _ := c.do("GET", path, nil); code < 400 {
				t.Errorf("%s with a sub-login's session: %d", path, code)
			}
		}
	}
	// Nor do password resets: a mailbox's name is no login there.
	if code, out := box.do("POST", "/api/v1/auth/reset/request", map[string]any{"username": "info@alice.example.test"}); code != 200 ||
		len(e.audits(t, "password-reset-request")) != 1 || e.audits(t, "password-reset-request")[0].Status != "no-address" {
		t.Fatalf("reset request: %d %v", code, out)
	}
	// Both still work: refusals end no session.
	for _, c := range []*testClient{box, ftp} {
		if code, out := c.do("GET", "/api/v1/auth/me", nil); code != 200 || out["owner"] != "" || out["mfa_setup_required"] != false {
			t.Fatalf("me: %d %v", code, out)
		}
	}
}

func TestMailboxLogin(t *testing.T) {
	e := newSubEnv(t)
	h := e.srv.Handler()
	ctx := context.Background()
	const box = "info@alice.example.test"
	mailbox := func(c *testClient, body map[string]any) {
		t.Helper()
		body["account"] = "alice"
		if code, out := c.do("POST", "/api/v1/email/mailbox", body); code/100 != 2 {
			t.Fatalf("mailbox %v: %d %v", body["action"], code, out)
		}
	}

	// A new mailbox's login starts off.
	mailbox(e.alice, map[string]any{"action": "create", "email": "Info@alice.example.test", "password": subPassword, "quota_mib": 1024})
	if code, _ := signIn(t, h, box, subPassword); code != 401 {
		t.Fatalf("signed in before the login was turned on: %d", code)
	}
	if l := e.logins(t, e.alice)["mailbox "+box]; l == nil || l["enabled"] != false || l["has_password"] != true {
		t.Fatalf("listed: %v", l)
	}
	// Another account's owner cannot turn it on.
	if _, err := e.auth.CreateUser(ctx, "bob", panelauth.RoleUser, "seller2", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	bob := login(t, h, "bob", "Password-1234!", "")
	if code, _ := bob.do("POST", "/api/v1/sublogins", map[string]any{"account": "alice", "kind": "mailbox", "name": box, "enabled": true}); code != 403 {
		t.Fatalf("bob turned alice's mailbox login on: %d", code)
	}
	if code, out := bob.do("GET", "/api/v1/sublogins", nil); code != 200 || len(out["logins"].([]any)) != 0 {
		t.Fatalf("bob lists %d %v", code, out)
	}
	if code, out := e.alice.do("POST", "/api/v1/sublogins", map[string]any{"account": "alice", "kind": "mailbox", "name": "nobody@alice.example.test", "enabled": true}); code != 404 {
		t.Fatalf("turned on a mailbox that does not exist: %d %v", code, out)
	}
	e.turnOn(t, e.alice, panelauth.RoleMailbox, box, true)
	_, m := signIn(t, h, box, subPassword)
	if m == nil {
		t.Fatal("sign-in failed")
	}
	if code, me := m.do("GET", "/api/v1/auth/me", nil); code != 200 || me["role"] != "mailbox" || me["username"] != box {
		t.Fatalf("me: %d %v", code, me)
	}

	// Forwarding: the account's other forwarders stay as they are.
	mailbox(e.alice, map[string]any{"action": "forwarder-save", "source": "sales@alice.example.test", "destinations": []string{"boss@corp.example"}})
	if code, out := m.do("POST", "/api/v1/sub/mailbox/forwarders", map[string]any{
		"forward_to": []string{"Me@Home.example", "me@home.example", box}, "keep_copy": true}); code != 200 {
		t.Fatalf("forward: %d %v", code, out)
	}
	sync := e.last(t, "manage-mail-entry")
	fwds, _ := json.Marshal(sync["Forwarders"])
	if sync["EntryAction"] != "sync-forwarders" ||
		!strings.Contains(string(fwds), `{"Destinations":["boss@corp.example"],"Source":"sales@alice.example.test"}`) ||
		!strings.Contains(string(fwds), `{"Destinations":["me@home.example","info@alice.example.test"],"Source":"info@alice.example.test"}`) {
		t.Fatalf("sync: %v", sync)
	}
	code, out := m.do("GET", "/api/v1/sub/mailbox", nil)
	if code != 200 || out["email"] != box || out["quota_mib"] != float64(1024) || out["keep_copy"] != true ||
		len(out["forward_to"].([]any)) != 1 || out["spam"].(map[string]any)["preset"] != "balanced" {
		t.Fatalf("mailbox: %d %v", code, out)
	}
	tooMany := make([]string, 11)
	for i := range tooMany {
		tooMany[i] = string(rune('a'+i)) + "@home.example"
	}
	for _, bad := range [][]string{{"not an address"}, {"x@y.example", "|/bin/sh"}, tooMany} {
		if code, _ := m.do("POST", "/api/v1/sub/mailbox/forwarders", map[string]any{"forward_to": bad}); code != 400 {
			t.Fatalf("forward to %v: %d", bad, code)
		}
	}
	if code, _ := m.do("POST", "/api/v1/sub/mailbox/forwarders", map[string]any{"forward_to": []string{}}); code != 200 {
		t.Fatal("stop forwarding")
	}
	if fwds, _ := json.Marshal(e.last(t, "manage-mail-entry")["Forwarders"]); strings.Contains(string(fwds), `"Source":"info@`) || !strings.Contains(string(fwds), "sales@") {
		t.Fatalf("after stopping: %s", fwds)
	}
	if _, out := m.do("GET", "/api/v1/sub/mailbox", nil); len(out["forward_to"].([]any)) != 0 || out["keep_copy"] != false {
		t.Fatalf("after stopping: %v", out)
	}

	// Filters and the autoreply, of this mailbox only.
	if code, out := m.do("POST", "/api/v1/sub/mailbox/filters", map[string]any{"filters": map[string]any{
		"Rules":     []map[string]string{{"Field": "subject", "Op": "contains", "Value": "invoice", "Action": "move", "Target": "Bills"}},
		"Autoreply": map[string]any{"Enabled": true, "Subject": "Away", "Message": "Back soon"},
	}}); code != 200 {
		t.Fatalf("filters: %d %v", code, out)
	}
	if f := e.last(t, "configure-mail-filters"); f["Email"] != box || f["Account"] != "alice" {
		t.Fatalf("filters went to %v", f)
	}
	if _, out := m.do("GET", "/api/v1/sub/mailbox", nil); len(out["filters"].(map[string]any)["Rules"].([]any)) != 1 {
		t.Fatalf("filters read back: %v", out)
	}
	if code, out := m.do("GET", "/api/v1/sub/mailbox/usage", nil); code != 200 || out["bytes"] != float64(5242880) || out["messages"] != float64(12) {
		t.Fatalf("usage: %d %v", code, out)
	}
	if u := e.last(t, "file-op"); u["Op"] != "usage" || u["Path"] != "mail/alice.example.test/info" || u["Account"] != "alice" {
		t.Fatalf("usage read %v", u)
	}

	// Its own password, which mail takes too. Its other sessions end.
	_, other := signIn(t, h, box, subPassword)
	for _, bad := range []map[string]any{
		{"current_password": "Wrong-password-1", "new_password": "New-mailbox-pass-2"},
		{"current_password": subPassword, "new_password": "short"},
	} {
		if code, _ := m.do("POST", "/api/v1/sub/password", bad); code != 403 && code != 400 {
			t.Fatalf("password %v: %d", bad, code)
		}
	}
	if code, out := m.do("POST", "/api/v1/sub/password", map[string]any{"current_password": subPassword, "new_password": "New-mailbox-pass-2"}); code != 200 {
		t.Fatalf("password: %d %v", code, out)
	}
	if p := e.last(t, "manage-mail-entry"); p["EntryAction"] != "upsert-mailbox" || p["Email"] != box ||
		!strings.HasPrefix(p["PasswordHash"].(string), "$6$") || p["QuotaMiB"] != float64(1024) {
		t.Fatalf("password went as %v", p)
	}
	if code, _ := m.do("GET", "/api/v1/auth/me", nil); code != 200 {
		t.Fatal("the session that changed the password ended")
	}
	gone(t, other, "another session after a password change")
	if code, _ := signIn(t, h, box, subPassword); code != 401 {
		t.Fatal("the old password still signs in")
	}
	// The owner setting the password ends its sessions; the login stays on.
	mailbox(e.alice, map[string]any{"action": "create", "email": box, "password": subPassword, "quota_mib": 1024})
	gone(t, m, "after the owner set the password")
	if _, m = signIn(t, h, box, subPassword); m == nil {
		t.Fatal("the owner's password does not sign in")
	}
	// Guessing the current password is limited, as for other logins.
	for range passwordTries - 1 {
		m.do("POST", "/api/v1/sub/password", map[string]any{"current_password": "guess-guess", "new_password": "New-mailbox-pass-3"})
	}
	if code, _ := m.do("POST", "/api/v1/sub/password", map[string]any{"current_password": subPassword, "new_password": "New-mailbox-pass-3"}); code != 429 {
		t.Fatalf("after %d wrong passwords: %d", passwordTries, code)
	}

	// Turned off: at once.
	e.turnOn(t, e.alice, panelauth.RoleMailbox, box, false)
	gone(t, m, "turned off")
	if code, _ := signIn(t, h, box, subPassword); code != 401 {
		t.Fatal("signed in while off")
	}
	// Suspended: at the next request, for good.
	e.turnOn(t, e.alice, panelauth.RoleMailbox, box, true)
	_, m = signIn(t, h, box, subPassword)
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Suspended = true
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	if code, _ := m.do("GET", "/api/v1/sub/mailbox", nil); code != 401 {
		t.Fatalf("suspended: %d", code)
	}
	if code, _ := signIn(t, h, box, subPassword); code != 403 {
		t.Fatalf("signed in while suspended: %d", code)
	}
	acct.Suspended = false
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	gone(t, m, "after the suspension")

	// A mailbox on a domain the account no longer has.
	mailbox(e.alice, map[string]any{"action": "create", "email": "news@shop.example.test", "password": subPassword})
	e.turnOn(t, e.alice, panelauth.RoleMailbox, "news@shop.example.test", true)
	_, news := signIn(t, h, "news@shop.example.test", subPassword)
	acct, _ = e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `[]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	if code, _ := news.do("GET", "/api/v1/sub/mailbox", nil); code != 401 {
		t.Fatalf("after its domain went: %d", code)
	}
	if code, _ := signIn(t, h, "news@shop.example.test", subPassword); code != 401 {
		t.Fatal("signed in without its domain")
	}

	// A deleted mailbox takes its login along.
	_, m = signIn(t, h, box, subPassword)
	mailbox(e.alice, map[string]any{"action": "delete", "email": box})
	gone(t, m, "mailbox deleted")
	if l := e.logins(t, e.alice)["mailbox "+box]; l != nil {
		t.Fatalf("still listed: %v", l)
	}
	// Audits name the kind of login.
	if a := e.audits(t, "login"); !slices.ContainsFunc(a, func(x panelauth.AuditEntry) bool { return x.Actor == box && x.Role == "mailbox" && x.Status == "ok" }) {
		t.Fatalf("audits: %+v", a)
	}
}

func TestFTPLogin(t *testing.T) {
	e := newSubEnv(t)
	h := e.srv.Handler()
	ctx := context.Background()
	const ftp = "deploy@alice.example.test"
	add := func(c *testClient, login, folder, password string) (int, map[string]any) {
		return c.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "add", "login": login,
			"password": password, "folder": folder, "quota_mib": 500})
	}

	if code, out := e.alice.do("GET", "/api/v1/ftp?account=alice", nil); code != 200 || len(out["ftp"].([]any)) != 0 || out["max"] != float64(2) {
		t.Fatalf("list: %d %v", code, out)
	}
	for _, bad := range []struct{ login, folder, password string }{
		{"deploy", "site", subPassword},
		{"deploy@bob.example.test", "site", subPassword},
		{"a+b@alice.example.test", "site", subPassword},
		{".x@alice.example.test", "site", subPassword},
		{ftp, "../etc", subPassword},
		{ftp, "site/./x", subPassword},
		{ftp, "site", "short"},
	} {
		if code, out := add(e.alice, bad.login, bad.folder, bad.password); code != 400 {
			t.Fatalf("add %+v: %d %v", bad, code, out)
		}
	}
	if code, out := add(e.alice, "Deploy@alice.example.test", "/public_html/shop/", subPassword); code != 200 {
		t.Fatalf("add: %d %v", code, out)
	}
	a := e.last(t, "manage-ftp-entry")
	if a["EntryAction"] != "add" || a["Login"] != ftp || a["RelHome"] != "public_html/shop" || a["QuotaMiB"] != float64(500) ||
		!strings.HasPrefix(a["PasswordHash"].(string), "$6$") || a["Generation"] != float64(5) {
		t.Fatalf("added as %v", a)
	}
	if mk := e.last(t, "file-op"); mk["Op"] != "mkdir" || mk["Path"] != "public_html/shop" {
		t.Fatalf("folder made as %v", mk)
	}
	if code, _ := add(e.alice, ftp, "site", subPassword); code != 409 {
		t.Fatal("added the same FTP account twice")
	}
	if code, out := add(e.alice, "site@shop.example.test", "", subPassword); code != 200 || e.last(t, "manage-ftp-entry")["RelHome"] != "." {
		t.Fatalf("whole home: %d %v", code, out)
	}
	if code, out := add(e.alice, "third@alice.example.test", "", subPassword); code != 409 || !strings.Contains(out["error"].(string), "plan") {
		t.Fatalf("past the plan's FTP accounts: %d %v", code, out)
	}

	// Another account's owner sees none of it.
	if _, err := e.auth.CreateUser(ctx, "bob", panelauth.RoleUser, "seller2", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	bob := login(t, h, "bob", "Password-1234!", "")
	if code, _ := bob.do("GET", "/api/v1/ftp?account=alice", nil); code != 403 {
		t.Fatal("bob listed alice's FTP accounts")
	}
	if code, _ := bob.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "delete", "login": ftp}); code != 403 {
		t.Fatal("bob deleted alice's FTP account")
	}

	// Its own login: the file manager inside its folder.
	e.turnOn(t, e.alice, panelauth.RoleFTP, ftp, true)
	_, f := signIn(t, h, ftp, subPassword)
	if f == nil {
		t.Fatal("sign-in failed")
	}
	if code, out := f.do("GET", "/api/v1/sub/ftp", nil); code != 200 || out["login"] != ftp || out["folder"] != "public_html/shop" || out["quota_mib"] != float64(500) {
		t.Fatalf("own FTP account: %d %v", code, out)
	}
	if code, out := f.do("GET", "/api/v1/files?account=bob&path=site", nil); code != 200 {
		t.Fatalf("files: %d %v", code, out)
	}
	if op := e.last(t, "file-op"); op["Account"] != "alice" || op["Owner"] != "seller1" || op["FtpLogin"] != ftp || op["Path"] != "site" {
		t.Fatalf("listed as %v", op)
	}
	if code, out := f.do("POST", "/api/v1/files/action", map[string]any{"account": "bob", "op": "delete", "path": "old.txt"}); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	if d := e.audits(t, "file-delete"); len(d) != 1 || d[0].Target != "alice:old.txt" || d[0].Role != "ftp" {
		t.Fatalf("audit: %+v", d)
	}
	if code, _ := f.do("POST", "/api/v1/files/write", map[string]any{"path": "a.txt", "content_b64": "aGk="}); code != 200 || e.last(t, "file-op")["FtpLogin"] != ftp {
		t.Fatal("write")
	}
	// Its plan leaves out the file manager: it stops, and cannot be turned on.
	e.setPlans(`{"plans":{"starter":{"MaxFtpAccounts":2,"DisabledFeatures":["files"]}}}`)
	if code, _ := f.do("GET", "/api/v1/sub/ftp", nil); code != 401 {
		t.Fatalf("without the file manager: %d", code)
	}
	if code, _ := e.alice.do("POST", "/api/v1/sublogins", map[string]any{"account": "alice", "kind": "ftp", "name": "site@shop.example.test", "enabled": true}); code != 409 {
		t.Fatalf("turned on without the file manager: %d", code)
	}
	e.setPlans(`{"plans":{"starter":{"MaxFtpAccounts":2,"DisabledFeatures":[]}}}`)

	// Its own password.
	_, f = signIn(t, h, ftp, subPassword)
	if code, out := f.do("POST", "/api/v1/sub/password", map[string]any{"current_password": subPassword, "new_password": "New-ftp-pass-2"}); code != 200 {
		t.Fatalf("password: %d %v", code, out)
	}
	if p := e.last(t, "manage-ftp-entry"); p["EntryAction"] != "set-password" || p["Login"] != ftp || !strings.HasPrefix(p["PasswordHash"].(string), "$6$") {
		t.Fatalf("password went as %v", p)
	}
	// The owner's: its sessions end, and the login stays on.
	if code, out := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "password", "login": ftp, "password": subPassword}); code != 200 {
		t.Fatalf("owner's password: %d %v", code, out)
	}
	gone(t, f, "after the owner set the password")
	if code, _ := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "password", "login": "nobody@alice.example.test", "password": subPassword}); code != 404 {
		t.Fatal("set the password of an FTP account that does not exist")
	}
	// A refused change keeps the panel's copy as it was.
	e.setRefuse("manage-ftp-entry")
	if code, _ := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "password", "login": ftp, "password": "Refused-pass-3"}); code != 400 {
		t.Fatal("refused change")
	}
	e.setRefuse("")
	if code, _ := signIn(t, h, ftp, "Refused-pass-3"); code != 401 {
		t.Fatal("a refused password signs in")
	}

	// Deleted: its login goes.
	_, f = signIn(t, h, ftp, subPassword)
	if code, out := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "delete", "login": ftp}); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	gone(t, f, "FTP account deleted")
	if l := e.logins(t, e.alice); l["ftp "+ftp] != nil || l["ftp site@shop.example.test"] == nil {
		t.Fatalf("listed: %v", l)
	}
	// A whole new list of FTP accounts drops the panel's passwords.
	if code, out := e.alice.do("POST", "/api/v1/services", map[string]any{"kind": "ftp", "account": "alice", "ftp": []any{}}); code != 200 {
		t.Fatalf("configure-ftp: %d %v", code, out)
	}
	if l := e.logins(t, e.alice); len(l) != 0 {
		t.Fatalf("listed after configure-ftp: %v", l)
	}
}

func TestSubLoginsGoWithTheirAccount(t *testing.T) {
	e := newSubEnv(t)
	h := e.srv.Handler()
	root := e.root(t)
	const box = "info@alice.example.test"
	if code, out := e.alice.do("POST", "/api/v1/email/mailbox", map[string]any{"action": "create", "account": "alice", "email": box, "password": subPassword}); code != 201 {
		t.Fatalf("mailbox: %d %v", code, out)
	}
	e.turnOn(t, root, panelauth.RoleMailbox, box, true)
	if code, out := root.do("GET", "/api/v1/sublogins", nil); code != 200 || len(out["logins"].([]any)) != 1 {
		t.Fatalf("root lists %d %v", code, out)
	}

	// Suspension ends its sessions, and resuming brings them not back.
	_, m := signIn(t, h, box, subPassword)
	for _, action := range []string{"suspend", "resume"} {
		if code, out := root.do("POST", "/api/v1/accounts/action", map[string]any{"account": "alice", "action": action}); code != 200 {
			t.Fatalf("%s: %d %v", action, code, out)
		}
	}
	gone(t, m, "suspended")

	// A migration into the account replaces its mailboxes; one the agent
	// refuses (the account is someone else's) changes nothing.
	migrate := func() int {
		code, _ := root.do("POST", "/api/v1/migrations/execute", map[string]any{
			"run_id": "run-1", "account": "alice", "owner": "seller1", "source_product": "cpanel",
			"operations": []any{
				map[string]any{"Action": "create-account", "Account": "alice", "Owner": "seller1", "Domain": "alice.example.test", "Plan": "starter", "Generation": 9},
				map[string]any{"Action": "configure-mail", "Account": "alice", "Owner": "seller1", "Generation": 10},
			},
		})
		return code
	}
	e.setRefuse("create-account")
	if code := migrate(); code != 400 {
		t.Fatalf("refused migration: %d", code)
	}
	if len(e.logins(t, root)) != 1 {
		t.Fatal("a refused migration dropped the logins")
	}
	e.setRefuse("")
	if code := migrate(); code != 200 {
		t.Fatalf("migration: %d", code)
	}
	if l := e.logins(t, root); len(l) != 0 {
		t.Fatalf("after the migration: %v", l)
	}

	// Termination drops them all; a later account of the same name starts
	// without them.
	if code, out := root.do("POST", "/api/v1/email/mailbox", map[string]any{"action": "create", "account": "alice", "email": box, "password": subPassword}); code != 201 {
		t.Fatalf("mailbox: %d %v", code, out)
	}
	e.turnOn(t, root, panelauth.RoleMailbox, box, true)
	_, m = signIn(t, h, box, subPassword)
	if code, out := root.do("POST", "/api/v1/accounts/action", map[string]any{"account": "alice", "action": "terminate"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	gone(t, m, "terminated")
	if all, _ := e.auth.ListSubLogins(context.Background(), ""); len(all) != 0 {
		t.Fatalf("after termination: %+v", all)
	}
}
