package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

type loginEnv struct {
	auth *panelauth.Store
	h    http.Handler
	mu   sync.Mutex
	sent []map[string]any
	// secrets of the 2FA logins, by name
	secrets map[string]string
}

func newLoginEnv(t *testing.T) *loginEnv {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	e := &loginEnv{auth: auth, secrets: map[string]string{}}
	for _, u := range []struct{ name, role, owner string }{{"root", panelauth.RoleAdmin, "root"}, {"seller1", panelauth.RoleReseller, "seller1"}} {
		sec, err := auth.CreateUser(ctx, u.name, u.role, u.owner, "Password-1234!", "")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := panelauth.ComputeTOTP(sec, time.Now())
		if err := auth.EnableTOTP(ctx, u.name, code); err != nil {
			t.Fatal(err)
		}
		e.secrets[u.name] = sec
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "bob", Owner: "seller2"}, {Account: "erin", Owner: "seller1"}} {
		a.Domain, a.Plan, a.Shell, a.Gen, a.Domains = a.Account+".example.test", "starter", "sftp", 3, "[]"
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	srv, err := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock",
		ReserveID: func(context.Context, string, string, string) (uint32, uint32, error) { return 40020, 100020, nil },
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			e.mu.Lock()
			e.sent = append(e.sent, m)
			e.mu.Unlock()
			return agentclient.Response{OK: true, Account: &agentclient.AccountSummary{Account: "x", Status: "active"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = srv.Handler()
	return e
}

// signIn logs a 2FA login in with a code from the next time step.
func (e *loginEnv) signIn(t *testing.T, name string) *testClient {
	code, _ := panelauth.ComputeTOTP(e.secrets[name], time.Now().Add(30*time.Second))
	return login(t, e.h, name, "Password-1234!", code)
}

func (e *loginEnv) calls(action string) []map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []map[string]any
	for _, m := range e.sent {
		if m["Action"] == action {
			out = append(out, m)
		}
	}
	return out
}

// tryLogin returns the status of a password login from addr.
func (e *loginEnv) tryLogin(user, pass, addr string) (int, string) {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(map[string]string{"username": user, "password": pass})
	req := httptest.NewRequest("POST", "/api/v1/auth/login", &buf)
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// bearer sends a request with an API token from addr.
func (e *loginEnv) bearer(token, method, path string, body any, addr string) (int, map[string]any) {
	var b bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequest(method, path, &b)
	r.RemoteAddr = addr
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

const here = "203.0.113.5:1"

func TestAccountLoginLifecycle(t *testing.T) {
	e := newLoginEnv(t)
	ctx := context.Background()
	seller := e.signIn(t, "seller1")

	// A new account gets its login, with the account's password.
	code, out := seller.do("POST", "/api/v1/accounts", map[string]any{"account": "carol", "domain": "carol.example.test", "plan": "starter", "password": "Carol-pass-1"})
	if code != 201 || out["login"] != true {
		t.Fatalf("create: %d %v", code, out)
	}
	u, err := e.auth.GetUser(ctx, "carol")
	if err != nil || u.Role != panelauth.RoleUser || u.Owner != "seller1" {
		t.Fatalf("login: %+v %v", u, err)
	}
	c1 := login(t, e.h, "carol", "Carol-pass-1", "")
	c2 := login(t, e.h, "carol", "Carol-pass-1", "")
	if code, out := c1.do("GET", "/api/v1/users", nil); code != 200 || len(out["users"].([]any)) != 1 {
		t.Fatalf("a user sees only itself: %d %v", code, out)
	}

	// Changing one's own password needs the current one; it also changes the
	// SSH/FTP password and ends the other sessions.
	if code, _ := c1.do("POST", "/api/v1/users/password", map[string]any{"current_password": "wrong-password", "new_password": "Carol-pass-2"}); code != 403 {
		t.Fatalf("wrong current password: %d", code)
	}
	if code, out := c1.do("POST", "/api/v1/users/password", map[string]any{"current_password": "Carol-pass-1", "new_password": "Carol-pass-2"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	if sets := e.calls("set-password"); len(sets) != 1 || sets[0]["Account"] != "carol" || sets[0]["Generation"] != float64(2) {
		t.Fatalf("system password: %v", sets)
	}
	if code, _ := c1.do("GET", "/api/v1/auth/me", nil); code != 200 {
		t.Fatal("the session that changed the password must stay")
	}
	if code, _ := c2.do("GET", "/api/v1/auth/me", nil); code != 401 {
		t.Fatalf("another session survived a password change: %d", code)
	}
	if code, _ := e.tryLogin("carol", "Carol-pass-1", here); code != 401 {
		t.Fatalf("old password: %d", code)
	}
	// The old account action needs the current password from a user too.
	if code, _ := c1.do("POST", "/api/v1/accounts/action", map[string]any{"action": "set-password", "account": "carol", "password": "Carol-pass-3"}); code != 403 {
		t.Fatalf("set-password without the current one: %d", code)
	}
	// Guessing the current password is limited.
	for range passwordTries - 1 {
		c1.do("POST", "/api/v1/users/password", map[string]any{"current_password": "guess-guess", "new_password": "Carol-pass-9"})
	}
	if code, _ := c1.do("POST", "/api/v1/users/password", map[string]any{"current_password": "Carol-pass-2", "new_password": "Carol-pass-9"}); code != 429 {
		t.Fatalf("guesses are not limited: %d", code)
	}

	// The reseller sets it without the old one, through the account action.
	if code, _ := seller.do("POST", "/api/v1/accounts/action", map[string]any{"action": "set-password", "account": "carol", "password": "Carol-pass-4"}); code != 200 {
		t.Fatal("reseller set-password")
	}
	if code, _ := e.tryLogin("carol", "Carol-pass-4", here); code != 200 {
		t.Fatalf("the panel login did not follow the account password: %d", code)
	}

	// Suspension ends sessions and blocks logins; resuming allows them again.
	if code, _ := seller.do("POST", "/api/v1/accounts/action", map[string]any{"action": "suspend", "account": "carol"}); code != 200 {
		t.Fatal("suspend")
	}
	if code, _ := c1.do("GET", "/api/v1/auth/me", nil); code != 401 {
		t.Fatalf("a suspended account kept its session: %d", code)
	}
	if code, body := e.tryLogin("carol", "Carol-pass-4", here); code != 403 || !strings.Contains(body, "suspended") {
		t.Fatalf("suspended login: %d %s", code, body)
	}
	seller.do("POST", "/api/v1/accounts/action", map[string]any{"action": "resume", "account": "carol"})
	if code, _ := e.tryLogin("carol", "Carol-pass-4", here); code != 200 {
		t.Fatalf("resumed login: %d", code)
	}

	// Termination removes the login.
	if code, _ := seller.do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "carol"}); code != 200 {
		t.Fatal("terminate")
	}
	if _, err := e.auth.GetUser(ctx, "carol"); !errors.Is(err, panelauth.ErrUnknownUser) {
		t.Fatalf("the login outlived its account: %v", err)
	}

	// An account cannot take a reseller's name.
	root := e.signIn(t, "root")
	if code, _ := root.do("POST", "/api/v1/users", map[string]any{"username": "dave", "role": "reseller", "password": "Dave-pass-123"}); code != 201 {
		t.Fatal("create reseller")
	}
	if code, _ := seller.do("POST", "/api/v1/accounts", map[string]any{"account": "dave", "domain": "dave.example.test", "plan": "starter", "password": "Other-pass-1"}); code != 409 {
		t.Fatalf("an account took a reseller's name: %d", code)
	}
}

func TestManagingLogins(t *testing.T) {
	e := newLoginEnv(t)
	ctx := context.Background()
	root := e.signIn(t, "root")
	seller := e.signIn(t, "seller1")

	for _, bad := range []map[string]any{
		{"username": "Bad-Name", "role": "reseller", "password": "Password-123"},
		{"username": "root", "role": "reseller", "password": "Password-123"},
		{"username": "seller9", "role": "boss", "password": "Password-123"},
		{"username": "seller9", "role": "reseller", "password": "short"},
		{"username": "seller9", "role": "reseller", "password": "Password-123", "allow_cidr": "nope"},
		{"username": "nobody", "role": "user", "password": "Password-123"},
	} {
		if code, out := root.do("POST", "/api/v1/users", bad); code < 400 {
			t.Fatalf("%v accepted: %d %v", bad, code, out)
		}
	}
	if code, _ := root.do("POST", "/api/v1/users", map[string]any{"username": "seller1", "role": "reseller", "password": "Password-123"}); code != 409 {
		t.Fatal("a taken name was accepted")
	}
	if code, _ := root.do("POST", "/api/v1/users", map[string]any{"username": "erin", "role": "reseller", "password": "Password-123"}); code != 409 {
		t.Fatal("a reseller took an account's name")
	}
	if code, out := root.do("POST", "/api/v1/users", map[string]any{"username": "seller3", "role": "reseller", "password": "Seller3-pass"}); code != 201 || out["owner"] != "seller3" {
		t.Fatalf("create reseller: %d %v", code, out)
	}
	// A new reseller must set up 2FA before anything else.
	s3 := login(t, e.h, "seller3", "Seller3-pass", "")
	if code, _ := s3.do("GET", "/api/v1/accounts", nil); code != 403 {
		t.Fatalf("a reseller without 2FA: %d", code)
	}

	// Resellers manage only their own accounts' logins.
	if code, _ := seller.do("POST", "/api/v1/users", map[string]any{"username": "seller4", "role": "reseller", "password": "Password-123"}); code != 403 {
		t.Fatal("a reseller made a reseller")
	}
	if code, _ := seller.do("POST", "/api/v1/users", map[string]any{"username": "bob", "role": "user", "password": "Password-123"}); code != 403 {
		t.Fatal("a reseller made a login for another reseller's account")
	}
	if code, out := seller.do("POST", "/api/v1/users", map[string]any{"username": "erin", "role": "user", "password": "Erin-pass-1"}); code != 201 {
		t.Fatalf("account login: %d %v", code, out)
	}
	if sets := e.calls("set-password"); len(sets) != 1 || sets[0]["Account"] != "erin" {
		t.Fatalf("the account login must set the account's password too: %v", sets)
	}
	_, out := seller.do("GET", "/api/v1/users", nil)
	if users := out["users"].([]any); len(users) != 2 { // seller1 and erin
		t.Fatalf("reseller's logins: %v", users)
	}
	_, out = root.do("GET", "/api/v1/users", nil)
	if users := out["users"].([]any); len(users) != 4 {
		t.Fatalf("admin's logins: %v", users)
	}
	if code, _ := seller.do("POST", "/api/v1/users/action", map[string]any{"username": "root", "action": "unlock"}); code != 403 {
		t.Fatal("a reseller managed an admin")
	}

	// An address allow-list keeps a login to one network.
	if code, _ := seller.do("POST", "/api/v1/users/action", map[string]any{"username": "erin", "action": "allow-cidr", "allow_cidr": "198.51.100.0/24"}); code != 200 {
		t.Fatal("allow-cidr")
	}
	if code, _ := e.tryLogin("erin", "Erin-pass-1", here); code != 401 {
		t.Fatalf("login from outside the allow-list: %d", code)
	}
	if code, _ := e.tryLogin("erin", "Erin-pass-1", "198.51.100.7:1"); code != 200 {
		t.Fatalf("login from inside the allow-list: %d", code)
	}
	seller.do("POST", "/api/v1/users/action", map[string]any{"username": "erin", "action": "allow-cidr", "allow_cidr": ""})

	// Locked out after wrong passwords, then unlocked.
	for range 5 {
		e.tryLogin("erin", "wrong-password", here)
	}
	if u, _ := e.auth.GetUser(ctx, "erin"); !u.Locked {
		t.Fatal("not locked")
	}
	seller.do("POST", "/api/v1/users/action", map[string]any{"username": "erin", "action": "unlock"})
	if code, _ := e.tryLogin("erin", "Erin-pass-1", here); code != 200 {
		t.Fatalf("after unlock: %d", code)
	}

	// Admins reset 2FA and end sessions; nobody deletes their own login.
	if code, _ := root.do("POST", "/api/v1/users/action", map[string]any{"username": "seller1", "action": "reset-2fa"}); code != 200 {
		t.Fatal("reset-2fa")
	}
	if code, _ := seller.do("GET", "/api/v1/accounts", nil); code != 401 {
		t.Fatalf("a 2FA reset must end the sessions: %d", code)
	}
	if u, _ := e.auth.GetUser(ctx, "seller1"); u.TwoFactor {
		t.Fatal("2FA still on")
	}
	if code, _ := root.do("POST", "/api/v1/users/action", map[string]any{"username": "root", "action": "delete"}); code != 400 {
		t.Fatal("an admin deleted its own login")
	}
	if code, _ := root.do("POST", "/api/v1/users/action", map[string]any{"username": "erin", "action": "delete"}); code != 200 {
		t.Fatal("delete")
	}
	if _, err := e.auth.GetUser(ctx, "erin"); !errors.Is(err, panelauth.ErrUnknownUser) {
		t.Fatal("not deleted")
	}
	// Admins may reset any password without the old one.
	if code, _ := root.do("POST", "/api/v1/users/password", map[string]any{"username": "seller3", "new_password": "Seller3-new!"}); code != 200 {
		t.Fatal("admin password reset")
	}
	if code, _ := e.tryLogin("seller3", "Seller3-new!", here); code != 200 {
		t.Fatal("new reseller password")
	}
}

func TestLoginLinks(t *testing.T) {
	e := newLoginEnv(t)
	ctx := context.Background()
	if err := e.auth.UpsertAccountLogin(ctx, "erin", "seller1", "Erin-pass-1"); err != nil {
		t.Fatal(err)
	}
	if err := e.auth.UpsertAccountLogin(ctx, "bob", "seller2", "Bob-pass-11"); err != nil {
		t.Fatal(err)
	}
	seller := e.signIn(t, "seller1")
	root := e.signIn(t, "root")
	for _, who := range []string{"bob", "root", "seller1"} {
		if code, _ := seller.do("POST", "/api/v1/users/login-link", map[string]any{"username": who}); code != 403 {
			t.Fatalf("a reseller made a link for %s: %d", who, code)
		}
	}
	if code, _ := root.do("POST", "/api/v1/users/login-link", map[string]any{"username": "root"}); code != 403 {
		t.Fatal("a link for an admin")
	}
	open := func(path string) (int, *http.Cookie) {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = here
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		cs := rec.Result().Cookies()
		if len(cs) == 0 {
			return rec.Code, nil
		}
		return rec.Code, cs[0]
	}
	code, out := seller.do("POST", "/api/v1/users/login-link", map[string]any{"username": "erin"})
	path, _ := out["path"].(string)
	if code != 200 || !strings.HasPrefix(path, "/api/v1/auth/link?t=") {
		t.Fatalf("link: %d %v", code, out)
	}
	status, cookie := open(path)
	if status != http.StatusSeeOther || cookie == nil {
		t.Fatalf("use: %d", status)
	}
	as := &testClient{t: t, h: e.h, cookie: cookie}
	if code, me := as.do("GET", "/api/v1/auth/me", nil); code != 200 || me["username"] != "erin" || me["via"] != "seller1" {
		t.Fatalf("session: %d %v", code, me)
	}
	if status, _ := open(path); status != 401 {
		t.Fatalf("a link worked twice: %d", status)
	}
	// Expired links and suspended accounts do not open.
	old, _ := e.auth.CreateLoginLink(ctx, "erin", "seller1", time.Now().Add(-2*time.Minute))
	if status, _ := open("/api/v1/auth/link?t=" + old); status != 401 {
		t.Fatalf("expired link: %d", status)
	}
	acct, _ := e.auth.GetManagedAccount(ctx, "erin")
	acct.Suspended = true
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	_, out = seller.do("POST", "/api/v1/users/login-link", map[string]any{"username": "erin"})
	if status, _ := open(out["path"].(string)); status != 403 {
		t.Fatalf("suspended account: %d", status)
	}
	// The login's own address allow-list applies.
	acct.Suspended = false
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	_ = e.auth.SetAllowCIDR(ctx, "erin", "198.51.100.0/24")
	_, out = root.do("POST", "/api/v1/users/login-link", map[string]any{"username": "erin"})
	if status, _ := open(out["path"].(string)); status != 401 {
		t.Fatalf("allow-list ignored: %d", status)
	}
}

func TestAPITokens(t *testing.T) {
	e := newLoginEnv(t)
	ctx := context.Background()
	seller := e.signIn(t, "seller1")

	code, out := seller.do("POST", "/api/v1/tokens", map[string]any{"name": "billing"})
	tok, _ := out["token"].(string)
	if code != 201 || !strings.HasPrefix(tok, "adios_") {
		t.Fatalf("create: %d %v", code, out)
	}
	if code, _ := seller.do("POST", "/api/v1/tokens", map[string]any{"name": "billing"}); code != 400 {
		t.Fatal("a duplicate name was accepted")
	}
	_, out = seller.do("GET", "/api/v1/tokens", nil)
	raw, _ := json.Marshal(out)
	if !strings.Contains(string(raw), `"billing"`) || strings.Contains(string(raw), tok) {
		t.Fatalf("list: %s", raw)
	}

	// The token acts as the reseller, without a CSRF token.
	if code, out := e.bearer(tok, "GET", "/api/v1/accounts", nil, here); code != 200 || len(out["accounts"].([]any)) != 1 {
		t.Fatalf("list accounts: %d %v", code, out)
	}
	if code, out := e.bearer(tok, "POST", "/api/v1/accounts/action", map[string]any{"action": "suspend", "account": "erin"}, here); code != 200 {
		t.Fatalf("write with a token: %d %v", code, out)
	}
	if code, _ := e.bearer(tok, "POST", "/api/v1/accounts/action", map[string]any{"action": "suspend", "account": "bob"}, here); code != 403 {
		t.Fatal("a token left its login's scope")
	}
	// Never: tokens, passwords, sign-in.
	for _, p := range []string{"/api/v1/tokens", "/api/v1/users/password", "/api/v1/auth/me"} {
		method := "POST"
		if p == "/api/v1/auth/me" {
			method = "GET"
		}
		if code, _ := e.bearer(tok, method, p, map[string]any{"name": "x"}, here); code != 403 {
			t.Fatalf("%s with a token: %d", p, code)
		}
	}

	// Read-only tokens read; limited tokens stay in their network.
	_, out = seller.do("POST", "/api/v1/tokens", map[string]any{"name": "monitor", "read_only": true, "allow_cidr": "203.0.113.0/24"})
	ro := out["token"].(string)
	if code, _ := e.bearer(ro, "GET", "/api/v1/accounts", nil, here); code != 200 {
		t.Fatal("read-only read")
	}
	if code, out := e.bearer(ro, "POST", "/api/v1/accounts/action", map[string]any{"action": "resume", "account": "erin"}, here); code != 403 || !strings.Contains(out["error"].(string), "read-only") {
		t.Fatalf("read-only write: %d %v", code, out)
	}
	if code, _ := e.bearer(ro, "GET", "/api/v1/accounts", nil, "198.51.100.7:1"); code != 401 {
		t.Fatal("a token outside its network")
	}

	// A manager can revoke all of a login's tokens.
	root := e.signIn(t, "root")
	if code, _ := root.do("POST", "/api/v1/users/action", map[string]any{"username": "seller1", "action": "revoke-tokens"}); code != 200 {
		t.Fatal("revoke-tokens")
	}
	if code, _ := e.bearer(ro, "GET", "/api/v1/accounts", nil, here); code != 401 {
		t.Fatal("a token survived revoke-tokens")
	}
	if toks, _ := e.auth.ListAPITokens(ctx, "seller1"); len(toks) != 0 {
		t.Fatalf("tokens left: %v", toks)
	}
	if code, _ := seller.do("POST", "/api/v1/tokens", map[string]any{"name": "billing"}); code != 201 {
		t.Fatal("a revoked name can be used again")
	}

	// Revoked, expired and made-up tokens fail.
	if code, _ := seller.do("POST", "/api/v1/tokens/revoke", map[string]any{"name": "billing"}); code != 200 {
		t.Fatal("revoke")
	}
	if code, _ := e.bearer(tok, "GET", "/api/v1/accounts", nil, here); code != 401 {
		t.Fatal("a revoked token works")
	}
	expired, err := e.auth.CreateAPIToken(ctx, "seller1", "old", false, "", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{expired, "adios_madeup", "nope"} {
		if code, _ := e.bearer(bad, "GET", "/api/v1/accounts", nil, here); code != 401 {
			t.Fatalf("token %q: %d", bad, code)
		}
	}

	// A suspended account's tokens stop; a deleted login's tokens are gone.
	if err := e.auth.UpsertAccountLogin(ctx, "erin", "seller1", "Erin-pass-1"); err != nil {
		t.Fatal(err)
	}
	userTok, err := e.auth.CreateAPIToken(ctx, "erin", "deploy", false, "", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := e.bearer(userTok, "GET", "/api/v1/accounts", nil, here); code != 403 { // erin is suspended above
		t.Fatalf("suspended account's token: %d", code)
	}
	_ = e.auth.DeleteUser(ctx, "erin")
	if code, _ := e.bearer(userTok, "GET", "/api/v1/accounts", nil, here); code != 401 {
		t.Fatal("a deleted login's token works")
	}
	for i := range panelauth.MaxAPITokens {
		if _, err := e.auth.CreateAPIToken(ctx, "seller1", "t"+string(rune('a'+i)), false, "", time.Now().Add(time.Hour)); err != nil {
			if i < panelauth.MaxAPITokens-1 { // "monitor" already counts
				t.Fatalf("token %d: %v", i, err)
			}
		}
	}
	if _, err := e.auth.CreateAPIToken(ctx, "seller1", "toomany", false, "", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("no limit on tokens")
	}
}
