package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
	"github.com/coco-panel/cocopanel/internal/panelauth/passkeytest"
)

// The test requests' host is example.com, as nginx passes it: no port.
const panelPage = "https://example.com:2083"

type passkeyEnv struct {
	t      *testing.T
	auth   *panelauth.Store
	srv    *Server
	h      http.Handler
	events bytes.Buffer
	mu     sync.Mutex
	mails  []string
}

func newPasskeyEnv(t *testing.T) *passkeyEnv {
	t.Helper()
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	e := &passkeyEnv{t: t, auth: auth}
	ctx := context.Background()
	for name, role := range map[string]string{"alice": panelauth.RoleUser, "bob": panelauth.RoleUser, "boss": panelauth.RoleAdmin} {
		if _, err := auth.CreateUser(ctx, name, role, "root", "Password-1234!", ""); err != nil {
			t.Fatal(err)
		}
	}
	_ = auth.SetUserEmail(ctx, "alice", "owner@alice.example.test")
	e.srv, err = NewServer(Config{Auth: auth, AgentSocket: "/run/coco-agent.sock", AuthEvents: &e.events,
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m struct{ Action, Body string }
			_ = json.Unmarshal(b, &m)
			if m.Action == "send-alert-mail" {
				e.mu.Lock()
				e.mails = append(e.mails, m.Body)
				e.mu.Unlock()
			}
			return agentclient.Response{OK: true}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	e.h = e.srv.Handler()
	return e
}

// post sends a request without a session, from an address and to a host.
func (e *passkeyEnv) post(path string, body any, addr, host string) (*httptest.ResponseRecorder, map[string]any) {
	e.t.Helper()
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(body)
	r := httptest.NewRequest("POST", path, &b)
	r.RemoteAddr = addr
	if host != "" {
		r.Host = host
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func (e *passkeyEnv) add(c *testClient, d *passkeytest.Device, name string) map[string]any {
	e.t.Helper()
	code, ask := c.do("POST", "/api/v1/auth/passkeys/start", map[string]any{"current_password": "Password-1234!"})
	if code != 200 {
		e.t.Fatalf("start: %d %v", code, ask)
	}
	cred, err := d.Create(ask["publicKey"])
	if err != nil {
		e.t.Fatal(err)
	}
	code, out := c.do("POST", "/api/v1/auth/passkeys", map[string]any{"name": name, "ceremony": ask["ceremony"], "credential": cred})
	if code != 201 {
		e.t.Fatalf("add: %d %v", code, out)
	}
	return out["passkey"].(map[string]any)
}

func (e *passkeyEnv) signIn(d *passkeytest.Device, addr string) (*httptest.ResponseRecorder, map[string]any) {
	e.t.Helper()
	w, ask := e.post("/api/v1/auth/passkey/start", map[string]any{}, addr, "")
	if w.Code != 200 {
		e.t.Fatalf("start: %d %v", w.Code, ask)
	}
	cred, err := d.Get(ask["publicKey"])
	if err != nil {
		e.t.Fatal(err)
	}
	return e.post("/api/v1/auth/passkey/login", map[string]any{"ceremony": ask["ceremony"], "credential": cred}, addr, "")
}

func (e *passkeyEnv) lastEvent() string {
	lines := strings.Split(strings.TrimSpace(e.events.String()), "\n")
	return lines[len(lines)-1]
}

func TestPasskeysOverHTTP(t *testing.T) {
	e := newPasskeyEnv(t)
	alice := login(t, e.h, "alice", "Password-1234!", "")
	phone := &passkeytest.Device{Origin: panelPage}

	// What the browser is asked for: a key that knows its login, on a device
	// that checks its owner.
	code, ask := alice.do("POST", "/api/v1/auth/passkeys/start", map[string]any{"current_password": "Password-1234!"})
	pk, _ := ask["publicKey"].(map[string]any)
	if code != 200 || pk["rp"].(map[string]any)["id"] != "example.com" || pk["user"].(map[string]any)["name"] != "alice" {
		t.Fatalf("start: %d %v", code, ask)
	}
	if sel := pk["authenticatorSelection"].(map[string]any); sel["userVerification"] != "required" || sel["residentKey"] != "required" {
		t.Fatalf("selection %v", sel)
	}
	if strings.Contains(ask["ceremony"].(string), pk["challenge"].(string)) {
		t.Fatal("the ceremony is not sealed")
	}
	key := e.add(alice, phone, "Phone")
	if key["name"] != "Phone" || key["host"] != "example.com" || key["last_used_at"] != float64(0) {
		t.Fatalf("added %v", key)
	}

	w, out := e.signIn(phone, "203.0.113.5:1")
	if w.Code != 200 || out["username"] != "alice" || out["role"] != panelauth.RoleUser || out["mfa_setup_required"] != false || len(w.Result().Cookies()) != 1 {
		t.Fatalf("sign-in: %d %v", w.Code, out)
	}
	if e.lastEvent() != "auth-success ip=203.0.113.5 user=alice" {
		t.Fatalf("guard got %q", e.lastEvent())
	}
	ck := w.Result().Cookies()[0]
	if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie %v", ck)
	}
	c := &testClient{t: t, h: e.h, cookie: ck, csrf: out["csrf_token"].(string)}
	code, out = c.do("GET", "/api/v1/auth/passkeys", nil)
	list, _ := out["passkeys"].([]any)
	if code != 200 || len(list) != 1 || list[0].(map[string]any)["last_used_at"] == float64(0) {
		t.Fatalf("list: %d %v", code, out)
	}
	if body, _ := json.Marshal(out); strings.Contains(string(body), "record") || strings.Contains(string(body), "credential") {
		t.Fatalf("the list says too much: %s", body)
	}

	// From a new network the owner is told, and told what a new password
	// does not do.
	w, out = e.signIn(phone, "198.51.100.7:1")
	e.srv.notices.wg.Wait()
	if w.Code != 200 || len(e.mails) != 1 || !strings.Contains(e.mails[0], "signed in to with a passkey") ||
		!strings.Contains(e.mails[0], "198.51.100.7") || !strings.Contains(e.mails[0], "remove the passkeys") {
		t.Fatalf("sign-in from elsewhere: %d %v, mails %q", w.Code, out, e.mails)
	}

	// Rename and remove: one's own only.
	bob := login(t, e.h, "bob", "Password-1234!", "")
	for _, action := range []string{"rename", "delete"} {
		if code, out := bob.do("POST", "/api/v1/auth/passkeys/action", map[string]any{"action": action, "id": key["id"], "name": "Mine"}); code != 404 {
			t.Fatalf("bob's %s: %d %v", action, code, out)
		}
	}
	if code, out := c.do("POST", "/api/v1/auth/passkeys/action", map[string]any{"action": "rename", "id": key["id"], "name": "<b>"}); code != 400 {
		t.Fatalf("a bad name: %d %v", code, out)
	}
	if code, out := c.do("POST", "/api/v1/auth/passkeys/action", map[string]any{"action": "sell", "id": key["id"]}); code != 400 {
		t.Fatalf("unknown action: %d %v", code, out)
	}
	for _, action := range []string{"rename", "delete"} {
		if code, out := c.do("POST", "/api/v1/auth/passkeys/action", map[string]any{"action": action, "id": key["id"], "name": "Old phone"}); code != 200 {
			t.Fatalf("%s: %d %v", action, code, out)
		}
	}
	w, out = e.signIn(phone, "203.0.113.5:1")
	if w.Code != 401 || len(w.Result().Cookies()) != 0 || e.lastEvent() != "auth-failure ip=203.0.113.5 user=-" {
		t.Fatalf("after removing: %d %v, guard got %q", w.Code, out, e.lastEvent())
	}
}

func TestAddingAPasskeyIsGuarded(t *testing.T) {
	e := newPasskeyEnv(t)
	ctx := context.Background()
	alice := login(t, e.h, "alice", "Password-1234!", "")
	start := func(c *testClient, pass string) int {
		t.Helper()
		code, out := c.do("POST", "/api/v1/auth/passkeys/start", map[string]any{"current_password": pass})
		if code != 200 && (out["ceremony"] != nil || out["publicKey"] != nil) {
			t.Fatalf("a refusal with a challenge: %v", out)
		}
		return code
	}

	// Not without the CSRF token, nor with an API token.
	plain := &testClient{t: t, h: e.h, cookie: alice.cookie, csrf: "wrong"}
	if code := start(plain, "Password-1234!"); code != 403 {
		t.Fatalf("without CSRF token: %d", code)
	}
	code, tok := alice.do("POST", "/api/v1/tokens", map[string]any{"name": "ci"})
	if code != 201 {
		t.Fatalf("token: %d %v", code, tok)
	}
	le := &loginEnv{h: e.h}
	for _, r := range [][2]string{{"GET", "/api/v1/auth/passkeys"}, {"POST", "/api/v1/auth/passkeys/start"},
		{"POST", "/api/v1/auth/passkeys"}, {"POST", "/api/v1/auth/passkeys/action"}} {
		if code, out := le.bearer(tok["token"].(string), r[0], r[1], map[string]any{}, here); code != 403 {
			t.Fatalf("API token, %s %s: %d %v", r[0], r[1], code, out)
		}
	}

	// An admin without 2FA sets that up first: a password alone must not be
	// enough to add a second way in.
	boss := login(t, e.h, "boss", "Password-1234!", "")
	if code := start(boss, "Password-1234!"); code != 403 {
		t.Fatalf("an admin without 2FA: %d", code)
	}

	// Under an address there are no passkeys, and the answer says why.
	for _, host := range []string{"203.0.113.9", "203.0.113.9:2083", "[2001:db8::1]:2083"} {
		if w, out := e.post("/api/v1/auth/passkey/start", map[string]any{}, here, host); w.Code != 400 || out["error"] != panelauth.ErrPasskeyHost.Error() {
			t.Fatalf("host %s: %d %v", host, w.Code, out)
		}
	}
	if w, out := e.post("/api/v1/auth/passkey/start", map[string]any{}, here, "Panel.Example.Test:2087"); w.Code != 200 ||
		out["publicKey"].(map[string]any)["rpId"] != "panel.example.test" {
		t.Fatalf("a host with a port: %d %v", w.Code, out)
	}

	// A device that did not check its owner: the session goes on.
	code, ask := alice.do("POST", "/api/v1/auth/passkeys/start", map[string]any{"current_password": "Password-1234!"})
	cred, err := (&passkeytest.Device{Origin: panelPage, SkipUserCheck: true}).Create(ask["publicKey"])
	if code != 200 || err != nil {
		t.Fatalf("start: %d %v", code, err)
	}
	if code, out := alice.do("POST", "/api/v1/auth/passkeys", map[string]any{"name": "Key", "ceremony": ask["ceremony"], "credential": cred}); code != 400 {
		t.Fatalf("no user check: %d %v", code, out)
	}

	// A stolen session cannot guess the password this way.
	for i := range passwordTries {
		if code := start(alice, "guess"); code != 403 {
			t.Fatalf("guess %d: %d", i, code)
		}
	}
	if code := start(alice, "Password-1234!"); code != 429 {
		t.Fatalf("after %d guesses: %d", passwordTries, code)
	}
	if n, err := e.auth.CountRecentDenied(ctx, "alice", "password-check", time.Now().Add(-time.Minute)); err != nil || n != passwordTries {
		t.Fatalf("%d guesses in the audit log, %v", n, err)
	}
}

// The panel's addresses here are the ones the management web server has.
func TestPanelPortsMatchNginx(t *testing.T) {
	conf, err := os.ReadFile("../../deploy/nginx/coco-management.conf")
	if err != nil {
		t.Fatal(err)
	}
	server, _, ok := strings.Cut(string(conf), "client_max_body_size 4m;")
	if !ok {
		t.Fatal("cannot find the panel's server block")
	}
	server = server[strings.LastIndex(server, "server {"):]
	var ports []string
	for line := range strings.Lines(server) {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) > 2 && f[0] == "listen" && !strings.HasPrefix(f[1], "[") && f[2] == "ssl" {
			ports = append(ports, f[1])
		}
	}
	if len(ports) != len(panelPorts) {
		t.Fatalf("nginx serves the panel on %v, passkeys work on %v", ports, panelPorts)
	}
	for _, p := range panelPorts {
		if !strings.Contains(server, "listen "+p+" ssl") {
			t.Errorf("nginx does not serve the panel on %s", p)
		}
	}
}
