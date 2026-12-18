package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func TestLoginAlerts(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	var mu sync.Mutex
	var mails []map[string]any
	mailDown := false
	srv, err := NewServer(Config{Auth: auth, AgentSocket: "/run/adios-agent.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			mu.Lock()
			defer mu.Unlock()
			if m["Action"] == "send-alert-mail" {
				if mailDown {
					return agentclient.Response{}, errors.New("mail system down")
				}
				mails = append(mails, m)
			}
			return agentclient.Response{OK: true}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	// Login alerts go out with alerts turned off, like password resets.
	st := panelauth.DefaultAlertSettings()
	st.Enabled = false
	if err := auth.SaveAlertSettings(ctx, st); err != nil {
		t.Fatal(err)
	}
	rootSecret, _ := auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	code, _ := panelauth.ComputeTOTP(rootSecret, time.Now())
	_ = auth.EnableTOTP(ctx, "root", code)
	for _, name := range []string{"ola", "lia", "tom", "nomail"} {
		if _, err := auth.CreateUser(ctx, name, panelauth.RoleUser, "seller1", "Pass-"+name+"-1234", ""); err != nil {
			t.Fatal(err)
		}
		if name != "nomail" {
			_ = auth.SetUserEmail(ctx, name, "owner@"+name+".example.test")
		}
	}
	sent := func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(mails)
	}
	signIn := func(user, pass, addr string, want int) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]string{"username": user, "password": pass})
		req := httptest.NewRequest("POST", "/api/v1/auth/login", &buf)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		srv.notices.wg.Wait()
		if rec.Code != want {
			t.Fatalf("%s from %s: %d %s", user, addr, rec.Code, rec.Body.String())
		}
		return rec
	}
	expect := func(n int, why string) {
		t.Helper()
		if got := len(sent()); got != n {
			t.Fatalf("%s: %d notices, want %d", why, got, n)
		}
	}

	signIn("ola", "Pass-ola-1234", "203.0.113.5:1", 200)
	expect(0, "the first sign-in only records")
	signIn("ola", "Pass-ola-1234", "203.0.113.77:1", 200)
	expect(0, "same /24")
	signIn("ola", "wrong-password", "198.51.100.7:1", 401)
	expect(0, "a wrong password")
	rec := signIn("ola", "Pass-ola-1234", "198.51.100.7:1", 200)
	expect(1, "a new network")
	m := sent()[0]
	body := m["Body"].(string)
	if m["Subject"] != "New sign-in to your panel login ola" || m["To"].([]any)[0] != "owner@ola.example.test" {
		t.Fatalf("notice: %v", m)
	}
	for _, want := range []string{"198.51.100.7", "198.51.100.0/24", time.Now().UTC().Format("2006-01-02"), " UTC ", "change the password", "ends every other session"} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q:\n%s", want, body)
		}
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	for _, secret := range []string{"http", "://", "Pass-ola-1234", out.CSRF, rec.Result().Cookies()[0].Value} {
		if strings.Contains(body, secret) || strings.Contains(m["Subject"].(string), secret) {
			t.Fatalf("notice contains %q:\n%s", secret, body)
		}
	}
	signIn("ola", "Pass-ola-1234", "[2001:db8:1:2::5]:1", 200)
	expect(2, "a new IPv6 /64")
	signIn("ola", "Pass-ola-1234", "[2001:db8:1:2:ffff::9]:1", 200)
	expect(2, "same /64")

	// A failed mail is in the audit log, and the sign-in still works.
	mu.Lock()
	mailDown = true
	mu.Unlock()
	signIn("ola", "Pass-ola-1234", "[2001:db8:9::1]:1", 200)
	mu.Lock()
	mailDown = false
	mu.Unlock()
	// Three notices an hour: the fourth new network is only recorded.
	signIn("ola", "Pass-ola-1234", "100.64.9.9:1", 200)
	expect(2, "over the hourly limit")
	entries, _ := auth.ListAudit(ctx, 200)
	results := map[string]int{}
	for _, e := range entries {
		if e.Action == "login-alert" && e.Target == "ola" {
			results[e.Status]++
		}
	}
	if results["sent"] != 2 || results["failed"] != 1 {
		t.Fatalf("audit: %v", results)
	}

	// A login without an address is recorded, nothing is sent.
	signIn("nomail", "Pass-nomail-1234", "203.0.113.5:1", 200)
	signIn("nomail", "Pass-nomail-1234", "192.0.2.7:1", 200)
	expect(2, "no address")

	// A login link ("log in as") neither notifies nor counts as known.
	signIn("lia", "Pass-lia-1234", "203.0.113.5:1", 200)
	next, _ := panelauth.ComputeTOTP(rootSecret, time.Now().Add(30*time.Second))
	root := login(t, h, "root", "Password-1234!", next)
	code2, link := root.do("POST", "/api/v1/users/login-link", map[string]any{"username": "lia"})
	if code2 != 200 {
		t.Fatalf("link: %d %v", code2, link)
	}
	req := httptest.NewRequest("GET", link["path"].(string), nil)
	req.RemoteAddr = "192.0.2.50:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	srv.notices.wg.Wait()
	if w.Code != 303 {
		t.Fatalf("link use: %d", w.Code)
	}
	expect(2, "a login link")
	signIn("lia", "Pass-lia-1234", "192.0.2.51:1", 200)
	expect(3, "the link's network was not recorded")

	// API tokens neither.
	signIn("tom", "Pass-tom-1234", "203.0.113.5:1", 200)
	tom := login(t, h, "tom", "Pass-tom-1234", "")
	code3, tok := tom.do("POST", "/api/v1/tokens", map[string]any{"name": "ci"})
	if code3 != 201 {
		t.Fatalf("token: %d %v", code3, tok)
	}
	e := &loginEnv{h: h}
	if code, _ := e.bearer(tok["token"].(string), "GET", "/api/v1/accounts", nil, "100.64.0.1:1"); code != 200 {
		t.Fatalf("token use: %d", code)
	}
	srv.notices.wg.Wait()
	expect(3, "an API token")
	signIn("tom", "Pass-tom-1234", "100.64.0.2:1", 200)
	expect(4, "the token's network was not recorded")
	if last := sent()[3]; last["To"].([]any)[0] != "owner@tom.example.test" || !strings.Contains(last["Body"].(string), "100.64.0.2") {
		t.Fatalf("notice for tom: %v", last)
	}
}
