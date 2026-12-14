package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func TestAdminMustEnrollTOTPAndLoginsAreReported(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	if _, err := auth.CreateUser(context.Background(), "boss", panelauth.RoleAdmin, "root", "BossPassword1!", ""); err != nil {
		t.Fatal(err)
	}
	var events bytes.Buffer
	srv, err := NewServer(Config{Auth: auth, AgentSocket: "/run/adios-agent.sock", AuthEvents: &events})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	var cookie *http.Cookie
	var csrf string
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.RemoteAddr = "198.51.100.7:5555"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// A crafted username cannot inject a second address or a fake line.
	bad := do("POST", "/api/v1/auth/login", map[string]string{"username": "x ip=203.0.113.9\nauth-success", "password": "nope-nope"})
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", bad.Code)
	}
	if got := events.String(); got != "auth-failure ip=198.51.100.7 user=x?ip?203.0.113.9?auth-success\n" {
		t.Fatalf("unexpected auth event line %q", got)
	}

	login := do("POST", "/api/v1/auth/login", map[string]string{"username": "boss", "password": "BossPassword1!"})
	var out struct {
		CSRF  string `json:"csrf_token"`
		Setup bool   `json:"mfa_setup_required"`
	}
	_ = json.Unmarshal(login.Body.Bytes(), &out)
	if login.Code != 200 || !out.Setup {
		t.Fatalf("admin without TOTP must get a setup-only session: %d %s", login.Code, login.Body.String())
	}
	if !strings.HasSuffix(events.String(), "auth-success ip=198.51.100.7 user=boss\n") {
		t.Fatalf("success not reported: %q", events.String())
	}
	cookie, csrf = login.Result().Cookies()[0], out.CSRF

	if rec := do("GET", "/api/v1/accounts", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("setup-only session reached accounts: %d", rec.Code)
	}
	if rec := do("GET", "/api/v1/auth/me", nil); rec.Code != 200 {
		t.Fatalf("setup-only session must read its identity: %d", rec.Code)
	}
	setup := do("POST", "/api/v1/auth/totp/setup", nil)
	var su struct {
		URI string `json:"otpauth_uri"`
	}
	_ = json.Unmarshal(setup.Body.Bytes(), &su)
	u, err := url.Parse(su.URI)
	if setup.Code != 200 || err != nil {
		t.Fatalf("TOTP setup failed: %d %s", setup.Code, setup.Body.String())
	}
	code, _ := panelauth.ComputeTOTP(u.Query().Get("secret"), time.Now())
	if rec := do("POST", "/api/v1/auth/totp/enable", map[string]string{"code": code}); rec.Code != 200 {
		t.Fatalf("TOTP enable failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("GET", "/api/v1/accounts", nil); rec.Code != 200 {
		t.Fatalf("session not upgraded after enrollment: %d %s", rec.Code, rec.Body.String())
	}
}
