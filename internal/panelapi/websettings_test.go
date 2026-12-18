package panelapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestWebSettings(t *testing.T) {
	e := newCertEnv(t, Config{})
	refuse := false
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "configure-web-protection" && refuse {
			return agentclient.Response{}, errors.New("a protected folder needs 1 to 50 users")
		}
		return agentclient.Response{OK: true}, nil
	}
	body := map[string]any{
		"account": "alice", "domain": "alice.example.test",
		"protected_dirs": []map[string]any{{"path": "/admin", "realm": "Staff", "users": []map[string]any{{"name": "ana", "password": "Ana-secret-1"}, {"name": "ben"}}}},
		"hotlink":        map[string]any{"extensions": []string{"jpg", "png"}, "allow_direct": true},
		"deny_ips":       []string{"198.51.100.7"},
		"error_pages":    []map[string]any{{"code": 404, "path": "/missing.html"}},
	}
	code, out := e.alice.do("POST", "/api/v1/web/settings", body)
	if code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	sent := e.actions("configure-web-protection")
	if len(sent) != 1 {
		t.Fatalf("agent calls: %v", sent)
	}
	st := sent[0]["Settings"].(map[string]any)
	users := st["ProtectedDirs"].([]any)[0].(map[string]any)["Users"].([]any)
	if h := users[0].(map[string]any)["PasswordHash"].(string); !strings.HasPrefix(h, "$6$") {
		t.Fatalf("the password must be hashed: %v", users[0])
	}
	if _, has := users[1].(map[string]any)["PasswordHash"]; has {
		t.Fatal("a user without a new password must keep its own")
	}
	if st["DenyIps"].([]any)[0] != "198.51.100.7" || st["Hotlink"].(map[string]any)["AllowDirect"] != true {
		t.Fatalf("settings: %v", st)
	}
	// The panel keeps the settings, without any password.
	_, out = e.alice.do("GET", "/api/v1/web/settings?account=alice&domain=alice.example.test", nil)
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "Ana-secret-1") || strings.Contains(string(raw), "$6$") || !strings.Contains(string(raw), `"/admin"`) {
		t.Fatalf("stored: %s", raw)
	}
	// Scope and checks.
	if code, _ := e.alice.do("POST", "/api/v1/web/settings", map[string]any{"account": "bob", "domain": "bob.example.test"}); code != 403 {
		t.Fatal("another account")
	}
	body["protected_dirs"] = []map[string]any{{"path": "/x", "realm": "R", "users": []map[string]any{{"name": "ana", "password": "short"}}}}
	if code, _ := e.alice.do("POST", "/api/v1/web/settings", body); code != 400 {
		t.Fatal("a short folder password")
	}
	refuse = true
	body["protected_dirs"] = []map[string]any{}
	if code, out := e.alice.do("POST", "/api/v1/web/settings", body); code != 400 || !strings.Contains(out["error"].(string), "refused") {
		t.Fatalf("refusal: %d %v", code, out)
	}
	_, out = e.alice.do("GET", "/api/v1/web/settings?account=alice&domain=alice.example.test", nil)
	if dirs := out["settings"].(map[string]any)["protected_dirs"].([]any); len(dirs) != 1 {
		t.Fatalf("a refused change was stored: %v", dirs)
	}
}
