package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestApps(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "configure-apps":
			for _, a := range req["Apps"].([]any) {
				if a.(map[string]any)["Domain"] != "alice.example.test" {
					return agentclient.Response{}, errors.New("elsewhere.example.test is not a website of this account")
				}
			}
		case "app-action":
			switch req["Verb"] {
			case "status":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"ActiveState":"active","SubState":"running","NRestarts":"0"}`)}, nil
			case "install-status":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"running":false,"exit":0,"log":"added 12 packages\n== exit 0\n"}`)}, nil
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"ActiveState":"active"}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	app := map[string]any{"name": "shop", "kind": "node", "root": "apps/shop", "startup": "server.js",
		"domain": "alice.example.test", "enabled": true, "env": map[string]string{"API_KEY": "k-123"}}
	code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": app})
	if code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	sent := e.actions("configure-apps")
	got := sent[0]["Apps"].([]any)[0].(map[string]any)
	if got["Name"] != "shop" || got["Kind"] != "node" || got["Path"] != "/" || got["Owner"] != nil || sent[0]["Owner"] != "seller1" {
		t.Fatalf("agent request: %v", sent[0])
	}
	// The agent's refusal keeps the old list.
	bad := map[string]any{"name": "blog", "kind": "python", "root": "apps/blog", "startup": "app:app", "domain": "elsewhere.example.test"}
	if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": bad}); code != 400 || !strings.Contains(out["error"].(string), "not a website") {
		t.Fatalf("refused app: %d %v", code, out)
	}
	_, list := e.alice.do("GET", "/api/v1/apps?account=alice", nil)
	apps := list["apps"].([]any)
	if len(apps) != 1 || apps[0].(map[string]any)["state"] != "active" {
		t.Fatalf("list: %v", list)
	}
	// Saving the same name changes the app instead of adding one.
	app["path"] = "/shop"
	if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": app}); code != 200 || len(out["apps"].([]any)) != 1 {
		t.Fatalf("change: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps/action", map[string]any{"account": "alice", "name": "shop", "action": "rm -rf"}); code != 400 {
		t.Fatal("an unknown action")
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps/action", map[string]any{"account": "alice", "name": "shop", "action": "install"}); code != 200 {
		t.Fatal("install")
	}
	if _, out := e.alice.do("GET", "/api/v1/apps/install?account=alice&name=shop", nil); out["exit"] != float64(0) {
		t.Fatalf("install status: %v", out)
	}
	if acts := e.actions("app-action"); acts[len(acts)-1]["Verb"] != "install-status" || acts[len(acts)-2]["Verb"] != "install" {
		t.Fatalf("actions: %v", acts)
	}
	if code, _ := e.alice.do("GET", "/api/v1/apps?account=bob", nil); code != 403 {
		t.Fatal("another account's apps")
	}
	// Audits name the app, never its settings.
	for _, a := range e.audits(t, "app-save") {
		if strings.Contains(a.Target, "k-123") {
			t.Fatal("a setting in the audit log")
		}
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "delete", "name": "shop"}); code != 200 {
		t.Fatal("delete")
	}
	if raw, _ := e.auth.GetMeta(context.Background(), "apps:alice"); raw != "[]" {
		t.Fatalf("after delete: %s", raw)
	}
}
