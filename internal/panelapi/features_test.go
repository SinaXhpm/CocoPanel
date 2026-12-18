package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestPlanFeatureLists(t *testing.T) {
	e := newCertEnv(t, Config{})
	var agentDown atomic.Bool
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "list-plans":
			if agentDown.Load() {
				return agentclient.Response{}, errors.New("agent unavailable")
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{"DiskMiB":1024,"DisabledFeatures":["git","api-tokens"]}}}`)}, nil
		case "file-op":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"entries":[]}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	code, out := e.alice.do("GET", "/api/v1/git?account=alice", nil)
	if code != 403 || !strings.Contains(out["error"].(string), "Git deployment") {
		t.Fatalf("git for an account whose plan leaves it out: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/git", map[string]any{"account": "alice", "op": "key"}); code != 403 {
		t.Fatal("git actions too")
	}
	if code, out := e.alice.do("GET", "/api/v1/files?account=alice&path=", nil); code != 200 {
		t.Fatalf("the file manager stays: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/tokens", map[string]any{"name": "ci"}); code != 403 {
		t.Fatal("making an API token")
	}
	_, me := e.alice.do("GET", "/api/v1/auth/me", nil)
	if off := me["disabled_features"].([]any); len(off) != 2 || off[0] != "git" {
		t.Fatalf("me: %v", me)
	}
	// Admins and resellers still manage the account's repositories.
	root := e.root(t)
	if code, out := root.do("GET", "/api/v1/git?account=alice", nil); code != 200 {
		t.Fatalf("root: %d %v", code, out)
	}
	if _, me := root.do("GET", "/api/v1/auth/me", nil); len(me["disabled_features"].([]any)) != 0 {
		t.Fatalf("root's me: %v", me)
	}
	// A token made before the plan changed stops working.
	raw, err := e.auth.CreateAPIToken(context.Background(), "alice", "old", false, "", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/v1/accounts", nil)
	r.RemoteAddr = here
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "API tokens") {
		t.Fatalf("an older token: %d %s", w.Code, w.Body.String())
	}
	// With the agent away, the plans it gave last still count, and it is
	// not asked again on every request.
	agentDown.Store(true)
	e.srv.plans.mu.Lock()
	e.srv.plans.at = time.Time{}
	e.srv.plans.mu.Unlock()
	before := len(e.actions("list-plans"))
	for range 3 {
		if code, _ := e.alice.do("GET", "/api/v1/git?account=alice", nil); code != 403 {
			t.Fatal("the agent away")
		}
	}
	if n := len(e.actions("list-plans")) - before; n != 1 {
		t.Fatalf("plans asked for %d times while the agent was away", n)
	}
	_, out = e.alice.do("GET", "/api/v1/plans/features", nil)
	if f := out["features"].([]any); len(f) != 10 || f[0].(map[string]any)["name"] != "files" {
		t.Fatalf("features: %v", out)
	}
}
