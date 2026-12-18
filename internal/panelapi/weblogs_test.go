package panelapi

import (
	"encoding/json"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestAccountLogsAndStats(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "account-logs":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"kind":"error","file":"nginx-error.log","log":"line\n"}`)}, nil
		case "account-stats":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"days":[{"day":"2026-12-18","hits":3,"visitors":2,"bytes":1210}],"top_pages":[["/blog",2]],"top_referrers":[],"statuses":{"200":3}}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	code, out := e.alice.do("GET", "/api/v1/logs?account=alice&kind=error&lines=5000", nil)
	if code != 200 || out["log"] != "line\n" {
		t.Fatalf("logs: %d %v", code, out)
	}
	sent := e.actions("account-logs")
	if len(sent) != 1 || sent[0]["Lines"] != float64(1000) || sent[0]["Owner"] != "seller1" {
		t.Fatalf("request: %v", sent)
	}
	if code, _ := e.alice.do("GET", "/api/v1/logs?account=alice&kind=../../etc/shadow", nil); code != 400 {
		t.Fatal("an unknown log kind")
	}
	if code, _ := e.alice.do("GET", "/api/v1/logs?account=bob&kind=error", nil); code != 403 {
		t.Fatal("another account's logs")
	}
	code, out = e.alice.do("GET", "/api/v1/stats?account=alice&domain=alice.example.test", nil)
	if code != 200 || len(out["days"].([]any)) != 1 {
		t.Fatalf("stats: %d %v", code, out)
	}
	if s := e.actions("account-stats"); s[0]["Domain"] != "alice.example.test" {
		t.Fatalf("stats request: %v", s)
	}
	// A year of history: the agent gets the days; nonsense never reaches it.
	if code, _ := e.alice.do("GET", "/api/v1/stats?account=alice&days=365", nil); code != 200 {
		t.Fatal("a year of statistics")
	}
	if s := e.actions("account-stats"); s[len(s)-1]["Days"] != float64(365) {
		t.Fatalf("days: %v", s[len(s)-1])
	}
	for _, bad := range []string{"0", "401", "x"} {
		if code, _ := e.alice.do("GET", "/api/v1/stats?account=alice&days="+bad, nil); code != 400 {
			t.Fatalf("days=%s accepted", bad)
		}
	}
	if code, _ := e.alice.do("GET", "/api/v1/stats?account=alice&domain=bob.example.test", nil); code != 400 {
		t.Fatal("stats for a domain outside the account")
	}
}
