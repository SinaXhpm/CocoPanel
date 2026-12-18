package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

const usageJSON = `[
 {"user":"alice","monthly_bandwidth_bytes":1073741824,"traffic_limit_mib":1024,"traffic_percent":100,"traffic_exceeded":true,"quota_percent":40},
 {"user":"bob","monthly_bandwidth_bytes":900000000,"traffic_limit_mib":1024,"traffic_percent":83,"quota_percent":95,"disk_used_bytes":5,"disk_limit_mib":10},
 {"user":"carol","monthly_bandwidth_bytes":5,"traffic_limit_mib":0,"traffic_percent":0,"quota_percent":100,"exceeded_100":true},
 {"user":"dave","monthly_bandwidth_bytes":5,"traffic_limit_mib":1024,"traffic_percent":2,"quota_percent":10}
]`

func TestUsageAlerts(t *testing.T) {
	srv, _ := NewServer(Config{Auth: &panelauth.Store{}})
	type got struct{ key, sev string }
	var out []got
	srv.usageAlerts([]byte(usageJSON), func(key, sev, _, _ string) { out = append(out, got{key, sev}) })
	want := []got{
		{"traffic:alice", "high"},
		{"traffic:bob", "warning"}, {"quota:bob", "warning"},
		{"quota:carol", "high"},
	}
	if !slices.Equal(out, want) {
		t.Fatalf("alerts:\n got %v\nwant %v", out, want)
	}
}

func TestPanelReadsUsageFromTheAgent(t *testing.T) {
	calls := 0
	srv, _ := NewServer(Config{
		Auth: &panelauth.Store{}, AgentSocket: "/run/adios-agent.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			if m["Action"] == "account-usage" {
				calls++
				return agentclient.Response{OK: true, Details: json.RawMessage(usageJSON)}, nil
			}
			return agentclient.Response{OK: true}, nil
		},
	})
	ctx := context.Background()
	for range 3 {
		u := srv.usageByAccount(ctx)
		if u["bob"].MonthlyBandwidthBytes != 900000000 || u["bob"].DiskLimitMiB != 10 {
			t.Fatalf("usage: %+v", u["bob"])
		}
	}
	if calls != 1 {
		t.Fatalf("usage is read once and cached, not %d times", calls)
	}
}

// Billing systems see each account's disk and traffic.
func TestBillingSeesUsage(t *testing.T) {
	e := newBillingEnv(t)
	e.srv.cfg.ReadUsage = func(context.Context) ([]byte, error) {
		return []byte(`[{"user":"erin","disk_used_bytes":3145728,"disk_limit_mib":2048,"monthly_bandwidth_bytes":5242880}]`), nil
	}
	seller := e.signIn(t, "seller1")
	_, out := seller.do("POST", "/api/v1/tokens", map[string]any{"name": "whmcs"})
	_, out = e.whm("seller1", out["token"].(string), "listaccts", url.Values{})
	acct := out["data"].(map[string]any)["acct"].([]any)[0].(map[string]any)
	if acct["user"] != "erin" || acct["diskused"] != "3M" || fmt.Sprint(acct["disklimit"]) != "2048" {
		t.Fatalf("listaccts: %v", acct)
	}
}

func TestTokenExpiryAlerts(t *testing.T) {
	e := newCertEnv(t, Config{})
	ctx := context.Background()
	now := time.Now()
	if _, err := e.auth.CreateAPIToken(ctx, "alice", "whmcs", false, "", now.Add(10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.CreateAPIToken(ctx, "alice", "fresh", false, "", now.Add(200*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	conds, _ := e.srv.collectAlerts(ctx, panelauth.DefaultAlertSettings(), now)
	var found []alertCondition
	for _, c := range conds {
		if strings.HasPrefix(c.Key, "token:") {
			found = append(found, c)
		}
	}
	if len(found) != 1 || found[0].Key != "token:alice:whmcs" || found[0].Severity != "warning" || !strings.Contains(found[0].Title, "expires in 9 days") {
		t.Fatalf("token alerts: %+v", found)
	}
}
