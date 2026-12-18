package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestDNSTransfers(t *testing.T) {
	e := newCertEnv(t, Config{})
	const secret = "dGVzdC1rZXktbm90LXJlYWw=" // a test value
	refuse := false
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] != "configure-dns-transfers" {
			return agentclient.Response{OK: true}, nil
		}
		if refuse {
			return agentclient.Response{}, errors.New("catalog.invalid is already a zone here")
		}
		spec := req["Spec"].(map[string]any)
		d := map[string]any{"applying": 3, "secondaries": spec["Secondaries"], "catalog": spec["Catalog"], "tsig_key": nil}
		if spec["Tsig"] == true {
			d["tsig_key"] = map[string]any{"name": "adios-transfer", "algorithm": "hmac-sha256", "secret": secret}
		}
		raw, _ := json.Marshal(d)
		return agentclient.Response{OK: true, Details: raw}, nil
	}
	root := e.root(t)
	if code, _ := e.alice.do("POST", "/api/v1/dns/transfers", map[string]any{"secondaries": []string{"192.0.2.53"}}); code != 403 {
		t.Fatal("an account login changing zone transfers")
	}
	if code, _ := root.do("POST", "/api/v1/dns/transfers", map[string]any{"secondaries": []string{"192.0.2.0/24"}}); code != 400 {
		t.Fatal("a network instead of an address")
	}
	if n := len(e.actions("configure-dns-transfers")); n != 0 {
		t.Fatalf("%d agent calls for refused input", n)
	}
	code, out := root.do("POST", "/api/v1/dns/transfers", map[string]any{
		"secondaries": []string{"192.0.2.53", " 2001:DB8::53 "}, "catalog": "Catalog.Invalid.", "tsig": true})
	if code != 200 || out["tsig_key"].(map[string]any)["secret"] != secret || out["applying"] != float64(3) {
		t.Fatalf("configure: %d %v", code, out)
	}
	sent := e.actions("configure-dns-transfers")
	spec := sent[0]["Spec"].(map[string]any)
	if spec["Catalog"] != "catalog.invalid" || spec["Secondaries"].([]any)[1] != "2001:db8::53" || sent[0]["Owner"] != "root" {
		t.Fatalf("agent request: %v", sent[0])
	}
	// The key is shown, never kept or logged by the panel.
	_, got := root.do("GET", "/api/v1/dns/transfers", nil)
	if tr := got["transfers"].(map[string]any); tr["tsig"] != true || tr["catalog"] != "catalog.invalid" || len(tr["secondaries"].([]any)) != 2 {
		t.Fatalf("settings: %v", got)
	}
	raw, _ := e.auth.GetMeta(context.Background(), "dns_transfers")
	audits := e.audits(t, "dns-transfers")
	if strings.Contains(raw, secret) || strings.Contains(got["transfers"].(map[string]any)["catalog"].(string), secret) || len(audits) != 1 || strings.Contains(audits[0].Target, secret) {
		t.Fatal("the TSIG key was kept by the panel")
	}
	// Each change has a newer generation; a refused one keeps the old settings.
	refuse = true
	if code, _ := root.do("POST", "/api/v1/dns/transfers", map[string]any{"secondaries": []string{}}); code != 400 {
		t.Fatal("the agent's refusal")
	}
	if sent := e.actions("configure-dns-transfers"); sent[1]["Generation"].(float64) <= sent[0]["Generation"].(float64) {
		t.Fatalf("generations: %v then %v", sent[0]["Generation"], sent[1]["Generation"])
	}
	if raw2, _ := e.auth.GetMeta(context.Background(), "dns_transfers"); raw2 != raw {
		t.Fatal("refused settings were saved")
	}
}
