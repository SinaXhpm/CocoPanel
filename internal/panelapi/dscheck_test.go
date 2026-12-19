package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestNormalizeDS(t *testing.T) {
	for in, want := range map[string]string{
		"12345 13 2 ABCD EF01":                            "12345 13 2 ABCDEF01",
		"alice.example.test. IN DS 12345 13 2 abcdef01":   "12345 13 2 ABCDEF01",
		"alice.example.test. 3600 IN DS 12345 13 4 ab cd": "12345 13 4 ABCD",
		// pdnsutil's DS lines end in a comment.
		"alice.example.test. IN DS 12345 13 2 abcdef01 ; ( SHA256 digest )": "12345 13 2 ABCDEF01",
	} {
		if got, ok := normalizeDS(in); !ok || got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	for _, bad := range []string{";; connection timed out; no servers could be reached", "12345 13 2", "x 13 2 AB", "12345 13 2 XYZ", ""} {
		if _, ok := normalizeDS(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if dsStatus([]string{"1 13 2 AA"}, nil) != "missing" || dsStatus([]string{"1 13 2 AA"}, []string{"9 13 2 BB", "1 13 2 AA"}) != "published" || dsStatus([]string{"1 13 2 AA"}, []string{"9 13 2 BB"}) != "mismatch" {
		t.Fatal("dsStatus")
	}
	// A name dig could take for an option never reaches it.
	if _, err := digDS(context.Background(), "-f/etc/passwd"); err == nil || !strings.Contains(err.Error(), "not a domain") {
		t.Fatalf("dig with an option: %v", err)
	}
}

func TestDSCheckAlerts(t *testing.T) {
	var mu sync.Mutex
	var parent []string
	var lookErr error
	e := newCertEnv(t, Config{LookupDS: func(_ context.Context, d string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		if d != "alice.example.test" {
			return nil, nil
		}
		return parent, lookErr
	}})
	signed := false
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "configure-dnssec":
			signed = req["Enabled"] == true
			if signed {
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"ds":["alice.example.test. IN DS 111 13 2 aaaa"]}`)}, nil
			}
		case "dnssec-ds":
			if !signed {
				return agentclient.Response{}, errors.New("DNSSEC is off for this domain")
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"ds":["alice.example.test. IN DS 111 13 2 aaaa"]}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	set := func(on bool) {
		t.Helper()
		if code, out := e.alice.do("POST", "/api/v1/dns/dnssec", map[string]any{"account": "alice", "domain": "alice.example.test", "enabled": on}); code != 200 {
			t.Fatalf("dnssec %v: %d %v", on, code, out)
		}
	}
	registrar := func() string {
		t.Helper()
		_, out := e.alice.do("GET", "/api/v1/dns/dnssec?account=alice&domain=alice.example.test", nil)
		return out["registrar"].(map[string]any)["status"].(string)
	}
	ctx := context.Background()
	now := time.Now()
	alerts := func() ([]alertCondition, bool) {
		t.Helper()
		ix, err := e.srv.loadAccountIndex(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var got []alertCondition
		unknown := e.srv.dnssecAlerts(ctx, now, ix, func(c alertCondition) { got = append(got, c) })
		return got, unknown
	}
	later := func(parentDS []string) {
		mu.Lock()
		parent = parentDS
		mu.Unlock()
		now = now.Add(dsRecheck + time.Minute)
	}

	set(true)
	if s := registrar(); s != "missing" {
		t.Fatalf("before the registrar has it: %s", s)
	}
	later([]string{"111 13 2 AAAA"})
	if s := registrar(); s != "published" {
		t.Fatalf("published: %s", s)
	}
	if got, _ := alerts(); len(got) != 0 {
		t.Fatalf("alerts while all is well: %v", got)
	}
	// After a restore the zone has new keys; the registrar has the old DS.
	later([]string{"222 13 2 BBBB"})
	if got, _ := alerts(); len(got) != 1 || got[0].Severity != "critical" || got[0].Key != "dnssec:alice.example.test" || !strings.Contains(got[0].Title, "does not match") {
		t.Fatalf("mismatch: %v", got)
	} else if got[0].Account != "alice" || got[0].OwnerTitle != "Your domain alice.example.test's DS record at the registrar does not match its keys" {
		t.Fatalf("the mismatch is alice's: %+v", got[0])
	}
	// While another account lists the domain too, it is the admins' alone.
	bob, err := e.auth.GetManagedAccount(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	bob.Domains = `["alice.example.test"]`
	if err := e.auth.UpsertManagedAccount(ctx, bob); err != nil {
		t.Fatal(err)
	}
	if got, _ := alerts(); len(got) != 1 || got[0].Account != "" {
		t.Fatalf("a domain two accounts list: %+v", got)
	}
	bob.Domains = "[]"
	if err := e.auth.UpsertManagedAccount(ctx, bob); err != nil {
		t.Fatal(err)
	}
	if s := registrar(); s != "mismatch" {
		t.Fatalf("mismatch in the API: %s", s)
	}
	// Turned off with the DS still at the registrar: checked at once.
	set(false)
	if got, _ := alerts(); len(got) != 1 || !strings.Contains(got[0].Title, "still publishes") {
		t.Fatalf("off with a DS left: %v", got)
	}
	if s := registrar(); s != "mismatch" {
		t.Fatalf("off with a DS left, in the API: %s", s)
	}
	// A failed lookup keeps the alert as it is.
	mu.Lock()
	lookErr = errors.New("the DS lookup failed: connection timed out")
	mu.Unlock()
	now = now.Add(dsRecheck + time.Minute)
	if got, unknown := alerts(); len(got) != 0 || !unknown {
		t.Fatalf("lookup failure: %v %v", got, unknown)
	}
	// The registrar dropped the DS: the zone leaves the watch.
	mu.Lock()
	lookErr = nil
	mu.Unlock()
	later(nil)
	if got, _ := alerts(); len(got) != 0 {
		t.Fatalf("after the DS is gone: %v", got)
	}
	if w := e.srv.readDNSSECWatch(ctx); len(w) != 0 {
		t.Fatalf("watch: %v", w)
	}
	// A domain removed from the server is not watched any more.
	set(true)
	e.srv.unwatchDNSSEC(ctx, "alice.example.test")
	if w := e.srv.readDNSSECWatch(ctx); len(w) != 0 {
		t.Fatalf("watch after removal: %v", w)
	}
}

// TestDigDSLive asks real DNS (ADIOS_LIVE_DNS=1, on Linux with dig).
func TestDigDSLive(t *testing.T) {
	if os.Getenv("ADIOS_LIVE_DNS") != "1" {
		t.Skip("set ADIOS_LIVE_DNS=1 to ask real DNS")
	}
	ds, err := digDS(context.Background(), "ietf.org")
	if err != nil || len(ds) == 0 || len(strings.Fields(ds[0])) != 4 || len(strings.Fields(ds[0])[3]) != 64 {
		t.Fatalf("ietf.org: %v %v", ds, err)
	}
	if ds, err := digDS(context.Background(), "google.com"); err != nil || len(ds) != 0 {
		t.Fatalf("an unsigned domain: %v %v", ds, err)
	}
	t.Logf("ietf.org DS: %v", ds)
}
