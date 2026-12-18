package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/acmeissue"
	"github.com/adios-panel/adiospanel/internal/acmeissue/acmetest"
	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// hostHealthHook answers host-health with the given full hostname.
func hostHealthHook(fqdn string) func(map[string]any) (agentclient.Response, error) {
	return func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "host-health" {
			d, _ := json.Marshal(map[string]any{"fqdn": fqdn, "hostname": strings.Split(fqdn, ".")[0]})
			return agentclient.Response{OK: true, Details: d}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
}

func (e *certEnv) actions(action string) []map[string]any {
	var out []map[string]any
	for _, raw := range e.agentLog() {
		var m map[string]any
		_ = json.Unmarshal([]byte(raw), &m)
		if m["Action"] == action {
			out = append(out, m)
		}
	}
	return out
}

func TestHostCertSettings(t *testing.T) {
	e := newCertEnv(t, Config{
		ACMEChallengeDir: t.TempDir(),
		DoctorDNS: fakeDNS{host: map[string][]string{
			"panel.example.test": {"203.0.113.10"},
			"old.example.test":   {"198.51.100.1"},
		}},
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} },
	})
	e.hook = hostHealthHook("web1.example.test")
	ctx := context.Background()
	if code, _ := e.alice.do("GET", "/api/v1/ssl/host", nil); code != 403 {
		t.Fatalf("a user read the server certificate: %d", code)
	}
	if code, _ := e.alice.do("POST", "/api/v1/ssl/host/issue", nil); code != 403 {
		t.Fatalf("a user issued the server certificate: %d", code)
	}
	root := e.root(t)
	for _, bad := range [][]string{{"bad name"}, {"*.example.test"}, {"203.0.113.10"}, {"single"},
		{"a1.example.test", "a2.example.test", "a3.example.test", "a4.example.test", "a5.example.test", "a6.example.test",
			"a7.example.test", "a8.example.test", "a9.example.test", "a10.example.test", "a11.example.test"}} {
		if code, out := root.do("POST", "/api/v1/ssl/host", map[string]any{"extra_names": bad}); code != 400 {
			t.Fatalf("%v accepted: %d %v", bad, code, out)
		}
	}
	code, out := root.do("POST", "/api/v1/ssl/host", map[string]any{"extra_names": []string{"Panel.Example.test.", "old.example.test", "panel.example.test"}})
	if code != 200 || !slices.Equal(toStrings(out["extra_names"]), []string{"panel.example.test", "old.example.test"}) {
		t.Fatalf("save: %d %v", code, out)
	}
	code, out = root.do("GET", "/api/v1/ssl/host", nil)
	cert, _ := out["certificate"].(map[string]any)
	if code != 200 || out["hostname"] != "web1.example.test" || cert["state"] != "none" || len(cert["extra_names"].([]any)) != 2 {
		t.Fatalf("read: %d %v", code, out)
	}

	// The hostname has no address yet, the panel address points here and
	// the old one points elsewhere: only the panel address is certified.
	names, skipped, err := e.srv.hostNames(ctx, []string{"panel.example.test", "old.example.test"})
	if err != nil || !slices.Equal(names, []string{"panel.example.test"}) || !slices.Equal(skipped, []string{"web1.example.test", "old.example.test"}) {
		t.Fatalf("names %v, skipped %v, %v", names, skipped, err)
	}
	// Nothing points here: the job fails before asking a CA, with the
	// hostname's reason, and tries again later.
	_ = e.auth.SaveHostCert(ctx, panelauth.HostCert{Extra: []string{"old.example.test"}})
	e.srv.runHostIssue("root")
	h, _ := e.auth.GetHostCert(ctx)
	if h.State != "failed" || !strings.Contains(h.LastError, "web1.example.test has no address in DNS") ||
		h.RenewAt <= time.Now().Unix() || h.Gen != 0 || len(e.actions("install-host-certificate")) != 0 {
		t.Fatalf("failed issue: %+v", h)
	}
	if len(h.Extra) != 1 {
		t.Fatalf("the job dropped the extra names: %+v", h.Extra)
	}
	_ = e.auth.SaveHostCert(ctx, panelauth.HostCert{Extra: []string{}})

	// A short kernel hostname without a full name is refused plainly.
	e.hook = hostHealthHook("web1")
	if _, err := e.srv.serverFQDN(ctx); err == nil || !strings.Contains(err.Error(), "not a full domain name") {
		t.Fatalf("short hostname: %v", err)
	}
	if _, _, err := e.srv.hostNames(ctx, nil); err == nil {
		t.Fatal("no names without a hostname")
	}
}

func TestValidHostName(t *testing.T) {
	for _, ok := range []string{"web1.example.test", "a-b.c1.example", "x.io"} {
		if !validHostName(ok) {
			t.Fatalf("%s refused", ok)
		}
	}
	for _, bad := range []string{"", "web1", "-a.example", "a-.example", "a..example", "Web1.example", "a_b.example", "1.2.3.4", "a.example.", strings.Repeat("a", 64) + ".example"} {
		if validHostName(bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// TestHostCertWithPebble issues the server certificate from Pebble,
// installs it through the agent, renews it, and raises its expiry alert.
func TestHostCertWithPebble(t *testing.T) {
	challenges := filepath.Join(t.TempDir(), "acme-challenge")
	os.Mkdir(challenges, 0o755)
	p := acmetest.Start(t, challenges)
	e := newCertEnv(t, Config{
		ACMEChallengeDir: challenges,
		ACMEHTTPClient:   p.Client,
		ACMECatalog:      []acmeissue.CA{{ID: "pebble", Name: "Pebble", Directory: p.Directory, NeedsEAB: true, Steps: "test"}},
		DoctorDNS: fakeDNS{host: map[string][]string{
			"web1.example.test":  {"127.0.0.1"},
			"panel.example.test": {"127.0.0.1"},
		}},
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
	})
	e.hook = hostHealthHook("web1.example.test")
	ctx := context.Background()
	if err := e.auth.SaveACMESettings(ctx, panelauth.ACMESettings{Enabled: true, Order: []string{"pebble"},
		EAB: map[string]panelauth.EABKey{"pebble": {KID: p.KID, HMACKey: p.MAC}}}); err != nil {
		t.Fatal(err)
	}
	root := e.root(t)
	if code, out := root.do("POST", "/api/v1/ssl/host", map[string]any{"extra_names": []string{"panel.example.test", "away.example.test"}}); code != 200 {
		t.Fatalf("settings: %d %v", code, out)
	}

	// The first certificate comes by itself with the renewal check.
	before := time.Now().Unix()
	e.srv.renewDue(ctx, time.Now())
	h, _ := e.auth.GetHostCert(ctx)
	if h.State != "ok" || h.CA != "pebble" || !slices.Equal(h.Names, []string{"web1.example.test", "panel.example.test"}) ||
		!slices.Equal(h.Skipped, []string{"away.example.test"}) || h.RenewAt <= h.NotBefore || h.RenewAt >= h.NotAfter {
		t.Fatalf("record: %+v", h)
	}
	installs := e.actions("install-host-certificate")
	if len(installs) != 1 || installs[0]["Owner"] != "root" || installs[0]["Generation"].(float64) < float64(before) ||
		!strings.Contains(installs[0]["CertPem"].(string), "BEGIN CERTIFICATE") || !strings.Contains(installs[0]["KeyPem"].(string), "PRIVATE KEY") {
		t.Fatalf("install requests: %d", len(installs))
	}
	if h.Gen != int64(installs[0]["Generation"].(float64)) {
		t.Fatalf("generation not kept: %d", h.Gen)
	}
	// A fresh certificate is not asked for again; changed names may be.
	if code, out := root.do("POST", "/api/v1/ssl/host/issue", nil); code != 409 || !strings.Contains(out["error"].(string), "less than a day") {
		t.Fatalf("fresh: %d %v", code, out)
	}

	// Renewal when due: a new certificate with a newer generation.
	e.srv.renewDue(ctx, time.Unix(h.NotAfter-60, 0)) // due whatever the CA's window says
	renewed, _ := e.auth.GetHostCert(ctx)
	if installs = e.actions("install-host-certificate"); len(installs) != 2 || renewed.Gen <= h.Gen || renewed.CertID == h.CertID {
		t.Fatalf("renewal: %d installs, %+v", len(installs), renewed)
	}
	if n := len(e.audits(t, "ssl-host-issue")); n != 2 {
		t.Fatalf("audits: %d", n)
	}

	// Two days before expiry the alert is critical.
	conds, _ := e.srv.collectAlerts(ctx, panelauth.DefaultAlertSettings(), time.Unix(renewed.NotAfter, 0).Add(-48*time.Hour))
	i := slices.IndexFunc(conds, func(c alertCondition) bool { return c.Key == "cert:server" })
	if i < 0 || conds[i].Severity != "critical" || !strings.Contains(conds[i].Title, "expires in 2 days") {
		t.Fatalf("alerts: %+v", conds)
	}
}

// liveDNS shows the TXT records the agent was asked to publish.
type liveDNS struct {
	fakeDNS
	mu  sync.Mutex
	txt map[string][]string
}

func (l *liveDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v := l.txt[n]; len(v) > 0 {
		return slices.Clone(v), nil
	}
	return nil, notFound(n)
}

// TestWildcardWithPebble gets a wildcard certificate over DNS-01: the agent
// publishes the answers (here in Pebble's DNS), the panel waits until DNS
// shows them, and removes them afterwards. Renewals stay wildcard.
func TestWildcardWithPebble(t *testing.T) {
	p := acmetest.Start(t, t.TempDir())
	dns := &liveDNS{txt: map[string][]string{}}
	e := newCertEnv(t, Config{
		ACMEChallengeDir: t.TempDir(),
		ACMEHTTPClient:   p.Client,
		ACMECatalog:      []acmeissue.CA{{ID: "pebble", Name: "Pebble", Directory: p.Directory, NeedsEAB: true, Steps: "test"}},
		DoctorDNS:        dns,
		ACMEDNSWait:      2 * time.Second,
	})
	ctx := context.Background()
	if err := e.auth.SaveACMESettings(ctx, panelauth.ACMESettings{Enabled: true, Order: []string{"pebble"},
		EAB: map[string]panelauth.EABKey{"pebble": {KID: p.KID, HMACKey: p.MAC}}}); err != nil {
		t.Fatal(err)
	}
	refuse := ""
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] != "set-acme-challenge" {
			return agentclient.Response{OK: true}, nil
		}
		domain := req["Domain"].(string)
		if domain == refuse {
			return agentclient.Response{}, errors.New("the DNS zone of " + domain + " is not hosted on this server")
		}
		vals := toStrings(req["Values"])
		dns.mu.Lock()
		dns.txt["_acme-challenge."+domain] = vals
		dns.mu.Unlock()
		if len(vals) == 0 {
			return agentclient.Response{OK: true}, acmetest.TXT{}.CleanUp(ctx, domain)
		}
		return agentclient.Response{OK: true}, acmetest.TXT{}.Present(ctx, domain, vals)
	}

	if code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test", "wildcard": true}); code != 202 {
		t.Fatalf("issue: %d %v", code, out)
	}
	e.srv.certs.wg.Wait()
	rec, _, _ := e.auth.GetTLSCert(ctx, "alice.example.test")
	if rec.State != "ok" || !rec.Wildcard || !slices.Equal(rec.Names, []string{"alice.example.test", "*.alice.example.test"}) {
		t.Fatalf("record: %+v", rec)
	}
	sets := e.actions("set-acme-challenge")
	if len(sets) != 2 || len(sets[0]["Values"].([]any)) != 2 || len(sets[1]["Values"].([]any)) != 0 || sets[0]["Owner"] != "seller1" {
		t.Fatalf("DNS records: %v", sets)
	}
	if len(e.actions("install-tls-certificate")) != 1 {
		t.Fatal("not installed")
	}

	// Renewals stay wildcard.
	e.srv.renewDue(ctx, time.Unix(rec.NotAfter-60, 0)) // due whatever the CA's window says
	renewed, _, _ := e.auth.GetTLSCert(ctx, "alice.example.test")
	// A CA may reuse the authorizations it checked an hour ago (Pebble does
	// half of the time): then the renewal needs no new DNS record.
	if n := len(e.actions("set-acme-challenge")); !renewed.Wildcard || renewed.CertID == rec.CertID || (n != 2 && n != 4) {
		t.Fatalf("renewal: same id %v, DNS calls %d: %+v", renewed.CertID == rec.CertID, n, renewed)
	}

	// A domain whose zone is not hosted here fails with the agent's reason.
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `["shop.example.test"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	refuse = "shop.example.test"
	if code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "shop.example.test", "wildcard": true}); code != 202 {
		t.Fatalf("issue: %d %v", code, out)
	}
	e.srv.certs.wg.Wait()
	failed, _, _ := e.auth.GetTLSCert(ctx, "shop.example.test")
	if failed.State != "failed" || !failed.Wildcard || !strings.Contains(failed.LastError, "not hosted on this server") {
		t.Fatalf("unhosted zone: %+v", failed)
	}
}

func TestWaitForTXT(t *testing.T) {
	dns := &liveDNS{txt: map[string][]string{"_acme-challenge.shop.example.test": {"a", "b", "c"}}}
	srv, _ := NewServer(Config{Auth: &panelauth.Store{}, DoctorDNS: dns, ACMEDNSWait: 300 * time.Millisecond})
	ctx := context.Background()
	if err := srv.waitTXT(ctx, "shop.example.test", []string{"a", "c"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err := srv.waitTXT(ctx, "shop.example.test", []string{"a", "d"})
	if err == nil || !strings.Contains(err.Error(), "name servers must be this server's") || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("missing value: %v", err)
	}
}
