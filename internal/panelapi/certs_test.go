package panelapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/acmeissue/acmetest"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

type certEnv struct {
	auth       *panelauth.Store
	srv        *Server
	alice      *testClient
	rootSecret string
	mu         sync.Mutex
	sent       []string
	// hook answers agent requests that need details; nil answers OK.
	hook func(req map[string]any) (agentclient.Response, error)
}

func (e *certEnv) agentLog() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.sent)
}

func (e *certEnv) audits(t *testing.T, action string) []panelauth.AuditEntry {
	all, err := e.auth.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(a panelauth.AuditEntry) bool { return a.Action != action })
}

func newCertEnv(t *testing.T, cfg Config) *certEnv {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	e := &certEnv{auth: auth}
	e.rootSecret, _ = auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	now, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now())
	if err := auth.EnableTOTP(ctx, "root", now); err != nil {
		t.Fatal(err)
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen, a.Domains = a.Account+".example.test", "starter", "sftp", 4, "[]"
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	cfg.Auth, cfg.AgentSocket = auth, "/run/coco-agent.sock"
	cfg.ApplyAgent = func(_ context.Context, _ string, req any) (agentclient.Response, error) {
		b, _ := json.Marshal(req)
		e.mu.Lock()
		e.sent = append(e.sent, string(b))
		hook := e.hook
		e.mu.Unlock()
		if hook != nil {
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			return hook(m)
		}
		return agentclient.Response{OK: true}, nil
	}
	if cfg.DoctorDNS == nil {
		cfg.DoctorDNS = fakeDNS{}
	}
	if cfg.BlocklistDNS == nil {
		cfg.BlocklistDNS = fakeDNS{}
	}
	e.srv, _ = NewServer(cfg)
	e.alice = login(t, e.srv.Handler(), "alice", "Password-1234!", "")
	return e
}

func (e *certEnv) root(t *testing.T) *testClient {
	next, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now().Add(30*time.Second))
	return login(t, e.srv.Handler(), "root", "Password-1234!", next)
}

func TestCertNamesFollowDNS(t *testing.T) {
	here := netip.MustParseAddr("203.0.113.10")
	dns := fakeDNS{host: map[string][]string{
		"alice.example.test":         {"203.0.113.10"},
		"www.alice.example.test":     {"203.0.113.10"},
		"mail.alice.example.test":    {"203.0.113.10", "198.51.100.1"},
		"webmail.alice.example.test": {"203.0.113.10"},
		"cpanel.alice.example.test":  {"203.0.113.10"},
		"whm.alice.example.test":     {"198.51.100.1"},
		"away.example.test":          {"198.51.100.1"},
	}}
	srv, _ := NewServer(Config{Auth: &panelauth.Store{}, DoctorDNS: dns, LocalIPs: func() []netip.Addr { return []netip.Addr{here} }})
	ctx := context.Background()
	want := []string{"alice.example.test", "www.alice.example.test", "webmail.alice.example.test", "cpanel.alice.example.test"}
	if got, err := srv.certNames(ctx, "alice.example.test"); err != nil || !slices.Equal(got, want) {
		t.Fatalf("names = %v, %v (mail points partly elsewhere and must be left out)", got, err)
	}
	if _, err := srv.certNames(ctx, "away.example.test"); err == nil || !strings.Contains(err.Error(), "points to 198.51.100.1") {
		t.Fatalf("a domain pointing elsewhere: %v", err)
	}
	if _, err := srv.certNames(ctx, "new.example.test"); err == nil || !strings.Contains(err.Error(), "no address in DNS") {
		t.Fatalf("a domain without DNS: %v", err)
	}
	// Without known public addresses (NAT, nothing configured) any address will do.
	srv.cfg.LocalIPs = func() []netip.Addr { return nil }
	if got, _ := srv.certNames(ctx, "away.example.test"); !slices.Equal(got, []string{"away.example.test"}) {
		t.Fatalf("without local addresses: %v", got)
	}
}

func selfSigned(t *testing.T, name string, life time.Duration) (string, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(life)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

func TestSSLSettingsAndScope(t *testing.T) {
	// Without a challenge folder, automatic certificates are off.
	off := newCertEnv(t, Config{})
	if code, out := off.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 409 {
		t.Fatalf("issue while off: %d %v", code, out)
	}
	code, out := off.alice.do("GET", "/api/v1/ssl?account=alice", nil)
	certs, _ := out["certificates"].([]any)
	if code != 200 || out["ok"] != true || out["auto"] != false || len(certs) != 1 || certs[0].(map[string]any)["state"] != "none" {
		t.Fatalf("list: %d %v", code, out)
	}

	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir()})
	if code, _ := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "bob", "domain": "bob.example.test"}); code != 403 {
		t.Fatalf("another account's domain: %d", code)
	}
	if code, _ := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "bob.example.test"}); code != 400 {
		t.Fatalf("a domain outside the account: %d", code)
	}
	if code, _ := e.alice.do("GET", "/api/v1/ssl/settings", nil); code != 403 {
		t.Fatalf("a user read the SSL settings: %d", code)
	}
	// All tenants share the server's ACME account, so one user is limited.
	for i := range certRequestsPerHour + 1 {
		code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test"})
		e.srv.certs.wg.Wait()
		want := 202
		if i == certRequestsPerHour {
			want = 429
		}
		if code != want {
			t.Fatalf("request %d: %d %v", i+1, code, out)
		}
	}

	root := e.root(t)
	code, out = root.do("GET", "/api/v1/ssl/settings", nil)
	if code != 200 || out["ok"] != true || out["enabled"] != true || len(out["cas"].([]any)) != len(acmeissue.Catalog) {
		t.Fatalf("defaults: %d %v", code, out)
	}
	if order := out["order"].([]any); len(order) != 1 || order[0] != "letsencrypt" {
		t.Fatalf("default order: %v", order)
	}
	bad := map[string]any{"enabled": true, "order": []string{"google"}, "eab": map[string]any{"google": map[string]string{"kid": "k1", "hmac_key": "short"}}}
	if code, _ := root.do("POST", "/api/v1/ssl/settings", bad); code != 400 {
		t.Fatalf("a short HMAC key was accepted: %d", code)
	}
	if code, _ := root.do("POST", "/api/v1/ssl/settings", map[string]any{"enabled": true, "order": []string{"nope"}}); code != 400 {
		t.Fatalf("an unknown CA was accepted: %d", code)
	}
	mac := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	good := map[string]any{"enabled": true, "order": []string{"google", "letsencrypt", "google"},
		"eab": map[string]any{"google": map[string]string{"kid": "k1", "hmac_key": mac}}}
	if code, out := root.do("POST", "/api/v1/ssl/settings", good); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	_, out = root.do("GET", "/api/v1/ssl/settings", nil)
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), mac) {
		t.Fatal("the EAB key was sent back to the browser")
	}
	if order := out["order"].([]any); len(order) != 2 || order[0] != "google" {
		t.Fatalf("order not saved or not de-duplicated: %v", order)
	}
	for _, c := range out["cas"].([]any) {
		ca := c.(map[string]any)
		if (ca["id"] == "google") != (ca["eab_set"] == true) {
			t.Fatalf("eab_set: %v", ca)
		}
	}
	st, _ := e.auth.GetACMESettings(context.Background())
	if st.EAB["google"].HMACKey != mac {
		t.Fatal("the EAB key was not stored")
	}
}

func TestCertRecordsFollowDomains(t *testing.T) {
	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir()})
	ctx := context.Background()

	// An uploaded certificate keeps the owner's HTTPS choice explicit and is
	// recorded as custom, so it is watched but never replaced automatically.
	certPEM, keyPEM := selfSigned(t, "alice.example.test", 10*24*time.Hour)
	code, out := e.alice.do("POST", "/api/v1/domains", map[string]any{"action": "tls", "account": "alice",
		"domain": "alice.example.test", "cert_pem": certPEM, "key_pem": keyPEM, "force_https": false})
	if code != 200 {
		t.Fatalf("upload: %d %v", code, out)
	}
	if last := e.agentLog()[len(e.agentLog())-1]; !strings.Contains(last, `"ForceHttps":false`) {
		t.Fatalf("a manual upload must send its HTTPS choice: %s", last)
	}
	rec, ok, _ := e.auth.GetTLSCert(ctx, "alice.example.test")
	if !ok || rec.Source != "custom" || rec.NotAfter == 0 || rec.Names[0] != "alice.example.test" {
		t.Fatalf("custom record: %+v", rec)
	}
	// It expires in 10 days: one warning, not one per check.
	e.srv.renewDue(ctx, time.Now())
	e.srv.renewDue(ctx, time.Now())
	if n := len(e.audits(t, "ssl-expiring")); n != 1 {
		t.Fatalf("expiry warnings: %d", n)
	}
	if n := len(e.actions("install-tls-certificate")); n != 1 {
		t.Fatalf("a custom certificate was replaced: %v", e.agentLog())
	}

	// Adding a domain starts issuing; without DNS it fails with a plain reason.
	if code, out := e.alice.do("POST", "/api/v1/domains", map[string]any{"action": "add", "account": "alice", "domain": "Shop.example.test", "kind": "addon"}); code != 200 {
		t.Fatalf("add domain: %d %v", code, out)
	}
	e.srv.certs.wg.Wait()
	rec, ok, _ = e.auth.GetTLSCert(ctx, "shop.example.test")
	if !ok || rec.State != "failed" || !strings.Contains(rec.LastError, "no address in DNS") || rec.RenewAt <= time.Now().Unix() {
		t.Fatalf("failed issue: %+v", rec)
	}
	_, out = e.alice.do("GET", "/api/v1/ssl?account=alice", nil)
	if n := len(out["certificates"].([]any)); n != 2 {
		t.Fatalf("list after add: %v", out)
	}

	// Removing the domain forgets it; so does the renewal check for a
	// domain that is gone some other way.
	if code, _ := e.alice.do("POST", "/api/v1/domains", map[string]any{"action": "remove", "account": "alice", "domain": "shop.example.test"}); code != 200 {
		t.Fatal("remove domain")
	}
	if _, ok, _ := e.auth.GetTLSCert(ctx, "shop.example.test"); ok {
		t.Fatal("the record outlived its domain")
	}
	_ = e.auth.SaveTLSCert(ctx, panelauth.TLSCert{Domain: "gone.example.test", Account: "alice", Source: "acme", State: "ok"})
	e.srv.renewDue(ctx, time.Now())
	if _, ok, _ := e.auth.GetTLSCert(ctx, "gone.example.test"); ok {
		t.Fatal("the renewal check kept a record for a domain the account no longer has")
	}
}

// TestCertIssueWithPebble runs the whole path against Pebble: request,
// HTTP-01, install through the agent, and renewal. See acmetest.Start.
func TestCertIssueWithPebble(t *testing.T) {
	challenges := filepath.Join(t.TempDir(), "acme-challenge")
	os.Mkdir(challenges, 0o755)
	p := acmetest.Start(t, challenges)
	e := newCertEnv(t, Config{
		ACMEChallengeDir: challenges,
		ACMEHTTPClient:   p.Client,
		ACMECatalog:      []acmeissue.CA{{ID: "pebble", Name: "Pebble", Directory: p.Directory, NeedsEAB: true, Steps: "test"}},
		DoctorDNS: fakeDNS{host: map[string][]string{
			"alice.example.test":     {"127.0.0.1"},
			"www.alice.example.test": {"127.0.0.1"},
		}},
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
	})
	ctx := context.Background()
	if err := e.auth.SaveACMESettings(ctx, panelauth.ACMESettings{Enabled: true, Order: []string{"pebble"},
		EAB: map[string]panelauth.EABKey{"pebble": {KID: p.KID, HMACKey: p.MAC}}}); err != nil {
		t.Fatal(err)
	}

	if code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 202 {
		t.Fatalf("issue: %d %v", code, out)
	}
	e.srv.certs.wg.Wait()
	rec, _, _ := e.auth.GetTLSCert(ctx, "alice.example.test")
	if rec.State != "ok" || rec.CA != "pebble" || !slices.Equal(rec.Names, []string{"alice.example.test", "www.alice.example.test"}) {
		t.Fatalf("record: %+v", rec)
	}
	if rec.RenewAt <= rec.NotBefore || rec.RenewAt >= rec.NotAfter || rec.CertID == "" {
		t.Fatalf("renewal time: %+v", rec)
	}
	sent := e.agentLog()
	if len(sent) != 1 {
		t.Fatalf("agent calls: %d", len(sent))
	}
	var req map[string]any
	_ = json.Unmarshal([]byte(sent[0]), &req)
	if req["Action"] != "install-tls-certificate" || req["Generation"] != float64(5) || !strings.Contains(req["CertPem"].(string), "BEGIN CERTIFICATE") {
		t.Fatalf("install request: %v", req["Action"])
	}
	if _, ok := req["ForceHttps"]; ok {
		t.Fatal("an automatic certificate must keep the owner's HTTPS setting")
	}
	key1, _ := e.auth.GetACMEAccountKey(ctx, "pebble")

	// Renewal: when due, a new certificate replaces the old one.
	e.srv.renewDue(ctx, time.Unix(rec.NotAfter-60, 0)) // due whatever the CA's window says
	renewed, _, _ := e.auth.GetTLSCert(ctx, "alice.example.test")
	if installs := e.actions("install-tls-certificate"); len(installs) != 2 || installs[1]["Generation"] != float64(6) || renewed.CertID == rec.CertID {
		t.Fatalf("renewal: %d calls, %+v", len(installs), renewed)
	}
	// A fresh certificate is not replaced again on request.
	if code, out := e.alice.do("POST", "/api/v1/ssl/issue", map[string]any{"account": "alice", "domain": "alice.example.test"}); code != 409 || !strings.Contains(out["error"].(string), "less than a day") {
		t.Fatalf("renew a fresh certificate: %d %v", code, out)
	}
	if key2, _ := e.auth.GetACMEAccountKey(ctx, "pebble"); key2 == "" || key2 != key1 {
		t.Fatal("the ACME account key must be kept and reused")
	}
	if n := len(e.audits(t, "ssl-issue")); n != 2 {
		t.Fatalf("ssl-issue audits: %d", n)
	}
}
