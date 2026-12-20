package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The agent parses these exact strings in crates/adios-agent-core/src/protocol.rs
// (parses_go_client_security_requests), so both sides agree on the wire format.
const (
	goWafJSON  = `{"Action":"configure-waf","Owner":"root","Spec":{"DefaultMode":"on","CrsDir":"/usr/share/adios/crs/4.10.0","CrsVersion":"4.10.0","Domains":[{"Domain":"blog.example","Mode":"detect-only","Cms":["wordpress"],"Exclusions":[{"RuleId":942100,"PathPrefix":"/wp-admin/post.php","Target":"ARGS:content"}]}]},"Generation":7}`
	goPhpJSON  = `{"Action":"configure-php-guard","Account":"alice","Owner":"seller1","Policy":{"Mode":"enforce","Profile":"strict","AllowFunctions":["exec"]},"Generation":8}`
	goScanJSON = `{"Action":"scan-malware","Account":"alice","Owner":"seller1","Generation":9}`
	goFileJSON = `{"Action":"malware-file-action","Account":"alice","Owner":"seller1","FileAction":"restore","QuarantineId":"1700000000-abcdef012345","Generation":10}`
)

func TestSecurityRequestsMatchAgentWireFormat(t *testing.T) {
	path, target := "/wp-admin/post.php", "ARGS:content"
	qid := "1700000000-abcdef012345"
	cases := []struct {
		req  any
		want string
	}{
		{agentclient.ConfigureWafRequest{Action: "configure-waf", Owner: "root", Generation: 7, Spec: agentclient.WafSpec{
			DefaultMode: "on", CRSDir: "/usr/share/adios/crs/4.10.0", CRSVersion: "4.10.0",
			Domains: []agentclient.DomainWaf{{Domain: "blog.example", Mode: "detect-only", CMS: []string{"wordpress"},
				Exclusions: []agentclient.WafExclusion{{RuleID: 942100, PathPrefix: &path, Target: &target}}}},
		}}, goWafJSON},
		{agentclient.ConfigurePhpGuardRequest{Action: "configure-php-guard", Account: "alice", Owner: "seller1", Generation: 8,
			Policy: agentclient.PhpGuardPolicy{Mode: "enforce", Profile: "strict", AllowFunctions: []string{"exec"}}}, goPhpJSON},
		{agentclient.ScanMalwareRequest{Action: "scan-malware", Account: "alice", Owner: "seller1", Generation: 9}, goScanJSON},
		{agentclient.MalwareFileActionRequest{Action: "malware-file-action", Account: "alice", Owner: "seller1",
			FileAction: "restore", QuarantineID: &qid, Generation: 10}, goFileJSON},
	}
	for _, c := range cases {
		got, err := json.Marshal(c.req)
		if err != nil || string(got) != c.want {
			t.Fatalf("wire format changed:\n got %s\nwant %s", got, c.want)
		}
	}
}

type fakeGuard struct {
	calls    []map[string]any
	decision string
}

func (f *fakeGuard) call(_ context.Context, _ string, req any) (json.RawMessage, error) {
	b, _ := json.Marshal(req)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.calls = append(f.calls, m)
	switch m["op"] {
	case "lookup":
		return json.RawMessage(`{"ok":true,"decision":` + f.decision + `}`), nil
	case "lift":
		return json.RawMessage(`{"ok":true,"lifted":` + f.decision + `}`), nil
	case "status":
		return json.RawMessage(`{"ok":true,"stats":{"bans":1},"active":1}`), nil
	case "list":
		return json.RawMessage(`{"ok":true,"active":[{"source":"203.0.113.5"}]}`), nil
	case "attacked":
		return json.RawMessage(`{"ok":true,"attacked":[` +
			`{"family":"http","target":"alice.example","until":99},` +
			`{"family":"http","target":"bob.example","until":99}]}`), nil
	case "incidents":
		// A mix from the whole server: alice's login, a sub-login made from
		// it, one of her sites, a mailbox of hers reached through a master
		// login, a site of bob's, and two runs that name no account at all.
		return json.RawMessage(`{"ok":true,"incidents":[` + strings.Join([]string{
			`{"at":1,"reason":"brute-force","family":"ssh","source":"198.51.100.1","target":"alice","response":"ban","count":3}`,
			`{"at":2,"reason":"brute-force","family":"ssh","source":"198.51.100.2","target":"root","response":"ban","count":9}`,
			`{"at":3,"reason":"flood","family":"http","source":"198.51.100.3","target":"www.alice.example","response":"throttle","count":1}`,
			`{"at":4,"reason":"brute-force","family":"imap","source":"198.51.100.4","target":"info@alice.example*adios-sso","response":"ban","count":2}`,
			`{"at":5,"reason":"flood","family":"http","source":"198.51.100.5","target":"bob.example","response":"ban","count":4}`,
			`{"at":6,"reason":"brute-force","family":"ftp","source":"198.51.100.6","target":"alice_backup","response":"ban","count":5}`,
			`{"at":7,"reason":"scan","family":"http","source":"198.51.100.7","response":"ban","count":1}`,
			`{"at":8,"reason":"brute-force","family":"ssh","source":"198.51.100.8","target":"alice_wp","response":"ban","count":2}`,
			`{"at":9,"reason":"flood","family":"http","source":"198.51.100.9","target":"shop.alice.example","response":"ban","count":6}`,
		}, ",") + `]}`), nil
	case "ban":
		return json.RawMessage(`{"ok":true,"decision":{"reason":"manual"}}`), nil
	}
	return json.RawMessage(`{"ok":true}`), nil
}

func TestSecurityEndpoints(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	adminSec, _ := auth.CreateUser(ctx, "root1", panelauth.RoleAdmin, "root", "RootPassword1!", "")
	code, _ := panelauth.ComputeTOTP(adminSec, time.Now())
	if err := auth.EnableTOTP(ctx, "root1", code); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "AlicePassword1!", ""); err != nil {
		t.Fatal(err)
	}
	sellerSec, err := auth.CreateUser(ctx, "seller1", panelauth.RoleReseller, "seller1", "SellerPassword1!", "")
	if err != nil {
		t.Fatal(err)
	}
	sellerCode, _ := panelauth.ComputeTOTP(sellerSec, time.Now())
	if err := auth.EnableTOTP(ctx, "seller1", sellerCode); err != nil {
		t.Fatal(err)
	}
	// `alice_wp` looks like a database user of alice's and `shop.alice.example`
	// like a site of hers, but both belong to another reseller's accounts.
	for _, a := range []panelauth.ManagedAccount{
		{Account: "alice", Owner: "seller1"},
		{Account: "bob", Owner: "seller2", Domains: `["shop.alice.example"]`},
		{Account: "alice_wp", Owner: "seller2"},
	} {
		a.Domain, a.Plan, a.Shell, a.Gen = a.Account+".example", "starter", "sftp", 1
		if err := auth.UpsertManagedAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	guard := &fakeGuard{decision: `{"scope":"services","reason":"brute-force"}`}
	var agentReqs []string
	srv, err := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock", GuardSocket: "/run/adios-guard/control.sock",
		GuardCall: guard.call,
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			agentReqs = append(agentReqs, string(b))
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"files_scanned":3,"flagged":[]}`)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	type client struct {
		cookie *http.Cookie
		csrf   string
		ip     string
	}
	login := func(user, pw, totp, ip string) client {
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]string{"username": user, "password": pw, "totp_code": totp})
		req := httptest.NewRequest("POST", "/api/v1/auth/login", &buf)
		req.RemoteAddr = ip + ":1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out struct {
			CSRF string `json:"csrf_token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != 200 {
			t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body.String())
		}
		return client{rec.Result().Cookies()[0], out.CSRF, ip}
	}
	do := func(c client, method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.RemoteAddr = c.ip + ":1234"
		req.AddCookie(c.cookie)
		req.Header.Set("X-CSRF-Token", c.csrf)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	next, _ := panelauth.ComputeTOTP(adminSec, time.Now().Add(30*time.Second))
	admin := login("root1", "RootPassword1!", next, "192.0.2.1")
	alice := login("alice", "AlicePassword1!", "", "203.0.113.5")

	sellerNext, _ := panelauth.ComputeTOTP(sellerSec, time.Now().Add(30*time.Second))
	seller := login("seller1", "SellerPassword1!", sellerNext, "192.0.2.9")

	// The admin sees the whole server, counters and ban list included.
	if rec := do(admin, "GET", "/api/v1/security/overview", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "203.0.113.5") {
		t.Fatalf("overview: %d %s", rec.Code, rec.Body.String())
	}
	targets := func(c client, path string) ([]string, *httptest.ResponseRecorder) {
		res := do(c, "GET", path, nil)
		var out struct {
			Incidents []struct {
				Target string `json:"target"`
			} `json:"incidents"`
		}
		_ = json.Unmarshal(res.Body.Bytes(), &out)
		got := make([]string, 0, len(out.Incidents))
		for _, i := range out.Incidents {
			got = append(got, i.Target)
		}
		return got, res
	}
	if got, res := targets(admin, "/api/v1/security/incidents"); res.Code != 200 || len(got) != 9 {
		t.Fatalf("admin incidents: %d %v", res.Code, got)
	}

	// A reseller and an account see only what names that account: its login,
	// the sub-logins made from it, its sites and its mailboxes. An attempt
	// against root, or against a neighbour whose name only looks like one of
	// the account's, is none of their business.
	own := "alice,www.alice.example,info@alice.example*adios-sso,alice_backup"
	for _, c := range []struct {
		name string
		cl   client
		path string
	}{
		{"account, told which", alice, "/api/v1/security/incidents?account=alice"},
		{"account, by default", alice, "/api/v1/security/incidents"},
		{"reseller", seller, "/api/v1/security/incidents?account=alice"},
	} {
		got, res := targets(c.cl, c.path)
		if res.Code != 200 || strings.Join(got, ",") != own {
			t.Fatalf("%s incidents: %d %v", c.name, res.Code, got)
		}
	}
	if rec := do(alice, "GET", "/api/v1/security/incidents?account=bob", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("user read another account's incidents: %d", rec.Code)
	}
	if rec := do(seller, "GET", "/api/v1/security/incidents?account=bob", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("reseller read an account it does not own: %d", rec.Code)
	}
	if rec := do(seller, "GET", "/api/v1/security/incidents", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("reseller got an unscoped list: %d %s", rec.Code, rec.Body.String())
	}

	// The account's overview is the same view: its own incidents with a tally,
	// the names of its own that are under attack, the response on its own
	// address, and none of the server-wide numbers.
	ownView := do(alice, "GET", "/api/v1/security/overview", nil)
	var view struct {
		Scope    string         `json:"scope"`
		Account  string         `json:"account"`
		IP       string         `json:"ip"`
		ByReason map[string]int `json:"by_reason"`
		Attacked []struct {
			Target string `json:"target"`
		} `json:"attacked"`
		Status json.RawMessage `json:"status"`
		Active json.RawMessage `json:"active"`
	}
	if err := json.Unmarshal(ownView.Body.Bytes(), &view); err != nil || ownView.Code != 200 {
		t.Fatalf("own overview: %d %s", ownView.Code, ownView.Body.String())
	}
	if view.Scope != "account" || view.Account != "alice" || view.IP != "203.0.113.5" {
		t.Fatalf("own overview is not scoped: %s", ownView.Body.String())
	}
	if view.ByReason["brute-force"] != 3 || view.ByReason["flood"] != 1 || len(view.ByReason) != 2 {
		t.Fatalf("tally by reason: %v", view.ByReason)
	}
	if len(view.Attacked) != 1 || view.Attacked[0].Target != "alice.example" {
		t.Fatalf("attacked list leaks other accounts: %s", ownView.Body.String())
	}
	if view.Status != nil || view.Active != nil {
		t.Fatalf("server-wide numbers reached an account: %s", ownView.Body.String())
	}
	if rec := do(alice, "GET", "/api/v1/security/my-ip", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ip":"203.0.113.5"`) {
		t.Fatalf("my-ip: %d %s", rec.Code, rec.Body.String())
	}

	// A user may lift an automatic ban on their own address, three times a day.
	if rec := do(alice, "POST", "/api/v1/security/lift", map[string]string{"ip": "198.51.100.1"}); rec.Code != http.StatusForbidden {
		t.Fatalf("user lifted another address: %d", rec.Code)
	}
	for i := 0; i < maxOwnLiftsPerDay; i++ {
		if rec := do(alice, "POST", "/api/v1/security/lift", map[string]string{}); rec.Code != 200 {
			t.Fatalf("own lift %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if rec := do(alice, "POST", "/api/v1/security/lift", map[string]string{}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("daily limit not enforced: %d", rec.Code)
	}
	guard.decision = `{"scope":"services","reason":"manual"}`
	if rec := do(admin, "POST", "/api/v1/security/lift", map[string]string{"ip": "203.0.113.5"}); rec.Code != 200 {
		t.Fatalf("admin lift: %d", rec.Code)
	}

	if rec := do(alice, "POST", "/api/v1/security/ban", map[string]any{"ip": "198.51.100.9", "secs": 600}); rec.Code != http.StatusForbidden {
		t.Fatalf("user banned an address: %d", rec.Code)
	}
	if rec := do(admin, "POST", "/api/v1/security/ban", map[string]any{"ip": "192.0.2.1", "secs": 600}); rec.Code != http.StatusBadRequest {
		t.Fatalf("admin could ban own address: %d", rec.Code)
	}
	if rec := do(admin, "POST", "/api/v1/security/ban", map[string]any{"ip": "198.51.100.9", "secs": 600}); rec.Code != 200 {
		t.Fatalf("admin ban: %d %s", rec.Code, rec.Body.String())
	}

	// Malware scans stay inside the caller's accounts.
	if rec := do(alice, "POST", "/api/v1/security/malware/scan", map[string]string{"account": "bob"}); rec.Code != http.StatusForbidden {
		t.Fatalf("user scanned a foreign account: %d", rec.Code)
	}
	rec := do(alice, "POST", "/api/v1/security/malware/scan", map[string]string{"account": "alice"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"files_scanned":3`) {
		t.Fatalf("own scan: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(alice, "POST", "/api/v1/security/malware/action", map[string]string{"account": "alice", "action": "delete", "path": "x.php"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown file action accepted: %d", rec.Code)
	}
	if rec := do(alice, "POST", "/api/v1/security/malware/action", map[string]string{"account": "alice", "action": "quarantine", "path": "public_html/x.php"}); rec.Code != 200 {
		t.Fatalf("quarantine: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(alice, "POST", "/api/v1/security/php-guard", map[string]any{"account": "alice", "policy": map[string]string{"Mode": "off"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("user changed PHP protection: %d", rec.Code)
	}
	if rec := do(admin, "POST", "/api/v1/security/waf", map[string]any{"spec": map[string]string{"DefaultMode": "on", "CrsDir": "/usr/share/adios/crs/4.10.0", "CrsVersion": "4.10.0"}}); rec.Code != 200 {
		t.Fatalf("waf: %d %s", rec.Code, rec.Body.String())
	}
	if len(agentReqs) != 3 || !strings.Contains(agentReqs[1], `"FileAction":"quarantine","Path":"public_html/x.php"`) {
		t.Fatalf("unexpected agent requests: %v", agentReqs)
	}

	// Every change is in the tamper-evident audit log.
	entries, _ := auth.ListAudit(ctx, 200)
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
	}
	for _, a := range []string{"lift-own-ban", "lift-ban", "ban", "scan-malware", "malware-quarantine", "configure-waf"} {
		if !seen[a] {
			t.Fatalf("audit log is missing %s", a)
		}
	}
}
