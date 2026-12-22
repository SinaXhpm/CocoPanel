package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/guardclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The agent parses these exact strings in crates/coco-agent-core/src/protocol.rs
// (parses_go_client_security_requests), so both sides agree on the wire format.
const (
	goWafJSON  = `{"Action":"configure-waf","Owner":"root","Spec":{"DefaultMode":"on","CrsDir":"/usr/share/coco/crs/4.10.0","CrsVersion":"4.10.0","Domains":[{"Domain":"blog.example","Mode":"detect-only","Cms":["wordpress"],"Exclusions":[{"RuleId":942100,"PathPrefix":"/wp-admin/post.php","Target":"ARGS:content"}]}]},"Generation":7}`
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
			DefaultMode: "on", CRSDir: "/usr/share/coco/crs/4.10.0", CRSVersion: "4.10.0",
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
	// The "list" and "attacked" lists as JSON; empty means the defaults.
	active, attacked string
	// records is the incident ring, oldest first, with "at" as int64.
	records []map[string]any
	// proxied are the batches of sites the guard asks about, and answers
	// what it was told of each.
	proxied [][]string
	answers map[string][]any
	// err fails every call; a reply for more than maxLimit incidents is
	// too large for the client.
	err      error
	maxLimit int
}

func (f *fakeGuard) call(_ context.Context, _ string, req any) (json.RawMessage, error) {
	b, _ := json.Marshal(req)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.calls = append(f.calls, m)
	if f.err != nil {
		return nil, f.err
	}
	switch m["op"] {
	case "lookup":
		return json.RawMessage(`{"ok":true,"decision":` + f.decision + `}`), nil
	case "lift":
		return json.RawMessage(`{"ok":true,"lifted":` + f.decision + `}`), nil
	case "status":
		return json.RawMessage(`{"ok":true,"stats":{"bans":1},"active":1}`), nil
	case "list":
		if f.active != "" {
			return json.RawMessage(`{"ok":true,"active":` + f.active + `}`), nil
		}
		return json.RawMessage(`{"ok":true,"active":[{"source":"203.0.113.5"}]}`), nil
	case "attacked":
		if f.attacked != "" {
			return json.RawMessage(`{"ok":true,"attacked":` + f.attacked + `}`), nil
		}
		return json.RawMessage(`{"ok":true,"attacked":[]}`), nil
	case "proxied":
		hosts := []string{}
		if len(f.proxied) > 0 {
			hosts, f.proxied = f.proxied[0], f.proxied[1:]
		}
		raw, _ := json.Marshal(map[string]any{"ok": true, "hosts": hosts})
		return raw, nil
	case "confirm-proxied":
		if f.answers == nil {
			f.answers = map[string][]any{}
		}
		f.answers[m["host"].(string)] = m["addresses"].([]any)
		return json.RawMessage(`{"ok":true,"proxied":true}`), nil
	case "ban":
		return json.RawMessage(`{"ok":true,"decision":{"reason":"manual"}}`), nil
	case "incidents":
		// Like the guard: the newest limit records at or after since, oldest first.
		since, _ := m["since"].(float64)
		limit := 200
		if l, ok := m["limit"].(float64); ok {
			limit = int(l)
		}
		if f.maxLimit > 0 && limit > f.maxLimit {
			return nil, guardclient.ErrReplyTooLarge
		}
		out := []map[string]any{}
		for i := len(f.records) - 1; i >= 0 && len(out) < limit; i-- {
			if f.records[i]["at"].(int64) >= int64(since) {
				out = append(out, f.records[i])
			}
		}
		slices.Reverse(out)
		raw, _ := json.Marshal(map[string]any{"ok": true, "incidents": out})
		return raw, nil
	}
	return json.RawMessage(`{"ok":true}`), nil
}

// authIncident is a guard login incident; step "" means no response.
func authIncident(at int64, reason, family, source, target, step string, secs int64) map[string]any {
	r := map[string]any{"kind": "auth", "at": at, "reason": reason, "family": family, "source": source,
		"target": nil, "response": nil, "count": 10}
	if target != "" {
		r["target"] = target
	}
	if step != "" {
		r["response"] = map[string]any{"step": step, "secs": secs}
	}
	return r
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
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen = a.Account+".example", "starter", "sftp", 1
		if err := auth.UpsertManagedAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	guard := &fakeGuard{decision: `{"scope":"services","reason":"brute-force"}`}
	var agentReqs []string
	srv, err := NewServer(Config{
		Auth: auth, AgentSocket: "/run/coco-agent.sock", GuardSocket: "/run/coco-guard/control.sock",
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

	// A user sees only what concerns their own account, and no counters.
	for _, path := range []string{"/api/v1/security/overview", "/api/v1/security/incidents"} {
		rec := do(alice, "GET", path, nil)
		if body := rec.Body.String(); rec.Code != 200 || strings.Contains(body, "203.0.113.5") || strings.Contains(body, "stats") {
			t.Fatalf("user view of %s: %d %s", path, rec.Code, body)
		}
	}
	if rec := do(admin, "GET", "/api/v1/security/overview", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "203.0.113.5") {
		t.Fatalf("overview: %d %s", rec.Code, rec.Body.String())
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
	if rec := do(admin, "POST", "/api/v1/security/waf", map[string]any{"spec": map[string]string{"DefaultMode": "on", "CrsDir": "/usr/share/coco/crs/4.10.0", "CrsVersion": "4.10.0"}}); rec.Code != 200 {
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
