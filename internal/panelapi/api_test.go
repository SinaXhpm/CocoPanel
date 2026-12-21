package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func TestMigrationSnapshotAndZones(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	var calls int
	var snapshot agentclient.CreateSnapshotRequest
	allow := false
	s, err := NewServer(Config{Auth: auth, AgentSocket: "/run/coco-agent.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			calls++
			if calls == 1 {
				var ok bool
				snapshot, ok = req.(agentclient.CreateSnapshotRequest)
				if !ok || !snapshot.IncludeDNS || !snapshot.IncludeDatabases || snapshot.SnapshotID == "" {
					t.Fatalf("missing safety snapshot: %+v", req)
				}
			}
			return agentclient.Response{OK: allow}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	ops := []any{
		agentclient.CreateAccountRequest{Action: "create-account", Account: "alice", Owner: "root", Domain: "example.com", Generation: 2},
		agentclient.AddDomainRequest{Action: "add-domain", Account: "alice", Owner: "root", Domain: "alias.example.com", Generation: 3},
		map[string]any{"Action": "configure-dns-zone", "Account": "alice", "Owner": "root", "Domain": "example.com", "Generation": 4},
	}
	run := func() int {
		calls = 0
		body, _ := json.Marshal(map[string]any{"run_id": "test-run", "account": "alice", "source_product": "cpanel", "operations": ops})
		r := httptest.NewRequest("POST", "/api/v1/migrations/execute", bytes.NewReader(body))
		w := httptest.NewRecorder()
		s.handleExecuteMigration(w, r, panelauth.Session{Username: "admin", Role: panelauth.RoleAdmin, Owner: "root"}, "")
		return w.Code
	}
	if run() != 400 || calls != 1 {
		t.Fatal("snapshot failure must stop migration")
	}
	allow = true
	ops = append([]any{agentclient.CreateSnapshotRequest{Action: "create-snapshot", Owner: "root", SnapshotID: "pre-test"}}, ops...)
	if run() != 200 || calls != 4 || snapshot.SnapshotID != "pre-test" {
		t.Fatal("expected exactly one snapshot before account steps")
	}
	a, err := auth.GetManagedAccount(context.Background(), "alice")
	if err != nil || a.DNSZones != `["example.com"]` || a.Domains != `["alias.example.com"]` || a.Gen != 4 {
		t.Fatalf("bad migration metadata %+v, %v", a, err)
	}
	ops = append(ops, agentclient.AddDomainRequest{Action: "add-domain", Account: "bob", Owner: "root"})
	if run() != 400 || calls != 0 {
		t.Fatal("out-of-scope operation should fail before the snapshot")
	}
}

func TestPanelAPILifecycleCSRFResellerScopeAndAudit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	auth, err := panelauth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()

	ctx := context.Background()
	totpSec, err := auth.CreateUser(ctx, "admin1", panelauth.RoleAdmin, "root", "AdminStrong!123", "")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := panelauth.ComputeTOTP(totpSec, time.Now())
	if err := auth.EnableTOTP(ctx, "admin1", code); err != nil {
		t.Fatal(err)
	}
	sellerSec, err := auth.CreateUser(ctx, "seller2", panelauth.RoleReseller, "seller2", "SellerStrong!123", "")
	if err != nil {
		t.Fatal(err)
	}
	sellerCode, _ := panelauth.ComputeTOTP(sellerSec, time.Now())
	if err := auth.EnableTOTP(ctx, "seller2", sellerCode); err != nil {
		t.Fatal(err)
	}

	var agentCalls int
	srv, err := NewServer(Config{
		Auth:        auth,
		AgentSocket: "/run/coco-agent.sock",
		ReserveID: func(_ context.Context, _, _, _ string) (uint32, uint32, error) {
			return 40010, 100010, nil
		},
		ReadUsage: func(context.Context) ([]byte, error) {
			return []byte(`[{"user":"alice","owner":"seller1","domain":"alice.example.test","plan":"starter","project":100010,"disk_used_bytes":1048576,"disk_limit_mib":1024,"db_used_bytes":65536,"db_limit_mib":256,"quota_percent":1,"monthly_bandwidth_bytes":4096,"container_count":1,"container_storage_bytes":524288,"cgroup":{"memory_current_bytes":33554432,"pids_current":4}},{"user":"bob","owner":"seller2","domain":"bob.example.test","plan":"starter","project":100011,"disk_used_bytes":2097152,"disk_limit_mib":1024}]`), nil
		},
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			agentCalls++
			return agentclient.Response{OK: true, Account: &agentclient.AccountSummary{Account: "alice", Plan: "starter", Status: "active"}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	doReq := func(method, path string, body any, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.RemoteAddr = "127.0.0.1:4321"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Admin TOTP login. The enrollment code was already used, so take the next window's code.
	codeNow, _ := panelauth.ComputeTOTP(totpSec, time.Now().Add(30*time.Second))
	loginRec := doReq("POST", "/api/v1/auth/login", map[string]string{
		"username":  "admin1",
		"password":  "AdminStrong!123",
		"totp_code": codeNow,
	}, nil, "")
	if loginRec.Code != 200 || loginRec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("expected login success + CSP headers, got %d %s", loginRec.Code, loginRec.Body.String())
	}
	adminCookie := loginRec.Result().Cookies()[0]
	var loginOut struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)

	// Missing CSRF token must be blocked (403).
	badCreate := doReq("POST", "/api/v1/accounts", map[string]any{
		"account": "alice", "owner": "seller1", "domain": "alice.example.test", "plan": "starter",
	}, adminCookie, "")
	if badCreate.Code != 403 {
		t.Fatalf("expected 403 without CSRF, got %d", badCreate.Code)
	}

	// Valid create + subdomain + DNS + snapshot.
	okCreate := doReq("POST", "/api/v1/accounts", map[string]any{
		"account": "alice", "owner": "seller1", "domain": "alice.example.test", "plan": "starter", "password": "UserPass!123",
	}, adminCookie, loginOut.CSRF)
	if okCreate.Code != 201 {
		t.Fatalf("expected 201 created, got %d %s", okCreate.Code, okCreate.Body.String())
	}
	okSub := doReq("POST", "/api/v1/domains", map[string]any{
		"action": "add", "account": "alice", "domain": "blog.alice.example.test", "kind": "subdomain", "docroot_rel": "public_html/blog", "php_version": "8.4",
	}, adminCookie, loginOut.CSRF)
	if okSub.Code != 200 {
		t.Fatalf("expected 200 subdomain add, got %d %s", okSub.Code, okSub.Body.String())
	}

	// Reseller2 cannot touch seller1's alice account.
	s2Code, _ := panelauth.ComputeTOTP(sellerSec, time.Now().Add(30*time.Second))
	s2Login := doReq("POST", "/api/v1/auth/login", map[string]string{"username": "seller2", "password": "SellerStrong!123", "totp_code": s2Code}, nil, "")
	s2Cookie := s2Login.Result().Cookies()[0]
	var s2Out struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(s2Login.Body.Bytes(), &s2Out)
	hijack := doReq("POST", "/api/v1/accounts/action", map[string]any{
		"action": "suspend", "account": "alice",
	}, s2Cookie, s2Out.CSRF)
	if hijack.Code != 403 {
		t.Fatalf("expected 403 cross-reseller deny, got %d", hijack.Code)
	}

	auditRec := doReq("GET", "/api/v1/audit", nil, adminCookie, "")
	if auditRec.Code != 200 || agentCalls != 2 {
		t.Fatalf("expected verified audit log & 2 agent calls, got code=%d calls=%d", auditRec.Code, agentCalls)
	}

	// Admin can deploy rootless container, lock DB quota, and apply host tuning; reseller cannot tune host.
	ctrRec := doReq("POST", "/api/v1/services", map[string]any{
		"kind": "containers", "account": "alice",
		"containers": []map[string]any{{
			"Name": "redis1", "Image": "docker.io/library/redis:7.4-alpine",
			"MemoryMaxMiB": 128, "CPUQuotaPercent": 50, "PidsLimit": 16, "StorageMiB": 256,
		}},
	}, adminCookie, loginOut.CSRF)
	if ctrRec.Code != 200 {
		t.Fatalf("expected 200 container deploy, got %d %s", ctrRec.Code, ctrRec.Body.String())
	}
	lockRec := doReq("POST", "/api/v1/services", map[string]any{
		"kind": "db-lock", "account": "alice", "read_only": true,
	}, adminCookie, loginOut.CSRF)
	if lockRec.Code != 200 {
		t.Fatalf("expected 200 db-lock, got %d %s", lockRec.Code, lockRec.Body.String())
	}
	tuneDenied := doReq("POST", "/api/v1/tuning", map[string]any{
		"profile":         map[string]any{"cpu_cores": 2, "total_ram_mib": 4096, "disk_kind": "nvme", "active_accounts": 10, "host_databases": true},
		"apply_databases": true, "generation": 1,
	}, s2Cookie, s2Out.CSRF)
	if tuneDenied.Code != 403 {
		t.Fatalf("expected 403 reseller tuning deny, got %d", tuneDenied.Code)
	}
	tuneOK := doReq("POST", "/api/v1/tuning", map[string]any{
		"profile":         map[string]any{"cpu_cores": 2, "total_ram_mib": 4096, "disk_kind": "nvme", "active_accounts": 10, "host_databases": true},
		"apply_databases": true, "apply_sysctl": true, "generation": 1,
	}, adminCookie, loginOut.CSRF)
	// The container took two: the app, and the job that gets its image.
	if tuneOK.Code != 200 || agentCalls != 6 {
		t.Fatalf("expected 200 host tuning & 6 agent calls, got code=%d calls=%d", tuneOK.Code, agentCalls)
	}

	// Central email: mailbox creation rejects unowned domain, allows owned domain; auto-diagnose & spam check work with isolation.
	badMb := doReq("POST", "/api/v1/email/mailbox", map[string]any{
		"action": "create", "account": "alice", "email": "hi@evil.other.test", "password": "MailboxPass!123", "quota_mib": 512,
	}, adminCookie, loginOut.CSRF)
	if badMb.Code != 403 {
		t.Fatalf("expected 403 unowned mailbox domain, got %d", badMb.Code)
	}
	okMb := doReq("POST", "/api/v1/email/mailbox", map[string]any{
		"action": "create", "account": "alice", "email": "info@alice.example.test", "password": "MailboxPass!123", "quota_mib": 512,
	}, adminCookie, loginOut.CSRF)
	if okMb.Code != 201 {
		t.Fatalf("expected 201 mailbox created, got %d %s", okMb.Code, okMb.Body.String())
	}

	diagRec := doReq("POST", "/api/v1/email/diagnose", map[string]any{
		"account": "alice", "domain": "alice.example.test", "server_hostname": "srv1.example.net",
		"server_ipv4": "203.0.113.25", "scenario": "spam", "auto_fix": true,
	}, adminCookie, loginOut.CSRF)
	if diagRec.Code != 200 {
		t.Fatalf("expected 200 email diagnose, got %d %s", diagRec.Code, diagRec.Body.String())
	}
	var diagOut struct {
		OK     bool `json:"ok"`
		Report struct {
			CanAutoFixDNS bool   `json:"can_auto_fix_dns"`
			FixedZoneText string `json:"fixed_zone_text"`
		} `json:"report"`
	}
	_ = json.Unmarshal(diagRec.Body.Bytes(), &diagOut)
	if !diagOut.Report.CanAutoFixDNS || diagOut.Report.FixedZoneText == "" {
		t.Fatalf("expected auto-fix DNS output, got %+v", diagOut)
	}

	spamRec := doReq("POST", "/api/v1/email/spam-check", map[string]any{
		"account": "alice", "sender": "info@alice.example.test", "recipient": "victim@example.org",
		"subject": "URGENT ACTION", "body": "Verify your account immediately at https://bit.ly/evil",
		"auth_mode": "php-mail", "source_script": "/home/alice/public_html/wp-content/uploads/mailer.php", "record_event": true,
	}, adminCookie, loginOut.CSRF)
	if spamRec.Code != 200 {
		t.Fatalf("expected 200 spam-check, got %d %s", spamRec.Code, spamRec.Body.String())
	}
	var spamOut struct {
		AutoHeld bool `json:"auto_held_account"`
		Report   struct {
			Verdict string `json:"verdict"`
		} `json:"report"`
	}
	_ = json.Unmarshal(spamRec.Body.Bytes(), &spamOut)
	if spamOut.Report.Verdict != "spam-risk" || !spamOut.AutoHeld {
		t.Fatalf("expected spam-risk auto-hold, got %+v", spamOut)
	}

	// Seller2 must not see seller1/alice email overview or unhold alice.
	unholdDenied := doReq("POST", "/api/v1/email/action", map[string]any{
		"account": "alice", "action": "unhold-sender",
	}, s2Cookie, s2Out.CSRF)
	if unholdDenied.Code != 403 {
		t.Fatalf("expected 403 cross-reseller email unhold deny, got %d", unholdDenied.Code)
	}
	ovRec := doReq("GET", "/api/v1/email/overview?account=alice", nil, adminCookie, "")
	if ovRec.Code != 200 {
		t.Fatalf("expected 200 email overview, got %d %s", ovRec.Code, ovRec.Body.String())
	}

	// DMARC & TLS-RPT report ingestion checks ownership and persists pass/fail metrics.
	badRpt := doReq("POST", "/api/v1/email/reports", map[string]any{
		"account": "alice", "report_kind": "dmarc",
		"payload": `<feedback><report_metadata><org_name>google.com</org_name><report_id>bad</report_id></report_metadata><policy_published><domain>evil.other.test</domain></policy_published><record><row><count>1</count><policy_evaluated><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row></record></feedback>`,
	}, adminCookie, loginOut.CSRF)
	if badRpt.Code != 403 {
		t.Fatalf("expected 403 foreign domain report, got %d", badRpt.Code)
	}
	okDmarc := doReq("POST", "/api/v1/email/reports", map[string]any{
		"account": "alice", "report_kind": "dmarc",
		"payload": `<feedback><report_metadata><org_name>google.com</org_name><report_id>d1</report_id></report_metadata><policy_published><domain>alice.example.test</domain></policy_published><record><row><count>8</count><policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>`,
	}, adminCookie, loginOut.CSRF)
	if okDmarc.Code != 201 {
		t.Fatalf("expected 201 DMARC report saved, got %d %s", okDmarc.Code, okDmarc.Body.String())
	}
	okTLSRpt := doReq("POST", "/api/v1/email/reports", map[string]any{
		"account": "alice", "report_kind": "tls-rpt",
		"payload": `{"organization-name":"Microsoft","report-id":"t1","policies":[{"policy":{"policy-type":"sts","policy-domain":"alice.example.test"},"summary":{"total-successful-session-count":15,"total-failure-session-count":0}}]}`,
	}, adminCookie, loginOut.CSRF)
	if okTLSRpt.Code != 201 {
		t.Fatalf("expected 201 TLS-RPT report saved, got %d %s", okTLSRpt.Code, okTLSRpt.Body.String())
	}

	// Monitoring endpoint returns scoped live resource telemetry without cross-reseller leakage.
	monAdmin := doReq("GET", "/api/v1/monitoring", nil, adminCookie, "")
	if monAdmin.Code != 200 {
		t.Fatalf("expected 200 admin monitoring, got %d %s", monAdmin.Code, monAdmin.Body.String())
	}
	var monOut struct {
		LiveTelemetry bool `json:"live_telemetry"`
		Usage         []struct {
			User string `json:"user"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(monAdmin.Body.Bytes(), &monOut)
	if !monOut.LiveTelemetry || len(monOut.Usage) != 1 || monOut.Usage[0].User != "alice" {
		t.Fatalf("expected scoped live telemetry for alice only, got %+v", monOut)
	}
	monSeller2 := doReq("GET", "/api/v1/monitoring", nil, s2Cookie, "")
	var monS2 struct {
		Usage []struct {
			User string `json:"user"`
		} `json:"usage"`
	}
	_ = json.Unmarshal(monSeller2.Body.Bytes(), &monS2)
	if monSeller2.Code != 200 || len(monS2.Usage) != 0 {
		t.Fatalf("expected seller2 isolation on monitoring, got %+v", monS2)
	}

	// Admin can configure nftables firewall via /api/v1/services.
	fwRec := doReq("POST", "/api/v1/services", map[string]any{
		"kind": "firewall",
		"firewall": map[string]any{
			"SshPort": 22, "UserPanelPort": 2083, "AdminPanelPort": 2087, "WebmailPort": 2096,
			"AdminAllowCidrs": []string{"203.0.113.0/24"}, "RestrictOutboundSmtp": true,
		},
	}, adminCookie, loginOut.CSRF)
	if fwRec.Code != 200 {
		t.Fatalf("expected 200 firewall apply, got %d %s", fwRec.Code, fwRec.Body.String())
	}
}
