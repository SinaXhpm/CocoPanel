package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func TestMailReportHTTPSIngestion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	auth, err := panelauth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	const domain = "alice.example.test"
	const password = "SyntheticMailTest42!"
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller", password, ""); err != nil {
		t.Fatal(err)
	}
	if err := auth.UpsertManagedAccount(ctx, panelauth.ManagedAccount{Account: "alice", Owner: "seller", Domain: domain}); err != nil {
		t.Fatal(err)
	}
	panel, err := NewServer(Config{Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(panel.Handler())
	defer server.Close()
	client := server.Client()
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	var csrf string
	request := func(method, path string, body any, want int, out any) {
		t.Helper()
		var data bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&data).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequest(method, server.URL+path, &data)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, resp.StatusCode, want)
		}
		if out != nil {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	request("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": password}, 200, &login)
	csrf = login.CSRF
	const xml = `<feedback><report_metadata><org_name>Fixture</org_name><report_id>d1</report_id></report_metadata><policy_published><domain>alice.example.test</domain></policy_published><record><row><count>3</count><policy_evaluated><dkim>fail</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>`
	const tls = `{"organization-name":"Fixture","report-id":"t1","policies":[{"policy":{"policy-domain":"alice.example.test"},"summary":{"total-successful-session-count":7,"total-failure-session-count":2}}]}`
	for _, report := range []struct {
		kind, payload string
		status        int
	}{
		{"dmarc", strings.Replace(xml, domain, "neighbor.example.test", 1), 403},
		{"dmarc", xml, 201}, {"tls-rpt", tls, 201},
	} {
		request("POST", "/api/v1/email/reports", map[string]string{"account": "alice", "report_kind": report.kind, "payload": report.payload}, report.status, nil)
	}
	var overview struct {
		Reports []panelauth.DomainReportRecord `json:"reports"`
	}
	request("GET", "/api/v1/email/overview?account=alice", nil, 200, &overview)
	want := map[string][3]int64{"dmarc/d1": {3, 3, 0}, "tls-rpt/t1": {9, 7, 2}}
	for _, report := range overview.Reports {
		key := report.ReportKind + "/" + report.ReportID
		counts, ok := want[key]
		if !ok || report.Account != "alice" || report.Domain != domain || counts != [3]int64{report.TotalCount, report.PassCount, report.FailCount} {
			t.Fatalf("unexpected report %+v", report)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("missing reports %v", want)
	}
}
