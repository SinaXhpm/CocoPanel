package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The name of a deleted account can go to another customer. Every address
// that only reads is asked as that customer: none may show what the one
// before had.
func TestNextAccountOfANameSeesNothing(t *testing.T) {
	incoming := t.TempDir()
	e := newCertEnv(t, Config{IncomingDir: incoming, ReadUsage: func(context.Context) ([]byte, error) { return []byte("[]"), nil }})
	ctx := context.Background()
	now := time.Now()
	const mark = "oldcustomer"
	const old = mark + ".example.test"
	st := e.auth
	acct, err := st.GetManagedAccount(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	acct.Domains = `["` + old + `"]`
	upload := panelauth.BackupUpload{ID: strings.Repeat("a", 32), Account: "alice", Username: "alice", Name: mark + ".tar.gz", Size: 9,
		CreatedAt: now.Unix(), UpdatedAt: now.Unix()}
	part := filepath.Join(incoming, ".up-"+upload.ID+".part")
	if err := os.WriteFile(part, []byte(mark), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = st.RecordMailEvent(ctx, panelauth.MailEventRecord{Account: "alice", Owner: "seller1", Domain: old, Direction: "inbound",
		Sender: "friend@elsewhere.test", Recipient: "info@" + old, Subject: "private", Status: "quarantined"})
	for i, err := range []error{err,
		st.UpsertManagedAccount(ctx, acct),
		st.UpsertMailbox(ctx, panelauth.MailboxRecord{Email: "info@" + old, Account: "alice", Owner: "seller1", Domain: old, QuotaMiB: 100}),
		st.UpsertMailForwarder(ctx, panelauth.MailForwarderRecord{Account: "alice", Owner: "seller1", Source: "sales@" + old, Destinations: []string{"x@elsewhere.test"}}),
		st.UpsertMailPolicy(ctx, panelauth.MailPolicyRecord{Account: "alice", Owner: "seller1", Allowlist: []string{"partner." + old}}),
		st.SaveMailFilters(ctx, "alice", "info@"+old, `{"rules":[{"field":"from","match":"contains","value":"`+mark+`"}]}`),
		st.SaveDomainReport(ctx, panelauth.DomainReportRecord{Account: "alice", Owner: "seller1", Domain: old, ReportKind: "dmarc", OrgName: "reporter", ReportID: "1", TotalCount: 1}),
		st.SaveMailRoute(ctx, panelauth.MailRoute{Domain: old, Account: "alice", Mode: "remote", Effective: "remote"}),
		st.SaveTLSCert(ctx, panelauth.TLSCert{Domain: old, Account: "alice", Source: "custom", Names: []string{old}, NotAfter: now.Add(time.Hour).Unix(), State: "ok"}),
		st.EnsureDNSSECRollover(ctx, old, "alice", now),
		st.CreateBackupUpload(ctx, upload),
		st.CreateAIConversation(ctx, panelauth.AIConversation{ID: panelauth.NewAIID(), Username: "alice", Role: "user", Title: mark, Status: "idle", CreatedAt: now.Unix(), UpdatedAt: now.Unix()}),
		e.srv.recordUsage(ctx, []byte(`[{"user":"alice","disk_used_bytes":7}]`), now.Add(-10*time.Minute)),
	} {
		if err != nil {
			t.Fatalf("setting up %d: %v", i, err)
		}
	}
	resetLink, err := st.CreatePasswordReset(ctx, "alice", now)
	if err != nil {
		t.Fatal(err)
	}

	// The addresses whose answers have the mark, or a point of the history.
	shows := func(c *testClient) []string {
		t.Helper()
		var out []string
		for _, pattern := range e.srv.routes {
			path, reads := strings.CutPrefix(pattern, "GET ")
			if !reads || strings.Contains(path, "{") || strings.HasSuffix(path, "/ws") {
				continue
			}
			r := httptest.NewRequest("GET", path+"?account=alice", nil)
			r.RemoteAddr = "203.0.113.5:1"
			r.AddCookie(c.cookie)
			w := httptest.NewRecorder()
			c.h.ServeHTTP(w, r)
			if body := w.Body.String(); strings.Contains(body, mark) || strings.Contains(body, `"disk_bytes":7`) {
				out = append(out, path)
			}
		}
		return out
	}
	before := shows(e.alice)
	for _, path := range []string{"/api/v1/accounts", "/api/v1/ai/conversations", "/api/v1/backups/uploads", "/api/v1/email/overview", "/api/v1/ssl", "/api/v1/stats/resources"} {
		if !slices.Contains(before, path) {
			t.Errorf("the account itself does not see its own data at %s: the test proves nothing there", path)
		}
	}
	if len(before) < 9 {
		t.Errorf("only %d addresses show the account's data: %v", len(before), before)
	}

	if code, out := e.root(t).do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "alice"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	// A report read before the end, handed in late.
	if err := e.srv.recordUsage(ctx, []byte(`[{"user":"alice","disk_used_bytes":7}]`), now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(part); !os.IsNotExist(err) {
		t.Errorf("the uploaded backup is still there: %v", err)
	}
	acct.Owner, acct.Domain, acct.Domains = "seller2", "new.example.test", "[]"
	if err := st.UpsertManagedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, "alice", panelauth.RoleUser, "seller2", "Other-Password-1!", ""); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.alice.do("GET", "/api/v1/auth/me", nil); code != 401 {
		t.Errorf("the old session still works: %d", code)
	}
	if name, err := st.UsePasswordReset(ctx, resetLink, now); err == nil {
		t.Errorf("the old customer's reset link sets a password for %q", name)
	}
	if after := shows(login(t, e.srv.Handler(), "alice", "Other-Password-1!", "")); len(after) > 0 {
		t.Errorf("the next customer sees the last one's data at %v", after)
	}
	// Nor do the reseller's and the admins' lists have it, apart from the
	// audit log, which stays whole.
	events, _ := st.ListMailEvents(ctx, panelauth.RoleReseller, "seller1", "", "", "", "", "", 100)
	boxes, _ := st.ListMailboxes(ctx, panelauth.RoleAdmin, "", "")
	if len(events) != 0 || len(boxes) != 0 {
		t.Errorf("left in the lists: %v %v", events, boxes)
	}
}

// The usage report is cached for minutes: a new account must not start with
// the figures of a deleted one of the same name.
func TestDeletingAnAccountDropsTheUsageReport(t *testing.T) {
	e := newCertEnv(t, Config{})
	reads := 0
	e.srv.cfg.ReadUsage = e.srv.agentUsage
	e.hook = nil
	apply := e.srv.cfg.ApplyAgent
	e.srv.cfg.ApplyAgent = func(ctx context.Context, socket string, req any) (r agentclient.Response, err error) {
		r, err = apply(ctx, socket, req)
		if b, _ := json.Marshal(req); strings.Contains(string(b), `"account-usage"`) {
			reads++
			r.Details = json.RawMessage(fmt.Sprintf(`[{"user":"alice","disk_used_bytes":%d}]`, reads))
		}
		return r, err
	}
	ctx := context.Background()
	for range 2 {
		if u := e.srv.usageByAccount(ctx); u["alice"].DiskUsedBytes != 1 {
			t.Fatalf("not cached: %+v", u)
		}
	}
	if code, out := e.root(t).do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "alice"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	if u := e.srv.usageByAccount(ctx); u["alice"].DiskUsedBytes != 2 {
		t.Fatalf("still the report from before: %+v", u)
	}
}
