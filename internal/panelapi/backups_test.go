package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Parsed by crates/coco-agent-core/src/protocol.rs (parses_go_client_backup_requests).
const (
	goStartBackupJSON  = `{"Action":"start-backup","Account":"alice","Owner":"seller1","Format":"cpanel","Generation":11}`
	goStartRestoreJSON = `{"Action":"start-restore","Account":"alice","Owner":"seller1","BackupId":"20261214-100000","Mode":"inspect","Generation":12}`
	goListBackupsJSON  = `{"Action":"list-backups","Account":"alice","Owner":"seller1","WithResult":"20261214-100000","Generation":13}`
	goDeleteBackupJSON = `{"Action":"delete-backup","Account":"alice","Owner":"seller1","BackupId":"20261214-100000","Generation":14}`
	goImportBackupJSON = `{"Action":"import-backup-file","Account":"alice","Owner":"seller1","FileName":"m1-alice.tar.zst","Generation":15}`
)

func TestBackupRequestsMatchAgentWireFormat(t *testing.T) {
	id := "20261214-100000"
	for _, c := range []struct {
		req  any
		want string
	}{
		{agentclient.StartBackupRequest{Action: "start-backup", Account: "alice", Owner: "seller1", Format: "cpanel", Generation: 11}, goStartBackupJSON},
		{agentclient.StartRestoreRequest{Action: "start-restore", Account: "alice", Owner: "seller1", BackupID: id, Mode: "inspect", Generation: 12}, goStartRestoreJSON},
		{agentclient.ListBackupsRequest{Action: "list-backups", Account: "alice", Owner: "seller1", WithResult: &id, Generation: 13}, goListBackupsJSON},
		{agentclient.DeleteBackupRequest{Action: "delete-backup", Account: "alice", Owner: "seller1", BackupID: id, Generation: 14}, goDeleteBackupJSON},
		{agentclient.ImportBackupFileRequest{Action: "import-backup-file", Account: "alice", Owner: "seller1", FileName: "m1-alice.tar.zst", Generation: 15}, goImportBackupJSON},
	} {
		got, _ := json.Marshal(c.req)
		if string(got) != c.want {
			t.Fatalf("wire format changed:\n got %s\nwant %s", got, c.want)
		}
	}
}

// inspectResult builds what an inspect job stores, from a real backup.
func inspectResult(t *testing.T) json.RawMessage {
	t.Helper()
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "public_html"), 0o755)
	_ = os.WriteFile(filepath.Join(home, "public_html", "index.php"), []byte("x"), 0o644)
	b := &acctbackup.Bundle{
		FormatVersion: 1, Account: "alice", Owner: "seller1", PrimaryDomain: "alice.example.test",
		PasswordHash: "$6$saltsalt$abcdefghijklmnopqrstuvwxyz0123456789",
		Domains:      []acctbackup.Domain{{Name: "alice.example.test", Kind: "main", DocrootRel: "public_html"}},
		Mailboxes:    []acctbackup.Mailbox{{Address: "info@alice.example.test", PasswordHash: "$6$saltsalt$abcdefghijklmnopqrstuvwxyz0123456789"}},
		Settings:     acctbackup.Settings{Apps: []acctbackup.App{{Name: "api", Kind: "rust", Root: "apps/api", Startup: "api", Domain: "alice.example.test", Path: "/", Env: map[string]string{"KEY": "k-123"}}}},
	}
	var arc bytes.Buffer
	if _, err := acctbackup.Write(&arc, acctbackup.WriteOptions{Product: acctbackup.ProductNative, Bundle: b, HomeDir: home}); err != nil {
		t.Fatal(err)
	}
	res, err := acctbackup.Read(&arc, acctbackup.ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{"product": res.Product, "bundle": res.Bundle, "planner_inputs": acctbackup.PlannerInputs(res)})
	return out
}

func TestBackupEndpoints(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "AlicePassword1!", ""); err != nil {
		t.Fatal(err)
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen = a.Account+".example.test", "starter", "sftp", 1
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	result := inspectResult(t)
	var sent []string
	srv, _ := NewServer(Config{
		Auth: auth, AgentSocket: "/run/coco-agent.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			sent = append(sent, string(b))
			switch r := req.(type) {
			case agentclient.ListBackupsRequest:
				inspect := `null`
				if r.WithResult != nil {
					inspect = `{"state":"done","result":` + string(result) + `}`
				}
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"20261214-100000","file":"cpmove-alice.tar.gz","bytes":1234,"status":{"state":"done"},"inspect":` + inspect + `}]}`)}, nil
			case agentclient.StartBackupRequest, agentclient.StartRestoreRequest:
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"job":"20261214-100000","state":"queued"}`)}, nil
			}
			return agentclient.Response{OK: true}, nil
		},
	})
	h := srv.Handler()
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(map[string]string{"username": "alice", "password": "AlicePassword1!"})
	req := httptest.NewRequest("POST", "/api/v1/auth/login", &buf)
	req.RemoteAddr = "203.0.113.5:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &login)
	cookie := rec.Result().Cookies()[0]
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var b bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&b).Encode(body)
		}
		r := httptest.NewRequest(method, path, &b)
		r.RemoteAddr = "203.0.113.5:1"
		r.AddCookie(cookie)
		r.Header.Set("X-CSRF-Token", login.CSRF)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := do("POST", "/api/v1/backups", map[string]string{"account": "bob", "format": "coco"}); w.Code != http.StatusForbidden {
		t.Fatalf("user backed up a foreign account: %d", w.Code)
	}
	if w := do("POST", "/api/v1/backups", map[string]string{"account": "alice", "format": "plesk"}); w.Code != http.StatusBadRequest {
		t.Fatalf("unsupported format accepted: %d", w.Code)
	}
	if w := do("POST", "/api/v1/backups", map[string]string{"account": "alice", "format": "cpanel"}); w.Code != http.StatusAccepted {
		t.Fatalf("start backup: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", "/api/v1/backups?account=alice", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "cpmove-alice.tar.gz") {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if w := do("POST", "/api/v1/backups/restore", map[string]string{"account": "alice", "backup_id": "../x", "mode": "unpack"}); w.Code != http.StatusBadRequest {
		t.Fatalf("bad backup ID accepted: %d", w.Code)
	}
	if w := do("POST", "/api/v1/backups/restore", map[string]string{"account": "alice", "backup_id": "20261214-100000", "mode": "inspect"}); w.Code != http.StatusAccepted {
		t.Fatalf("inspect: %d", w.Code)
	}
	w := do("GET", "/api/v1/backups/plan?account=alice&backup_id=20261214-100000", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"mailboxes_preserved":1`) {
		t.Fatalf("plan: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"apps":[{"name":"api","kind":"rust","root":"apps/api","domain":"alice.example.test","path":"/","enabled":false}]`) {
		t.Fatalf("apps in the plan: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "$6$saltsalt") || strings.Contains(w.Body.String(), "k-123") {
		t.Fatal("password hashes and apps' variables must not reach the browser")
	}
	if w := do("POST", "/api/v1/backups/delete", map[string]string{"account": "alice", "backup_id": "20261214-100000"}); w.Code != 200 {
		t.Fatalf("delete: %d", w.Code)
	}
	if !strings.Contains(strings.Join(sent, "\n"), `"Format":"cpanel"`) {
		t.Fatalf("agent requests: %v", sent)
	}
	// Backup actions use the account's own generation counter (1 -> 2, 3, 4),
	// like every other account action, so later actions are not refused.
	var gens []string
	for _, s := range sent {
		// Reads (the backup list, and the plans for feature lists) come in between.
		if !strings.Contains(s, `"list-backups"`) && !strings.Contains(s, `"list-plans"`) {
			gens = append(gens, s[strings.Index(s, `"Generation":`):])
		}
	}
	if strings.Join(gens, " ") != `"Generation":2} "Generation":3} "Generation":4}` {
		t.Fatalf("generations: %v", gens)
	}
	if a, _ := auth.GetManagedAccount(ctx, "alice"); a.Gen != 4 {
		t.Fatalf("stored generation %d, want 4", a.Gen)
	}
	entries, _ := auth.ListAudit(ctx, 50)
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
	}
	for _, a := range []string{"start-backup", "inspect-backup", "delete-backup"} {
		if !seen[a] {
			t.Fatalf("audit log missing %s", a)
		}
	}
	_ = time.Now
}
