package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The exact JSON the panel sends; the agent's protocol tests parse it too.
const goOffsiteJSON = `{"Action":"configure-offsite-backup","Owner":"root","Spec":{"Enabled":true,"Kind":"s3","Path":"web1","Host":"","Port":0,"User":"","Endpoint":"s3.example.com","Bucket":"acme-backups","Region":"eu-1","AccessKey":"AKIAEXAMPLE","SecretKey":"secret-key-1","Password":"correct-horse-battery-staple","ServerName":"","Time":"02:30","KeepDaily":7,"KeepWeekly":4,"KeepMonthly":6,"CpuPercent":50},"Generation":2}`

func TestOffsiteWireFormat(t *testing.T) {
	got, _ := json.Marshal(agentclient.ConfigureOffsiteBackupRequest{
		Action: "configure-offsite-backup", Owner: "root", Generation: 2,
		Spec: agentclient.OffsiteSpec{Enabled: true, Kind: "s3", Path: "web1", Endpoint: "s3.example.com", Bucket: "acme-backups",
			Region: "eu-1", AccessKey: "AKIAEXAMPLE", SecretKey: "secret-key-1", Password: "correct-horse-battery-staple",
			Time: "02:30", KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 6, CPUPercent: 50},
	})
	if string(got) != goOffsiteJSON {
		t.Fatalf("wire format changed:\n got %s\nwant %s", got, goOffsiteJSON)
	}
	for req, want := range map[any]string{
		agentclient.HostRequest{Action: "run-offsite-backup", Owner: "root", Generation: 3}:                                                                  `{"Action":"run-offsite-backup","Owner":"root","Generation":3}`,
		agentclient.ListOffsiteSnapshotsRequest{Action: "list-offsite-snapshots", Account: "alice", Owner: "seller1", Generation: 9}:                         `{"Action":"list-offsite-snapshots","Account":"alice","Owner":"seller1","Generation":9}`,
		agentclient.FetchOffsiteSnapshotRequest{Action: "fetch-offsite-snapshot", Account: "alice", Owner: "seller1", SnapshotID: "0123abcd", Generation: 9}: `{"Action":"fetch-offsite-snapshot","Account":"alice","Owner":"seller1","SnapshotId":"0123abcd","Generation":9}`,
	} {
		if got, _ := json.Marshal(req); string(got) != want {
			t.Fatalf("wire format changed:\n got %s\nwant %s", got, want)
		}
	}
}

type offsiteEnv struct {
	auth       *panelauth.Store
	srv        *Server
	h          http.Handler
	alice      *testClient
	rootSecret string
	mu         sync.Mutex
	sent       []map[string]any
	refuse     func(req map[string]any) error
	// Why restic cannot run, as offsite-status and the snapshot list say.
	unavailable string
}

func (e *offsiteEnv) last(t *testing.T) map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sent) == 0 {
		t.Fatal("nothing sent to the agent")
	}
	return e.sent[len(e.sent)-1]
}

func newOffsiteEnv(t *testing.T) *offsiteEnv {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	e := &offsiteEnv{auth: auth}
	e.rootSecret, _ = auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	now, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now())
	if err := auth.EnableTOTP(ctx, "root", now); err != nil {
		t.Fatal(err)
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen, a.Domains = a.Account+".example.test", "starter", "sftp", 4, "[]"
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	srv, _ := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			e.mu.Lock()
			e.sent = append(e.sent, m)
			refuse, why := e.refuse, e.unavailable
			e.mu.Unlock()
			if refuse != nil {
				if err := refuse(m); err != nil {
					return agentclient.Response{}, err
				}
			}
			switch m["Action"] {
			case "offsite-status":
				if why != "" {
					raw, _ := json.Marshal(map[string]any{"unavailable": why, "settings": map[string]any{"enabled": true}, "last_run": nil})
					return agentclient.Response{OK: true, Details: raw}, nil
				}
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"unavailable":null,"ssh_public_key":"ssh-ed25519 AAAA test","last_run":null}`)}, nil
			case "list-offsite-snapshots":
				if why != "" {
					raw, _ := json.Marshal(map[string]any{"configured": true, "unavailable": why, "snapshots": []any{}, "last": nil})
					return agentclient.Response{OK: true, Details: raw}, nil
				}
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"configured":true,"snapshots":[{"id":"0123abcd","time":"2026-12-17T02:30:00Z"}],"last":null}`)}, nil
			case "fetch-offsite-snapshot":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"job":"20261217-100000","kind":"fetch","state":"queued"}`)}, nil
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"initialized":true}`)}, nil
		},
	})
	e.srv, e.h = srv, srv.Handler()
	e.alice = login(t, e.h, "alice", "Password-1234!", "")
	return e
}

func (e *offsiteEnv) root(t *testing.T) *testClient {
	next, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now().Add(30*time.Second))
	return login(t, e.h, "root", "Password-1234!", next)
}

func TestOffsiteSettings(t *testing.T) {
	e := newOffsiteEnv(t)
	if code, _ := e.alice.do("GET", "/api/v1/backups/offsite", nil); code != 403 {
		t.Fatalf("a user read the backup settings: %d", code)
	}
	if code, _ := e.alice.do("POST", "/api/v1/backups/offsite", map[string]any{"enabled": true, "kind": "local"}); code != 403 {
		t.Fatalf("a user changed the backup settings: %d", code)
	}
	root := e.root(t)
	code, out := root.do("GET", "/api/v1/backups/offsite", nil)
	st := out["settings"].(map[string]any)
	if code != 200 || st["enabled"] != false || st["time"] != "02:30" || st["keep_daily"] != float64(7) {
		t.Fatalf("defaults: %d %v", code, out)
	}
	if out["status"].(map[string]any)["ssh_public_key"] != "ssh-ed25519 AAAA test" {
		t.Fatalf("status: %v", out["status"])
	}

	// S3 without a password: the panel makes one, and the agent gets it.
	s3 := map[string]any{"enabled": true, "kind": "s3", "endpoint": "s3.example.com", "bucket": "acme-backups",
		"path": "web1", "access_key": "AKIAEXAMPLE", "secret_key": "secret-key-1", "time": "03:15",
		"keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6, "cpu_percent": 50}
	code, out = root.do("POST", "/api/v1/backups/offsite", s3)
	if code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	sent := e.last(t)
	spec := sent["Spec"].(map[string]any)
	pass := spec["Password"].(string)
	if sent["Action"] != "configure-offsite-backup" || sent["Generation"] != float64(1) || len(pass) < 40 || spec["SecretKey"] != "secret-key-1" {
		t.Fatalf("request: %v", sent)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), pass) || strings.Contains(string(raw), "secret-key-1") {
		t.Fatal("a secret was sent back to the browser")
	}
	_, out = root.do("GET", "/api/v1/backups/offsite", nil)
	if st := out["settings"].(map[string]any); st["secret_key_set"] != true || st["password_set"] != true || st["time"] != "03:15" {
		t.Fatalf("saved: %v", st)
	}

	// Empty secrets keep the saved ones.
	s3["secret_key"], s3["keep_daily"] = "", 14
	if code, out := root.do("POST", "/api/v1/backups/offsite", s3); code != 200 {
		t.Fatalf("resave: %d %v", code, out)
	}
	if spec := e.last(t)["Spec"].(map[string]any); spec["Password"] != pass || spec["SecretKey"] != "secret-key-1" || e.last(t)["Generation"] != float64(2) {
		t.Fatalf("secrets kept: %v", e.last(t))
	}

	// A refused target: the agent's reason reaches the admin, nothing is
	// saved, and the next attempt takes a new generation.
	e.refuse = func(m map[string]any) error {
		if m["Action"] == "configure-offsite-backup" && m["Spec"].(map[string]any)["Bucket"] == "missing-bucket" {
			return errors.New("the backup target did not work: bucket does not exist")
		}
		return nil
	}
	s3["bucket"] = "missing-bucket"
	if code, out := root.do("POST", "/api/v1/backups/offsite", s3); code != 400 || !strings.Contains(out["error"].(string), "bucket does not exist") {
		t.Fatalf("refused: %d %v", code, out)
	}
	_, out = root.do("GET", "/api/v1/backups/offsite", nil)
	if st := out["settings"].(map[string]any); st["bucket"] != "acme-backups" || st["generation"] != float64(3) {
		t.Fatalf("a refused change was saved, or its generation was lost: %v", st)
	}
	s3["bucket"] = "acme-backups"
	if code, _ := root.do("POST", "/api/v1/backups/offsite", s3); code != 200 || e.last(t)["Generation"] != float64(4) {
		t.Fatalf("retry: %d %v", code, e.last(t))
	}

	// Run now, and the recovery details (audited).
	if code, _ := root.do("POST", "/api/v1/backups/offsite/run", nil); code != 202 || e.last(t)["Action"] != "run-offsite-backup" || e.last(t)["Generation"] != float64(5) {
		t.Fatalf("run now: %d %v", code, e.last(t))
	}
	if code, _ := e.alice.do("POST", "/api/v1/backups/offsite/recovery", nil); code != 403 {
		t.Fatal("a user read the recovery details")
	}
	code, out = root.do("POST", "/api/v1/backups/offsite/recovery", nil)
	if code != 200 || out["password"] != pass || out["bucket"] != "acme-backups" {
		t.Fatalf("recovery: %d %v", code, out)
	}
	entries, _ := e.auth.ListAudit(context.Background(), 100)
	found := false
	for _, a := range entries {
		found = found || a.Action == "offsite-recovery"
	}
	if !found {
		t.Fatal("reading the recovery details must be audited")
	}
}

// Without a usable restic the panel says why: in the settings, when turning
// nightly backups on or running them, in an owner's list, and as an alert.
// Turning them off still reaches the agent.
func TestOffsiteWithoutRestic(t *testing.T) {
	e := newOffsiteEnv(t)
	why := "/usr/bin/restic is restic 0.16.4; off-server backups need restic 0.17 or later."
	e.unavailable = why
	root := e.root(t)
	code, out := root.do("GET", "/api/v1/backups/offsite", nil)
	if code != 200 || out["status"].(map[string]any)["unavailable"] != why {
		t.Fatalf("settings: %d %v", code, out)
	}
	sent := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.sent)
	}
	actions := func(from int) []any {
		e.mu.Lock()
		defer e.mu.Unlock()
		var got []any
		for _, m := range e.sent[from:] {
			got = append(got, m["Action"])
		}
		return got
	}
	local := map[string]any{"enabled": true, "kind": "local", "path": "/srv/backup", "time": "02:30", "keep_daily": 7}
	before := sent()
	if code, out := root.do("POST", "/api/v1/backups/offsite", local); code != 409 || out["error"] != why {
		t.Fatalf("turned on: %d %v", code, out)
	}
	if got := actions(before); len(got) != 1 || got[0] != "offsite-status" {
		t.Fatalf("a refused change reached the agent: %v", got)
	}
	if code, out := root.do("POST", "/api/v1/backups/offsite/run", nil); code != 409 || out["error"] != why {
		t.Fatalf("run now: %d %v", code, out)
	}
	_, out = root.do("GET", "/api/v1/backups/offsite", nil)
	if st := out["settings"].(map[string]any); st["enabled"] != false || st["kind"] != "" || st["generation"] != float64(0) {
		t.Fatalf("a refused change was saved, or took a generation: %v", st)
	}
	before = sent()
	local["enabled"] = false
	if code, out := root.do("POST", "/api/v1/backups/offsite", local); code != 200 {
		t.Fatalf("turned off: %d %v", code, out)
	}
	if got := actions(before); len(got) != 1 || got[0] != "configure-offsite-backup" || e.last(t)["Generation"] != float64(1) {
		t.Fatalf("turning off: %v %v", got, e.last(t))
	}

	code, out = e.alice.do("GET", "/api/v1/backups/offsite/snapshots?account=alice", nil)
	if code != 200 || out["unavailable"] != why || len(out["snapshots"].([]any)) != 0 {
		t.Fatalf("list: %d %v", code, out)
	}

	type alert struct{ key, sev, title, detail string }
	var alerts []alert
	add := func(key, sev, title, detail string) { alerts = append(alerts, alert{key, sev, title, detail}) }
	raw := func(enabled bool) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"unavailable": why, "settings": map[string]any{"enabled": enabled},
			"last_run": map[string]any{"finished": time.Now().Unix() - 3600, "retention": "done"}})
		return b
	}
	e.srv.backupAlerts(context.Background(), raw(false), time.Now(), add)
	if len(alerts) != 0 {
		t.Fatalf("an alert while nightly backups are off: %v", alerts)
	}
	e.srv.backupAlerts(context.Background(), raw(true), time.Now(), add)
	if len(alerts) != 1 || alerts[0].key != "backup:restic" || alerts[0].sev != "critical" || !strings.HasPrefix(alerts[0].detail, why+" ") {
		t.Fatalf("alerts: %v", alerts)
	}
	alerts = nil
	e.srv.backupAlerts(context.Background(), json.RawMessage(`{"unavailable":null,"settings":{"enabled":true},"last_run":{"finished":`+
		strconv.FormatInt(time.Now().Unix()-3600, 10)+`,"retention":"done"}}`), time.Now(), add)
	if len(alerts) != 0 {
		t.Fatalf("an alert with a working restic: %v", alerts)
	}
}

func TestOffsiteAccountScope(t *testing.T) {
	e := newOffsiteEnv(t)
	code, out := e.alice.do("GET", "/api/v1/backups/offsite/snapshots?account=alice", nil)
	if code != 200 || len(out["snapshots"].([]any)) != 1 || e.last(t)["Account"] != "alice" {
		t.Fatalf("list: %d %v", code, out)
	}
	if code, _ := e.alice.do("GET", "/api/v1/backups/offsite/snapshots?account=bob", nil); code != 403 {
		t.Fatalf("another account's backups were listed: %d", code)
	}
	for _, bad := range []string{"", "latest", "../../x", "ABCDEF12"} {
		if code, _ := e.alice.do("POST", "/api/v1/backups/offsite/fetch", map[string]any{"account": "alice", "snapshot_id": bad}); code != 400 {
			t.Fatalf("snapshot %q: %d", bad, code)
		}
	}
	if code, _ := e.alice.do("POST", "/api/v1/backups/offsite/fetch", map[string]any{"account": "bob", "snapshot_id": "0123abcd"}); code != 403 {
		t.Fatalf("fetched another account's backup: %d", code)
	}
	code, out = e.alice.do("POST", "/api/v1/backups/offsite/fetch", map[string]any{"account": "alice", "snapshot_id": "0123abcd"})
	if sent := e.last(t); code != 202 || sent["Action"] != "fetch-offsite-snapshot" || sent["SnapshotId"] != "0123abcd" || sent["Generation"] != float64(5) {
		t.Fatalf("fetch: %d %v %v", code, out, sent)
	}
}
