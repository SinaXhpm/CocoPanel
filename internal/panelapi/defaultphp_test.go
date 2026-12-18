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

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func TestValidDefaultPHP(t *testing.T) {
	for _, v := range []string{"8.1", "8.3", "8.5", "9.10"} {
		if !ValidDefaultPHP(v) {
			t.Errorf("%q rejected", v)
		}
	}
	for _, v := range []string{"", "8", "8.", "83", "8.3.1", "php8.3", " 8.3", "8.3\n", "../8.3"} {
		if ValidDefaultPHP(v) {
			t.Errorf("%q accepted", v)
		}
	}
}

// The forms learn the distribution's PHP from the login and session
// replies; servers with the built-in 8.4 send nothing new.
func TestSessionRepliesCarryTheDefaultPHP(t *testing.T) {
	for _, def := range []string{"", "8.3"} {
		auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := auth.CreateUser(context.Background(), "alice", panelauth.RoleUser, "seller1", "AlicePassword1!", ""); err != nil {
			t.Fatal(err)
		}
		srv, err := NewServer(Config{Auth: auth, AgentSocket: "/run/adios-agent.sock", DefaultPHP: def,
			ApplyAgent: func(context.Context, string, any) (agentclient.Response, error) {
				return agentclient.Response{OK: true}, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		var buf bytes.Buffer
		_ = json.NewEncoder(&buf).Encode(map[string]string{"username": "alice", "password": "AlicePassword1!"})
		req := httptest.NewRequest("POST", "/api/v1/auth/login", &buf)
		req.RemoteAddr = "203.0.113.5:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var loginReply map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &loginReply)
		c := login(t, h, "alice", "AlicePassword1!", "")
		code, me := c.do("GET", "/api/v1/auth/me", nil)
		if rec.Code != http.StatusOK || code != http.StatusOK {
			t.Fatalf("login %d, me %d", rec.Code, code)
		}
		for name, reply := range map[string]map[string]any{"login": loginReply, "me": me} {
			got, present := reply["default_php"]
			if def == "" && present {
				t.Fatalf("%s reply has default_php %v without one configured", name, got)
			}
			if def != "" && got != def {
				t.Fatalf("%s reply has default_php %v, want %s", name, got, def)
			}
			if reply["username"] != "alice" || reply["csrf_token"] == "" {
				t.Fatalf("%s reply lost its fields: %v", name, reply)
			}
		}
		auth.Close()
	}
}

// A restore preview suggests the server's PHP when the backup names none.
func TestBackupPlanUsesTheDefaultPHP(t *testing.T) {
	for _, def := range []string{"", "8.3"} {
		auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "AlicePassword1!", ""); err != nil {
			t.Fatal(err)
		}
		_ = auth.UpsertManagedAccount(ctx, panelauth.ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example.test", Plan: "starter", Shell: "sftp", Gen: 1})
		result := inspectResult(t)
		srv, _ := NewServer(Config{Auth: auth, AgentSocket: "/run/adios-agent.sock", DefaultPHP: def,
			ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
				if r, ok := req.(agentclient.ListBackupsRequest); ok && r.WithResult != nil {
					return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"20261214-100000","file":"cpmove-alice.tar.gz","bytes":1234,"status":{"state":"done"},"inspect":{"state":"done","result":` + string(result) + `}}]}`)}, nil
				}
				return agentclient.Response{OK: true}, nil
			}})
		c := login(t, srv.Handler(), "alice", "AlicePassword1!", "")
		code, out := c.do("GET", "/api/v1/backups/plan?account=alice&backup_id=20261214-100000", nil)
		body, _ := json.Marshal(out)
		want := def
		if want == "" {
			want = "8.4"
		}
		if code != http.StatusOK || !strings.Contains(string(body), `"default_php":"`+want+`"`) {
			t.Fatalf("plan with DefaultPHP %q: %d %s", def, code, body)
		}
		auth.Close()
	}
}
