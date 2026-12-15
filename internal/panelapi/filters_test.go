package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The exact JSON the panel sends; the agent's protocol tests parse it too.
const goMailFiltersJSON = `{"Action":"configure-mail-filters","Account":"alice","Owner":"seller1","Email":"info@alice.example","Filters":{"Rules":[{"Field":"from","Op":"is","Value":"boss@corp.example","Action":"move","Target":"Work"}],"Autoreply":{"Enabled":true,"Subject":"Away","Message":"Back soon","Days":1,"Start":"","End":""}},"Generation":17}`

func TestMailFiltersWireFormat(t *testing.T) {
	got, _ := json.Marshal(agentclient.ConfigureMailFiltersRequest{
		Action: "configure-mail-filters", Account: "alice", Owner: "seller1", Email: "info@alice.example", Generation: 17,
		Filters: agentclient.MailFilters{
			Rules:     []agentclient.FilterRule{{Field: "from", Op: "is", Value: "boss@corp.example", Action: "move", Target: "Work"}},
			Autoreply: &agentclient.Autoreply{Enabled: true, Subject: "Away", Message: "Back soon", Days: 1},
		},
	})
	if string(got) != goMailFiltersJSON {
		t.Fatalf("wire format changed:\n got %s\nwant %s", got, goMailFiltersJSON)
	}
}

func TestMailFilters(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen = a.Account+".example.test", "starter", "sftp", 4
		_ = auth.UpsertManagedAccount(ctx, a)
		_ = auth.UpsertMailbox(ctx, panelauth.MailboxRecord{Email: "info@" + a.Domain, Account: a.Account, Owner: a.Owner, Domain: a.Domain})
	}
	var sent []string
	srv, _ := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			sent = append(sent, string(b))
			if strings.Contains(string(b), `"Target":"../etc"`) {
				return agentclient.Response{}, errors.New(`rule 1: "../etc" is not a folder name`)
			}
			return agentclient.Response{OK: true}, nil
		},
	})
	alice := login(t, srv.Handler(), "alice", "Password-1234!", "")

	body := map[string]any{"email": "Info@Alice.example.test", "filters": map[string]any{
		"Rules":     []map[string]string{{"Field": "from", "Op": "is", "Value": "boss@corp.example", "Action": "move", "Target": "Work"}},
		"Autoreply": map[string]any{"Enabled": true, "Subject": "Away", "Message": "Back on Monday"},
	}}
	if code, out := alice.do("POST", "/api/v1/email/filters", body); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	last := sent[len(sent)-1]
	for _, want := range []string{`"Email":"info@alice.example.test"`, `"Days":1`, `"Generation":5`, `"Target":"Work"`} {
		if !strings.Contains(last, want) {
			t.Fatalf("missing %s in %s", want, last)
		}
	}
	code, out := alice.do("GET", "/api/v1/email/filters?email=info@alice.example.test", nil)
	f := out["filters"].(map[string]any)
	if code != 200 || len(f["Rules"].([]any)) != 1 || f["Autoreply"].(map[string]any)["Subject"] != "Away" {
		t.Fatalf("read back: %d %v", code, out)
	}

	// The agent's reason reaches the user; nothing is stored.
	bad := map[string]any{"email": "info@alice.example.test", "filters": map[string]any{
		"Rules": []map[string]string{{"Field": "from", "Op": "is", "Value": "x@y.example", "Action": "move", "Target": "../etc"}}}}
	if code, out = alice.do("POST", "/api/v1/email/filters", bad); code != 400 || !strings.Contains(out["error"].(string), "is not a folder name") {
		t.Fatalf("bad rule: %d %v", code, out)
	}
	if _, out = alice.do("GET", "/api/v1/email/filters?email=info@alice.example.test", nil); len(out["filters"].(map[string]any)["Rules"].([]any)) != 1 {
		t.Fatal("a refused change must not replace the stored filters")
	}
	// Other accounts' mailboxes are out of reach.
	if code, _ = alice.do("POST", "/api/v1/email/filters", map[string]any{"email": "info@bob.example.test", "filters": map[string]any{}}); code == 200 {
		t.Fatal("a user changed another account's filters")
	}
	if code, _ = alice.do("GET", "/api/v1/email/filters?email=info@bob.example.test", nil); code == 200 {
		t.Fatal("a user read another account's filters")
	}

	// Deleting the mailbox removes its script first (an empty list, not null).
	if code, out = alice.do("POST", "/api/v1/email/mailbox", map[string]any{"action": "delete", "account": "alice", "email": "info@alice.example.test"}); code != 200 {
		t.Fatalf("delete mailbox: %d %v", code, out)
	}
	n := len(sent)
	if !strings.Contains(sent[n-2], `"Action":"configure-mail-filters"`) || !strings.Contains(sent[n-2], `"Rules":[]`) || !strings.Contains(sent[n-1], `"delete-mailbox"`) {
		t.Fatalf("delete order: %v", sent[n-2:])
	}
	if raw, _ := auth.GetMailFilters(ctx, "info@alice.example.test"); raw != "" {
		t.Fatal("stored filters must go with the mailbox")
	}
}
