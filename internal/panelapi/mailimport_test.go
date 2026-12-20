package panelapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestMailImport(t *testing.T) {
	e := newCertEnv(t, Config{})
	job := strings.Repeat("b2", 16)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "import-mail":
			return agentclient.Response{OK: true, Details: json.RawMessage(
				`{"job":"` + job + `","email":"info@alice.example.test","state":"queued"}`)}, nil
		case "mail-import-status":
			return agentclient.Response{OK: true, Details: json.RawMessage(
				`{"imports":[{"job":"` + job + `","email":"info@alice.example.test",` +
					`"host":"mail.old.example","state":"running","started":1700000000}]}`)}, nil
		}
		t.Fatalf("unexpected action %v", req["Action"])
		return agentclient.Response{}, nil
	}

	start := map[string]any{
		"account": "alice", "email": "Info@Alice.Example.Test",
		"host": "Mail.Old.Example", "user": "info@old.example", "password": "s3cret",
	}
	code, out := e.alice.do("POST", "/api/v1/email/import", start)
	if code != 200 || out["job"] != job {
		t.Fatalf("start: %d %v", code, out)
	}
	sent := e.agentLog()
	if len(sent) != 1 ||
		!strings.Contains(sent[0], `"Email":"info@alice.example.test"`) ||
		!strings.Contains(sent[0], `"Host":"mail.old.example"`) ||
		// Nothing was said about the connection, so it is the safe one.
		!strings.Contains(sent[0], `"Security":"imaps"`) {
		t.Fatalf("sent: %v", sent)
	}
	// Starting an import spends a generation, so a second one cannot be a
	// replay of the first.
	acct, _ := e.auth.GetManagedAccount(context.Background(), "alice")
	if acct.Gen != 5 {
		t.Fatalf("generation = %d, want 5", acct.Gen)
	}

	// Reading the status does not: it is asked again every few seconds.
	code, out = e.alice.do("GET", "/api/v1/email/import?account=alice", nil)
	if code != 200 {
		t.Fatalf("status: %d %v", code, out)
	}
	list, _ := out["imports"].([]any)
	if len(list) != 1 {
		t.Fatalf("imports: %v", out["imports"])
	}
	if first, _ := list[0].(map[string]any); first["state"] != "running" {
		t.Fatalf("import: %v", list[0])
	}
	acct, _ = e.auth.GetManagedAccount(context.Background(), "alice")
	if acct.Gen != 5 {
		t.Fatalf("status spent a generation: %d", acct.Gen)
	}

	// The audit trail names the mailbox and the old server. The login and
	// its password are not part of it.
	rows := e.audits(t, "mail-import")
	if len(rows) != 1 {
		t.Fatalf("audited %d times", len(rows))
	}
	if rows[0].Target != "info@alice.example.test from mail.old.example" ||
		rows[0].Status != "ok" {
		t.Fatalf("audit: %q %q", rows[0].Target, rows[0].Status)
	}

	// A mailbox on someone else's domain, a login that is really a master
	// login, and a missing password never reach the agent.
	before := len(e.agentLog())
	for _, bad := range []map[string]any{
		{"account": "alice", "email": "info@bob.example.test", "host": "m.old.example", "user": "u", "password": "p"},
		{"account": "alice", "email": "a*b@alice.example.test", "host": "m.old.example", "user": "u", "password": "p"},
		{"account": "alice", "email": "info@alice.example.test", "host": "m.old.example", "user": "u"},
		{"account": "alice", "email": "info@alice.example.test", "host": "", "user": "u", "password": "p"},
		{"account": "alice", "email": "info@alice.example.test", "host": "m.old.example", "user": "u", "password": "p", "security": "telnet"},
	} {
		if code, out := e.alice.do("POST", "/api/v1/email/import", bad); code != 400 && code != 403 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if len(e.agentLog()) != before {
		t.Fatal("a refused import reached the agent")
	}

	// The agent's own refusal is the account's answer, and it is not a
	// server fault.
	e.hook = func(map[string]any) (agentclient.Response, error) {
		return agentclient.Response{}, &agentclient.Rejected{
			Reason: "the mailbox already holds 12 messages, which the import would replace"}
	}
	if code, out := e.alice.do("POST", "/api/v1/email/import", start); code != 400 ||
		!strings.Contains(out["error"].(string), "already holds 12 messages") {
		t.Fatalf("refusal: %d %v", code, out)
	}
}
