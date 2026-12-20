package panelapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestWebmailSso(t *testing.T) {
	e := newCertEnv(t, Config{})
	ticket := strings.Repeat("a1", 32)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] != "webmail-sso-ticket" {
			t.Fatalf("unexpected action %v", req["Action"])
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(
			`{"Ticket":"` + ticket + `","ExpiresInSeconds":30}`)}, nil
	}

	// The address is lower-cased on the way to the agent, and the browser
	// is sent to webmail on the host it is already talking to.
	code, out := e.alice.do("POST", "/api/v1/email/webmail-sso",
		map[string]any{"account": "alice", "email": "Info@Alice.Example.Test"})
	if code != 200 {
		t.Fatalf("own mailbox: %d %v", code, out)
	}
	if url, _ := out["url"].(string); !strings.HasSuffix(url, ":2096/?_adios_sso="+ticket) {
		t.Fatalf("url: %v", out["url"])
	}
	sent := e.agentLog()
	if len(sent) != 1 || !strings.Contains(sent[0], `"Email":"info@alice.example.test"`) {
		t.Fatalf("sent: %v", sent)
	}

	// A mailbox on someone else's domain, and a local part holding the
	// separator Dovecot splits the master login on, never reach the agent.
	for _, addr := range []string{"info@bob.example.test", "a*b@alice.example.test", "alice.example.test", "@alice.example.test"} {
		if code, out := e.alice.do("POST", "/api/v1/email/webmail-sso",
			map[string]any{"account": "alice", "email": addr}); code != 403 {
			t.Fatalf("%s: %d %v", addr, code, out)
		}
		if len(e.agentLog()) != 1 {
			t.Fatalf("%s reached the agent", addr)
		}
	}

	// A suspended account cannot sign in to its mail either.
	ctx := context.Background()
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Suspended = true
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	if code, out := e.alice.do("POST", "/api/v1/email/webmail-sso",
		map[string]any{"account": "alice", "email": "info@alice.example.test"}); code != 403 {
		t.Fatalf("suspended: %d %v", code, out)
	}
	acct.Suspended = false
	_ = e.auth.UpsertManagedAccount(ctx, acct)

	// An agent that answers without a ticket must not send the browser to
	// webmail with an empty one.
	e.hook = func(map[string]any) (agentclient.Response, error) {
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	if code, out := e.alice.do("POST", "/api/v1/email/webmail-sso",
		map[string]any{"account": "alice", "email": "info@alice.example.test"}); code != 502 {
		t.Fatalf("ticketless agent: %d %v", code, out)
	}
}
