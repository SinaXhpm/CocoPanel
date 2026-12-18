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
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The exact JSON the panel sends; the agent's protocol tests parse it too.
const goSpamFilterJSON = `{"Action":"configure-spam-filter","Owner":"root","Spec":{"SpamhausDqsKey":"abcdefghijklmnop1234567890","ExtraBlocklists":["spamcop"],"GlobalAllow":["@partner.test"],"GlobalBlock":["192.0.2.7","@spam.test"]},"Generation":3}`

func TestSpamFilterRequestWireFormat(t *testing.T) {
	got, _ := json.Marshal(agentclient.ConfigureSpamFilterRequest{
		Action: "configure-spam-filter", Owner: "root", Generation: 3,
		Spec: agentclient.SpamFilterSpec{SpamhausDqsKey: "abcdefghijklmnop1234567890", ExtraBlocklists: []string{"spamcop"},
			GlobalAllow: []string{"@partner.test"}, GlobalBlock: []string{"192.0.2.7", "@spam.test"}},
	})
	if string(got) != goSpamFilterJSON {
		t.Fatalf("wire format changed:\n got %s\nwant %s", got, goSpamFilterJSON)
	}
}

type testClient struct {
	t      *testing.T
	h      http.Handler
	cookie *http.Cookie
	csrf   string
}

func login(t *testing.T, h http.Handler, user, pass, totp string) *testClient {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(map[string]string{"username": user, "password": pass, "totp_code": totp})
	req := httptest.NewRequest("POST", "/api/v1/auth/login", &buf)
	req.RemoteAddr = "203.0.113.5:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 || len(rec.Result().Cookies()) == 0 {
		t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body.String())
	}
	return &testClient{t: t, h: h, cookie: rec.Result().Cookies()[0], csrf: out.CSRF}
}

func (c *testClient) do(method, path string, body any) (int, map[string]any) {
	var b bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequest(method, path, &b)
	r.RemoteAddr = "203.0.113.5:1"
	r.AddCookie(c.cookie)
	r.Header.Set("X-CSRF-Token", c.csrf)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestSenderListsAndSpamFilter(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	rootSecret, _ := auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	now, _ := panelauth.ComputeTOTP(rootSecret, time.Now())
	if err := auth.EnableTOTP(ctx, "root", now); err != nil {
		t.Fatal(err)
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen = a.Account+".example.test", "starter", "sftp", 5
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	var sent []string
	srv, _ := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock",
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			sent = append(sent, string(b))
			return agentclient.Response{OK: true}, nil
		},
	})
	h := srv.Handler()
	alice := login(t, h, "alice", "Password-1234!", "")

	code, out := alice.do("POST", "/api/v1/email/senders", map[string]any{"account": "alice", "list": "block", "add": []string{"Spammer@Bad.Example", "*@junk.example"}})
	if code != 200 || strings.Join(toStrings(out["block"]), ",") != "@junk.example,spammer@bad.example" {
		t.Fatalf("block: %d %v", code, out)
	}
	// Allowing a blocked sender moves it.
	code, out = alice.do("POST", "/api/v1/email/senders", map[string]any{"account": "alice", "list": "allow", "add": []string{"spammer@bad.example"}})
	if code != 200 || strings.Join(toStrings(out["block"]), ",") != "@junk.example" || strings.Join(toStrings(out["allow"]), ",") != "spammer@bad.example" {
		t.Fatalf("move: %d %v", code, out)
	}
	code, out = alice.do("POST", "/api/v1/email/senders", map[string]any{"account": "alice", "list": "block", "remove": []string{"junk.example"}})
	if code != 200 || len(toStrings(out["block"])) != 0 {
		t.Fatalf("remove: %d %v", code, out)
	}
	if code, _ = alice.do("POST", "/api/v1/email/senders", map[string]any{"account": "alice", "list": "block", "add": []string{"*.wild.example"}}); code != 400 {
		t.Fatalf("wildcard accepted: %d", code)
	}
	if code, _ = alice.do("POST", "/api/v1/email/senders", map[string]any{"account": "bob", "list": "block", "add": []string{"x@y.example"}}); code == 200 {
		t.Fatal("a user changed another account's list")
	}
	last := sent[len(sent)-1]
	if !strings.Contains(last, `"AllowlistSenders":["spammer@bad.example"]`) || !strings.Contains(last, `"Generation":8`) {
		t.Fatalf("agent request: %s", last)
	}
	// Saving the spam slider without lists keeps them.
	if code, _ = alice.do("POST", "/api/v1/email/policy", map[string]any{"account": "alice", "spam_preset": "strict", "greylist": true}); code != 200 {
		t.Fatalf("policy: %d", code)
	}
	if code, out = alice.do("GET", "/api/v1/email/senders?account=alice", nil); code != 200 || strings.Join(toStrings(out["allow"]), ",") != "spammer@bad.example" {
		t.Fatalf("lists lost by the slider: %d %v", code, out)
	}

	// Server-wide settings are for the admin only.
	if code, _ = alice.do("GET", "/api/v1/email/spam-filter", nil); code != http.StatusForbidden {
		t.Fatalf("user read the spam filter: %d", code)
	}
	next, _ := panelauth.ComputeTOTP(rootSecret, time.Now().Add(30*time.Second))
	root := login(t, h, "root", "Password-1234!", next)
	settings := map[string]any{"spamhaus_dqs_key": "ABCDEFGHIJKLMNOP1234567890", "extra_blocklists": []string{"spamcop"},
		"global_allow": []string{"Partner.test"}, "global_block": []string{"192.0.2.7", "198.51.100.9/24", "@spam.test"}}
	if code, out = root.do("POST", "/api/v1/email/spam-filter", settings); code != 200 {
		t.Fatalf("spam filter: %d %v", code, out)
	}
	last = sent[len(sent)-1]
	for _, want := range []string{`"SpamhausDqsKey":"abcdefghijklmnop1234567890"`, `"GlobalBlock":["192.0.2.7","198.51.100.0/24","@spam.test"]`, `"GlobalAllow":["@partner.test"]`, `"Generation":1`} {
		if !strings.Contains(last, want) {
			t.Fatalf("missing %s in %s", want, last)
		}
	}
	code, out = root.do("GET", "/api/v1/email/spam-filter", nil)
	raw, _ := json.Marshal(out)
	if code != 200 || strings.Contains(string(raw), "abcdefghijklmnop") || !strings.Contains(string(raw), `"spamhaus_dqs_key_set":true`) {
		t.Fatalf("the key must stay on the server: %s", raw)
	}
	// Omitting the key keeps it; the next request moves the generation on.
	delete(settings, "spamhaus_dqs_key")
	if code, _ = root.do("POST", "/api/v1/email/spam-filter", settings); code != 200 || !strings.Contains(sent[len(sent)-1], `"SpamhausDqsKey":"abcdefghijklmnop1234567890"`) || !strings.Contains(sent[len(sent)-1], `"Generation":2`) {
		t.Fatalf("key kept: %s", sent[len(sent)-1])
	}
	// A key is one DNS label in every query name: at most 63 characters.
	// The panel refuses others itself, without showing the key.
	sentBefore := len(sent)
	for _, bad := range []map[string]any{{"global_block": []string{"10.0.0.0/4"}}, {"extra_blocklists": []string{"uceprotect"}}, {"global_allow": []string{"192.0.2.7"}},
		{"spamhaus_dqs_key": strings.Repeat("k", 64)}, {"spamhaus_dqs_key": "too-short-key"}, {"spamhaus_dqs_key": "abcdefghijklmnop12345678.0"}} {
		if code, out = root.do("POST", "/api/v1/email/spam-filter", bad); code != 400 || strings.Contains(mustJSON(out), "kkkk") {
			t.Fatalf("accepted %v: %d %v", bad, code, out)
		}
	}
	if len(sent) != sentBefore {
		t.Fatalf("refused settings reached the agent: %v", sent[sentBefore:])
	}
	if f, _ := auth.GetSpamFilter(ctx); f.DQSKey != "abcdefghijklmnop1234567890" {
		t.Fatalf("a refused key replaced the saved one: %q", f.DQSKey)
	}
	if code, _ = root.do("POST", "/api/v1/email/spam-filter", map[string]any{"spamhaus_dqs_key": strings.Repeat("k", 63)}); code != 200 || !strings.Contains(sent[len(sent)-1], strings.Repeat("k", 63)) {
		t.Fatalf("a 63-character key: %d", code)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}
