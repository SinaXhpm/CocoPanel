package panelapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelai"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

const testAIKey = "sk-ant-test-0123456789abcdefghijklmnop"

// fakeClaude answers the Messages API from a script and keeps what it got.
type fakeClaude struct {
	t      *testing.T
	mu     sync.Mutex
	reqs   []map[string]any
	betas  []string
	script []func(r *http.Request, body map[string]any) (int, string)
	srv    *httptest.Server
}

func newFakeClaude(t *testing.T) *fakeClaude {
	f := &fakeClaude{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+testAIKey && r.Header.Get("X-Api-Key") != testAIKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
			return
		}
		switch {
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/models/"):
			_, _ = w.Write([]byte(`{"id":"claude-opus-5-5","type":"model","display_name":"Claude Opus 5.5","created_at":"2026-11-01T00:00:00Z"}`))
		case r.Method == "POST" && r.URL.Path == "/v1/messages":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.mu.Lock()
			f.reqs = append(f.reqs, body)
			f.betas = append(f.betas, r.Header.Get("Anthropic-Beta"))
			if len(f.script) == 0 {
				f.mu.Unlock()
				f.t.Errorf("an unexpected request to the model: %v", body["messages"])
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"no more answers"}}`))
				return
			}
			next := f.script[0]
			f.script = f.script[1:]
			f.mu.Unlock()
			code, out := next(r, body)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(out))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeClaude) then(steps ...func(r *http.Request, body map[string]any) (int, string)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script = append(f.script, steps...)
}

func (f *fakeClaude) requests() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func claudeMessage(stop string, blocks ...any) string {
	b, _ := json.Marshal(map[string]any{"id": "msg_test", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
		"content": blocks, "stop_reason": stop, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1000, "output_tokens": 100, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}})
	return string(b)
}

func textOut(s string) map[string]any { return map[string]any{"type": "text", "text": s} }
func thinkingOut(s string) map[string]any {
	return map[string]any{"type": "thinking", "thinking": s, "signature": "sig-" + s}
}
func toolOut(id, name string, input map[string]any) map[string]any {
	return map[string]any{"type": "tool_use", "id": id, "name": name, "input": input}
}

// answer is a script step that checks the request and then answers.
func answer(check func(body map[string]any), stop string, blocks ...any) func(*http.Request, map[string]any) (int, string) {
	return func(_ *http.Request, body map[string]any) (int, string) {
		if check != nil {
			check(body)
		}
		return http.StatusOK, claudeMessage(stop, blocks...)
	}
}

// lastUser is the content of the last message the model got.
func lastUser(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	msgs, _ := body["messages"].([]any)
	if len(msgs) == 0 {
		t.Fatal("no messages")
	}
	m := msgs[len(msgs)-1].(map[string]any)
	if m["role"] != "user" {
		t.Fatalf("the last message is %v", m["role"])
	}
	var out []map[string]any
	for _, b := range m["content"].([]any) {
		out = append(out, b.(map[string]any))
	}
	return out
}

func toolNames(body map[string]any) []string {
	var out []string
	for _, t := range body["tools"].([]any) {
		out = append(out, t.(map[string]any)["name"].(string))
	}
	return out
}

type aiEnv struct {
	*certEnv
	claude *fakeClaude
	homes  *fileHomes
	admin  *testClient
}

func newAIEnv(t *testing.T) *aiEnv {
	homes := newFileHomes(t)
	e := &aiEnv{certEnv: newCertEnv(t, Config{FilesDial: homes.dial}), claude: newFakeClaude(t), homes: homes}
	e.admin = e.root(t)
	code, out := e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"enabled": true, "api_key": testAIKey, "base_url": e.claude.srv.URL})
	if code != 200 {
		t.Fatalf("settings: %d %v", code, out)
	}
	return e
}

// talk sends a message (a new conversation when id is "") and waits for
// the assistant.
func (e *aiEnv) talk(t *testing.T, c *testClient, id, text string) (string, map[string]any) {
	t.Helper()
	var code int
	var out map[string]any
	if id == "" {
		code, out = c.do("POST", "/api/v1/ai/conversations", map[string]any{"text": text})
	} else {
		code, out = c.do("POST", "/api/v1/ai/conversations/"+id+"/messages", map[string]any{"text": text})
	}
	if code != http.StatusAccepted {
		t.Fatalf("message: %d %v", code, out)
	}
	id = out["conversation"].(map[string]any)["id"].(string)
	e.srv.ai.wg.Wait()
	_, conv := c.do("GET", "/api/v1/ai/conversations/"+id, nil)
	return id, conv
}

func TestAIAssistantReadsForAnAccount(t *testing.T) {
	e := newAIEnv(t)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "account-logs" {
			if req["Account"] != "alice" || req["Kind"] != "error" {
				t.Errorf("logs of %v", req)
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"kind":"error","lines":["PHP Fatal error: Uncaught Error: Call to undefined function mysql_connect() in /home/alice/public_html/index.php:3","DB_PASSWORD=hunter2"]}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	e.claude.then(
		answer(func(body map[string]any) {
			names := toolNames(body)
			if !slices.Contains(names, "read_web_log") || !slices.Contains(names, "edit_file") || slices.Contains(names, "list_services") {
				t.Errorf("alice's tools: %v", names)
			}
			raw, _ := json.Marshal(body["tools"])
			if strings.Contains(string(raw), `"account"`) {
				t.Error("an account's own login is offered an account input")
			}
			system := body["system"].([]any)
			if system[0].(map[string]any)["cache_control"] == nil || !strings.Contains(system[0].(map[string]any)["text"].(string), "owner of one hosting account") {
				t.Errorf("system: %v", system)
			}
			uid := body["metadata"].(map[string]any)["user_id"].(string)
			if len(uid) != 32 || strings.Contains(uid, "alice") {
				t.Errorf("user id %q", uid)
			}
			if body["fallbacks"] != "default" || body["model"] != "claude-opus-5-5" {
				t.Errorf("request: %v %v", body["fallbacks"], body["model"])
			}
		}, "tool_use", thinkingOut("Checking the error log."), toolOut("toolu_1", "read_web_log", map[string]any{"kind": "error"})),
		answer(func(body map[string]any) {
			res := lastUser(t, body)
			if len(res) != 1 || res[0]["tool_use_id"] != "toolu_1" || res[0]["is_error"] == true {
				t.Fatalf("result: %v", res)
			}
			text, _ := json.Marshal(res[0]["content"])
			if !strings.Contains(string(text), "mysql_connect") || strings.Contains(string(text), "hunter2") || !strings.Contains(string(text), "[redacted]") {
				t.Errorf("the log the model saw: %s", text)
			}
			// The model's own earlier answer comes back unchanged, thinking included.
			prev := body["messages"].([]any)[1].(map[string]any)["content"].([]any)[0].(map[string]any)
			if prev["type"] != "thinking" || prev["signature"] != "sig-Checking the error log." {
				t.Errorf("thinking passed back as %v", prev)
			}
		}, "end_turn", textOut("index.php calls mysql_connect(), which PHP 7 removed. Use mysqli instead.")),
	)
	id, conv := e.talk(t, e.alice, "", "Why does my site show a blank page?")
	c := conv["conversation"].(map[string]any)
	if c["status"] != "idle" || c["note"] != nil || c["title"] != "Why does my site show a blank page?" {
		t.Fatalf("conversation: %v", conv)
	}
	var kinds []string
	for _, it := range conv["items"].([]any) {
		m := it.(map[string]any)
		kinds = append(kinds, m["role"].(string)+":"+m["type"].(string))
	}
	if !slices.Equal(kinds, []string{"user:text", "assistant:progress", "assistant:tool", "assistant:text"}) {
		t.Fatalf("items: %v", kinds)
	}
	acts := conv["actions"].([]any)
	if len(acts) != 1 || acts[0].(map[string]any)["status"] != "done" || acts[0].(map[string]any)["kind"] != "read" {
		t.Fatalf("actions: %v", acts)
	}
	// Usage is counted for the login, in units.
	_, usage := e.alice.do("GET", "/api/v1/ai/usage", nil)
	u := usage["usage"].(map[string]any)
	if u["requests"] != 2.0 || u["units"] != 3000.0 {
		t.Fatalf("usage: %v", usage)
	}
	// Somebody else cannot read or continue it, not even an admin.
	if code, _ := e.admin.do("GET", "/api/v1/ai/conversations/"+id, nil); code != 404 {
		t.Fatal("an admin read a customer's conversation")
	}
	if _, list := e.admin.do("GET", "/api/v1/ai/conversations", nil); len(list["conversations"].([]any)) != 0 {
		t.Fatal("an admin lists a customer's conversations")
	}
	// The conversation is sealed in the database.
	raw, _ := os.ReadFile(e.authFile(t))
	if strings.Contains(string(raw), "mysql_connect") {
		t.Fatal("the conversation is readable in the database file")
	}
}

func (e *aiEnv) authFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := e.auth.BackupTo(context.Background(), dir+"/copy.sqlite3"); err != nil {
		t.Fatal(err)
	}
	return dir + "/copy.sqlite3"
}

func TestAIChangesWaitForApproval(t *testing.T) {
	e := newAIEnv(t)
	e.homes.write("alice", "public_html/.htaccess", "RewriteEngine On\nDeny from all\n")
	e.claude.then(answer(nil, "tool_use", textOut("The .htaccess file blocks every visitor; I will allow them."),
		toolOut("toolu_1", "edit_file", map[string]any{"path": "public_html/.htaccess", "old_text": "Deny from all", "new_text": "Require all granted"})))
	id, conv := e.talk(t, e.alice, "", "My site answers 403")
	if st := conv["conversation"].(map[string]any)["status"]; st != "waiting" {
		t.Fatalf("status %v: %v", st, conv)
	}
	pending := conv["pending"].([]any)
	if len(pending) != 1 {
		t.Fatalf("pending: %v", conv)
	}
	p := pending[0].(map[string]any)
	if p["summary"] != "Edit the file public_html/.htaccess" || !strings.Contains(p["preview"].(string), "-Deny from all\n+Require all granted\n") {
		t.Fatalf("approval: %v", p)
	}
	if e.homes.read("alice", "public_html/.htaccess") != "RewriteEngine On\nDeny from all\n" {
		t.Fatal("the file changed before approval")
	}
	// Another message cannot start while a decision is due? It can: it
	// declines what waits. Here the owner approves instead.
	e.claude.then(answer(func(body map[string]any) {
		res := lastUser(t, body)
		text, _ := json.Marshal(res[0]["content"])
		if res[0]["tool_use_id"] != "toolu_1" || !strings.Contains(string(text), "Done: Edit the file public_html/.htaccess") {
			t.Errorf("result: %v", res)
		}
	}, "end_turn", textOut("Visitors can reach the site again.")))
	if code, out := e.alice.do("POST", "/api/v1/ai/conversations/"+id+"/actions/"+p["id"].(string), map[string]any{"approve": true}); code != http.StatusAccepted {
		t.Fatalf("approve: %d %v", code, out)
	}
	e.srv.ai.wg.Wait()
	if got := e.homes.read("alice", "public_html/.htaccess"); got != "RewriteEngine On\nRequire all granted\n" {
		t.Fatalf("file: %q", got)
	}
	if code, _ := e.alice.do("POST", "/api/v1/ai/conversations/"+id+"/actions/"+p["id"].(string), map[string]any{"approve": true}); code != http.StatusConflict {
		t.Fatal("a change was approved twice")
	}
	_, conv = e.alice.do("GET", "/api/v1/ai/conversations/"+id, nil)
	if conv["conversation"].(map[string]any)["status"] != "idle" || conv["actions"].([]any)[0].(map[string]any)["status"] != "done" {
		t.Fatalf("after approval: %v", conv)
	}
	if a := e.audits(t, "ai-change"); len(a) != 1 || a[0].Actor != "alice" || a[0].Status != "ok" || !strings.Contains(a[0].Target, ".htaccess") {
		t.Fatalf("audit: %v", a)
	}

	// The file changed after the proposal: the edit does not overwrite it.
	e.claude.then(answer(nil, "tool_use", toolOut("toolu_2", "edit_file",
		map[string]any{"path": "public_html/.htaccess", "old_text": "RewriteEngine On", "new_text": "RewriteEngine Off"})))
	_, conv = e.talk(t, e.alice, id, "Turn the rewrite engine off")
	p = conv["pending"].([]any)[0].(map[string]any)
	e.homes.write("alice", "public_html/.htaccess", "RewriteEngine On\n# edited meanwhile\n")
	e.claude.then(answer(func(body map[string]any) {
		res := lastUser(t, body)
		if res[0]["is_error"] != true {
			t.Errorf("an edit over a changed file: %v", res)
		}
	}, "end_turn", textOut("The file changed; read it again.")))
	e.alice.do("POST", "/api/v1/ai/conversations/"+id+"/actions/"+p["id"].(string), map[string]any{"approve": true})
	e.srv.ai.wg.Wait()
	if got := e.homes.read("alice", "public_html/.htaccess"); got != "RewriteEngine On\n# edited meanwhile\n" {
		t.Fatalf("a newer file was overwritten: %q", got)
	}
}

func TestAIMessageWhileWaitingDeclines(t *testing.T) {
	e := newAIEnv(t)
	e.claude.then(answer(nil, "tool_use",
		toolOut("toolu_1", "write_file", map[string]any{"path": "public_html/x.html", "content": "hi"}),
		toolOut("toolu_2", "list_cron_jobs", map[string]any{})))
	id, conv := e.talk(t, e.alice, "", "Make a page")
	if len(conv["pending"].([]any)) != 1 {
		t.Fatalf("pending: %v", conv)
	}
	e.claude.then(answer(func(body map[string]any) {
		res := lastUser(t, body)
		if len(res) != 3 || res[0]["tool_use_id"] != "toolu_1" || res[1]["tool_use_id"] != "toolu_2" || res[2]["type"] != "text" || res[2]["text"] != "No, leave it." {
			t.Fatalf("results and message: %v", res)
		}
		text, _ := json.Marshal(res[0]["content"])
		if !strings.Contains(string(text), "declined") {
			t.Errorf("declined: %s", text)
		}
	}, "end_turn", textOut("Fine.")))
	e.talk(t, e.alice, id, "No, leave it.")
	if got := e.homes.read("alice", "public_html/x.html"); !strings.HasPrefix(got, "<") {
		t.Fatalf("a declined file was written: %q", got)
	}
	if a := e.audits(t, "ai-decline"); len(a) != 1 {
		t.Fatalf("audit: %v", a)
	}
	// The history still alternates and the model got it in one piece.
	msgs, _ := e.auth.AIMessages(context.Background(), id, 0)
	var roles []string
	for _, m := range msgs {
		roles = append(roles, m.Role)
	}
	if !slices.Equal(roles, []string{"user", "assistant", "user", "assistant"}) {
		t.Fatalf("roles: %v", roles)
	}
}

func TestAIRecoversACutTurn(t *testing.T) {
	e := newAIEnv(t)
	ctx := context.Background()
	// The model asked for a tool, then the panel stopped before the tool ran.
	c := panelauth.AIConversation{ID: panelauth.NewAIID(), Username: "alice", Role: "user", Title: "x", Status: "running",
		CreatedAt: time.Now().Unix(), UpdatedAt: time.Now().Unix()}
	_ = e.auth.CreateAIConversation(ctx, c)
	_, _ = e.auth.AppendAIMessage(ctx, c.ID, "user", `{"role":"user","content":[{"type":"text","text":"hi"}]}`)
	seq, _ := e.auth.AppendAIMessage(ctx, c.ID, "assistant", `{"role":"assistant","content":[{"type":"tool_use","id":"toolu_9","name":"change_cron_job","input":{"op":"run","name":"backup"}}]}`)
	_ = e.auth.AddAIAction(ctx, panelauth.AIAction{ID: "act9", Conversation: c.ID, MsgSeq: seq, ToolUseID: "toolu_9", Tool: "change_cron_job",
		Kind: "change", Call: `{"method":"POST","path":"/api/v1/cron","body":{"account":"alice","op":"run","name":"backup"}}`,
		Summary: "Run the cron job backup now", Status: "approved", CreatedAt: time.Now().Unix()})
	if _, err := NewServer(Config{Auth: e.auth}); err != nil {
		t.Fatal(err)
	}
	e.claude.then(answer(func(body map[string]any) {
		res := lastUser(t, body)
		text, _ := json.Marshal(res[0]["content"])
		if len(res) != 2 || res[0]["tool_use_id"] != "toolu_9" || res[0]["is_error"] != true || !strings.Contains(string(text), "not made") ||
			res[1]["text"] != "go on" {
			t.Fatalf("after a restart: %v", res)
		}
	}, "end_turn", textOut("ok")))
	e.talk(t, e.alice, c.ID, "go on")
	for _, sent := range e.agentLog() {
		if strings.Contains(sent, "cron-action") {
			t.Fatalf("a change approved before the restart ran later: %s", sent)
		}
	}
}

func TestAIStaysInScope(t *testing.T) {
	e := newAIEnv(t)
	e.claude.then(
		answer(nil, "tool_use", toolOut("toolu_1", "list_dns_records", map[string]any{"account": "bob", "domain": "bob.example.test"}),
			toolOut("toolu_2", "list_services", map[string]any{}), toolOut("toolu_3", "no_such_tool", map[string]any{})),
		answer(func(body map[string]any) {
			res := lastUser(t, body)
			if len(res) != 3 {
				t.Fatalf("results: %v", res)
			}
			for _, r := range res {
				if r["is_error"] != true {
					t.Errorf("not refused: %v", r)
				}
			}
		}, "tool_use", toolOut("toolu_4", "edit_file", map[string]any{"path": "wp-config.php", "old_text": "'[redacted]'", "new_text": "'x'"})),
		answer(func(body map[string]any) {
			res := lastUser(t, body)
			text, _ := json.Marshal(res[0]["content"])
			if res[0]["is_error"] != true || !strings.Contains(string(text), "masked secrets") {
				t.Errorf("writing a mask: %v", res)
			}
		}, "refusal"),
	)
	id, conv := e.talk(t, e.alice, "", "Show bob's DNS")
	c := conv["conversation"].(map[string]any)
	if c["status"] != "idle" || !strings.Contains(c["note"].(string), "declined") {
		t.Fatalf("after a refusal: %v", c)
	}
	// The assistant's requests reach only its tools' endpoints, as the person.
	p := aiPrincipal{sess: panelauth.Session{Username: "alice", Role: panelauth.RoleUser, Owner: "seller1", TOTPVerified: true}, remote: "203.0.113.5:1"}
	for _, call := range []panelai.Call{
		{Method: "POST", Path: "/api/v1/users/password", Body: map[string]any{"username": "alice", "new_password": "x"}},
		{Method: "GET", Path: "/api/v1/ai/conversations"},
		{Method: "POST", Path: "/api/v1/tokens", Body: map[string]any{"name": "x"}},
		{Method: "GET", Path: "/api/v1/files/download?account=alice&path=x"},
	} {
		if code, body, _ := e.srv.aiDo(context.Background(), p, call); code != http.StatusForbidden {
			t.Errorf("%s %s: %d %s", call.Method, call.Path, code, body)
		}
	}
	if code, _, _ := e.srv.aiDo(context.Background(), p, panelai.Call{Method: "GET", Path: "/api/v1/cron?account=bob"}); code != http.StatusForbidden {
		t.Errorf("another account's cron jobs: %d", code)
	}
	if code, _, _ := e.srv.aiDo(context.Background(), p, panelai.Call{Method: "GET", Path: "/api/v1/system/services"}); code != http.StatusForbidden {
		t.Errorf("services as a user: %d", code)
	}
	// The next message keeps the turns in order after the refusal.
	e.claude.then(answer(func(body map[string]any) {
		msgs := body["messages"].([]any)
		for i, m := range msgs {
			want := "user"
			if i%2 == 1 {
				want = "assistant"
			}
			if m.(map[string]any)["role"] != want {
				t.Errorf("message %d is %v", i, m.(map[string]any)["role"])
			}
		}
	}, "end_turn", textOut("ok")))
	e.talk(t, e.alice, id, "Then show mine")
}

func TestAISettingsAndLimits(t *testing.T) {
	e := newAIEnv(t)
	if code, _ := e.alice.do("GET", "/api/v1/ai/settings", nil); code != 403 {
		t.Fatal("a customer read the AI settings")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/v1/ai/settings", nil)
	r.RemoteAddr = here
	r.AddCookie(e.admin.cookie)
	e.srv.Handler().ServeHTTP(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), testAIKey) || !strings.Contains(w.Body.String(), `"api_key_set":true`) {
		t.Fatalf("settings: %d %s", w.Code, w.Body)
	}
	for _, bad := range []map[string]any{{"model": "gpt-5"}, {"effort": "extreme"}, {"base_url": "http://api.example.com"},
		{"access": map[string]any{"guest": "read"}}, {"access": map[string]any{"user": "all"}}, {"monthly_units": map[string]any{"user": -1}},
		{"clear_api_key": true}, {"api_key": "short"}, {"retention_days": 0}, {"proxy_url": "ftp://x"},
		// The test's provider speaks plain HTTP on this machine.
		{"proxy_url": "http://proxy.example.com:3128"},
		// The saved key goes to no other server.
		{"base_url": "https://gateway.example.com"}, {"base_url": ""}} {
		if code, out := e.admin.do("POST", "/api/v1/ai/settings", bad); code != 400 {
			t.Errorf("%v: %d %v", bad, code, out)
		}
	}
	for _, a := range e.audits(t, "ai-settings") {
		if strings.Contains(a.Target, testAIKey) {
			t.Fatal("the key is in the audit log")
		}
	}
	if code, out := e.admin.do("POST", "/api/v1/ai/settings/check", nil); code != 200 || out["model"] != "claude-opus-5-5" {
		t.Fatalf("check: %d %v", code, out)
	}
	_, status := e.alice.do("GET", "/api/v1/ai", nil)
	if status["enabled"] != true || status["access"] != "change" || status["notice"] == nil {
		t.Fatalf("status: %v", status)
	}

	// Read access: no change tools, and the prompt says so.
	e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"access": map[string]any{"user": "read"}})
	e.claude.then(answer(func(body map[string]any) {
		if names := toolNames(body); slices.Contains(names, "edit_file") || !slices.Contains(names, "read_file") {
			t.Errorf("read-only tools: %v", names)
		}
	}, "end_turn", textOut("ok")))
	e.talk(t, e.alice, "", "hello")

	// Off for customers.
	e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"access": map[string]any{"user": "off"}})
	if code, _ := e.alice.do("POST", "/api/v1/ai/conversations", map[string]any{"text": "hi"}); code != 403 {
		t.Fatal("off, but a conversation started")
	}
	if _, st := e.alice.do("GET", "/api/v1/ai", nil); st["enabled"] != false || st["reason"] == nil {
		t.Fatalf("status when off: %v", st)
	}

	// A monthly budget: alice used 1500 units above (one answer).
	e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"access": map[string]any{"user": "change"}, "monthly_units": map[string]any{"user": 1500}})
	if code, out := e.alice.do("POST", "/api/v1/ai/conversations", map[string]any{"text": "hi"}); code != http.StatusTooManyRequests {
		t.Fatalf("over budget: %d %v", code, out)
	}
	e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"monthly_units": map[string]any{"user": 0}, "server_monthly_units": 1000})
	if code, _ := e.alice.do("POST", "/api/v1/ai/conversations", map[string]any{"text": "hi"}); code != http.StatusTooManyRequests {
		t.Fatal("over the server's budget")
	}
	e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"server_monthly_units": 0})
	_, usage := e.admin.do("GET", "/api/v1/ai/usage", nil)
	if usage["total"].(map[string]any)["units"] != 1500.0 || usage["logins"].(map[string]any)["alice"] == nil {
		t.Fatalf("usage for admins: %v", usage)
	}

	// API tokens cannot chat.
	raw, err := e.auth.CreateAPIToken(context.Background(), "alice", "ci", false, "", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest("POST", "/api/v1/ai/conversations", strings.NewReader(`{"text":"hi"}`))
	r.RemoteAddr = here
	r.Header.Set("Authorization", "Bearer "+raw)
	w = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("a token chatted: %d %s", w.Code, w.Body)
	}

	// A wrong key is reported in plain words.
	e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"api_key": "sk-ant-wrong-0123456789abcdefghij"})
	if code, out := e.admin.do("POST", "/api/v1/ai/settings/check", nil); code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "API key") {
		t.Fatalf("a wrong key: %d %v", code, out)
	}
	_, conv := e.talk(t, e.alice, "", "hi")
	if note, _ := conv["conversation"].(map[string]any)["note"].(string); !strings.Contains(note, "API key") {
		t.Fatalf("a turn with a wrong key: %v", conv["conversation"])
	}
}

// What an admin changes counts at once for a chat that is working: no
// request goes past a proxy that was just set, or on with an old key.
func TestAISettingsReachAWorkingChat(t *testing.T) {
	e := newAIEnv(t)
	set := func(body map[string]any) map[string]any {
		code, out := e.admin.do("POST", "/api/v1/ai/settings", body)
		if code != 200 {
			t.Errorf("settings %v: %d %v", body, code, out)
			return nil
		}
		return out["settings"].(map[string]any)
	}
	// The proxy passes requests on and says who asked.
	proxy := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.Out.Header.Set("X-Proxy-User", r.In.Header.Get("Proxy-Authorization"))
	}})
	defer proxy.Close()
	addr := strings.TrimPrefix(proxy.URL, "http://")
	proxied := func(r *http.Request) bool {
		return r.Header.Get("X-Proxy-User") == "Basic "+base64.StdEncoding.EncodeToString([]byte("panel:pr0xy-pass"))
	}
	// during changes the settings while the provider works on a request, which
	// must then be cut off.
	during := func(direct bool, body map[string]any) func(*http.Request, map[string]any) (int, string) {
		return func(r *http.Request, _ map[string]any) (int, string) {
			if proxied(r) == direct {
				t.Errorf("before %v: through the proxy is %t", body, !direct)
			}
			set(body)
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
				t.Errorf("the request goes on after %v", body)
			}
			return http.StatusInternalServerError, `{}`
		}
	}
	id, conv := "", map[string]any(nil)
	note := func() string { s, _ := conv["conversation"].(map[string]any)["note"].(string); return s }

	e.claude.then(during(true, map[string]any{"proxy_url": "http://panel:pr0xy-pass@" + addr}),
		func(r *http.Request, _ map[string]any) (int, string) {
			if !proxied(r) {
				t.Error("a request went past the new proxy")
			}
			return http.StatusOK, claudeMessage("end_turn", textOut("Through the proxy."))
		})
	id, conv = e.talk(t, e.alice, "", "hello")
	if items := conv["items"].([]any); note() != "" || len(items) != 2 || items[1].(map[string]any)["text"] != "Through the proxy." {
		t.Fatalf("a chat while the proxy was set: %v", conv)
	}

	// The proxy's password is hidden and sealed; the address as shown keeps it.
	shown := "http://panel:xxxxx@" + addr
	if _, out := e.admin.do("GET", "/api/v1/ai/settings", nil); out["settings"].(map[string]any)["proxy_url"] != shown {
		t.Errorf("the settings show %v", out["settings"])
	}
	if got := set(map[string]any{"proxy_url": shown}); got["proxy_url"] != shown {
		t.Errorf("saved as shown: %v", got)
	}
	if code, _ := e.admin.do("POST", "/api/v1/ai/settings", map[string]any{"proxy_url": "http://panel:xxxxx@127.0.0.1:1"}); code != 400 {
		t.Error("another proxy was taken with the hidden password")
	}
	if raw, _ := os.ReadFile(e.authFile(t)); strings.Contains(string(raw), "pr0xy-pass") {
		t.Error("the proxy's password is readable in the database file")
	}
	if a := e.audits(t, "ai-settings"); !strings.Contains(a[0].Target, "proxy="+addr) && !strings.Contains(a[len(a)-1].Target, "proxy="+addr) {
		t.Errorf("the audit log does not name the proxy: %+v", a)
	}

	// The next request of the same turn has the new model and access.
	e.claude.then(func(r *http.Request, body map[string]any) (int, string) {
		if !proxied(r) || !slices.Contains(toolNames(body), "edit_file") {
			t.Error("the first request of the turn")
		}
		set(map[string]any{"model": "claude-sonnet-5-6", "access": map[string]any{"user": "read"}})
		return http.StatusOK, claudeMessage("tool_use", thinkingOut("Looking."), toolOut("toolu_1", "no_such_tool", map[string]any{}))
	}, answer(func(body map[string]any) {
		thinking, _ := json.Marshal(body["thinking"])
		if body["model"] != "claude-sonnet-5-6" || slices.Contains(toolNames(body), "edit_file") || !strings.Contains(string(thinking), `"drop_block"`) {
			t.Errorf("after the change: %v %s %v", body["model"], thinking, toolNames(body))
		}
	}, "end_turn", textOut("ok")))
	if _, conv = e.talk(t, e.alice, id, "go on"); note() != "" {
		t.Fatalf("a chat while the model changed: %v", conv["conversation"])
	}

	// Another key: the provider does not know it.
	e.claude.then(during(false, map[string]any{"api_key": "another-key-made-up-for-this-test"}))
	if _, conv = e.talk(t, e.alice, id, "go on"); !strings.Contains(note(), "API key") {
		t.Fatalf("a chat while the key changed: %v", conv["conversation"])
	}

	// Turned off.
	set(map[string]any{"api_key": testAIKey})
	e.claude.then(during(false, map[string]any{"enabled": false}))
	if _, conv = e.talk(t, e.alice, id, "go on"); !strings.Contains(note(), "turned off") {
		t.Fatalf("a chat while the assistant was turned off: %v", conv["conversation"])
	}

	// The check of the settings is cut off as well.
	asked := make(chan bool, 9)
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- true
		<-r.Context().Done()
	}))
	defer slow.Close()
	set(map[string]any{"base_url": slow.URL, "proxy_url": "", "api_key": testAIKey})
	saved := make(chan bool)
	go func() {
		defer close(saved)
		<-asked
		set(map[string]any{"proxy_url": proxy.URL})
	}()
	if code, out := e.admin.do("POST", "/api/v1/ai/settings/check", nil); code != http.StatusConflict {
		t.Errorf("a check while the proxy was set: %d %v", code, out)
	}
	<-saved
	// The same server needs no key, nor does an address without a saved one.
	set(map[string]any{"base_url": slow.URL + "/gateway"})
	set(map[string]any{"base_url": "", "clear_api_key": true, "proxy_url": ""})
	set(map[string]any{"base_url": "https://gateway.example.com"})
	set(map[string]any{"base_url": "", "api_key": testAIKey})
	set(map[string]any{"base_url": panelai.DefaultBaseURL})
}

func TestAIPlanFeatureAndStop(t *testing.T) {
	e := newAIEnv(t)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "list-plans" {
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{"DisabledFeatures":["ai"]}}}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	if code, out := e.alice.do("GET", "/api/v1/ai", nil); code != 403 || !strings.Contains(out["error"].(string), "AI assistant") {
		t.Fatalf("a plan without the assistant: %d %v", code, out)
	}
	// Admins keep it.
	started := make(chan struct{})
	e.claude.then(func(r *http.Request, _ map[string]any) (int, string) {
		close(started)
		<-r.Context().Done()
		return http.StatusInternalServerError, `{}`
	})
	code, out := e.admin.do("POST", "/api/v1/ai/conversations", map[string]any{"text": "How busy is the server?"})
	if code != http.StatusAccepted {
		t.Fatalf("admin: %d %v", code, out)
	}
	id := out["conversation"].(map[string]any)["id"].(string)
	select {
	case <-started:
	case <-time.After(30 * time.Second):
		_, conv := e.admin.do("GET", "/api/v1/ai/conversations/"+id, nil)
		t.Fatalf("the model was never asked: %v", conv["conversation"])
	}
	if code, _ := e.admin.do("POST", "/api/v1/ai/conversations/"+id+"/messages", map[string]any{"text": "again"}); code != http.StatusConflict {
		t.Fatal("two turns at once")
	}
	if code, _ := e.admin.do("DELETE", "/api/v1/ai/conversations/"+id, nil); code != http.StatusConflict {
		t.Fatal("deleted while running")
	}
	code, out = e.admin.do("POST", "/api/v1/ai/conversations/"+id+"/stop", nil)
	if code != 200 || out["conversation"].(map[string]any)["status"] != "idle" || out["conversation"].(map[string]any)["note"] != "stopped" {
		t.Fatalf("stop: %d %v", code, out)
	}
	e.srv.ai.wg.Wait()
	// The admin's tools name accounts and include the server's.
	reqs := e.claude.requests()
	names := toolNames(reqs[len(reqs)-1])
	if !slices.Contains(names, "list_services") || !slices.Contains(names, "service_action") {
		t.Fatalf("admin tools: %v", names)
	}
	if code, _ := e.admin.do("DELETE", "/api/v1/ai/conversations/"+id, nil); code != 200 {
		t.Fatal("delete")
	}
	if code, _ := e.admin.do("GET", "/api/v1/ai/conversations/"+id, nil); code != 404 {
		t.Fatal("still there")
	}

	// A turn that was running when the panel stopped is not left running.
	c := panelauth.AIConversation{ID: panelauth.NewAIID(), Username: "root", Role: "admin", Title: "x", Status: "running",
		CreatedAt: time.Now().Unix(), UpdatedAt: time.Now().Unix()}
	_ = e.auth.CreateAIConversation(context.Background(), c)
	if _, err := NewServer(Config{Auth: e.auth}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.auth.GetAIConversation(context.Background(), c.ID); got.Status != "idle" || got.Note == "" {
		t.Fatalf("after a restart: %+v", got)
	}
}

// Every tool's endpoint is a real route of the panel.
func TestAIToolsReachRealRoutes(t *testing.T) {
	srv, err := NewServer(Config{Auth: &panelauth.Store{}})
	if err != nil {
		t.Fatal(err)
	}
	for end := range panelai.Endpoints() {
		method, path, _ := strings.Cut(end, " ")
		path = strings.ReplaceAll(path, "*", "x")
		_, pattern := srv.mux.Handler(httptest.NewRequest(method, path, nil))
		if pattern == "" || pattern == "GET /" {
			t.Errorf("%s has no route", end)
		}
	}
}

// The panel's feature list and the agent's must name the same features.
func TestPlanFeaturesMatchTheAgent(t *testing.T) {
	src, err := os.ReadFile("../../crates/coco-agent-core/src/policy.rs")
	if err != nil {
		t.Skip("the agent's source is not here")
	}
	m := regexp.MustCompile(`(?s)pub const PLAN_FEATURES: &\[&str\] = &\[(.*?)\];`).FindSubmatch(src)
	if m == nil {
		t.Fatal("PLAN_FEATURES not found")
	}
	var agent []string
	for _, q := range regexp.MustCompile(`"([a-z-]+)"`).FindAllSubmatch(m[1], -1) {
		agent = append(agent, string(q[1]))
	}
	var panel []string
	for _, f := range planFeatures {
		panel = append(panel, f.Name)
	}
	if !slices.Equal(agent, panel) {
		t.Fatalf("agent %v, panel %v", agent, panel)
	}
}
