package panelai

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/coco-panel/cocopanel/internal/agentclient"
)

func TestCatalogIsComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, tool := range catalog {
		if seen[tool.Name] {
			t.Errorf("%s twice", tool.Name)
		}
		seen[tool.Name] = true
		if tool.Description == "" || tool.Roles == 0 || tool.Method == "" || !strings.HasPrefix(tool.Path, "/api/v1/") {
			t.Errorf("%s is not complete", tool.Name)
		}
		if tool.Kind == Change && tool.Summary == nil {
			t.Errorf("%s changes something but has no summary for the approval", tool.Name)
		}
		if tool.Kind == Read && tool.Method != "GET" && tool.Name != "diagnose_mail" {
			t.Errorf("%s reads with %s", tool.Name, tool.Method)
		}
		for _, role := range []Roles{ForUser, ForReseller, ForAdmin} {
			props, required := tool.Schema(role)
			b, err := json.Marshal(props)
			if err != nil {
				t.Fatalf("%s: %v", tool.Name, err)
			}
			if role == ForUser && strings.Contains(string(b), `"account"`) {
				t.Errorf("%s lets an account's own login name an account: %s", tool.Name, b)
			}
			for _, r := range required {
				if _, ok := props[r]; !ok {
					t.Errorf("%s requires %s, which it lacks", tool.Name, r)
				}
			}
		}
	}
	// Nothing that sets passwords, makes tokens or reaches a shell.
	for _, bad := range []string{"/api/v1/users", "/api/v1/tokens", "/api/v1/terminal", "/api/v1/auth", "/api/v1/backups/restore",
		"/api/v1/backups/delete", "/api/v1/plans/delete", "/api/v1/ai"} {
		for _, tool := range catalog {
			if tool.Path == bad || strings.HasPrefix(tool.Path, bad+"/") {
				t.Errorf("%s reaches %s", tool.Name, bad)
			}
		}
	}
	for _, tool := range catalog {
		if tool.Name == "app_action" {
			for _, p := range tool.Params {
				if p.Name == "action" && slices.Contains(p.Enum, "run") {
					t.Error("app_action runs commands")
				}
			}
		}
		// Every format the agent writes a backup in, and no other.
		if tool.Name == "start_backup" && !slices.Equal(tool.Params[0].Enum, agentclient.BackupFormats) {
			t.Errorf("start_backup offers %v, the agent writes %v", tool.Params[0].Enum, agentclient.BackupFormats)
		}
	}
}

func TestAvailability(t *testing.T) {
	names := func(l []*Tool) []string {
		var out []string
		for _, t := range l {
			out = append(out, t.Name)
		}
		return out
	}
	user := names(ToolsFor(ForUser, AccessChange, nil))
	if !slices.Contains(user, "edit_file") || slices.Contains(user, "list_services") || slices.Contains(user, "account_action") {
		t.Fatalf("user tools: %v", user)
	}
	read := ToolsFor(ForUser, AccessRead, nil)
	for _, tool := range read {
		if tool.Kind == Change {
			t.Fatalf("read access offers %s", tool.Name)
		}
	}
	if len(ToolsFor(ForAdmin, AccessOff, nil)) != 0 {
		t.Fatal("access off offers tools")
	}
	noFiles := names(ToolsFor(ForUser, AccessChange, []string{"files", "dns"}))
	if slices.Contains(noFiles, "read_file") || slices.Contains(noFiles, "list_dns_records") || !slices.Contains(noFiles, "list_cron_jobs") {
		t.Fatalf("plan features: %v", noFiles)
	}
	// Admins manage left-out features for the account.
	if !slices.Contains(names(ToolsFor(ForAdmin, AccessChange, []string{"files"})), "read_file") {
		t.Fatal("admins lost the file tools")
	}
	admin := names(ToolsFor(ForAdmin, AccessChange, nil))
	if !slices.Contains(admin, "list_services") || !slices.Contains(admin, "service_action") {
		t.Fatalf("admin tools: %v", admin)
	}
}

func TestCheckInput(t *testing.T) {
	dns := Lookup("change_dns_record")
	cases := []struct {
		role Roles
		in   string
		want string
	}{
		{ForUser, `{"domain":"a.test","op":"add","name":"www","type":"A","value":"192.0.2.1"}`, ""},
		{ForUser, `{"account":"bob","domain":"a.test","op":"add"}`, `no input "account"`},
		{ForAdmin, `{"domain":"a.test","op":"add"}`, `needs "account"`},
		{ForAdmin, `{"account":"bob","domain":"a.test","op":"add"}`, ""},
		{ForUser, `{"domain":"a.test","op":"drop"}`, "must be one of"},
		{ForUser, `{"domain":"a.test"}`, `needs "op"`},
		{ForUser, `{"domain":"a.test","op":"add","ttl":"60"}`, "whole number"},
		{ForUser, `{"domain":"a.test","op":"add","ttl":-5}`, "whole number"},
		{ForUser, `{"domain":"a.test","op":"add","ttl":1.5}`, "whole number"},
		{ForUser, `{"domain":"a.test","op":"add","ttl":99999999}`, "from 0 to 604800"},
		{ForUser, `{"domain":"a.test\nx","op":"add"}`, "control character"},
		{ForUser, `[1,2]`, "JSON object"},
		{ForUser, `{"domain":"a.test","op":"add","value":"v=spf1 \u202e-all"}`, "direction-changing"},
		{ForUser, `{"domain":"a.test","op":"add","name":"ww\u200bw"}`, "invisible"},
		{ForUser, `{"domain":"` + strings.Repeat("a", 300) + `","op":"add"}`, "longer than 253"},
	}
	for _, c := range cases {
		_, err := dns.Check([]byte(c.in), c.role)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s as %d: %v, want %q", c.in, c.role, err, c.want)
		}
	}
	edit := Lookup("edit_file")
	if _, err := edit.Check([]byte(`{"path":"a","old_text":"x\n\ty","new_text":"z\r\n"}`), ForUser); err != nil {
		t.Errorf("text with line breaks: %v", err)
	}
	set := Lookup("change_site_settings")
	in, err := set.Check([]byte(`{"set":[{"name":"php.version","value":"8.3"},{"name":"php.memory_limit","value":256},{"name":"x","value":["a","b"]}]}`), ForUser)
	if err != nil {
		t.Fatal(err)
	}
	c, err := set.BuildCall(in, "alice")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c.Body)
	if string(b) != `{"account":"alice","set":{"php.memory_limit":256,"php.version":"8.3","x":["a","b"]}}` {
		t.Fatalf("settings body: %s", b)
	}
	if _, err := set.Check([]byte(`{"set":[{"name":"a","value":{"b":1}}]}`), ForUser); err == nil {
		t.Fatal("an object as a setting value")
	}
}

func TestBuildCall(t *testing.T) {
	logs := Lookup("read_web_log")
	in, _ := logs.Check([]byte(`{"kind":"php","lines":50}`), ForUser)
	c, err := logs.BuildCall(in, "alice")
	if err != nil || c.Method != "GET" || c.Body != nil || c.URL() != "/api/v1/logs?account=alice&kind=php&lines=50" {
		t.Fatalf("logs: %+v %v", c, err)
	}
	job := Lookup("check_file_job")
	in, _ = job.Check([]byte(`{"id":"j1"}`), ForUser)
	if c, err := job.BuildCall(in, "alice"); err != nil || c.URL() != "/api/v1/files/jobs/j1?account=alice&wait=20" {
		t.Fatalf("job: %+v %v", c, err)
	}
	for _, bad := range []string{"../x", "a/b", "..", "a?b"} {
		in := Input{"id": bad}
		if _, err := job.BuildCall(in, "alice"); err == nil {
			t.Errorf("path parameter %q", bad)
		}
	}
	act := Lookup("file_action")
	in, _ = act.Check([]byte(`{"op":"delete","paths":["a","b"]}`), ForUser)
	c, _ = act.BuildCall(in, "alice")
	b, _ := json.Marshal(c.Body)
	if string(b) != `{"account":"alice","op":"delete","paths":["a","b"],"permanent":false,"wait":25}` {
		t.Fatalf("file action: %s", b)
	}
	// A reseller names the account.
	in, _ = act.Check([]byte(`{"account":"bob","op":"mkdir","path":"x"}`), ForReseller)
	c, _ = act.BuildCall(in, "")
	if c.Body["account"] != "bob" {
		t.Fatalf("reseller: %v", c.Body)
	}
	// An account's own login cannot be pointed elsewhere, even by a
	// forged input that passed no check.
	c, _ = act.BuildCall(Input{"account": "bob", "op": "mkdir"}, "alice")
	if c.Body["account"] != "alice" {
		t.Fatalf("user: %v", c.Body)
	}
}

func TestEndpoints(t *testing.T) {
	ends := Endpoints()
	for _, ok := range [][2]string{{"GET", "/api/v1/logs"}, {"GET", "/api/v1/files/jobs/abc"}, {"POST", "/api/v1/files/write"}} {
		if !EndpointAllowed(ends, ok[0], ok[1]) {
			t.Errorf("%v refused", ok)
		}
	}
	for _, bad := range [][2]string{{"POST", "/api/v1/users/password"}, {"POST", "/api/v1/logs"}, {"GET", "/api/v1/files/jobs/a/b"},
		{"DELETE", "/api/v1/files/jobs/abc"}, {"POST", "/api/v1/tokens"}, {"GET", "/api/v1/files/download"}} {
		if EndpointAllowed(ends, bad[0], bad[1]) {
			t.Errorf("%v allowed", bad)
		}
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"define( 'DB_PASSWORD', 'hunter2' );":                   "define( 'DB_PASSWORD', '[redacted]' );",
		"define('AUTH_KEY',         'a$b%c^d');":                "define('AUTH_KEY',         '[redacted]');",
		"DB_PASSWORD=s3cr3t\nDB_HOST=localhost":                 "DB_PASSWORD=[redacted]\nDB_HOST=localhost",
		"DB_PASSWORD=\nDB_HOST=localhost":                       "DB_PASSWORD=\nDB_HOST=localhost",
		`{"password":"abc","password_set":true,"user":"x"}`:     `{"password":"[redacted]","password_set":true,"user":"x"}`,
		"'password' => env('DB_PASSWORD', ''),":                 "'password' => env('DB_PASSWORD', ''),",
		"APP_KEY=base64:AAAAAAAAAAAAAAAAAAA=":                   "APP_KEY=[redacted]",
		"mysql://app:Pa55word@db.internal/app":                  "mysql://app:[redacted]@db.internal/app",
		"GET /login?user=bob&password=hunter2&next=/ HTTP/1.1":  "GET /login?user=bob&password=[redacted]&next=/ HTTP/1.1",
		"key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789": "key [redacted]",
		"aws AKIAABCDEFGHIJKLMNOP done":                         "aws [redacted] done",
		"secret_key: \"x y\"":                                   "secret_key: \"[redacted]\"",
		"timeout = 30":                                          "timeout = 30",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	pem := "a\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----\nz"
	if got := Redact(pem); got != "a\n[redacted] private key\nz" {
		t.Errorf("PEM: %q", got)
	}
	// Masking twice changes nothing.
	once := Redact("password=abc")
	if Redact(once) != once {
		t.Errorf("twice: %q", Redact(once))
	}
}

func TestRenderFile(t *testing.T) {
	answer := func(path, content string, offset, size int64) []byte {
		b, _ := json.Marshal(readPart{Path: path, Size: size, Offset: offset, ContentB64: base64.StdEncoding.EncodeToString([]byte(content)), EOF: offset+int64(len(content)) >= size})
		return b
	}
	got, err := renderFile(answer("public_html/.htaccess", "Deny from all\n", 0, 14))
	if err != nil || got != "public_html/.htaccess, 14 bytes:\nDeny from all\n" {
		t.Fatalf("small file: %q %v", got, err)
	}
	big := strings.Repeat("é", fileShowLimit) // 2 bytes each
	got, _ = renderFile(answer("a.txt", big, 0, int64(len(big))))
	if !strings.Contains(got, fmt.Sprintf("[more: read_file with offset %d]", fileShowLimit)) || !strings.Contains(got, "showing bytes 0 to") {
		t.Fatalf("a big file: %q", got[len(got)-80:])
	}
	if got, _ := renderFile(answer("a.bin", "\x00\x01\x02", 0, 3)); !strings.Contains(got, "binary file") {
		t.Fatalf("binary: %q", got)
	}
	for _, p := range []string{".htpasswd", "public_html/.htpasswd", ".ssh/id_ed25519", "ssl/site.key", "x/.docker/config.json", ".my.cnf"} {
		if _, err := renderFile(answer(p, "secret", 0, 6)); err == nil {
			t.Errorf("%s was shown", p)
		}
	}
}

type fakePanel map[string]string

func (f fakePanel) Do(c Call) (int, []byte, error) {
	content, ok := f[c.Query.Get("path")]
	if !ok {
		return http.StatusNotFound, []byte(`{"ok":false,"error":"not found"}`), nil
	}
	b, _ := json.Marshal(readPart{Path: c.Query.Get("path"), Size: int64(len(content)), ContentB64: base64.StdEncoding.EncodeToString([]byte(content)), EOF: true, ETag: `"v1"`})
	return http.StatusOK, b, nil
}

func TestPrepareEdits(t *testing.T) {
	p := fakePanel{"public_html/.htaccess": "RewriteEngine On\nDeny from all\nOptions -Indexes\n", "wp-config.php": "define('DB_PASSWORD', 'real');\nx\nx\n"}
	edit := Lookup("edit_file")
	prep := func(raw string) (Call, string, error) {
		in, err := edit.Check([]byte(raw), ForUser)
		if err != nil {
			return Call{}, "", err
		}
		c, _ := edit.BuildCall(in, "alice")
		preview, err := edit.Prepare(p, in, &c)
		return c, preview, err
	}
	c, preview, err := prep(`{"path":"public_html/.htaccess","old_text":"Deny from all","new_text":"Require all granted"}`)
	if err != nil {
		t.Fatal(err)
	}
	content, _ := base64.StdEncoding.DecodeString(c.Body["content_b64"].(string))
	if string(content) != "RewriteEngine On\nRequire all granted\nOptions -Indexes\n" || c.Body["if_match"] != `"v1"` || c.Body["account"] != "alice" ||
		c.Body["old_text"] != nil {
		t.Fatalf("edit call: %v %q", c.Body, content)
	}
	if !strings.Contains(preview, "-Deny from all\n+Require all granted\n") || !strings.HasPrefix(preview, "--- a/public_html/.htaccess\n+++ b/public_html/.htaccess\n@@ -1,3 +1,3 @@") {
		t.Fatalf("preview:\n%s", preview)
	}
	for raw, want := range map[string]string{
		`{"path":"public_html/.htaccess","old_text":"Allow","new_text":"x"}`:                     "does not occur",
		`{"path":"wp-config.php","old_text":"x","new_text":"y"}`:                                 "occurs 2 times",
		`{"path":"wp-config.php","old_text":"'[redacted]'","new_text":"'new'"}`:                  "masked secrets",
		`{"path":"nope.txt","old_text":"a","new_text":"b"}`:                                      "no file",
		`{"path":".ssh/authorized_keys","old_text":"a","new_text":"b"}`:                          "passwords or keys",
		`{"path":"public_html/.htaccess","old_text":"Deny from all","new_text":"Deny from all"}`: "something else",
	} {
		if _, _, err := prep(raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
	write := Lookup("write_file")
	in, _ := write.Check([]byte(`{"path":"public_html/new.html","content":"<h1>Hi</h1>\n"}`), ForUser)
	c, _ = write.BuildCall(in, "alice")
	preview, err = write.Prepare(p, in, &c)
	if err != nil || !strings.HasPrefix(preview, "--- /dev/null\n") || c.Body["if_match"] != nil || c.Body["parents"] != true {
		t.Fatalf("a new file: %v %v\n%s", c.Body, err, preview)
	}
	in, _ = write.Check([]byte(`{"path":"wp-config.php","content":"define('DB_PASSWORD', '[redacted]');"}`), ForUser)
	if _, err := write.Prepare(p, in, &c); err == nil || !strings.Contains(err.Error(), "masked secrets") {
		t.Fatalf("writing the mask back: %v", err)
	}
}

func TestDiff(t *testing.T) {
	if d := Diff("f", "a\nb\nc\n", "a\nb\nc\n"); d != "" {
		t.Fatalf("no change: %q", d)
	}
	lines := make([]string, 20)
	for i := range lines {
		lines[i] = fmt.Sprintf("line %d", i+1)
	}
	before := strings.Join(lines, "\n") + "\n"
	after := strings.Replace(before, "line 10\n", "line ten\n", 1)
	want := "--- a/f\n+++ b/f\n@@ -7,7 +7,7 @@\n line 7\n line 8\n line 9\n-line 10\n+line ten\n line 11\n line 12\n line 13\n"
	if d := Diff("f", before, after); d != want {
		t.Fatalf("diff:\n%s\nwant:\n%s", d, want)
	}
	long := strings.Repeat("x\n", 1000)
	if d := Diff("f", "", long); !strings.Contains(d, "longer than 400 lines") {
		t.Fatal("a long diff is not cut")
	}
}

func TestRequestParams(t *testing.T) {
	static, conv := SystemPrompt(ForUser, AccessRead, "21 December 2026")
	if !strings.Contains(static, "only to look things up") || strings.Contains(static, "approve") && strings.Contains(static, "Tools that read run at once") {
		t.Fatalf("read-only prompt:\n%s", static)
	}
	req := Request{Model: "claude-opus-5-5", Effort: "medium", Role: ForUser, System: static, Context: conv,
		Tools: ToolsFor(ForUser, AccessRead, nil), UserID: "opaque",
		Messages: []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock("hi"))}}
	p := req.Params()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	for _, want := range []string{`"model":"claude-opus-5-5"`, `"fallbacks":"default"`, `"effort":"medium"`, `"display":"updates"`,
		`"prefix_mismatch_behavior":"drop_block"`, `"additionalProperties":false`, `"user_id":"opaque"`, `"cache_control":{"type":"ephemeral"}`} {
		if !strings.Contains(body, want) {
			t.Errorf("request lacks %s", want)
		}
	}
	if !slices.Contains(p.Betas, anthropic.AnthropicBetaServerSideFallback2026_07_01) || len(p.Betas) != 3 {
		t.Errorf("betas: %v", p.Betas)
	}
	// Each model gets the settings it takes. All that check whether earlier
	// thinking still fits the conversation are told to drop it, not to fail.
	for model, want := range map[string]struct{ updates, binding, effort bool }{
		"claude-opus-5-6":           {true, true, true},
		"claude-sonnet-5-6":         {true, true, true},
		"claude-sonnet-5-5":         {true, true, true},
		"claude-fable-5-2":          {true, true, true},
		"claude-haiku-5-5":          {false, true, true},
		"claude-opus-9":             {false, true, true}, // newer than this list
		"claude-fable-5":            {true, false, true},
		"claude-opus-5":             {false, false, true},
		"claude-sonnet-5":           {false, false, true},
		"claude-opus-4-8":           {false, false, true},
		"claude-haiku-4-5":          {false, false, false},
		"claude-haiku-4-5-20251001": {false, false, false},
	} {
		req.Model = model
		p := req.Params()
		b, _ := json.Marshal(p)
		for part, want := range map[string]bool{`"display":"updates"`: want.updates, `"prefix_mismatch_behavior":"drop_block"`: want.binding,
			`"type":"adaptive"`: want.updates || want.binding, `"effort":"medium"`: want.effort} {
			if strings.Contains(string(b), part) != want {
				t.Errorf("%s: %s is %t, want %t", model, part, !want, want)
			}
		}
		if slices.Contains(p.Betas, anthropic.AnthropicBetaThinkingDisplayUpdates2026_08_18) != want.updates ||
			slices.Contains(p.Betas, anthropic.AnthropicBetaThinkingBindingControls2026_08_01) != want.binding {
			t.Errorf("%s: betas %v", model, p.Betas)
		}
	}
	b, _ = json.Marshal(req.Params())
	// The same input makes the same bytes, so the provider's cache hits.
	b2, _ := json.Marshal(req.Params())
	if string(b) != string(b2) {
		t.Error("the request is not stable")
	}
}

// With a proxy, nothing reaches the provider directly: a proxy that is down
// fails the request, and the provider's name is not looked up here.
func TestProxyIsNeverBypassed(t *testing.T) {
	ask := func(base, proxy string) error {
		c, err := NewClient(ClientConfig{APIKey: "test", BaseURL: base, ProxyURL: proxy})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		return CheckKey(ctx, c, DefaultModel)
	}
	var direct atomic.Int64
	provider := httptest.NewUnstartedServer(http.NotFoundHandler())
	provider.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			direct.Add(1)
		}
	}
	provider.Start()
	defer provider.Close()
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, scheme := range []string{"http", "https", "socks5", "socks5h"} {
		down := listen()
		down.Close()
		if err := ask(provider.URL, scheme+"://"+down.Addr().String()); err == nil || direct.Load() != 0 {
			t.Errorf("%s proxy that is down: %v, %d direct connections", scheme, err, direct.Load())
		}
	}
	for _, scheme := range []string{"http", "socks5", "socks5h"} {
		l, asked := listen(), make(chan string, 8)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				if buf[0] == 5 { // SOCKS5: no login needed, then the address
					_, _ = c.Write([]byte{5, 0})
					n, _ = c.Read(buf)
				}
				asked <- string(buf[:n])
				c.Close()
			}
		}()
		_ = ask("https://provider.invalid", scheme+"://"+l.Addr().String())
		l.Close()
		select {
		case got := <-asked:
			if !strings.Contains(got, "provider.invalid") {
				t.Errorf("%s proxy was asked for %q", scheme, got)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s proxy was not asked", scheme)
		}
	}
}

func TestUsageUnits(t *testing.T) {
	u := Usage{Input: 1000, Output: 100, CacheWrite: 400, CacheRead: 10000}
	if got := u.Units(); got != 1000+500+500+1000 {
		t.Fatalf("units = %d", got)
	}
}

func TestCheckURL(t *testing.T) {
	for _, ok := range []string{"", "https://api.anthropic.com", "http://127.0.0.1:8080", "http://localhost:9000/x"} {
		if err := CheckURL(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://api.example.com", "ftp://x", "https://u:p@x", "api.anthropic.com", "https://x/?a=1"} {
		if CheckURL(bad, false) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for _, ok := range []string{"socks5://127.0.0.1:1080", "http://user:pass@proxy:3128"} {
		if err := CheckURL(ok, true); err != nil {
			t.Errorf("proxy %s: %v", ok, err)
		}
	}
	for _, c := range []struct {
		base, proxy string
		ok          bool
	}{
		{"", "http://proxy.example.com:3128", true},
		{"https://127.0.0.1:8443", "http://proxy.example.com:3128", true},
		{"http://127.0.0.1:4000", "", true},
		{"http://127.0.0.1:4000", "socks5://[::1]:1080", true},
		{"http://127.0.0.1:4000", "http://proxy.example.com:3128", false},
	} {
		_, err := NewClient(ClientConfig{APIKey: "test", BaseURL: c.base, ProxyURL: c.proxy})
		if (CheckRoute(c.base, c.proxy) == nil) != c.ok || (err == nil) != c.ok {
			t.Errorf("%s through %s: %v", c.base, c.proxy, err)
		}
	}
	if !ValidModel("claude-opus-5-5") || ValidModel("gpt-5") || ValidModel("claude-x y") {
		t.Error("model ids")
	}
}
