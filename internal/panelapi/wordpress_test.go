package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
)

// wpEnv is an owner's panel with an agent that has WP-CLI.
type wpEnv struct {
	*ownerEnv
	available bool
	running   bool
	exit      any // how the last task ended
	refuse    error
}

func newWpEnv(t *testing.T) *wpEnv {
	e := &wpEnv{ownerEnv: newOwnerEnv(t), available: true, exit: 0}
	before := e.hook
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] != "wordpress-action" {
			return before(req)
		}
		var v any
		switch req["Verb"] {
		case "find":
			v = map[string]any{"available": e.available, "running": e.running, "sites": []any{
				map[string]any{"domain": "alice.example.test", "path": "blog", "version": "6.9", "set_up": true, "address": "http://alice.example.test/blog"}}}
		case "info":
			v = map[string]any{"version": "6.9", "plugins": []any{map[string]any{"name": "akismet"}}, "admins": []any{map[string]any{"id": 1, "login": "alice"}}}
		case "task-status":
			v = map[string]any{"running": e.running, "exit": e.exit, "log": "== exit\n"}
		case "password":
			v = map[string]any{"password": "a-new-password-for-this-site"}
		case "task":
			if e.refuse != nil {
				return agentclient.Response{}, e.refuse
			}
			e.running, v = true, map[string]any{"started": true}
		}
		b, _ := json.Marshal(v)
		return agentclient.Response{OK: true, Details: b}, nil
	}
	return e
}

func (e *wpEnv) install(t *testing.T) (int, map[string]any) {
	t.Helper()
	return e.post("/api/v1/wordpress/install", map[string]any{"domain": "alice.example.test", "path": "", "title": "Alice's shop",
		"admin_user": "alice", "admin_email": "alice@alice.example.test"})
}

func (e *wpEnv) databases() string { return jsonText(e.state["databases"]) }

func TestWordpressInstall(t *testing.T) {
	e := newWpEnv(t)
	code, out := e.install(t)
	if code != 200 || out["database"] != "alice_wp" {
		t.Fatalf("install: %d %v", code, out)
	}
	made, acts := e.actions("provision-database")[0], e.actions("wordpress-action")
	sent := acts[len(acts)-1]
	task := sent["Task"].(map[string]any)
	password, _ := made["Secret"].(string)
	if len(password) != 24 || task["DbPassword"] != password || task["DbName"] != "alice_wp" || made["DbUser"] != "alice_wp" || made["Engine"] != "mariadb" {
		t.Fatalf("the database %v and the task %v", made, task)
	}
	if sent["Verb"] != "task" || sent["Owner"] != "seller1" || task["Op"] != "install" || task["Title"] != "Alice's shop" || task["Locale"] != nil {
		t.Fatalf("the agent was told: %v", sent)
	}
	if strings.Contains(jsonText(out), password) {
		t.Fatal("the answer has the database password, which nobody needs")
	}
	// One at a time, and the database stays while it runs.
	if code, out := e.install(t); code != 409 {
		t.Fatalf("a second install: %d %v", code, out)
	}
	if _, out := e.alice.do("GET", "/api/v1/wordpress/task?account=alice", nil); out["running"] != true || !strings.Contains(e.databases(), "alice_wp") {
		t.Fatalf("while it runs: %v", out)
	}
	e.running = false
	if _, out := e.alice.do("GET", "/api/v1/wordpress/task?account=alice", nil); out["exit"] != 0.0 || !strings.Contains(e.databases(), "alice_wp") {
		t.Fatalf("after it: %v %s", out, e.databases())
	}
	// A later task that fails has nothing to do with that database.
	e.exit = 1
	if e.alice.do("GET", "/api/v1/wordpress/task?account=alice", nil); !strings.Contains(e.databases(), "alice_wp") {
		t.Fatal("the database of a finished site is gone")
	}
	for _, action := range []string{"wordpress-install", "database-add"} {
		for _, a := range e.audits(t, action) {
			if strings.Contains(a.Target, password) || a.Status != "ok" && a.Status != "failed" {
				t.Fatalf("audit: %+v", a)
			}
		}
	}
	if as := e.audits(t, "wordpress-install"); len(as) != 2 || as[0].Target != "alice:alice.example.test/" {
		t.Fatalf("audits: %+v", as)
	}
}

func TestFailedWordpressInstallLeavesNoDatabase(t *testing.T) {
	e := newWpEnv(t)
	status := func() { e.alice.do("GET", "/api/v1/wordpress/task?account=alice", nil) }

	// It fails while it runs, or its time runs out.
	for _, exit := range []any{1, nil} {
		if code, out := e.install(t); code != 200 {
			t.Fatalf("install: %d %v", code, out)
		}
		e.running, e.exit = false, exit
		if status(); e.databases() != "[]" {
			t.Fatalf("exit %v leaves %s", exit, e.databases())
		}
	}
	// Nobody asks how it went: the next task does.
	e.install(t)
	e.running, e.exit = false, 1
	if code, out := e.post("/api/v1/wordpress/task", map[string]any{"domain": "alice.example.test", "path": "blog", "op": "verify"}); code != 200 || e.databases() != "[]" {
		t.Fatalf("the next task: %d %v %s", code, out, e.databases())
	}
	e.running = false
	// The agent refuses it.
	e.refuse = &agentclient.Rejected{Reason: "turn PHP on for this domain first"}
	if code, out := e.install(t); code != 400 || out["error"] != "turn PHP on for this domain first" || e.databases() != "[]" {
		t.Fatalf("a refused install: %d %v %s", code, out, e.databases())
	}
	// No answer: it may be running, so what comes of it decides.
	e.refuse = errors.New("connection reset")
	if code, _ := e.install(t); code != 503 || !strings.Contains(e.databases(), "alice_wp") {
		t.Fatalf("no answer: %d %s", code, e.databases())
	}
	e.refuse = nil
	if status(); e.databases() != "[]" {
		t.Fatalf("after no answer: %s", e.databases())
	}

	// A database in use for something else by now is not touched: its owner
	// gave it a new password, or much time has passed.
	e.install(t)
	e.running = false
	if code, out := e.post("/api/v1/databases", map[string]any{"op": "password", "name": "wp"}); code != 200 {
		t.Fatalf("password: %d %v", code, out)
	}
	if status(); !strings.Contains(e.databases(), `"alice_wp"`) {
		t.Fatal("dropped a database its owner uses")
	}
	if code, out := e.install(t); code != 200 || out["database"] != "alice_wp2" {
		t.Fatalf("the next name: %d %v", code, out)
	}
	e.running = false
	raw, _ := json.Marshal(wordpressDB{Name: "alice_wp2", At: time.Now().Add(-2 * time.Hour)})
	_ = e.auth.SetMeta(context.Background(), wordpressDBKey("alice"), string(raw))
	if status(); !strings.Contains(e.databases(), "alice_wp2") {
		t.Fatal("dropped an old database")
	}
	if left, _ := e.auth.GetMeta(context.Background(), wordpressDBKey("alice")); left != "" {
		t.Fatalf("still remembered: %s", left)
	}
}

func TestWordpressInstallRefusals(t *testing.T) {
	e := newWpEnv(t)
	none := func(what string, want int, code int, out map[string]any) {
		t.Helper()
		if code != want || out["error"] == "" || len(e.actions("provision-database")) != 0 {
			t.Fatalf("%s: %d %v", what, code, out)
		}
	}
	code, out := e.post("/api/v1/wordpress/install", map[string]any{"domain": "alice.example.test", "title": "x", "admin_user": "alice"})
	none("no email address", 400, code, out)
	code, out = e.post("/api/v1/wordpress/install", map[string]any{"domain": "Alice.example.test", "path": "blog", "title": "x", "admin_user": "a", "admin_email": "a@b.test"})
	none("a site in this place", 409, code, out)
	e.available = false
	code, out = e.install(t)
	none("no WP-CLI", 503, code, out)
	e.available, e.state["services"] = true, map[string]any{"databases": false}
	code, out = e.install(t)
	none("no database server", 400, code, out)
}

func TestWordpressTasks(t *testing.T) {
	e := newWpEnv(t)
	do := func(body map[string]any) (int, map[string]any) {
		e.running = false
		body["domain"], body["path"] = "alice.example.test", "blog"
		return e.post("/api/v1/wordpress/task", body)
	}
	for want, body := range map[string]map[string]any{
		`{"Core":"latest","Op":"update","Plugins":["*"]}`:                                 {"op": "update", "core": "latest", "plugins": []string{"*"}},
		`{"Activate":true,"Names":["akismet"],"Op":"plugins","Verb":"install"}`:           {"op": "plugins", "verb": "install", "names": []string{"akismet"}, "activate": true},
		`{"Activate":false,"Names":["twentytwentyfive"],"Op":"themes","Verb":"activate"}`: {"op": "themes", "verb": "activate", "names": []string{"twentytwentyfive"}},
		`{"On":false,"Op":"maintenance"}`:                                                 {"op": "maintenance", "on": false},
		`{"Core":"minor","Op":"auto-updates","Plugins":false}`:                            {"op": "auto-updates", "core": "minor", "plugins": false},
		`{"Op":"verify"}`:  {"op": "verify"},
		`{"Op":"address"}`: {"op": "address"},
	} {
		if code, out := do(body); code != 200 {
			t.Fatalf("%v: %d %v", body, code, out)
		}
		acts := e.actions("wordpress-action")
		if last := acts[len(acts)-1]; jsonText(last["Task"]) != want || last["Domain"] != "alice.example.test" || last["Path"] != "blog" {
			t.Fatalf("%v became %s", body, jsonText(last))
		}
	}
	before := len(e.actions("wordpress-action"))
	for _, bad := range []map[string]any{
		{"op": "eval"}, {"op": "install"}, {"op": "update", "core": "nightly"}, {"op": "update", "plugins": true}, {"op": "update", "plugins": []any{1}},
		{"op": "plugins", "verb": "run", "names": []string{"x"}}, {"op": "maintenance"}, {"op": "auto-updates", "themes": []string{"x"}}, {"op": "auto-updates", "core": "major"},
	} {
		if code, out := do(bad); code != 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if len(e.actions("wordpress-action")) != before {
		t.Fatal("a bad request reached the agent")
	}
	if as := e.audits(t, "wordpress-verify"); len(as) != 1 || as[0].Target != "alice:alice.example.test/blog" || as[0].Status != "ok" {
		t.Fatalf("audits: %+v", as)
	}
}

func TestWordpressSites(t *testing.T) {
	e := newWpEnv(t)
	_, out := e.alice.do("GET", "/api/v1/wordpress?account=alice", nil)
	if sites := out["sites"].([]any); len(sites) != 1 || out["available"] != true || sites[0].(map[string]any)["version"] != "6.9" {
		t.Fatalf("sites: %v", out)
	}
	_, out = e.alice.do("GET", "/api/v1/wordpress/site?account=alice&domain=alice.example.test&path=blog", nil)
	if site, _ := out["site"].(map[string]any); site["version"] != "6.9" {
		t.Fatalf("site: %v", out)
	}
	code, out := e.post("/api/v1/wordpress/password", map[string]any{"domain": "alice.example.test", "path": "blog", "user": 1})
	if code != 200 || out["password"] != "a-new-password-for-this-site" {
		t.Fatalf("password: %d %v", code, out)
	}
	if as := e.audits(t, "wordpress-password"); len(as) != 1 || as[0].Target != "alice:alice.example.test/blog user 1" {
		t.Fatalf("audits: %+v", as)
	}
	if code, _ := e.post("/api/v1/wordpress/password", map[string]any{"domain": "alice.example.test"}); code != 400 {
		t.Fatal("a password for nobody")
	}

	// Another account's sites.
	before := len(e.actions("wordpress-action"))
	for _, path := range []string{"", "/site", "/task"} {
		if code, _ := e.alice.do("GET", "/api/v1/wordpress"+path+"?account=bob", nil); code != 403 {
			t.Fatalf("GET %s: %d", path, code)
		}
	}
	for path, body := range map[string]map[string]any{
		"install":  {"title": "x", "admin_user": "x", "admin_email": "x@y.test"},
		"task":     {"op": "verify"},
		"password": {"user": 1},
	} {
		body["account"], body["domain"] = "bob", "bob.example.test"
		if code, _ := e.alice.do("POST", "/api/v1/wordpress/"+path, body); code != 403 {
			t.Fatalf("POST %s: %d", path, code)
		}
	}
	if len(e.actions("wordpress-action")) != before {
		t.Fatal("the agent was asked about another account")
	}
	if f, ok := featureForPath("/api/v1/wordpress/task"); !ok || f.Name != "wordpress" {
		t.Fatalf("the feature is %v", f)
	}
}
