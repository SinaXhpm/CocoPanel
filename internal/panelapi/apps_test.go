package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
)

func TestApps(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "configure-apps":
			for _, a := range req["Apps"].([]any) {
				if a.(map[string]any)["Domain"] != "alice.example.test" {
					return agentclient.Response{}, errors.New("elsewhere.example.test is not a website of this account")
				}
			}
		case "app-action":
			switch req["Verb"] {
			case "status":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"ActiveState":"active","SubState":"running","NRestarts":"0"}`)}, nil
			case "install-status":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"running":false,"exit":0,"log":"added 12 packages\n== exit 0\n"}`)}, nil
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"ActiveState":"active"}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	app := map[string]any{"name": "shop", "kind": "node", "root": "apps/shop", "startup": "server.js",
		"domain": "alice.example.test", "enabled": true, "env": map[string]string{"API_KEY": "k-123"}}
	code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": app})
	if code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	sent := e.actions("configure-apps")
	got := sent[0]["Apps"].([]any)[0].(map[string]any)
	if got["Name"] != "shop" || got["Kind"] != "node" || got["Path"] != "/" || got["Owner"] != nil || sent[0]["Owner"] != "seller1" {
		t.Fatalf("agent request: %v", sent[0])
	}
	// The agent's refusal keeps the old list.
	bad := map[string]any{"name": "blog", "kind": "python", "root": "apps/blog", "startup": "app:app", "domain": "elsewhere.example.test"}
	if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": bad}); code != 400 || !strings.Contains(out["error"].(string), "not a website") {
		t.Fatalf("refused app: %d %v", code, out)
	}
	_, list := e.alice.do("GET", "/api/v1/apps?account=alice", nil)
	apps := list["apps"].([]any)
	if len(apps) != 1 || apps[0].(map[string]any)["state"] != "active" {
		t.Fatalf("list: %v", list)
	}
	// Saving the same name changes the app instead of adding one.
	app["path"] = "/shop"
	if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": app}); code != 200 || len(out["apps"].([]any)) != 1 {
		t.Fatalf("change: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps/action", map[string]any{"account": "alice", "name": "shop", "action": "rm -rf"}); code != 400 {
		t.Fatal("an unknown action")
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps/action", map[string]any{"account": "alice", "name": "shop", "action": "install"}); code != 200 {
		t.Fatal("install")
	}
	if _, out := e.alice.do("GET", "/api/v1/apps/install?account=alice&name=shop", nil); out["exit"] != float64(0) {
		t.Fatalf("install status: %v", out)
	}
	if acts := e.actions("app-action"); acts[len(acts)-1]["Verb"] != "install-status" || acts[len(acts)-2]["Verb"] != "install" {
		t.Fatalf("actions: %v", acts)
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps/action", map[string]any{"account": "alice", "name": "shop", "action": "run"}); code != 400 {
		t.Fatal("run without a command")
	}
	if code, _ := e.alice.do("GET", "/api/v1/apps?account=bob", nil); code != 403 {
		t.Fatal("another account's apps")
	}
	// Audits name the app, never its settings.
	for _, a := range e.audits(t, "app-save") {
		if strings.Contains(a.Target, "k-123") {
			t.Fatal("a setting in the audit log")
		}
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "delete", "name": "shop"}); code != 200 {
		t.Fatal("delete")
	}
	if raw, _ := e.auth.GetMeta(context.Background(), "apps:alice"); raw != "[]" {
		t.Fatalf("after delete: %s", raw)
	}
}

// The exact JSON the agent reads (crates/coco-agent-core/src/apps.rs,
// reads_old_and_new_lists).
const (
	laravelForAgent = `{"Name":"site","Kind":"laravel","Root":"apps/site","Startup":"","Domain":"alice.example.test","Path":"/","Env":{},"Enabled":true,"Workers":[{"Name":"queue","Run":["queue:work","--tries=3"],"Processes":2}],"Php":"8.4","Scheduler":true,"Websockets":true,"Migrate":true,"Octane":true}`
	nextForAgent    = `{"Name":"next","Kind":"node","Root":"apps/next","Startup":"","Domain":"alice.example.test","Path":"/next","Env":{},"Enabled":true,"Version":"24"}`
	blogForAgent    = `{"Name":"blog","Kind":"container","Root":"apps/blog","Startup":"","Domain":"alice.example.test","Path":"/blog","Env":{"url":"https://alice.example.test/blog"},"Enabled":true,"Args":["node","index.js"],"Image":"ghost:5","Port":2368,"Entrypoint":["docker-entrypoint.sh"],"User":"node","Workdir":"/var/lib/ghost","Volumes":[{"From":"content","To":"/var/lib/ghost/content"},{"From":"~/shared","To":"/shared","ReadOnly":true}],"Services":[{"Name":"db","Image":"mysql:8.4","Env":{"MYSQL_ROOT_PASSWORD":"s3cret"},"Volumes":[{"From":"db","To":"/var/lib/mysql"}],"Limits":{"MemoryMiB":256,"CPUPercent":0,"Processes":0}}],"Limits":{"MemoryMiB":512,"CPUPercent":50,"Processes":100}}`
	rustForAgent    = `{"Name":"api","Kind":"rust","Root":"apps/api","Startup":"shop-api","Domain":"alice.example.test","Path":"/api","Env":{},"Enabled":true,"Listen":"socket","Args":["start"]}`
)

// The lines the agent writes into a backup (crates/coco-agent-core/src/
// account_backup.rs, bundle_has_the_apps_in_the_panels_form).
const appsInBackup = `[{"name":"site","kind":"laravel","root":"apps/site","startup":"","domain":"alice.example.test","path":"/","env":{},"enabled":true,"listen":null,"args":[],"workers":[{"name":"queue","run":["queue:work","--tries=3"],"processes":2}],"php":"8.4","scheduler":true,"websockets":true,"migrate":true,"octane":true},
	{"name":"api","kind":"rust","root":"apps/api","startup":"shop-api","domain":"alice.example.test","path":"/api","env":{"KEY":"k-123"},"enabled":false,"listen":"socket","args":["start"],"workers":[],"php":null,"scheduler":false,"websockets":false,"migrate":false}]`

// And its lines for a project with a version of its own and for a container.
const newAppsInBackup = `[{"name":"next","kind":"node","root":"apps/next","startup":"","domain":"alice.example.test","path":"/next","env":{},"enabled":true,"listen":null,"args":[],"workers":[],"php":null,"scheduler":false,"websockets":false,"migrate":false,"version":"24"},
	{"name":"blog","kind":"container","root":"apps/blog","startup":"","domain":"alice.example.test","path":"/blog","env":{"url":"https://alice.example.test/blog"},"enabled":true,"listen":null,"args":["node","index.js"],"workers":[],"php":null,"scheduler":false,"websockets":false,"migrate":false,"image":"ghost:5","port":2368,"entrypoint":["docker-entrypoint.sh"],"user":"node","workdir":"/var/lib/ghost","volumes":[{"from":"content","to":"/var/lib/ghost/content","read_only":false},{"from":"~/shared","to":"/shared","read_only":true}],"services":[{"name":"db","image":"mysql:8.4","args":[],"entrypoint":[],"env":{"MYSQL_ROOT_PASSWORD":"s3cret"},"user":"","workdir":"","volumes":[{"from":"db","to":"/var/lib/mysql","read_only":false}],"limits":{"memory_mib":256,"cpu_percent":0,"processes":0}}],"limits":{"memory_mib":512,"cpu_percent":50,"processes":100}}]`

// Every setting of an app goes from the panel's form to the agent's and
// back: in the API, and out of a backup the agent wrote.
func TestContainerApps(t *testing.T) {
	e := newCertEnv(t, Config{})
	const id = "20261219-230000"
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch {
		case req["Action"] == "list-backups":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"` + id + `","inspect":{"state":"done","result":{"product":"coco","bundle":{"apps":` + newAppsInBackup + `}}}}]}`)}, nil
		case req["Verb"] == "status":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"ActiveState":"activating","Reason":"it needs more than its 512 MiB of memory","Address":"127.0.0.1:12000","Usage":{"memory_bytes":1048576,"out_of_memory":3},"Units":[{"Name":"db","ActiveState":"active","NRestarts":"0"}]}`)}, nil
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	want := `"Apps":[` + nextForAgent + `,` + blogForAgent + `]`
	if code, out := e.alice.do("POST", "/api/v1/apps/restore", map[string]any{"account": "alice", "backup_id": id}); code != 200 {
		t.Fatalf("restore: %d %v", code, out)
	}
	last := func() string { log := e.agentLog(); return log[len(log)-1] }
	if got := last(); !strings.Contains(got, want) {
		t.Fatalf("from the backup: %s", got)
	}
	// What the API gives is what it takes.
	_, out := e.alice.do("GET", "/api/v1/apps?account=alice", nil)
	apps := out["apps"].([]any)
	blog := apps[1].(map[string]any)
	if blog["reason"] != "it needs more than its 512 MiB of memory" || blog["address"] != "127.0.0.1:12000" ||
		blog["usage"].(map[string]any)["out_of_memory"] != 3.0 || blog["parts"].([]any)[0].(map[string]any)["name"] != "db" {
		t.Fatalf("listed: %v", blog)
	}
	for _, a := range apps {
		app := a.(map[string]any)
		for _, k := range []string{"state", "reason", "restarts", "address", "usage", "parts"} {
			delete(app, k)
		}
		if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": app}); code != 200 {
			t.Fatalf("save: %d %v", code, out)
		}
	}
	if got := last(); !strings.Contains(got, want) {
		t.Fatalf("through the API: %s", got)
	}
	if code, _ := e.alice.do("POST", "/api/v1/apps/action", map[string]any{"account": "alice", "name": "blog", "action": "fix-ownership"}); code != 200 || !strings.Contains(last(), `"Verb":"fix-ownership"`) {
		t.Fatalf("fix-ownership: %d %s", code, last())
	}
	// Nothing secret of any container in the audit log.
	for _, a := range e.audits(t, "app-save") {
		if strings.Contains(a.Target, "s3cret") {
			t.Fatal("a variable in the audit log")
		}
	}
}

// A backup holds no images. Once the files and settings are back, apps that
// run in containers get theirs, and nothing is built again.
func TestImagesComeAfterTheSettings(t *testing.T) {
	e := newCertEnv(t, Config{SettingsRestoreWait: 10 * time.Second})
	const id = "20261220-235900"
	apps := strings.TrimSuffix(newAppsInBackup, "]") + `,
	{"name":"plain","kind":"node","root":"apps/plain","startup":"server.js","domain":"","path":"/","env":{},"enabled":true},
	{"name":"later","kind":"container","root":"apps/later","domain":"","path":"/","env":{},"enabled":false,"image":"redis:8","port":6379}]`
	var status map[string]string
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "list-backups":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"` + id + `","restore":{"state":"done"},"inspect":{"state":"done","result":{"product":"coco","bundle":{"apps":` + apps + `}}}}]}`)}, nil
		case "app-action":
			name := req["Name"].(string)
			switch req["Verb"] {
			case "images":
				if name == "next" && status == nil {
					return agentclient.Response{}, &agentclient.Rejected{Reason: "the account is suspended"}
				}
			case "install-status":
				return agentclient.Response{OK: true, Details: json.RawMessage(status[name])}, nil
			}
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	verbs := func() string {
		var out []string
		for _, a := range e.actions("app-action") {
			out = append(out, a["Name"].(string)+":"+a["Verb"].(string))
		}
		return strings.Join(out, " ")
	}
	code, out := e.alice.do("POST", "/api/v1/backups/settings", map[string]any{"account": "alice", "backup_id": id})
	notes := map[string]any{}
	for _, s := range out["settings"].([]any) {
		m := s.(map[string]any)
		notes[m["name"].(string)] = m["note"]
	}
	if code != 200 || verbs() != "next:images blog:images" || notes["blog"] != "its images are being fetched; its install log says how it goes" ||
		notes["next"] != "its images were not fetched: the account is suspended" || notes["plain"] != nil || notes["later"] != nil {
		t.Fatalf("settings: %d %s %v", code, verbs(), out)
	}

	// A move waits for them, and says how it went.
	status = map[string]string{"blog": `{"running":false,"exit":0,"log":"ok"}`, "next": `{"running":false,"exit":125,"log":"Trying to pull docker.io/library/node:24-slim...\nError: connection refused\n== exit 125\n"}`}
	got := FetchImagesAndWait(context.Background(), e.auth, e.srv.agentApply(), "alice", []string{"next", "blog", "plain", "later"}, time.Second, time.Millisecond)
	if strings.Join(got, "\n") != "app next: its images could not be fetched (Error: connection refused); it starts once the action images or install has them\n"+
		"app blog: its images were fetched, and it runs with them" {
		t.Fatalf("waited: %q", got)
	}
	status["blog"] = `{"running":true,"exit":null,"log":""}`
	got = FetchImagesAndWait(context.Background(), e.auth, e.srv.agentApply(), "alice", []string{"blog"}, 20*time.Millisecond, time.Millisecond)
	if len(got) != 1 || got[0] != "app blog: its images are still being fetched; its install log says how far" {
		t.Fatalf("still running: %q", got)
	}
	// The owner can ask for them too.
	if code, out := e.alice.do("POST", "/api/v1/apps/action", map[string]any{"account": "alice", "name": "blog", "action": "images"}); code != 200 || !strings.HasSuffix(verbs(), "blog:images") {
		t.Fatalf("action: %d %v", code, out)
	}
}

func TestAppsComeBackFromABackup(t *testing.T) {
	e := newCertEnv(t, Config{})
	const id = "20261219-230000"
	restore, refuse := `null`, ""
	inspect := `{"state":"done","result":{"product":"coco","bundle":{"password_hash":"$6$x","apps":` + appsInBackup + `}}}`
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "list-backups":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"` + id + `","inspect":` + inspect + `,"restore":` + restore + `}]}`)}, nil
		case "configure-apps":
			for _, a := range req["Apps"].([]any) {
				if name := a.(map[string]any)["Name"]; refuse == "*" || name == refuse {
					return agentclient.Response{}, &agentclient.Rejected{Reason: "PHP 8.4 is not installed"}
				}
			}
		}
		return agentclient.Response{OK: true}, nil
	}
	put := func(names ...string) (int, map[string]any) {
		return e.alice.do("POST", "/api/v1/apps/restore", map[string]any{"account": "alice", "backup_id": id, "names": names})
	}
	stored := func() string {
		list, err := e.srv.loadApps(context.Background(), "alice")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range list {
			out = append(out, a.Name+":"+a.Kind)
		}
		return strings.Join(out, " ")
	}
	lastSent := func() string {
		log := e.agentLog()
		for i := len(log) - 1; i >= 0; i-- {
			if strings.Contains(log[i], `"configure-apps"`) {
				return log[i]
			}
		}
		return ""
	}
	// The account has an app of its own, and another one called api.
	for _, a := range []map[string]any{
		{"name": "shop", "kind": "node", "root": "apps/shop", "startup": "server.js", "domain": "alice.example.test", "path": "/shop"},
		{"name": "api", "kind": "python", "root": "apps/old", "startup": "app:app", "domain": "alice.example.test", "path": "/old"},
	} {
		if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": a}); code != 200 {
			t.Fatalf("save: %d %v", code, out)
		}
	}

	if code, _ := e.alice.do("POST", "/api/v1/apps/restore", map[string]any{"account": "bob", "backup_id": id}); code != 403 {
		t.Fatalf("another account: %d", code)
	}
	if code, _ := put("nope"); code != 400 {
		t.Fatalf("a name that is not in the backup: %d", code)
	}
	restore = `{"state":"running"}`
	if code, _ := put(); code != 409 {
		t.Fatalf("while the files come back: %d", code)
	}
	restore = `{"state":"done"}`

	// One that does not fit leaves the others alone and says why.
	refuse = "site"
	code, out := put()
	if raw, _ := json.Marshal(out["apps"]); code != 200 || string(raw) != `[{"error":"PHP 8.4 is not installed","name":"site","restored":false},{"name":"api","replaced":true,"restored":true}]` {
		t.Fatalf("partly: %d %s", code, raw)
	}
	if got := stored(); got != "shop:node api:rust" {
		t.Fatalf("stored: %s", got)
	}
	refuse = "*"
	if code, out := put("site"); code != 400 || !strings.HasSuffix(out["error"].(string), "site: PHP 8.4 is not installed") {
		t.Fatalf("none fits: %d %v", code, out)
	}
	// Now all of it, with the settings as the agent had them.
	refuse = ""
	if code, out := put(); code != 200 || len(out["apps"].([]any)) != 2 {
		t.Fatalf("all: %d %v", code, out)
	}
	api := strings.Replace(strings.Replace(rustForAgent, `"Env":{}`, `"Env":{"KEY":"k-123"}`, 1), `"Enabled":true`, `"Enabled":false`, 1)
	if got := lastSent(); !strings.Contains(got, api+`,`+laravelForAgent+`]`) {
		t.Fatalf("agent request: %s", got)
	}
	if got := stored(); got != "shop:node api:rust site:laravel" {
		t.Fatalf("stored: %s", got)
	}
	for _, a := range e.audits(t, "app-restore") {
		if strings.Contains(a.Target, "k-123") || !strings.HasPrefix(a.Target, "alice:") {
			t.Fatalf("audit: %+v", a)
		}
	}
	if n := len(e.audits(t, "app-restore")); n != 5 {
		t.Fatalf("%d audit entries, want one per app and try", n)
	}

	// The account's own api has the path that site needs, and one more app
	// does not fit. site is refused at first, and gets the path later.
	inspect = strings.Replace(inspect, `"apps":[`, `"apps":[{"name":"late","kind":"node","path":"/late"},`, 1)
	takes := e.hook
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "configure-apps" {
			paths := map[any]bool{}
			for _, a := range req["Apps"].([]any) {
				p := a.(map[string]any)["Path"]
				if paths[p] {
					return agentclient.Response{}, &agentclient.Rejected{Reason: "two apps have the same path"}
				}
				paths[p] = true
			}
		}
		return takes(req)
	}
	refuse = "late"
	e.auth.SetMeta(context.Background(), "apps:alice", `[{"name":"api","kind":"python","path":"/","env":{}}]`)
	if code, out := put(); code != 200 {
		t.Fatalf("one after the other: %d %v", code, out)
	} else if raw, _ := json.Marshal(out["apps"]); string(raw) != `[{"error":"PHP 8.4 is not installed","name":"late","restored":false},{"name":"site","restored":true},{"name":"api","replaced":true,"restored":true}]` {
		t.Fatalf("one after the other: %s", raw)
	}
	// The agent goes away in the middle: what was done is reported as done.
	e.auth.SetMeta(context.Background(), "apps:alice", `[]`)
	calls := 0
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "configure-apps" {
			if calls++; calls == 1 {
				return agentclient.Response{}, &agentclient.Rejected{Reason: "not all of them"}
			} else if calls > 2 {
				return agentclient.Response{}, errors.New("no answer")
			}
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"` + id + `","inspect":` + inspect + `}]}`)}, nil
	}
	if code, out := put(); code != 502 || len(out["apps"].([]any)) != 1 || stored() != "late:node" {
		t.Fatalf("no answer: %d %v, stored %s", code, out, stored())
	}
	e.hook = takes

	// A backup without apps, and one nobody looked into yet.
	inspect = `{"state":"done","result":{"product":"cpanel","bundle":{}}}`
	if code, _ := put(); code != 404 {
		t.Fatalf("no apps: %d", code)
	}
	inspect = `null`
	if code, _ := put(); code != 409 {
		t.Fatalf("not inspected: %d", code)
	}
}

func TestRustAndLaravelApps(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Verb"] {
		case "status":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"ActiveState":"active","SubState":"running","Units":[{"Name":"queue-1","ActiveState":"active","NRestarts":"3"},{"Name":"schedule","ActiveState":"active"}]}`)}, nil
		case "run-status":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"running":false,"exit":0,"log":"Nothing to migrate.\n== exit 0\n"}`)}, nil
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	save := func(app map[string]any) {
		t.Helper()
		if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": app}); code != 200 {
			t.Fatalf("save: %d %v", code, out)
		}
	}
	save(map[string]any{"name": "site", "kind": "laravel", "root": "apps/site", "domain": "alice.example.test", "enabled": true,
		"php": "8.4", "scheduler": true, "websockets": true, "migrate": true, "octane": true,
		"workers": []any{map[string]any{"name": "queue", "run": []string{"queue:work", "--tries=3"}, "processes": 2}}})
	save(map[string]any{"name": "api", "kind": "rust", "root": "apps/api", "startup": "shop-api", "domain": "alice.example.test",
		"path": "/api", "enabled": true, "listen": "socket", "args": []string{"start"}})
	if last := e.sent[len(e.sent)-1]; !strings.Contains(last, `"Apps":[`+laravelForAgent+`,`+rustForAgent+`]`) {
		t.Fatalf("agent request: %s", last)
	}
	// Settings come back as they were saved, with the state of every part.
	_, out := e.alice.do("GET", "/api/v1/apps?account=alice", nil)
	site := out["apps"].([]any)[0].(map[string]any)
	parts := site["parts"].([]any)
	if site["php"] != "8.4" || site["scheduler"] != true || site["state"] != "active" || len(parts) != 2 ||
		parts[0].(map[string]any)["name"] != "queue-1" || parts[0].(map[string]any)["restarts"] != "3" {
		t.Fatalf("listed: %v", site)
	}
	// A worker without a number of processes runs once.
	save(map[string]any{"name": "site", "kind": "laravel", "root": "apps/site", "domain": "alice.example.test",
		"workers": []any{map[string]any{"name": "queue", "run": []string{"queue:work"}}}})
	if last := e.sent[len(e.sent)-1]; !strings.Contains(last, `{"Name":"queue","Run":["queue:work"],"Processes":1}`) {
		t.Fatalf("agent request: %s", last)
	}

	// Commands go to the agent; the audit log names them without arguments.
	do := func(body map[string]any) int {
		body["account"], body["name"] = "alice", "site"
		code, _ := e.alice.do("POST", "/api/v1/apps/action", body)
		return code
	}
	if code := do(map[string]any{"action": "run", "args": []string{"down", "--secret=s3cret"}}); code != 200 {
		t.Fatalf("run: %d", code)
	}
	if last := e.sent[len(e.sent)-1]; !strings.Contains(last, `"Verb":"run","Args":["down","--secret=s3cret"]`) {
		t.Fatalf("run request: %s", last)
	}
	audits := e.audits(t, "app-run")
	if len(audits) != 1 || audits[0].Target != "alice:site down" {
		t.Fatalf("audit: %+v", audits)
	}
	if code := do(map[string]any{"action": "restart", "args": []string{"x"}}); code != 400 {
		t.Fatalf("arguments for restart: %d", code)
	}
	if _, out := e.alice.do("GET", "/api/v1/apps/run?account=alice&name=site", nil); out["exit"] != float64(0) || !strings.Contains(out["log"].(string), "Nothing to migrate") {
		t.Fatalf("run status: %v", out)
	}
}

// New files from Git build the app once, and once more when they came
// during a build.
func TestGitBuildsApps(t *testing.T) {
	defer func(d time.Duration) { appBuildPoll = d }(appBuildPoll)
	appBuildPoll = 5 * time.Millisecond
	e := newCertEnv(t, Config{})
	var commit, installs atomic.Int64
	var building atomic.Bool
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch {
		case req["Op"] == "clone" || req["Op"] == "pull":
			return gitDetails(fmt.Sprintf(`{"branch":"main","commit":"c%d"}`, commit.Load()))
		case req["Verb"] == "install-status":
			return gitDetails(fmt.Sprintf(`{"running":%t}`, building.Load()))
		case req["Verb"] == "install":
			if building.Load() {
				return agentclient.Response{}, errors.New("it is already running")
			}
			installs.Add(1)
		}
		return agentclient.Response{OK: true}, nil
	}
	git := func(body map[string]any) (int, map[string]any) {
		body["account"] = "alice"
		return e.alice.do("POST", "/api/v1/git", body)
	}
	_, out := git(map[string]any{"op": "clone", "path": "apps/api", "url": "https://git.example/api.git"})
	id := out["repo"].(map[string]any)["id"].(string)
	if code, _ := git(map[string]any{"op": "settings", "id": id, "app": "api"}); code != 400 {
		t.Fatal("an app that does not exist")
	}
	app := map[string]any{"name": "api", "kind": "rust", "root": "apps/api", "startup": "api", "domain": "alice.example.test", "enabled": true}
	if code, _ := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": app}); code != 200 {
		t.Fatal("save the app")
	}
	if code, out := git(map[string]any{"op": "settings", "id": id, "app": "api"}); code != 200 || out["repo"].(map[string]any)["app"] != "api" {
		t.Fatalf("settings: %d %v", code, out)
	}
	pull := func(want int64) {
		t.Helper()
		if code, out := git(map[string]any{"op": "pull", "id": id}); code != 200 {
			t.Fatalf("pull: %d %v", code, out)
		}
		waitUntil(t, fmt.Sprintf("%d builds", want), func() bool { return installs.Load() == want })
	}
	pull(0) // nothing new
	commit.Add(1)
	pull(1)
	building.Store(true)
	for range 3 {
		commit.Add(1)
		pull(1)
	}
	building.Store(false)
	waitUntil(t, "the build after the running one", func() bool { return installs.Load() == 2 })
	waitUntil(t, "its audit entry", func() bool { return len(e.audits(t, "app-install")) == 1 })
	time.Sleep(20 * time.Millisecond)
	if n := installs.Load(); n != 2 {
		t.Fatalf("%d builds", n)
	}
}
