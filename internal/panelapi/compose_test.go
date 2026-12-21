package panelapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/coco-panel/cocopanel/internal/agentclient"
)

const ghostCompose = `
version: "3.8"
services:
  ghost:
    image: ghost:5-alpine
    restart: always
    ports:
      - "8080:2368"
    environment:
      database__client: mysql
      database__connection__host: db
      database__connection__password: ${DB_PASSWORD:?set it}
      url: http://${HOST:-localhost}
      price: "$$5"
    volumes:
      - ghost:/var/lib/ghost/content
      - /etc/localtime:/etc/localtime:ro
    depends_on: [db]
  db:
    image: mysql:8.4
    command: --character-set-server=utf8mb4 --innodb-log-file-size="64M"
    environment:
      - MYSQL_ROOT_PASSWORD=${DB_PASSWORD}
      - MYSQL_DATABASE=ghost
    volumes:
      - ./data/db:/var/lib/mysql
      - type: bind
        source: ./conf
        target: /etc/mysql/conf.d
        read_only: true
    expose: ["3306"]
    mem_limit: 512m
    healthcheck:
      test: ["CMD", "mysqladmin", "ping"]
    cap_add: [SYS_NICE]
volumes:
  ghost:
`

func TestComposeBecomesAnApp(t *testing.T) {
	opt := composeOptions{Name: "blog", Domain: "blog.example.test"}
	// Every open variable is named at once.
	if _, _, err := composeApp(ghostCompose, opt); err == nil || !strings.Contains(err.Error(), "needs values for DB_PASSWORD:") {
		t.Fatalf("a missing variable: %v", err)
	}
	opt.Variables = map[string]string{"DB_PASSWORD": "p$w"}
	app, notes, err := composeApp(ghostCompose, opt)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(app)
	want := `{"name":"blog","kind":"container","root":"apps/blog","startup":"","domain":"blog.example.test","path":"/",` +
		`"env":{"database__client":"mysql","database__connection__host":"db","database__connection__password":"p$w","price":"$5","url":"http://localhost"},` +
		`"enabled":true,"image":"ghost:5-alpine","port":2368,"volumes":[{"from":"volumes/ghost","to":"/var/lib/ghost/content"}],` +
		`"services":[{"name":"db","image":"mysql:8.4","args":["--character-set-server=utf8mb4","--innodb-log-file-size=64M"],` +
		`"env":{"MYSQL_DATABASE":"ghost","MYSQL_ROOT_PASSWORD":"p$w"},` +
		`"volumes":[{"from":"data/db","to":"/var/lib/mysql"},{"from":"conf","to":"/etc/mysql/conf.d","read_only":true}],"limits":{"memory_mib":512}}]}`
	if string(got) != want {
		t.Fatalf("app:\n%s\nwant:\n%s", got, want)
	}
	if n := strings.Join(notes, "; "); n != "ghost: /etc/localtime of the server is not given to a container; db: cap_add has no meaning here and is left out" {
		t.Fatalf("notes: %s", n)
	}
}

func TestComposeShapes(t *testing.T) {
	ok := func(file string, opt composeOptions) (appSettings, string) {
		t.Helper()
		opt.Name = "x"
		app, notes, err := composeApp(file, opt)
		if err != nil {
			t.Fatalf("%v\n%s", err, file)
		}
		return app, strings.Join(notes, "; ")
	}
	// The app itself may be built from the folder; its limits hold for it.
	app, _ := ok(`
services:
  web:
    build: .
    command: ["node", "server.js"]
    entrypoint: sh -c 'echo "a b"'
    user: "1000:1000"
    working_dir: /app
    ports: [{target: 3000, published: "80"}]
    deploy: {resources: {limits: {cpus: "0.50", memory: 1.5G, pids: 100}}}
    volumes: ["/app/node_modules", "~/uploads:/uploads:ro,z"]
`, composeOptions{Domain: "x.example.test", Root: "sites/x"})
	if app.Image != "" || app.Root != "sites/x" || app.Port != 3000 || app.User != "1000:1000" || app.Workdir != "/app" ||
		strings.Join(app.Entrypoint, "|") != `sh|-c|echo "a b"` || *app.Limits != (struct {
		MemoryMiB  int `json:"memory_mib,omitempty"`
		CPUPercent int `json:"cpu_percent,omitempty"`
		Processes  int `json:"processes,omitempty"`
	}{1536, 50, 100}) {
		t.Fatalf("%+v %+v", app, app.Limits)
	}
	if v := app.Volumes; v[0].From != "volumes/web-app-node_modules" || v[1].From != "~/uploads" || !v[1].ReadOnly {
		t.Fatalf("volumes: %+v", v)
	}
	// Of several with a port, one has to be named; the file's order stays.
	two := `
services:
  api: {image: "ghcr.io/a/api:1", ports: ["8080"], env_file: .env}
  web: {image: "ghcr.io/a/web:1", ports: ["3000:8080", "53:53/udp"], depends_on: {api: {condition: service_completed_successfully}}}
  mail: {image: mailhog, profiles: [dev]}
`
	if _, _, err := composeApp(two, composeOptions{Name: "x"}); err == nil || !strings.Contains(err.Error(), "which of these answers visitors: api, web") {
		t.Fatalf("which one: %v", err)
	}
	app, notes := ok(two, composeOptions{Service: "web"})
	if app.Image != "ghcr.io/a/web:1" || len(app.Services) != 1 || app.Services[0].Name != "api" {
		t.Fatalf("%+v", app)
	}
	for _, want := range []string{"api and web both use port 8080", "env_file", "mail only starts with a profile", "over UDP", "api is meant to run once"} {
		if !strings.Contains(notes, want) {
			t.Fatalf("no note on %q: %s", want, notes)
		}
	}
	// The request may say the port. Names without a value are optional.
	app, notes = ok(`
services:
  web:
    image: ghcr.io/a/web:1
    environment: [KEY, LICENSE, "URL=${URL}", EMPTY=]
  db: {image: "postgres:17", environment: {POSTGRES_PASSWORD: null}}
`, composeOptions{Service: "web", Port: 8000, Domain: "x.example.test", Variables: map[string]string{"KEY": "k", "URL": "u"}})
	if e, _ := json.Marshal(app.Env); app.Port != 8000 || string(e) != `{"EMPTY":"","KEY":"k","URL":"u"}` {
		t.Fatalf("%d %s", app.Port, e)
	}
	if notes != "web: left out, because the file has no value for them: LICENSE; db: left out, because the file has no value for them: POSTGRES_PASSWORD" {
		t.Fatalf("notes: %s", notes)
	}
	// Others reach a container by the name of its service only.
	_, notes = ok(`
services:
  app:
    image: ghcr.io/a/app:1
    ports: ["80"]
    environment: {DB: "postgres://u@shop-db:5432/shop", CACHE: "kv", MAIL: "mail.example.test"}
    links: ["cache:kv"]
  plausible_db: {image: "postgres:17", container_name: shop-db}
  cache: {image: "redis:8", networks: {default: {aliases: [mail]}}}
`, composeOptions{})
	if notes != "app has shop-db in its settings; if that means the container of plausible_db, its name here is plausible_db; "+
		"app has kv in its settings; if that means the container of cache, its name here is cache" {
		t.Fatalf("names: %s", notes)
	}
	for _, c := range []struct{ file, why string }{
		{"a: [", "not a Compose file"},
		{"hello", "not a Compose file"},
		{"version: '3'", "no services"},
		{"include: [x.yml]\nservices: {a: {image: x}}", "includes others"},
		{"services: {a: {image: x}}", "on which port a listens"},
		{"services: {a: {image: x, ports: [80]}, b: {build: ./b}}", "service b is built from source"},
		{"services: {a: {image: x, ports: [80], command: \"sh -c 'x\"}}", "a quote is not closed"},
		{"services: {a: {image: x, ports: ['1-3']}}", "is not one port"},
		{"services: {a: {image: x, ports: [80], mem_limit: lots}}", "not an amount of memory"},
		{"services: {a: {image: '${X:-${Y}}', ports: [80]}}", "a variable this panel cannot read"},
	} {
		_, _, err := composeApp(c.file, composeOptions{Name: "x", Domain: "x.example.test"})
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Fatalf("%s\nwant %q, got %v", c.file, c.why, err)
		}
	}
	// A file that tries to blow itself up.
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\n"
	for c := 'b'; c < 'k'; c++ {
		bomb += string(c) + ": &" + string(c) + " [" + strings.Repeat("*"+string(c-1)+",", 8) + "*" + string(c-1) + "]\n"
	}
	if _, _, err := composeApp(bomb+"services: {a: {image: x, command: *j}}", composeOptions{Name: "x"}); err == nil {
		t.Fatal("an alias bomb")
	}
}

func TestComposeAndRegistriesOverTheAPI(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Registry"] == "bad" {
			return agentclient.Response{}, errors.New("\"bad\" is not a registry, such as ghcr.io")
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{"registries":{"quay.io":"","ghcr.io":"octocat"}}`)}, nil
	}
	compose := map[string]any{"account": "alice", "name": "blog", "domain": "alice.example.test", "file": ghostCompose,
		"variables": map[string]string{"DB_PASSWORD": "x"}}
	code, out := e.alice.do("POST", "/api/v1/apps/compose", compose)
	if code != 200 || len(out["notes"].([]any)) != 2 {
		t.Fatalf("compose: %d %v", code, out)
	}
	// The app goes to the agent as it came.
	if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save", "app": out["app"]}); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	if log := e.agentLog(); !strings.Contains(log[len(log)-1], `"Image":"ghost:5-alpine","Port":2368`) {
		t.Fatalf("agent request: %s", log[len(log)-1])
	}
	compose["account"] = "bob"
	if code, _ := e.alice.do("POST", "/api/v1/apps/compose", compose); code != 403 {
		t.Fatalf("another account: %d", code)
	}

	login := func(body map[string]any) (int, map[string]any) {
		body["account"] = "alice"
		return e.alice.do("POST", "/api/v1/apps/registries", body)
	}
	code, out = login(map[string]any{"op": "save", "registry": "ghcr.io", "username": "octocat", "password": "ghp_s3cret"})
	if raw, _ := json.Marshal(out["registries"]); code != 200 || string(raw) != `[{"registry":"ghcr.io","username":"octocat"},{"registry":"quay.io","username":""}]` {
		t.Fatalf("login: %d %v", code, out)
	}
	if log := e.agentLog(); !strings.Contains(log[len(log)-1], `"Registry":"ghcr.io","Username":"octocat","Password":"ghp_s3cret"`) {
		t.Fatalf("agent request: %s", log[len(log)-1])
	}
	if code, out := login(map[string]any{"op": "save", "registry": "bad", "username": "u", "password": "p"}); code != 400 || !strings.Contains(out["error"].(string), "not a registry") {
		t.Fatalf("refused: %d %v", code, out)
	}
	if code, _ := login(map[string]any{"op": "save", "registry": "ghcr.io"}); code != 400 {
		t.Fatal("a login without a password")
	}
	if code, _ := login(map[string]any{"op": "delete", "registry": "ghcr.io"}); code != 200 {
		t.Fatal("delete")
	}
	if code, _ := e.alice.do("GET", "/api/v1/apps/registries?account=bob", nil); code != 403 {
		t.Fatal("another account's logins")
	}
	audits := append(e.audits(t, "registry-save"), e.audits(t, "registry-delete")...)
	if len(audits) != 3 {
		t.Fatalf("audit: %+v", audits)
	}
	for _, a := range audits {
		if strings.Contains(a.Target, "s3cret") || strings.Contains(a.Target, "octocat") {
			t.Fatalf("audit: %+v", a)
		}
	}
}

// The panel's short form for a container makes an app of it, beside the
// others, and gets its image.
func TestContainersOfTheShortForm(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(map[string]any) (agentclient.Response, error) {
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	if code, out := e.alice.do("POST", "/api/v1/apps", map[string]any{"account": "alice", "op": "save",
		"app": map[string]any{"name": "shop", "kind": "node", "root": "apps/shop", "domain": "alice.example.test"}}); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	code, out := e.alice.do("POST", "/api/v1/services", map[string]any{"kind": "containers", "account": "alice",
		"containers": []any{map[string]any{"Name": "redis_cache", "Image": "redis:8", "MemoryMaxMiB": 128, "CPUQuotaPercent": 50, "PidsLimit": 32,
			"Mounts": []any{map[string]any{"SourceRel": "data/redis", "Target": "/data"}}, "Ports": []any{map[string]any{"ContainerPort": 6379}}}}})
	if code != 200 {
		t.Fatalf("deploy: %d %v", code, out)
	}
	log := e.agentLog()
	if got := log[len(log)-2]; !strings.Contains(got, `{"Name":"redis-cache","Kind":"container","Root":"apps/redis-cache","Startup":"","Domain":"","Path":"/","Env":{},"Enabled":true,"Image":"redis:8","Port":6379,"Volumes":[{"From":"~/data/redis","To":"/data"}],"Limits":{"MemoryMiB":128,"CPUPercent":50,"Processes":32}}]`) ||
		!strings.Contains(got, `"Name":"shop"`) {
		t.Fatalf("agent request: %s", got)
	}
	if got := log[len(log)-1]; !strings.Contains(got, `"Name":"redis-cache","Verb":"install"`) {
		t.Fatalf("install: %s", got)
	}
}

// A plan without apps has no containers either, whichever address is asked.
func TestContainersOfTheShortFormNeedAppsInThePlan(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "list-plans" {
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{"DisabledFeatures":["apps"]}}}`)}, nil
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	body := map[string]any{"kind": "containers", "account": "alice", "containers": []any{map[string]any{"Name": "cache", "Image": "redis:8"}}}
	for _, path := range []string{"/api/v1/apps?account=alice", "/api/v1/services"} {
		method, send := "POST", any(body)
		if path != "/api/v1/services" {
			method, send = "GET", nil
		}
		if code, out := e.alice.do(method, path, send); code != 403 || !strings.Contains(out["error"].(string), "containers") {
			t.Fatalf("%s: %d %v", path, code, out)
		}
	}
	if n := len(e.actions("configure-apps")); n != 0 {
		t.Fatalf("the agent was asked %d times", n)
	}
	// An admin still sets them up for the customer.
	if code, out := e.root(t).do("POST", "/api/v1/services", body); code != 200 || len(e.actions("configure-apps")) != 1 {
		t.Fatalf("admin: %d %v", code, out)
	}
}
