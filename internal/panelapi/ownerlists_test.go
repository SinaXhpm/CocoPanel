package panelapi

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

func (e *ownerEnv) post(path string, body map[string]any) (int, map[string]any) {
	body["account"] = "alice"
	return e.alice.do("POST", path, body)
}

func TestDatabasesForOwners(t *testing.T) {
	e := newOwnerEnv(t)
	do := func(body map[string]any) (int, map[string]any) { return e.post("/api/v1/databases", body) }
	code, out := do(map[string]any{"op": "add", "name": "Shop"})
	if code != 200 || len(out["password"].(string)) != 24 || out["database"].(map[string]any)["name"] != "alice_shop" || out["connect"].(map[string]any)["host"] != "localhost" {
		t.Fatalf("add: %d %v", code, out)
	}
	if p := e.actions("provision-database")[0]; p["Secret"] != out["password"] || p["Engine"] != "mariadb" || p["DbUser"] != "alice_shop" {
		t.Fatalf("the agent was told: %v", p)
	}
	for _, bad := range []map[string]any{
		{"op": "add", "name": "alice_shop"}, {"op": "add", "name": ""}, {"op": "add", "name": "a;b"}, {"op": "add", "name": "x", "password": "short"},
		{"op": "delete", "name": "nothing"}, {"op": "password", "name": "nothing"}, {"op": "copy", "name": "shop"},
	} {
		if code, out := do(bad); code < 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	old := out["password"]
	if code, out = do(map[string]any{"op": "password", "name": "shop"}); code != 200 || out["password"] == old {
		t.Fatalf("password: %d %v", code, out)
	}
	_, list := e.alice.do("GET", "/api/v1/databases?account=alice", nil)
	if dbs := list["databases"].([]any); len(dbs) != 1 || list["max"] != 5.0 || list["prefix"] != "alice_" || strings.Contains(jsonText(list), out["password"].(string)) {
		t.Fatalf("list: %v", list)
	}
	// The same name on both servers: then the server has to be named.
	if code, out := do(map[string]any{"op": "add", "name": "shop", "engine": "postgresql"}); code != 200 {
		t.Fatalf("the same name on the other server: %d %v", code, out)
	}
	if code, _ := do(map[string]any{"op": "delete", "name": "shop"}); code != 409 {
		t.Fatal("it was not asked which one")
	}
	if code, out := do(map[string]any{"op": "delete", "name": "shop", "engine": "mariadb"}); code != 200 || !strings.Contains(jsonText(e.state["databases"]), "postgresql") {
		t.Fatalf("delete: %d %v", code, out)
	}
	for _, a := range e.audits(t, "database-add") {
		if strings.Contains(a.Target, old.(string)) {
			t.Fatal("a password in the audit log")
		}
	}
	e.full = true
	if code, out := do(map[string]any{"op": "add", "name": "more"}); code != 400 || out["error"] != "the plan does not allow more" {
		t.Fatalf("a full plan: %d %v", code, out)
	}
	e.full, e.state["services"] = false, map[string]any{"databases": false, "ftp": false}
	before := len(e.actions("provision-database"))
	if code, out := do(map[string]any{"op": "add", "name": "more"}); code != 400 || !strings.Contains(out["error"].(string), "no database server") || len(e.actions("provision-database")) != before {
		t.Fatalf("a server without databases: %d %v", code, out)
	}
	if code, out := e.post("/api/v1/ftp", map[string]any{"op": "add", "login": "x"}); code != 400 || !strings.Contains(out["error"].(string), "SFTP") {
		t.Fatalf("a server without FTP: %d %v", code, out)
	}
}

func TestFTPLoginsForOwners(t *testing.T) {
	e := newOwnerEnv(t)
	do := func(body map[string]any) (int, map[string]any) { return e.post("/api/v1/ftp", body) }
	code, out := do(map[string]any{"op": "add", "login": "Designer", "folder": "public_html/design", "quota_mib": 500})
	if code != 200 || out["login"] != "designer@alice.example.test" || len(out["password"].(string)) != 24 {
		t.Fatalf("add: %d %v", code, out)
	}
	c := e.actions("manage-ftp")[0]["Change"].(map[string]any)
	if !strings.HasPrefix(c["PasswordHash"].(string), "$6$") || c["RelHome"] != "public_html/design" || c["QuotaMiB"] != 500.0 || strings.Contains(jsonText(c), out["password"].(string)) {
		t.Fatalf("the agent was told: %v", c)
	}
	if info, err := os.Stat(e.homes.path("alice", "public_html", "design")); err != nil || !info.IsDir() {
		t.Fatalf("the login's folder: %v", err)
	}
	for _, bad := range []map[string]any{
		{"op": "add", "login": "designer"}, {"op": "add", "login": "x@bob.example.test"}, {"op": "add", "login": "a b"}, {"op": "add", "login": "y", "password": "short"},
		{"op": "change", "login": "nobody"}, {"op": "add", "login": "z", "quota_mib": -1}, {"op": "hide", "login": "designer"},
		{"op": "delete", "login": "alice"}, {"op": "password", "login": "Alice"},
	} {
		if code, out := do(bad); code < 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if code, _ := do(map[string]any{"op": "change", "login": "designer", "folder": ""}); code != 200 {
		t.Fatal("change")
	}
	all := e.actions("manage-ftp")
	if c := all[len(all)-1]["Change"].(map[string]any); c["RelHome"] != "." || c["PasswordHash"] != nil || c["QuotaMiB"] != nil {
		t.Fatalf("a change touches only the folder: %v", c)
	}
	_, list := e.alice.do("GET", "/api/v1/ftp?account=alice", nil)
	if l := list["logins"].([]any); len(l) != 1 || l[0].(map[string]any)["folder"] != "" || l[0].(map[string]any)["quota_mib"] != 500.0 || list["max"] != 10.0 {
		t.Fatalf("list: %v", list)
	}
	if code, _ := do(map[string]any{"op": "delete", "login": "designer@alice.example.test"}); code != 200 || len(e.state["ftp"].([]any)) != 0 {
		t.Fatal("delete")
	}
}

func TestSSHKeysForOwners(t *testing.T) {
	e := newOwnerEnv(t)
	do := func(body map[string]any) (int, map[string]any) { return e.post("/api/v1/ssh-keys", body) }
	keys := func() []any {
		t.Helper()
		code, out := e.alice.do("GET", "/api/v1/ssh-keys?account=alice", nil)
		if code != 200 {
			t.Fatalf("list: %d %v", code, out)
		}
		return out["keys"].([]any)
	}
	if len(keys()) != 0 {
		t.Fatal("keys before there is a file")
	}
	code, out := do(map[string]any{"op": "generate", "name": "My Laptop"})
	if code != 200 || !strings.Contains(out["private_key"].(string), "OPENSSH PRIVATE KEY") {
		t.Fatalf("generate: %d %v", code, out)
	}
	file := e.homes.read("alice", ".ssh/authorized_keys")
	if !strings.HasPrefix(file, "ssh-ed25519 ") || !strings.HasSuffix(file, " My Laptop\n") {
		t.Fatalf("the file: %q", file)
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{".ssh": 0o700, ".ssh/authorized_keys": 0o600} {
			if info, err := os.Stat(e.homes.path("alice", p)); err != nil || info.Mode().Perm() != want {
				t.Fatalf("%s: %v %v", p, info.Mode(), err)
			}
		}
	}
	// Lines the panel does not know stay.
	e.homes.write("alice", ".ssh/authorized_keys", "# mine\r\n"+file+"cert-authority whatever")
	pub := strings.Fields(generatedKey(t))[:2]
	line := strings.Join(pub, " ") + " old@laptop"
	code, out = do(map[string]any{"op": "add", "key": line + "\n"})
	if code != 200 || out["key"].(map[string]any)["name"] != "old@laptop" {
		t.Fatalf("add: %d %v", code, out)
	}
	if code, _ := do(map[string]any{"op": "add", "key": line}); code != 409 {
		t.Fatal("the same key twice")
	}
	for _, bad := range []string{"", "hello", "-----BEGIN OPENSSH PRIVATE KEY-----", "ssh-ed25519 AAAA", `command="x" hello`} {
		if code, out := do(map[string]any{"op": "add", "key": bad}); code != 400 {
			t.Fatalf("%q: %d %v", bad, code, out)
		}
	}
	list := keys()
	if len(list) != 2 || list[0].(map[string]any)["name"] != "My Laptop" {
		t.Fatalf("keys: %v", list)
	}
	if code, _ := do(map[string]any{"op": "delete", "fingerprint": list[0].(map[string]any)["fingerprint"]}); code != 200 {
		t.Fatal("delete")
	}
	if got := e.homes.read("alice", ".ssh/authorized_keys"); got != "# mine\r\ncert-authority whatever\n"+line+"\n" {
		t.Fatalf("after deleting: %q", got)
	}
	if code, _ := do(map[string]any{"op": "delete", "fingerprint": "SHA256:none"}); code != 404 {
		t.Fatal("deleting a key that is not there")
	}
}

func generatedKey(t *testing.T) string {
	t.Helper()
	line, err := generateKey("test", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestCronForOwners(t *testing.T) {
	defer func(old func(string) string) { findProgram = old }(findProgram)
	findProgram = func(name string) string { return map[string]string{"curl": "/usr/bin/curl"}[name] }
	e := newOwnerEnv(t)
	do := func(body map[string]any) (int, map[string]any) { return e.post("/api/v1/cron", body) }
	code, out := do(map[string]any{"op": "add", "schedule": "*/5  * * * *", "command": "php ~/public_html/cron.php --all > /dev/null 2>&1"})
	if code != 200 || out["name"] != "cron" {
		t.Fatalf("add: %d %v", code, out)
	}
	j := e.actions("configure-cron")[0]["Jobs"].([]any)[0].(map[string]any)
	if j["Command"] != "/usr/bin/php8.10" || jsonText(j["Args"]) != `["/home/alice/public_html/cron.php","--all"]` || j["Schedule"] != "*/5 * * * *" {
		t.Fatalf("the agent was told: %v", j)
	}
	// What the server knows about it is shown with it.
	first := out["jobs"].([]any)[0].(map[string]any)
	if first["last_run"] != 1797552000.0 || first["last_ok"] != false || first["exit_code"] != 2.0 || first["when"] != "Every 5 minutes" {
		t.Fatalf("the job: %v", first)
	}
	code, out = do(map[string]any{"op": "add", "schedule": "0 3 * * *", "command": "php public_html/cron.php"})
	if code != 200 || out["name"] != "cron-2" {
		t.Fatalf("second: %d %v", code, out)
	}
	for _, bad := range []map[string]any{
		{"op": "add", "schedule": "* * * * *"}, {"op": "add", "schedule": "* * * * *", "command": "  "},
		{"op": "add", "schedule": "* * * * *", "command": "no-such-program"}, {"op": "add", "schedule": "* * * * *", "command": `echo "a`},
		{"op": "add", "name": "cron", "schedule": "* * * * *", "command": "curl x"}, {"op": "change", "name": "cron-2", "rename": "cron"},
		{"op": "change", "name": "nothing"}, {"op": "run", "name": "nothing"}, {"op": "explode", "name": "cron"},
	} {
		if code, out := do(bad); code < 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if code, out := do(map[string]any{"op": "change", "name": "cron", "schedule": "0 * * * *", "rename": "hourly"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	_, list := e.alice.do("GET", "/api/v1/cron?account=alice", nil)
	first = list["jobs"].([]any)[0].(map[string]any)
	if first["name"] != "hourly" || first["when"] != "Every hour" || first["command"] != "/usr/bin/php8.10 /home/alice/public_html/cron.php --all" || list["php"] != "/usr/bin/php8.10" {
		t.Fatalf("list: %v", list)
	}
	if code, _ := do(map[string]any{"op": "run", "name": "hourly"}); code != 200 {
		t.Fatal("run")
	}
	runs := e.actions("cron-action")
	if last := runs[len(runs)-1]; last["Verb"] != "run" || last["Name"] != "hourly" {
		t.Fatalf("run: %v", last)
	}
	if _, out := e.alice.do("GET", "/api/v1/cron/log?account=alice&name=hourly", nil); out["lines"].([]any)[0] != "hello" {
		t.Fatalf("log: %v", out)
	}
	if code, _ := do(map[string]any{"op": "delete", "name": "hourly"}); code != 200 || strings.Contains(jsonText(e.state["cron"]), "hourly") {
		t.Fatal("delete")
	}
}

func TestCronCommandLines(t *testing.T) {
	defer func(old func(string) string) { findProgram = old }(findProgram)
	findProgram = func(name string) string {
		return map[string]string{"bash": "/usr/bin/bash", "wget": "/usr/bin/wget"}[name]
	}
	for line, want := range map[string]string{
		"php cron.php":                                             `/usr/bin/php8.4 ["cron.php"]`,
		"/usr/local/bin/ea-php81 /home/a/x.php":                    `/usr/bin/php8.4 ["/home/a/x.php"]`,
		"/opt/cpanel/ea-php81/root/usr/bin/php a.php":              `/usr/bin/php8.4 ["a.php"]`,
		"php8.3 artisan schedule:run >> /dev/null 2>&1":            `/usr/bin/php8.3 ["artisan","schedule:run"]`,
		"public_html/wp-cron.php":                                  `/usr/bin/php8.4 ["public_html/wp-cron.php"]`,
		`~/bin/job.sh 'a b' c\ d`:                                  `/home/a/bin/job.sh ["a b","c d"]`,
		"bin/job.sh":                                               `/home/a/bin/job.sh null`,
		"wget -q -O - https://example.com/cron.php?x=1 >/dev/null": `/usr/bin/wget ["-q","-O","-","https://example.com/cron.php?x=1"]`,
		`bash -c "ls -l"`:                                          `/usr/bin/bash ["-c","ls -l"]`,
		"/usr/bin/../bin/true":                                     `/usr/bin/true null`,
		// As other servers' crontabs have them.
		"cd ~/app && php artisan schedule:run >> /dev/null 2>&1":        `/usr/bin/bash ["-c","cd ~/app \u0026\u0026 /usr/bin/php8.4 artisan schedule:run"]`,
		`cd /home/a/x; /usr/local/bin/ea-php83 -q y.php | grep -v "^$"`: `/usr/bin/bash ["-c","cd /home/a/x; /usr/bin/php8.4 -q y.php | grep -v \"^$\""]`,
		`tar czf ~/b-$(date +\%F).tgz public_html`:                      `/usr/bin/bash ["-c","tar czf ~/b-$(date +%F).tgz public_html"]`,
	} {
		cmd, args, err := cronCommand(line, "/home/a", "8.4", []string{"8.3", "8.4"})
		if len(args) == 0 {
			args = nil
		}
		if got := cmd + " " + jsonText(args); err != nil || got != want {
			t.Errorf("%s\n got %s (%v)\nwant %s", line, got, err, want)
		}
	}
	for _, line := range []string{"", "nothing", "'open", "> /dev/null"} {
		if cmd, _, err := cronCommand(line, "/home/a", "8.4", nil); err == nil {
			t.Errorf("%q was taken as %s", line, cmd)
		}
	}
	for s, want := range map[string]string{"*/5 * * * *": "Every 5 minutes", "* * * * *": "Every minute", "30 2 * * 1": "Every Monday at 02:30", "5 * * * *": "Every hour at minute 5",
		"0 4 15 * *": "On day 15 of every month at 04:00", "0 0 1 1 *": "", "Mon *-*-* 03:00": ""} {
		if got := scheduleText(s); got != want {
			t.Errorf("%s: %q, not %q", s, got, want)
		}
	}
}
