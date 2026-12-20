package panelapi

import (
	"encoding/json"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

// ownerEnv is a panel with real file services and an agent that remembers
// what it is told about one account.
type ownerEnv struct {
	*certEnv
	homes *fileHomes
	state map[string]any // what account-details answers
	full  bool           // refuse every change
}

func newOwnerEnv(t *testing.T) *ownerEnv {
	e := &ownerEnv{homes: newFileHomes(t)}
	e.certEnv = newCertEnv(t, Config{FilesDial: e.homes.dial})
	site := func(domain, kind string, www any, docroot string, php any) map[string]any {
		return map[string]any{"domain": domain, "kind": kind, "www": www, "docroot": docroot, "php_version": php, "redirect_status": 301,
			"settings": map[string]any{"Www": "both", "Rewrite": "auto", "IndexFiles": []any{"index.php", "index.html", "index.htm"},
				"MaxUploadMiB": 64, "MaxSeconds": 60, "CacheDays": 0, "Compress": true, "DirectoryListing": false, "Php": map[string]any{}}}
	}
	redirect := site("old.example", "redirect", "www.old.example", "", nil)
	redirect["redirect_target"] = "https://alice.example.test"
	e.state = map[string]any{
		"home": "/home/alice", "plan": "starter", "shell": "sftp", "ssh_keys_only": false,
		"limits":       map[string]any{"MemoryMaxMiB": 512, "MaxShell": "jailed", "MaxDatabases": 5, "MaxCronJobs": 10, "MaxFtpAccounts": 10},
		"php_versions": []any{"8.4", "8.10"},
		"php_settings": []any{
			map[string]any{"name": "memory_limit", "type": "mebibytes", "min": 32, "max": 8192, "default": "128M"},
			map[string]any{"name": "display_errors", "type": "switch", "default": "off"},
			map[string]any{"name": "error_reporting", "type": "choice", "choices": []any{"standard", "all", "errors"}, "default": "standard"},
			map[string]any{"name": "date.timezone", "type": "time-zone", "default": "UTC"},
			map[string]any{"name": "max_input_vars", "type": "number", "min": 100, "max": 100000, "default": "1000"},
		},
		"domains": []any{
			site("alice.example.test", "main", "www.alice.example.test", "public_html", "8.4"),
			site("shop.alice.example.test", "subdomain", nil, "shop", "8.10"),
			redirect,
		},
		"databases": []any{}, "db_read_only": false, "cron": []any{}, "ftp": []any{},
	}
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if e.full && req["Action"] != "account-details" {
			return agentclient.Response{}, &agentclient.Rejected{Reason: "the plan does not allow more"}
		}
		return e.answer(req)
	}
	return e
}

func (e *ownerEnv) answer(req map[string]any) (agentclient.Response, error) {
	details := func(v any) (agentclient.Response, error) {
		b, _ := json.Marshal(v)
		return agentclient.Response{OK: true, Details: b}, nil
	}
	list := func(key string) []any { l, _ := e.state[key].([]any); return l }
	switch req["Action"] {
	case "account-details":
		return details(e.state)
	case "configure-site":
		for _, d := range list("domains") {
			if dom := d.(map[string]any); dom["domain"] == req["Domain"] {
				e.changeSite(dom, req["Changes"].(map[string]any))
			}
		}
	case "configure-ssh":
		e.state["shell"], e.state["ssh_keys_only"] = req["Shell"], req["KeysOnly"] == true
	case "configure-cron":
		e.state["cron"] = req["Jobs"]
	case "cron-action":
		switch req["Verb"] {
		case "status":
			return details(map[string]any{"jobs": []any{map[string]any{"name": "cron", "last_run": 1797552000, "last_ok": false, "exit_code": 2, "next_run": 1797552300}}})
		case "log":
			return details(map[string]any{"lines": []any{"hello"}})
		}
	case "provision-database":
		db := map[string]any{"engine": req["Engine"], "db_name": req["DbName"], "db_user": req["DbUser"], "host": req["Host"]}
		if !slices.ContainsFunc(list("databases"), func(x any) bool { return jsonText(x) == jsonText(db) }) {
			e.state["databases"] = append(list("databases"), db)
		}
	case "drop-database":
		e.state["databases"] = slices.DeleteFunc(list("databases"), func(x any) bool {
			db := x.(map[string]any)
			return db["db_name"] == req["DbName"] && db["engine"] == req["Engine"]
		})
	case "manage-ftp":
		c := req["Change"].(map[string]any)
		var was map[string]any
		rest := slices.DeleteFunc(slices.Clone(list("ftp")), func(x any) bool {
			if l := x.(map[string]any); l["login"] == c["Username"] {
				was = l
				return true
			}
			return false
		})
		if c["Delete"] != true {
			if was == nil {
				was = map[string]any{"login": c["Username"], "folder": ".", "quota_mib": 0}
			}
			if c["RelHome"] != nil {
				was["folder"] = c["RelHome"]
			}
			if c["QuotaMiB"] != nil {
				was["quota_mib"] = c["QuotaMiB"]
			}
			rest = append(rest, was)
		}
		e.state["ftp"] = rest
	}
	return agentclient.Response{OK: true}, nil
}

func (e *ownerEnv) changeSite(dom, changes map[string]any) {
	st := dom["settings"].(map[string]any)
	for k, v := range changes {
		switch k {
		case "DocrootRel":
			dom["docroot"] = v
		case "PhpVersion":
			if dom["php_version"] = v; v == "none" {
				dom["php_version"] = nil
			}
		case "ForceHttps":
			dom["force_https"] = v
		case "RedirectTarget":
			dom["redirect_target"] = v
		case "RedirectStatus":
			dom["redirect_status"] = v
		case "Php":
			php := st["Php"].(map[string]any)
			for name, value := range v.(map[string]any) {
				if php[name] = value; value == nil {
					delete(php, name)
				}
			}
		default:
			st[k] = v
		}
	}
}

// settingsByName lists every setting of an answer.
func settingsByName(t *testing.T, out map[string]any) map[string]map[string]any {
	t.Helper()
	all := map[string]map[string]any{}
	groups, _ := out["groups"].([]any)
	for _, g := range groups {
		for _, s := range g.(map[string]any)["settings"].([]any) {
			st := s.(map[string]any)
			if st["title"] == "" || st["help"] == "" || st["type"] == "" {
				t.Fatalf("a setting without words: %v", st)
			}
			if _, twice := all[st["name"].(string)]; twice {
				t.Fatalf("%v is there twice", st["name"])
			}
			all[st["name"].(string)] = st
		}
	}
	return all
}

func (e *ownerEnv) set(domain string, set map[string]any, reset ...string) (int, map[string]any) {
	return e.alice.do("POST", "/api/v1/settings", map[string]any{"account": "alice", "domain": domain, "set": set, "reset": reset})
}

func TestSettingsAreDescribedAndChanged(t *testing.T) {
	e := newOwnerEnv(t)
	code, out := e.alice.do("GET", "/api/v1/settings?account=alice", nil)
	if code != 200 || out["domain"] != "alice.example.test" || len(out["domains"].([]any)) != 3 {
		t.Fatalf("settings: %d %v", code, out)
	}
	v := settingsByName(t, out)
	if v["max_upload_mib"]["value"] != 64.0 || v["php.memory_limit"]["value"] != 128.0 || v["php.memory_limit"]["max"] != 512.0 ||
		v["php.display_errors"]["value"] != false || v["php_version"]["default"] != "8.10" || v["files.use_trash"]["value"] != true || v["access.shell"]["value"] != "sftp" {
		t.Fatalf("values: %v", v)
	}
	if code, _ := e.alice.do("GET", "/api/v1/settings?account=bob", nil); code != 403 {
		t.Fatal("another account's settings")
	}
	if code, _ := e.alice.do("GET", "/api/v1/settings?account=alice&domain=bob.example.test", nil); code != 404 {
		t.Fatal("another account's domain")
	}

	// Every setting takes its own default back, as it was shown.
	for name, st := range v {
		if st["default"] == nil {
			continue
		}
		if code, out := e.set("", map[string]any{name: st["default"]}); code != 200 {
			t.Fatalf("%s = %v: %d %v", name, st["default"], code, out)
		}
	}

	code, out = e.set("", map[string]any{"max_upload_mib": 512, "www": "bare", "force_https": true, "index_files": "home.php, index.php",
		"docroot": "sites/new", "php.memory_limit": 256, "php.display_errors": true, "php.date.timezone": "Europe/Berlin", "php_version": 8.4})
	if code != 200 {
		t.Fatalf("set: %d %v", code, out)
	}
	v = settingsByName(t, out)
	if v["max_upload_mib"]["value"] != 512.0 || v["docroot"]["value"] != "sites/new" || v["php.memory_limit"]["value"] != 256.0 ||
		v["php.display_errors"]["value"] != true || v["index_files"]["value"].([]any)[0] != "home.php" || v["force_https"]["value"] != true {
		t.Fatalf("after the change: %v", v)
	}
	req := e.actions("configure-site")
	last := req[len(req)-1]["Changes"].(map[string]any)
	if php := last["Php"].(map[string]any); php["memory_limit"] != "256M" || php["display_errors"] != "on" || last["Rewrite"] != nil {
		t.Fatalf("the agent was told: %v", last)
	}
	if info, err := os.Stat(e.homes.path("alice", "sites", "new")); err != nil || !info.IsDir() {
		t.Fatalf("the site's new folder: %v", err)
	}

	// Back to the defaults.
	code, out = e.set("", nil, "php.memory_limit", "max_upload_mib", "www", "php_version")
	v = settingsByName(t, out)
	if code != 200 || v["php.memory_limit"]["value"] != 128.0 || v["max_upload_mib"]["value"] != 64.0 || v["php_version"]["value"] != "8.10" {
		t.Fatalf("reset: %d %v", code, out)
	}
	if code, out := e.set("", nil, "docroot"); code != 400 || !strings.Contains(out["error"].(string), "no default") {
		t.Fatalf("a setting without a default: %d %v", code, out)
	}

	// Every domain that has the setting; the redirect has no uploads.
	code, out = e.set("*", map[string]any{"max_upload_mib": 100, "cache_days": 30})
	if code != 200 || len(out["changed"].([]any)) != 2 {
		t.Fatalf("all domains: %d %v", code, out)
	}
	if code, _ := e.set("*", map[string]any{"max_upload": 100}); code != 400 {
		t.Fatal("an unknown setting for all domains")
	}
	code, out = e.set("old.example", map[string]any{"redirect_target": "https://new.example", "redirect_status": 302})
	if v = settingsByName(t, out); code != 200 || v["redirect_target"]["value"] != "https://new.example" || v["redirect_status"]["value"] != "302" || v["max_upload_mib"] != nil {
		t.Fatalf("a redirect: %d %v", code, out)
	}

	// Wrong values change nothing, and the answer names the setting.
	before := len(e.actions("configure-site"))
	for name, value := range map[string]any{"max_upload_mib": 5000, "www": "maybe", "force_https": "perhaps", "php.memory_limit": 1024, "php.date.timezone": "Europe/Nowhere",
		"nonsense": 1, "index_files": []any{1}, "files.sort": "color", "files.trash_days": -1, "files.file_mode": "9", "docroot": 7, "max_seconds": "long", "access.shell": "root"} {
		code, out := e.set("", map[string]any{"cache_days": 1, name: value})
		if code != 400 || !strings.Contains(out["error"].(string), name) && name != "files.file_mode" {
			t.Fatalf("%s = %v: %d %v", name, value, code, out)
		}
	}
	if n := len(e.actions("configure-site")); n != before {
		t.Fatalf("%d changes went through", n-before)
	}

	// The account's own settings.
	code, out = e.set("", map[string]any{"files.trash_days": 7, "files.show_hidden": true, "access.ssh_keys_only": true, "access.shell": "jailed"})
	v = settingsByName(t, out)
	if code != 200 || v["files.trash_days"]["value"] != 7.0 || v["files.show_hidden"]["value"] != true || v["access.shell"]["value"] != "jailed" || v["access.ssh_keys_only"]["value"] != true {
		t.Fatalf("the account's settings: %d %v", code, out)
	}
	if ssh := e.actions("configure-ssh"); ssh[len(ssh)-1]["KeepKeys"] != true {
		t.Fatalf("the keys would be lost: %v", ssh)
	}
	if code, out := e.set("", nil, "files.trash_days"); code != 200 || settingsByName(t, out)["files.trash_days"]["value"] != 30.0 {
		t.Fatalf("a file setting back to its default: %d %v", code, out)
	}

	// The agent's reason reaches the owner.
	e.full = true
	if code, out := e.set("", map[string]any{"cache_days": 2}); code != 400 || out["error"] != "the plan does not allow more" {
		t.Fatalf("a refusal: %d %v", code, out)
	}
}

// The agent has the list of PHP settings; each needs its words here.
func TestEveryPHPSettingIsExplained(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	rs, err := os.ReadFile(path.Join(path.Dir(strings.ReplaceAll(file, `\`, "/")), "../../crates/adios-agent-core/src/sitesettings.rs"))
	if err != nil {
		rs, err = os.ReadFile("../../crates/adios-agent-core/src/sitesettings.rs")
	}
	if err != nil {
		t.Skip(err)
	}
	found := regexp.MustCompile(`(?m)^        name: "([a-z_.]+)",`).FindAllSubmatch(rs, -1)
	if len(found) < 9 {
		t.Fatalf("found only %d settings", len(found))
	}
	for _, m := range found {
		if phpTexts[string(m[1])][1] == "" {
			t.Errorf("%s has no explanation", m[1])
		}
	}
}

// The list of further settings must lead owners to pages they may open.
func TestFurtherSettingsAreOpenToOwners(t *testing.T) {
	e := newOwnerEnv(t)
	for _, m := range moreSettings {
		code, out := e.alice.do("GET", m.Path+"?account=alice&domain=alice.example.test", nil)
		if code == 401 || code == 403 || code == 405 || code == 404 && m.Needs != "email" {
			t.Errorf("%s (%s): %d %v", m.Path, m.Title, code, out)
		}
	}
}
