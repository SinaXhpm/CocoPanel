package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The sites are the lines the agent writes into a backup
// (crates/coco-agent-core/src/account_backup.rs,
// bundle_has_the_settings_of_sites_mail_and_git); filters and repositories
// come from ExportSettings.
const settingsInBackup = `"sites":[{"domain":"example.com","options":{"www":"bare","rewrite":"single-page","directory_listing":false,"index_files":["index.html"],"max_upload_mib":256,"max_seconds":120,"cache_days":30,"compress":true,"php":{"memory_limit":"256M"}},
	"protection":{"protected_dirs":[{"path":"/admin","realm":"Staff","users":[{"name":"eve","password_hash":"$6$s$h"}]}],"hotlink":{"extensions":["jpg"],"allowed_sites":["partner.example"],"allow_direct":true},"deny_ips":["192.0.2.0/24"],"error_pages":[{"code":404,"path":"/404.html"}]}},
	{"domain":"old.example.com","redirect_status":302}],
	"mail_allow":[],"mail_block":["@spam.example"]`

func TestSettingsComeBackFromABackup(t *testing.T) {
	ctx := context.Background()
	e := newCertEnv(t, Config{SettingsRestoreWait: 10 * time.Second})

	// What only the panel knows, as it goes into the backup.
	filters := `{"Rules":[{"Field":"subject","Op":"contains","Value":"invoice","Action":"move","Target":"Bills"}]}`
	repos := `[{"id":"a1b2c3d4e5f6","path":"repos/site","url":"https://git.example.org/site.git","branch":"main","target":"public_html","auto_deploy":true,"app":"shop","hook_hash":"` + strings.Repeat("ab", 32) + `","commit":"c0ffee","last_error":"old trouble"}]`
	_ = e.auth.SaveMailFilters(ctx, "alice", "info@alice.example.test", filters)
	_ = e.auth.SaveMailFilters(ctx, "bob", "info@bob.example.test", filters)
	_ = e.auth.SetMeta(ctx, "git_repos:alice", repos)
	set, err := ExportSettings(ctx, e.auth, "alice")
	if err != nil {
		t.Fatal(err)
	}
	exported, _ := json.Marshal(set)
	want := `{"mail_filters":[{"email":"info@alice.example.test","filters":` + filters + `}],"git_repos":[{"id":"a1b2c3d4e5f6","path":"repos/site","url":"https://git.example.org/site.git","branch":"main","target":"public_html","auto_deploy":true,"app":"shop","hook_hash":"` + strings.Repeat("ab", 32) + `"}]}`
	if string(exported) != want {
		t.Fatalf("exported:\n got %s\nwant %s", exported, want)
	}
	if _, err := ExportSettings(ctx, e.auth, "nobody"); err == nil {
		t.Fatal("an unknown account")
	}

	const id = "20261220-170000"
	restoring, refuse, down := false, "", ""
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "list-backups":
			state := "done"
			if restoring {
				state = "running"
			}
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"` + id + `","restore":{"state":"` + state + `"},"inspect":{"state":"done","result":{"product":"coco","bundle":{` +
				settingsInBackup + `,` + want[1:len(want)-1] + `}}}}]}`)}, nil
		case "git-op":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"commit":"beef","subject":"Ship it","date":"2026-12-20"}`)}, nil
		case down:
			return agentclient.Response{}, errors.New("no answer")
		case refuse:
			return agentclient.Response{}, &agentclient.Rejected{Reason: "that does not fit here"}
		}
		return agentclient.Response{OK: true}, nil
	}
	put := func(parts ...string) (int, map[string]any) {
		return e.alice.do("POST", "/api/v1/backups/settings", map[string]any{"account": "alice", "backup_id": id, "parts": parts})
	}
	summary := func(out map[string]any) string {
		var s []string
		list, _ := out["settings"].([]any)
		for _, x := range list {
			m := x.(map[string]any)
			line := m["part"].(string) + ":" + m["name"].(string)
			for _, k := range []string{"error", "note"} {
				if v, ok := m[k]; ok {
					line += "(" + v.(string) + ")"
				}
			}
			s = append(s, line)
		}
		return strings.Join(s, " ")
	}

	if code, _ := e.alice.do("GET", "/api/v1/backups/settings?account=alice", nil); code != 404 {
		t.Fatalf("status before the first restore: %d", code)
	}
	if code, _ := put("everything"); code != 400 {
		t.Fatalf("an unknown part: %d", code)
	}
	if code, _ := e.alice.do("POST", "/api/v1/backups/settings", map[string]any{"account": "bob", "backup_id": id}); code != 403 {
		t.Fatalf("another account: %d", code)
	}
	restoring = true
	if code, _ := put(); code != 409 {
		t.Fatalf("while the files come back: %d", code)
	}
	restoring = false
	if code, _ := put("apps"); code != 404 {
		t.Fatalf("a part the backup does not have: %d", code)
	}

	// On a new server: nothing there yet, and the app of the repository is
	// missing.
	_ = e.auth.SaveMailFilters(ctx, "alice", "info@alice.example.test", "")
	_ = e.auth.SetMeta(ctx, "git_repos:alice", "")
	code, out := put()
	if code != 200 || summary(out) != "sites:example.com protection:example.com sites:old.example.com senders:alice filters:info@alice.example.test git:repos/site(the app shop is not here, so new files build nothing)" {
		t.Fatalf("all: %d %s (%v)", code, summary(out), out)
	}
	site := e.actions("configure-site")
	if raw, _ := json.Marshal(site[0]["Changes"]); string(raw) != `{"CacheDays":30,"Compress":true,"DirectoryListing":false,"IndexFiles":["index.html"],"MaxSeconds":120,"MaxUploadMiB":256,"Php":{"memory_limit":"256M"},"Rewrite":"single-page","Www":"bare"}` {
		t.Fatalf("site: %s", raw)
	}
	if raw, _ := json.Marshal(site[1]); !strings.Contains(string(raw), `"Changes":{"RedirectStatus":302}`) || !strings.Contains(string(raw), `"Domain":"old.example.com"`) {
		t.Fatalf("redirect: %s", raw)
	}
	protect := e.actions("configure-web-protection")[0]["Settings"].(map[string]any)
	if raw, _ := json.Marshal(protect); !strings.Contains(string(raw), `"Users":[{"Name":"eve","PasswordHash":"$6$s$h"}]`) || !strings.Contains(string(raw), `"AllowDirect":true`) {
		t.Fatalf("protection: %s", raw)
	}
	// The panel's own copies, so its pages show what is there.
	if raw, _ := e.auth.GetMeta(ctx, "web_settings:example.com"); !strings.Contains(raw, `"users":[{"name":"eve"}]`) || strings.Contains(raw, "$6$") {
		t.Fatalf("panel's web settings: %s", raw)
	}
	if raw, _ := e.auth.GetMailFilters(ctx, "info@alice.example.test"); raw != filters {
		t.Fatalf("panel's filters: %s", raw)
	}
	if pol, _ := e.auth.GetMailPolicy(ctx, "alice", "seller1"); !slices.Equal(pol.Blocklist, []string{"@spam.example"}) {
		t.Fatalf("sender lists: %+v", pol)
	}
	list, _ := e.srv.loadGitRepos(ctx, "alice")
	if len(list) != 1 || list[0].ID != "a1b2c3d4e5f6" || list[0].HookHash != strings.Repeat("ab", 32) || list[0].Commit != "beef" || list[0].App != "" || !list[0].AutoDeploy {
		t.Fatalf("repositories: %+v", list)
	}
	if code, out := e.alice.do("GET", "/api/v1/backups/settings?account=alice", nil); code != 200 || out["running"] != false || out["backup_id"] != id {
		t.Fatalf("status: %d %v", code, out)
	}
	for _, a := range e.audits(t, "restore-protection") {
		if a.Target != "alice:example.com" {
			t.Fatalf("audit: %+v", a)
		}
	}

	// A webhook made since then keeps its address.
	list[0].ID, list[0].HookHash = "ffffffffffff", strings.Repeat("cd", 32)
	raw, _ := json.Marshal(list)
	_ = e.auth.SetMeta(ctx, "git_repos:alice", string(raw))
	if code, _ := put("git"); code != 200 {
		t.Fatalf("git: %d", code)
	}
	if list, _ = e.srv.loadGitRepos(ctx, "alice"); len(list) != 1 || list[0].ID != "ffffffffffff" || list[0].HookHash != strings.Repeat("cd", 32) {
		t.Fatalf("repositories, again: %+v", list)
	}

	// A refusal is about one setting; an agent that is gone ends it.
	refuse = "configure-web-protection"
	if code, out := put("sites", "protection"); code != 200 || summary(out) != "sites:example.com protection:example.com(that does not fit here) sites:old.example.com" {
		t.Fatalf("a refusal: %d %s", code, summary(out))
	}
	refuse, down = "", "configure-mail-filters"
	if code, out := put("senders", "filters", "git"); code != 200 || out["ok"] != false || summary(out) != "senders:alice" || !strings.Contains(out["error"].(string), "no answer") {
		t.Fatalf("no answer: %d %v", code, out)
	}
	down = ""

	// A suspended account waits.
	if err := restoreErrorFor(ctx, e, "alice", true); err == nil {
		t.Fatal("a suspended account")
	}
}

// Web Disk logins come back with their passwords, and the file manager
// with its preferences.
func TestWebDisksAndFilePreferencesComeBack(t *testing.T) {
	ctx := context.Background()
	e := newCertEnv(t, Config{SettingsRestoreWait: 10 * time.Second})
	pw, err := e.auth.AddWebDisk(ctx, panelauth.WebDisk{Username: "alice_laptop", Account: "alice", Name: "laptop", Folder: "public_html", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	prefs := defaultFileSettings()
	prefs.ShowHidden, prefs.Sort = true, "size"
	if err := e.srv.saveFileSettings(ctx, "alice", prefs); err != nil {
		t.Fatal(err)
	}
	set, err := ExportSettings(ctx, e.auth, "alice")
	if err != nil || len(set.WebDisks) != 1 || set.WebDisks[0].Name != "laptop" || len(set.WebDisks[0].Digest) != 64 ||
		!strings.Contains(string(set.FileSettings), `"show_hidden":true`) {
		t.Fatalf("exported: %+v %s %v", set.WebDisks, set.FileSettings, err)
	}
	// Share links are not settings of a backup.
	_ = e.auth.SetMeta(ctx, "file_share:abc", `{"account":"alice"}`)
	if again, _ := ExportSettings(ctx, e.auth, "alice"); strings.Contains(fmt.Sprint(again), "file_share") {
		t.Fatal("a share link in the backup")
	}

	// In the backup also: a login whose name another account has, and one
	// that is broken.
	set.WebDisks = append(set.WebDisks, acctbackup.WebDisk{Name: "tv", Digest: set.WebDisks[0].Digest}, acctbackup.WebDisk{Name: "../x", Digest: set.WebDisks[0].Digest})
	if _, err := e.auth.AddWebDisk(ctx, panelauth.WebDisk{Username: "alice_tv", Account: "bob", Name: "alice_tv"}); err != nil {
		t.Fatal(err)
	}
	bundle, _ := json.Marshal(set)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "list-backups" {
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"b1","inspect":{"state":"done","result":{"product":"coco","bundle":` + string(bundle) + `}}}]}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	// On a new server: none of it there.
	_ = e.auth.DeleteWebDisk(ctx, "alice", "")
	_ = e.auth.DeleteMeta(ctx, fileSettingsKey("alice"))
	code, out := e.alice.do("POST", "/api/v1/backups/settings", map[string]any{"account": "alice", "backup_id": "b1"})
	var got []string
	for _, x := range out["settings"].([]any) {
		m := x.(map[string]any)
		line := m["part"].(string) + ":" + m["name"].(string)
		if v, ok := m["error"]; ok {
			line += "(" + v.(string) + ")"
		}
		got = append(got, line)
	}
	if code != 200 || strings.Join(got, " ") != "webdisk:laptop webdisk:tv(another account has a Web Disk login of this name) webdisk:../x(its settings are not valid) files:alice" {
		t.Fatalf("%d %v", code, got)
	}
	if d, ok := e.auth.CheckWebDisk(ctx, "alice_laptop", pw); !ok || d.Folder != "public_html" || !d.ReadOnly {
		t.Fatalf("the login: %+v %v", d, ok)
	}
	if st := e.srv.fileSettings(ctx, "alice"); !st.ShowHidden || st.Sort != "size" || st.StartFolder != "public_html" {
		t.Fatalf("preferences: %+v", st)
	}

	// Preferences that do not pass the panel's checks are not kept.
	set.WebDisks, set.FileSettings = nil, json.RawMessage(`{"sort":"colour"}`)
	bundle, _ = json.Marshal(set)
	if code, out := e.alice.do("POST", "/api/v1/backups/settings", map[string]any{"account": "alice", "backup_id": "b1", "parts": []string{"files"}}); code != 200 ||
		!strings.Contains(fmt.Sprint(out["settings"]), "sort must be name, size, mtime or type") {
		t.Fatalf("bad preferences: %d %v", code, out)
	}
	if st := e.srv.fileSettings(ctx, "alice"); st.Sort != "size" {
		t.Fatalf("preferences after a refusal: %+v", st)
	}
}

// restoreErrorFor runs RestoreSettings with the account suspended or not.
func restoreErrorFor(ctx context.Context, e *certEnv, account string, suspended bool) error {
	a, _ := e.auth.GetManagedAccount(ctx, account)
	a.Suspended = suspended
	_ = e.auth.UpsertManagedAccount(ctx, a)
	set, _ := ExportSettings(ctx, e.auth, account)
	_, err := RestoreSettings(ctx, e.auth, func(context.Context, any) (agentclient.Response, error) { return agentclient.Response{OK: true}, nil }, account, set)
	return err
}

// Many settings take longer than a request may.
func TestLongRestoreGoesOnByItself(t *testing.T) {
	e := newCertEnv(t, Config{SettingsRestoreWait: 30 * time.Millisecond})
	gate := make(chan struct{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "list-backups":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"b1","inspect":{"state":"done","result":{"product":"coco","bundle":{` + settingsInBackup + `}}}}]}`)}, nil
		case "configure-site":
			<-gate
		}
		return agentclient.Response{OK: true}, nil
	}
	body := map[string]any{"account": "alice", "backup_id": "b1"}
	if code, out := e.alice.do("POST", "/api/v1/backups/settings", body); code != 202 || out["running"] != true {
		t.Fatalf("start: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/backups/settings", body); code != 409 {
		t.Fatalf("a second one at the same time: %d", code)
	}
	close(gate)
	for range 250 {
		if code, out := e.alice.do("GET", "/api/v1/backups/settings?account=alice", nil); code == 200 {
			if n := len(out["settings"].([]any)); n != 4 || out["ok"] != true {
				t.Fatalf("result: %v", out)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("it never ended")
}

// An account's own login gets back only what its plan lets it change.
func TestRestoreKeepsToThePlan(t *testing.T) {
	e := newCertEnv(t, Config{})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch req["Action"] {
		case "list-plans":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{"DisabledFeatures":["web-settings"]}}}`)}, nil
		case "list-backups":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[{"id":"b1","inspect":{"state":"done","result":{"product":"coco","bundle":{` + settingsInBackup + `}}}}]}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	body := map[string]any{"account": "alice", "backup_id": "b1"}
	code, out := e.alice.do("POST", "/api/v1/backups/settings", body)
	if skipped, _ := json.Marshal(out["skipped"]); code != 200 || !strings.Contains(string(skipped), "protection") || len(e.actions("configure-web-protection")) != 0 {
		t.Fatalf("the account's login: %d %v", code, out)
	}
	if code, out := e.root(t).do("POST", "/api/v1/backups/settings", body); code != 200 || out["skipped"] != nil || len(e.actions("configure-web-protection")) != 1 {
		t.Fatalf("the admin: %d %v", code, out)
	}
}
