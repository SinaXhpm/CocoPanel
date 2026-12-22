package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The agent parses these exact lines (coco-agent-core protocol.rs,
// parses_go_client_under_attack_requests).
const (
	goUnderAttackAllJSON  = `{"Action":"set-under-attack-all","Owner":"root","On":true,"Generation":7}`
	goUnderAttackSiteJSON = `{"Action":"configure-web-protection","Account":"alice","Owner":"seller1","Domain":"shop.example","Settings":{"ProtectedDirs":[],"DenyIps":[],"ErrorPages":[],"UnderAttack":{"On":true,"ExemptPaths":["/api","/hooks/pay"]}},"Generation":9}`
	goWebSettingsBefore   = `{"Action":"configure-web-protection","Account":"alice","Owner":"seller1","Domain":"shop.example","Settings":{"ProtectedDirs":[],"DenyIps":[],"ErrorPages":[]},"Generation":9}`
)

func TestUnderAttackWireFormat(t *testing.T) {
	ws := webSettings{UnderAttack: &webUnderAttack{On: true, ExemptPaths: []string{"/api", "/hooks/pay"}}}
	ws.normalize()
	settings, err := agentSettings(&ws)
	if err != nil {
		t.Fatal(err)
	}
	before := webSettings{}
	before.normalize()
	plain, _ := agentSettings(&before)
	for _, c := range []struct {
		req  any
		want string
	}{
		{agentclient.SetUnderAttackAllRequest{Action: "set-under-attack-all", Owner: "root", On: true, Generation: 7}, goUnderAttackAllJSON},
		{agentclient.ConfigureWebProtectionRequest{Action: "configure-web-protection", Account: "alice", Owner: "seller1", Domain: "shop.example", Settings: settings, Generation: 9}, goUnderAttackSiteJSON},
		// Off with no paths, as every site was before the mode.
		{agentclient.ConfigureWebProtectionRequest{Action: "configure-web-protection", Account: "alice", Owner: "seller1", Domain: "shop.example", Settings: plain, Generation: 9}, goWebSettingsBefore},
	} {
		got, _ := json.Marshal(c.req)
		if string(got) != c.want {
			t.Fatalf("wire format changed:\n got %s\nwant %s", got, c.want)
		}
	}
	off := webSettings{UnderAttack: &webUnderAttack{}}
	if off.normalize(); off.UnderAttack != nil {
		t.Fatal("a mode that is off with no paths is not kept")
	}
}

// The same paths as coco-guard-core gate.rs (exempt_paths_are_checked).
func TestExemptPathsMatchTheAgent(t *testing.T) {
	for _, good := range []string{"/api", "/webhooks/stripe", "/feed.xml", "/~user", "/a-b_c/D.1", "/user/login/help", "/wp-login.php5"} {
		if !validExemptPath(good) {
			t.Fatalf("%s was refused", good)
		}
	}
	bad := []string{
		"", "/", "api", "/api/", "//x", "/a//b", "/../x", "/a/..", "/./x", "/a b", "/a;b",
		"/a{b", "/a}", "/a$b", "/a'b", "/a\"b", "/a\nb", "/a#b", "/a%2e", "/a?b", "/a*",
		"/a\\b", "/é", "/.well-known", "/.Well-Known/x", "/__coco/verify",
		"/__COCO_site_gate", "/wp-login.php", "/blog/WP-Login.php", "/xmlrpc.php",
		"/user/login", "/site/administrator/index.php", "/wp-login.php/api", "/blog/XMLRPC.php/x/y",
		"/administrator/index.php/x", "/" + strings.Repeat("a", 200),
	}
	for _, p := range bad {
		if validExemptPath(p) {
			t.Fatalf("%q was accepted", p)
		}
	}
	dirs := []webProtectedDir{{Path: "/admin"}, {Path: "/"}}
	many := make([]string, maxExemptPaths+1)
	for i := range many {
		many[i] = fmt.Sprintf("/p%d", i)
	}
	for _, paths := range [][]string{{"/api", "/api"}, {"/admin"}, {"/admin/api"}, many, {"/ok", "/wp-login.php"}} {
		if checkExemptPaths(paths, dirs) == nil {
			t.Fatalf("%v was accepted", paths)
		}
	}
	// A password on the whole site applies on exempt paths too.
	if err := checkExemptPaths(append([]string{"/administrator", "/adm"}, many[3:]...), dirs); err != nil {
		t.Fatal(err)
	}
}

func TestUnderAttack(t *testing.T) {
	guard := &fakeGuard{}
	e := newCertEnv(t, Config{GuardSocket: "/run/coco-guard/control.sock", GuardCall: guard.call})
	ctx := context.Background()
	a, _ := e.auth.GetManagedAccount(ctx, "alice")
	a.Domains = `["shop.example.test"]`
	_ = e.auth.UpsertManagedAccount(ctx, a)
	refuse := false
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		switch {
		case refuse:
			return agentclient.Response{}, errors.New("provisioning operation rejected or failed")
		case req["Action"] == "set-under-attack-all":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"on":true,"accounts":2,"failed":[]}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	sites := func(c *testClient, query string) (map[string]any, []map[string]any) {
		t.Helper()
		code, out := c.do("GET", "/api/v1/web/under-attack"+query, nil)
		if code != 200 {
			t.Fatalf("list: %d %v", code, out)
		}
		var list []map[string]any
		for _, s := range out["sites"].([]any) {
			list = append(list, s.(map[string]any))
		}
		return out, list
	}
	lastSettings := func() map[string]any {
		t.Helper()
		sent := e.actions("configure-web-protection")
		if len(sent) == 0 {
			t.Fatal("nothing sent")
		}
		return sent[len(sent)-1]["Settings"].(map[string]any)
	}

	// An owner sees their own sites, all off, and that the guard answers.
	out, list := sites(e.alice, "")
	if out["guard"] != "ok" || out["all_sites"] != false || out["max_exempt_paths"] != float64(maxExemptPaths) || len(list) != 2 ||
		list[0]["domain"] != "alice.example.test" || list[1]["domain"] != "shop.example.test" || list[1]["on"] != false {
		t.Fatalf("owner's list: %v", out)
	}

	// On, with paths that skip the check; the rest of the settings go along.
	if code, out := e.alice.do("POST", "/api/v1/web/settings", map[string]any{"account": "alice", "domain": "shop.example.test",
		"protected_dirs": []map[string]any{{"path": "/admin", "realm": "Staff", "users": []map[string]any{{"name": "ana", "password": "Ana-secret-1"}}}},
		"deny_ips":       []string{"198.51.100.7"}}); code != 200 {
		t.Fatalf("settings: %d %v", code, out)
	}
	code, out := e.alice.do("POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "Shop.Example.Test.", "on": true, "exempt_paths": []string{"/api", "/hooks/pay"}})
	if code != 200 || out["site"].(map[string]any)["on"] != true {
		t.Fatalf("on: %d %v", code, out)
	}
	st := lastSettings()
	ua := st["UnderAttack"].(map[string]any)
	if ua["On"] != true || len(ua["ExemptPaths"].([]any)) != 2 || st["DenyIps"].([]any)[0] != "198.51.100.7" {
		t.Fatalf("sent: %v", st)
	}
	// The folder's users keep their passwords: none is sent again.
	if u := st["ProtectedDirs"].([]any)[0].(map[string]any)["Users"].([]any)[0].(map[string]any); u["Name"] != "ana" || u["PasswordHash"] != nil {
		t.Fatalf("folder user: %v", u)
	}
	if _, list = sites(e.alice, "?account=alice"); list[1]["on"] != true || list[0]["on"] != false {
		t.Fatalf("after on: %v", list)
	}
	if a := e.audits(t, "under-attack"); len(a) != 1 || a[0].Target != "shop.example.test" || a[0].Status != "ok on" {
		t.Fatalf("audit: %+v", a)
	}

	// Saving the other settings keeps the mode; changing it there is refused.
	other := map[string]any{"account": "alice", "domain": "shop.example.test", "deny_ips": []string{"198.51.100.8"},
		"protected_dirs": []map[string]any{{"path": "/admin", "realm": "Staff", "users": []map[string]any{{"name": "ana"}}}}}
	if code, out := e.alice.do("POST", "/api/v1/web/settings", other); code != 200 {
		t.Fatalf("other settings: %d %v", code, out)
	}
	if ua := lastSettings()["UnderAttack"].(map[string]any); ua["On"] != true {
		t.Fatalf("the mode was dropped: %v", ua)
	}
	other["under_attack"] = map[string]any{"on": true, "exempt_paths": []string{"/api", "/hooks/pay"}}
	if code, out := e.alice.do("POST", "/api/v1/web/settings", other); code != 200 {
		t.Fatalf("the same mode sent back: %d %v", code, out)
	}
	other["under_attack"] = map[string]any{"on": false}
	if code, out := e.alice.do("POST", "/api/v1/web/settings", other); code != 400 || !strings.Contains(out["error"].(string), "/api/v1/web/under-attack") {
		t.Fatalf("a change there: %d %v", code, out)
	}
	// A folder that would take in an exempt path.
	delete(other, "under_attack")
	other["protected_dirs"] = []map[string]any{{"path": "/hooks", "realm": "Staff", "users": []map[string]any{{"name": "ana", "password": "Ana-secret-1"}}}}
	if code, out := e.alice.do("POST", "/api/v1/web/settings", other); code != 400 || !strings.Contains(out["error"].(string), "protected folder /hooks") {
		t.Fatalf("folder over an exempt path: %d %v", code, out)
	}

	// Checks before the agent is asked.
	sent := len(e.agentLog())
	for _, c := range []struct {
		body map[string]any
		code int
		why  string
	}{
		{map[string]any{"account": "bob", "domain": "bob.example.test", "on": true}, 403, "scope"},
		{map[string]any{"account": "alice", "domain": "bob.example.test", "on": true}, 400, "belong"},
		{map[string]any{"account": "alice", "domain": "shop.example.test", "on": true, "exempt_paths": []string{"/wp-login.php"}}, 400, "login pages"},
		{map[string]any{"account": "alice", "domain": "shop.example.test", "on": true, "exempt_paths": []string{"/admin/api"}}, 400, "protected folder /admin"},
		{map[string]any{"account": "alice", "domain": "shop.example.test", "on": true, "exempt_paths": []string{"/a", "/a"}}, 400, "twice"},
		{map[string]any{"account": "alice", "domain": "shop.example.test", "on": "yes"}, 400, "invalid"},
	} {
		code, out := e.alice.do("POST", "/api/v1/web/under-attack", c.body)
		if code != c.code || !strings.Contains(fmt.Sprint(out["error"]), c.why) {
			t.Fatalf("%v: %d %v", c.body, code, out)
		}
	}
	if len(e.agentLog()) != sent {
		t.Fatal("a refused change reached the agent")
	}

	// A guard that does not answer: the mode cannot go on (the site would
	// close at once), but it can go off.
	guard.err = errors.New("connection refused")
	if out, _ := sites(e.alice, ""); out["guard"] != "down" {
		t.Fatalf("guard state: %v", out["guard"])
	}
	if code, out := e.alice.do("POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "alice.example.test", "on": true}); code != 503 || !strings.Contains(out["error"].(string), "closed") {
		t.Fatalf("on without the guard: %d %v", code, out)
	}
	if code, out := e.alice.do("POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "shop.example.test", "on": false, "exempt_paths": []string{"/api"}}); code != 200 {
		t.Fatalf("off without the guard: %d %v", code, out)
	}
	guard.err = nil
	if ua := lastSettings()["UnderAttack"].(map[string]any); ua["On"] != false || len(ua["ExemptPaths"].([]any)) != 1 {
		t.Fatalf("off keeps its paths: %v", ua)
	}

	// A refusal changes nothing that is stored.
	refuse = true
	if code, out := e.alice.do("POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "shop.example.test", "on": true}); code != 400 || !strings.Contains(out["error"].(string), "refused") {
		t.Fatalf("refusal: %d %v", code, out)
	}
	refuse = false
	if _, list = sites(e.alice, ""); list[1]["on"] != false || len(list[1]["exempt_paths"].([]any)) != 1 {
		t.Fatalf("after a refusal: %v", list)
	}
	if a := e.audits(t, "under-attack"); a[0].Status != "failed" {
		t.Fatalf("audit of a refusal: %+v", a[0])
	}

	// A reseller manages its accounts' sites only.
	seller := e.reseller(t, "seller1")
	if _, list = sites(seller, ""); len(list) != 2 || list[0]["account"] != "alice" {
		t.Fatalf("reseller's list: %v", list)
	}
	if code, _ := seller.do("POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "alice.example.test", "on": true}); code != 200 {
		t.Fatal("reseller on its account")
	}
	if code, _ := seller.do("POST", "/api/v1/web/under-attack", map[string]any{"account": "bob", "domain": "bob.example.test", "on": true}); code != 403 {
		t.Fatal("reseller on another's account")
	}
	if code, _ := seller.do("GET", "/api/v1/web/under-attack?account=bob", nil); code != 403 {
		t.Fatal("reseller lists another's account")
	}

	// Every site at once: admins only, each request with a newer generation.
	if code, _ := seller.do("POST", "/api/v1/web/under-attack/all", map[string]any{"on": true}); code != 403 {
		t.Fatal("reseller switched every site")
	}
	if code, _ := e.alice.do("POST", "/api/v1/web/under-attack/all", map[string]any{"on": true}); code != 403 {
		t.Fatal("owner switched every site")
	}
	root := e.root(t)
	if out, list := sites(root, ""); len(list) != 3 || out["all_sites"] != false {
		t.Fatalf("admin's list: %v", out)
	}
	code, out = root.do("POST", "/api/v1/web/under-attack/all", map[string]any{"on": true})
	if code != 200 || out["all_sites"] != true || out["accounts"] != float64(2) {
		t.Fatalf("all on: %d %v", code, out)
	}
	code, _ = root.do("POST", "/api/v1/web/under-attack/all", map[string]any{"on": true})
	all := e.actions("set-under-attack-all")
	if code != 200 || len(all) != 2 || all[0]["Owner"] != "root" || all[0]["On"] != true || all[1]["Generation"].(float64) <= all[0]["Generation"].(float64) {
		t.Fatalf("all requests: %d %v", code, all)
	}
	if out, _ := sites(e.alice, ""); out["all_sites"] != true {
		t.Fatal("owners see the switch for every site")
	}
	guard.err = errors.New("connection refused")
	if code, _ := root.do("POST", "/api/v1/web/under-attack/all", map[string]any{"on": true}); code != 503 {
		t.Fatal("every site on without the guard")
	}
	if code, _ := root.do("POST", "/api/v1/web/under-attack/all", map[string]any{"on": false}); code != 200 {
		t.Fatal("every site off without the guard")
	}
	guard.err = nil
	refuse = true
	if code, _ := root.do("POST", "/api/v1/web/under-attack/all", map[string]any{"on": true}); code != 400 {
		t.Fatal("a refused switch")
	}
	refuse = false
	if out, _ := sites(root, ""); out["all_sites"] != false {
		t.Fatal("a refused switch was stored")
	}
	all = e.actions("set-under-attack-all")
	if g := all[len(all)-1]["Generation"].(float64); g <= all[len(all)-2]["Generation"].(float64) {
		t.Fatal("a failed request's generation was used again")
	}
	if a := e.audits(t, "under-attack"); a[0].Target != "all sites" || a[0].Status != "failed" || a[1].Status != "ok off" {
		t.Fatalf("audit: %+v", a[:2])
	}

	// API tokens: within the login's scope; read-only ones only look.
	raw, err := e.auth.CreateAPIToken(ctx, "alice", "monitor", false, "", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ro, _ := e.auth.CreateAPIToken(ctx, "alice", "viewer", true, "", time.Now().Add(time.Hour))
	h := e.srv.Handler()
	if code, out := bearerDo(h, raw, "POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "alice.example.test", "on": true}); code != 200 {
		t.Fatalf("token: %d %v", code, out)
	}
	if code, _ := bearerDo(h, raw, "POST", "/api/v1/web/under-attack", map[string]any{"account": "bob", "domain": "bob.example.test", "on": true}); code != 403 {
		t.Fatal("token outside its login's scope")
	}
	if code, _ := bearerDo(h, ro, "GET", "/api/v1/web/under-attack", nil); code != 200 {
		t.Fatal("read-only token cannot look")
	}
	if code, _ := bearerDo(h, ro, "POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "alice.example.test", "on": false}); code != 403 {
		t.Fatal("read-only token changed the mode")
	}
	if f, ok := featureForPath("/api/v1/web/under-attack"); !ok || f.Name != "web-settings" {
		t.Fatal("the plan feature for web settings covers the mode")
	}

	// A removed domain's settings go with it.
	if code, out := e.alice.do("POST", "/api/v1/domains", map[string]any{"action": "remove", "account": "alice", "domain": "shop.example.test"}); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	if raw, _ := e.auth.GetMeta(ctx, webSettingsKey("shop.example.test")); raw != "" {
		t.Fatalf("kept: %s", raw)
	}
	// A restarted panel lists what was stored.
	srv, _ := NewServer(e.srv.cfg)
	again := login(t, srv.Handler(), "alice", "Password-1234!", "")
	if _, list = sites(again, ""); len(list) != 1 || list[0]["on"] != true {
		t.Fatalf("after a restart: %v", list)
	}
	// And a terminated account's, so a later one of the same name starts
	// without them.
	if code, out := root.do("POST", "/api/v1/accounts/action", map[string]any{"account": "alice", "action": "terminate"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	if raw, _ := e.auth.GetMeta(ctx, webSettingsKey("alice.example.test")); raw != "" {
		t.Fatalf("kept after terminate: %s", raw)
	}
}

// The switch and the other settings, saved while the other is on its way
// to the agent, both stay.
func TestUnderAttackMeetsOtherSettings(t *testing.T) {
	switchOn := func(e *certEnv) int {
		code, _ := e.alice.do("POST", "/api/v1/web/under-attack", map[string]any{"account": "alice", "domain": "alice.example.test", "on": true})
		return code
	}
	saveOther := func(e *certEnv) int {
		code, _ := e.alice.do("POST", "/api/v1/web/settings", map[string]any{"account": "alice", "domain": "alice.example.test", "deny_ips": []string{"198.51.100.7"}})
		return code
	}
	for i, order := range [][2]func(*certEnv) int{{switchOn, saveOther}, {saveOther, switchOn}} {
		e := newCertEnv(t, Config{GuardSocket: "/run/coco-guard/control.sock", GuardCall: (&fakeGuard{}).call})
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		e.hook = func(req map[string]any) (agentclient.Response, error) {
			switch req["Action"] {
			case "list-plans": // the plan's features, for the owner's login
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{}}}`)}, nil
			case "configure-web-protection": // the first save waits
				once.Do(func() {
					close(entered)
					<-release
				})
			}
			return agentclient.Response{OK: true}, nil
		}
		codes := make(chan int, 2)
		go func() { codes <- order[0](e) }()
		<-entered
		go func() { codes <- order[1](e) }()
		time.Sleep(200 * time.Millisecond)
		close(release)
		if a, b := <-codes, <-codes; a != 200 || b != 200 {
			t.Fatalf("order %d: answers %d %d", i, a, b)
		}
		sent := e.actions("configure-web-protection")
		last := sent[len(sent)-1]["Settings"].(map[string]any)
		if ua, _ := last["UnderAttack"].(map[string]any); ua == nil || ua["On"] != true || len(last["DenyIps"].([]any)) != 1 {
			t.Fatalf("order %d: the agent was sent last %v", i, last)
		}
		if ws := e.srv.loadWebSettings(context.Background(), "alice.example.test"); ws.UnderAttack == nil || !ws.UnderAttack.On || len(ws.DenyIPs) != 1 {
			t.Fatalf("order %d: stored %+v", i, ws)
		}
	}
}

func TestUnderAttackGuardAlert(t *testing.T) {
	e := newGuardAlertEnv(t,
		panelauth.ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example", Domains: `["shop.example"]`},
		panelauth.ManagedAccount{Account: "bob", Owner: "seller1", Domain: "bob.example", Domains: `[]`})
	ctx := context.Background()
	srv := e.server(t, true)
	e.guard.err = errors.New("connection refused")
	t0 := time.Now().Truncate(time.Second)
	guardAlert := func(at time.Time) panelauth.Alert {
		t.Helper()
		rep, err := srv.checkAlerts(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range rep.Open {
			if a.Key == "guard" {
				return a
			}
		}
		t.Fatalf("no guard alert: %+v", rep.Open)
		return panelauth.Alert{}
	}
	if a := guardAlert(t0); a.Severity != "high" || strings.Contains(a.Title, "closed") {
		t.Fatalf("no site in the mode: %+v", a)
	}
	put := func(domain string, on bool) {
		raw, _ := json.Marshal(webSettings{UnderAttack: &webUnderAttack{On: on, ExemptPaths: []string{}}})
		_ = e.auth.SetMeta(ctx, webSettingsKey(domain), string(raw))
	}
	// A domain no account has any more does not count.
	put("gone.example", true)
	put("bob.example", false)
	if a := guardAlert(t0.Add(time.Minute)); a.Severity != "high" {
		t.Fatalf("stale settings: %+v", a)
	}
	put("shop.example", true)
	a := guardAlert(t0.Add(2 * time.Minute))
	if a.Severity != "critical" || a.Title != "The security guard does not answer: shop.example is closed (under-attack mode)" ||
		!strings.Contains(a.Detail, "temporarily unavailable") || !strings.Contains(a.Detail, "connection refused") {
		t.Fatalf("one site: %+v", a)
	}
	put("bob.example", true)
	if a := guardAlert(t0.Add(3 * time.Minute)); a.Title != "The security guard does not answer: 2 sites in under-attack mode are closed" {
		t.Fatalf("two sites: %+v", a)
	}
	_ = srv.saveUnderAttackAll(ctx, underAttackAll{On: true, Generation: 1})
	if a := guardAlert(t0.Add(4 * time.Minute)); !strings.HasSuffix(a.Title, ": every site is closed (under-attack mode for all sites)") {
		t.Fatalf("every site: %+v", a)
	}
	// The admins hear at once that it got worse.
	if !slices.ContainsFunc(e.sent(), func(m map[string]any) bool {
		return strings.Contains(m["Body"].(string), "Worse:\n  [CRITICAL] The security guard does not answer: shop.example is closed")
	}) {
		t.Fatalf("reports: %v", e.sent())
	}
}
