package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func TestSecurityViewsPerAccount(t *testing.T) {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	secrets := map[string]string{}
	for _, u := range []struct{ name, role, owner string }{
		{"root1", panelauth.RoleAdmin, "root"}, {"seller1", panelauth.RoleReseller, "seller1"}, {"seller2", panelauth.RoleReseller, "seller2"},
	} {
		sec, err := auth.CreateUser(ctx, u.name, u.role, u.owner, "Password-1234!", "")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := panelauth.ComputeTOTP(sec, time.Now())
		if err := auth.EnableTOTP(ctx, u.name, code); err != nil {
			t.Fatal(err)
		}
		secrets[u.name] = sec
	}
	for _, a := range []panelauth.ManagedAccount{
		{Account: "alice", Owner: "seller1", Domain: "alice.example", Domains: `["shop.example","blog.alice.example","shared.example"]`},
		{Account: "carol", Owner: "seller1", Domain: "carol.example", Domains: `[]`},
		{Account: "bob", Owner: "seller2", Domain: "bob.example", Domains: `["Shared.Example."]`},
	} {
		a.Plan, a.Shell, a.Gen = "starter", "sftp", 1
		if err := auth.UpsertManagedAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
		if _, err := auth.CreateUser(ctx, a.Account, panelauth.RoleUser, a.Owner, "Password-1234!", ""); err != nil {
			t.Fatal(err)
		}
	}

	base := time.Now().Unix() - 600
	at := func(i int) int64 { return base + int64(i) }
	cut := strings.Repeat("a", 50) + "@alice.example" // 64 characters: the guard may have cut a longer name
	guard := &fakeGuard{records: []map[string]any{
		authIncident(at(1), "brute-force", "ssh", "198.51.100.1", "alice", "ban", 900),
		authIncident(at(2), "brute-force", "mail", "198.51.100.2", "info@Shop.Example", "ban", 900),
		authIncident(at(3), "brute-force", "cms-login", "198.51.100.3", "www.alice.example", "delay", 60),
		authIncident(at(4), "brute-force", "webmail", "198.51.100.4", "x@bob.example", "ban", 900),
		authIncident(at(5), "brute-force", "ftp", "198.51.100.5", "deploy@carol.example", "ban", 900),
		authIncident(at(6), "credential-stuffing", "ftp", "198.51.100.6", "carol", "ban", 900),
		authIncident(at(7), "brute-force", "ssh", "198.51.100.7", "root", "ban", 900),
		authIncident(at(8), "brute-force", "panel", "198.51.100.8", "seller1", "ban", 900),         // a reseller's login is no account
		authIncident(at(9), "brute-force", "mail", "198.51.100.9", "a@shared.example", "ban", 900), // two accounts list it
		authIncident(at(10), "brute-force", "mail", "198.51.100.10", cut, "ban", 900),
		authIncident(at(11), "distributed-attack", "cms-login", "", "bob.example", "", 0),
		authIncident(at(12), "brute-force", "ssh", "198.51.100.12", "Alice", "ban", 900), // login names are case-sensitive
		authIncident(at(13), "brute-force", "ssh", "198.51.100.13", "", "ban", 900),
		{"kind": "waf", "at": at(14), "client_ip": "198.51.100.14", "host": "shop.example", "method": "GET", "path": "/x", "status": 403, "blocked": true, "hits": []any{}},
		{"kind": "php", "at": at(15), "account": "carol", "client_ip": "198.51.100.15", "feature": "disabled_function", "action": "drop", "message": "exec", "location": nil},
		{"kind": "php", "at": at(16), "account": "ghost", "client_ip": "198.51.100.16", "feature": "disabled_function", "action": "drop", "message": "exec", "location": nil},
		{"kind": "waf", "at": at(17), "client_ip": "198.51.100.17", "host": "evil.example", "method": "GET", "path": "/", "status": 403, "blocked": true, "hits": []any{}},
	}}
	block := func(source, family, reason, scope string, secs, until int64) string {
		return fmt.Sprintf(`{"source":%q,"decision":{"step":{"step":"ban","secs":%d},"scope":%q,"family":%q,"reason":%q,"until":%d,"offence":1}}`,
			source, secs, scope, family, reason, until)
	}
	guard.active = "[" + strings.Join([]string{
		block("198.51.100.1", "ssh", "brute-force", "services", 900, at(1)+900),     // from alice's incident
		block("198.51.100.4", "webmail", "brute-force", "services", 900, at(4)+900), // from bob's
		block("198.51.100.7", "ssh", "brute-force", "services", 900, at(7)+900),     // from nobody's
		block("198.51.100.2", "mail", "brute-force", "services", 3600, at(2)+7200),  // a later block, not from alice's incident
		block("192.0.2.99", "panel", "manual", "all", 600, base+1200),
	}, ",") + "]"
	guard.attacked = `[{"family":"cms-login","target":"bob.example","until":1},{"family":"ssh","target":"root","until":1},{"family":"mail","target":"info@shop.example","until":1}]`

	srv, err := NewServer(Config{
		Auth: auth, AgentSocket: "/run/coco-agent.sock", GuardSocket: "/run/coco-guard/control.sock", GuardCall: guard.call,
		ApplyAgent: func(context.Context, string, any) (agentclient.Response, error) {
			return agentclient.Response{OK: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	clients := map[string]*testClient{}
	for _, name := range []string{"root1", "seller1", "seller2", "alice", "bob", "carol"} {
		code := ""
		if sec, ok := secrets[name]; ok {
			code, _ = panelauth.ComputeTOTP(sec, time.Now().Add(30*time.Second))
		}
		clients[name] = login(t, h, name, "Password-1234!", code)
	}
	// Names of other tenants, unattributed targets, guard counters and secrets.
	hidden := []string{"198.51.100.7", `"root"`, `"seller1"`, "shared.example", cut, "ghost", "Alice", "evil.example", "192.0.2.99", "stats", "Password-1234!"}
	for _, sec := range secrets {
		hidden = append(hidden, sec)
	}
	get := func(who, path string, want int) map[string]any {
		t.Helper()
		code, out := clients[who].do("GET", path, nil)
		if code != want {
			t.Fatalf("%s GET %s: %d %v", who, path, code, out)
		}
		if raw, _ := json.Marshal(out); who != "root1" || strings.Contains(path, "account=") {
			for _, s := range hidden {
				if strings.Contains(string(raw), s) {
					t.Fatalf("%s GET %s shows %q: %s", who, path, s, raw)
				}
			}
		}
		return out
	}
	// The incidents a view shows, as "n:account".
	seen := func(out map[string]any) []string {
		got := []string{}
		for _, x := range out["incidents"].([]any) {
			m := x.(map[string]any)
			got = append(got, fmt.Sprintf("%d:%v", int64(m["at"].(float64))-base, m["account"]))
		}
		return got
	}
	for _, c := range []struct {
		who, query string
		want       []string
	}{
		{"seller1", "", []string{"1:alice", "2:alice", "3:alice", "5:carol", "6:carol", "14:alice", "15:carol"}},
		{"seller2", "", []string{"4:bob", "11:bob"}},
		{"alice", "", []string{"1:alice", "2:alice", "3:alice", "14:alice"}},
		{"bob", "", []string{"4:bob", "11:bob"}},
		{"carol", "", []string{"5:carol", "6:carol", "15:carol"}},
		{"root1", "?account=carol", []string{"5:carol", "6:carol", "15:carol"}},
		{"seller1", "?account=carol", []string{"5:carol", "6:carol", "15:carol"}},
		{"seller1", "?limit=2", []string{"14:alice", "15:carol"}},
		{"seller1", fmt.Sprintf("?since=%d", at(5)), []string{"5:carol", "6:carol", "14:alice", "15:carol"}},
	} {
		if got := seen(get(c.who, "/api/v1/security/incidents"+c.query, 200)); !slices.Equal(got, c.want) {
			t.Fatalf("%s incidents%s: %v, want %v", c.who, c.query, got, c.want)
		}
	}
	last := guard.calls[len(guard.calls)-1]
	if last["limit"] != float64(maxGuardIncidents) || last["since"] != float64(at(5)) {
		t.Fatalf("scoped views must read the guard's newest records: %v", last)
	}

	// Admins keep the whole server, as before.
	all := get("root1", "/api/v1/security/incidents", 200)["incidents"].([]any)
	if len(all) != len(guard.records) {
		t.Fatalf("admin sees %d of %d incidents", len(all), len(guard.records))
	}
	if _, ok := all[0].(map[string]any)["account"]; ok {
		t.Fatal("the admin's view was changed")
	}

	// Another tenant's account, unknown names and bad input.
	for _, c := range []struct {
		who, query string
		want       int
	}{
		{"seller1", "?account=bob", 403}, {"seller2", "?account=alice", 403}, {"alice", "?account=carol", 403},
		{"bob", "?account=alice", 403}, {"seller1", "?account=nobody", 404}, {"seller1", "?account=Bad-Name", 400},
		{"alice", "?account=", 400}, {"alice", "?limit=0", 400}, {"alice", "?limit=2001", 400}, {"root1", "?limit=x", 400},
		{"alice", "?since=-1", 400}, {"root1", "?since=yesterday", 400},
	} {
		get(c.who, "/api/v1/security/incidents"+c.query, c.want)
	}
	for _, q := range []string{"?account=bob", "?account=nobody", "?account=a%20b"} {
		if code, _ := clients["alice"].do("GET", "/api/v1/security/overview"+q, nil); code < 400 {
			t.Fatalf("overview%s: %d", q, code)
		}
	}

	// The overview: blocks set by incidents aimed at the caller's accounts,
	// their targets under attack, and no guard counters.
	brief := func(out map[string]any, key, field string) []string {
		got := []string{}
		for _, x := range out[key].([]any) {
			m := x.(map[string]any)
			got = append(got, fmt.Sprintf("%v:%v", m[field], m["account"]))
		}
		return got
	}
	for _, c := range []struct {
		who, query       string
		active, attacked []string
	}{
		{"seller1", "", []string{"198.51.100.1:alice"}, []string{"info@shop.example:alice"}},
		{"seller2", "", []string{"198.51.100.4:bob"}, []string{"bob.example:bob"}},
		{"alice", "", []string{"198.51.100.1:alice"}, []string{"info@shop.example:alice"}},
		{"carol", "", []string{}, []string{}},
		{"root1", "?account=bob", []string{"198.51.100.4:bob"}, []string{"bob.example:bob"}},
	} {
		out := get(c.who, "/api/v1/security/overview"+c.query, 200)
		if _, ok := out["status"]; ok {
			t.Fatalf("%s got the guard's counters", c.who)
		}
		if a, b := brief(out, "active", "source"), brief(out, "attacked", "target"); !slices.Equal(a, c.active) || !slices.Equal(b, c.attacked) {
			t.Fatalf("%s overview%s: active %v attacked %v", c.who, c.query, a, b)
		}
	}
	if out := get("root1", "/api/v1/security/overview", 200); out["status"] == nil || len(out["active"].([]any)) != 5 || len(out["attacked"].([]any)) != 3 {
		t.Fatalf("admin overview: %v", out)
	}

	// Large WAF records: fewer incidents are asked for, the view still works.
	guard.maxLimit = 500
	if got := seen(get("bob", "/api/v1/security/incidents", 200)); !slices.Equal(got, []string{"4:bob", "11:bob"}) {
		t.Fatalf("after a too large reply: %v", got)
	}
	if n := len(guard.calls); guard.calls[n-2]["limit"] != float64(2000) || guard.calls[n-1]["limit"] != float64(500) {
		t.Fatalf("no smaller retry: %v", guard.calls[n-2:])
	}
	guard.maxLimit = 0

	// A guard that fails, or none at all.
	guard.err = errors.New("connection refused")
	get("alice", "/api/v1/security/incidents", 502)
	get("seller1", "/api/v1/security/overview", 502)
	guard.err = nil
	off, err := NewServer(Config{Auth: auth, AgentSocket: "/run/coco-agent.sock"})
	if err != nil {
		t.Fatal(err)
	}
	clients["alice"].h = off.Handler()
	get("alice", "/api/v1/security/incidents", 503)
	get("alice", "/api/v1/security/overview", 503)
}

func TestAccountIndexFindsTheAccount(t *testing.T) {
	ix := accountIndex{
		accounts: map[string]panelauth.ManagedAccount{"alice": {}, "alice_wp": {}, "al": {}, "bob": {}},
		domains:  map[string]string{"alice.example": "alice", "shop.alice.example": "bob", "shared.example": "", "bob.example": "bob"},
	}
	for _, c := range []struct{ family, target, want string }{
		// A mailbox reached through a master login is the mailbox's.
		{"mail", "info@alice.example*coco-sso", "alice"},
		{"webmail", "info@alice.example*", "alice"},
		{"ssh", "alice*x", ""},
		// FTP logins made from an account's name: the longest account wins,
		// and an account of that very name is itself.
		{"ftp", "alice_backup", "alice"},
		{"ftp", "alice_wp", "alice_wp"},
		{"ftp", "alice_wp_old", "alice_wp"},
		{"ftp", "al_x", "al"},
		{"ftp", "nobody_x", ""},
		{"ftp", "_alice", ""},
		{"ssh", "alice_backup", ""},
		{"panel", "alice_backup", ""},
		// Names under a domain are its account's, unless another account
		// lists them; a name two accounts list stops the walk.
		{"cms-login", "www.alice.example", "alice"},
		{"cms-login", "blog.Alice.Example.", "alice"},
		{"cms-login", "x.shop.alice.example", "bob"},
		{"cms-login", "www.shared.example", ""},
		{"cms-login", "example", ""},
		{"cms-login", "alice.example.evil", ""},
		{"mail", "info@mail.alice.example", "alice"},
		{"mail", "x@sub.shared.example", ""},
		{"ftp", "deploy@shop.alice.example", "bob"},
	} {
		if got := ix.target(c.family, c.target); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.family, c.target, got, c.want)
		}
	}
}
