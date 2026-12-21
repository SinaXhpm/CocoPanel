package panelapi

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPlansAndResellerLimits(t *testing.T) {
	e := newBillingEnv(t)
	seller := e.signIn(t, "seller1")
	root := e.signIn(t, "root")

	code, out := seller.do("GET", "/api/v1/plans", nil)
	if code != 200 || len(out["plans"].(map[string]any)) != 2 {
		t.Fatalf("plans: %d %v", code, out)
	}
	if code, _ := seller.do("POST", "/api/v1/plans", map[string]any{"name": "gold", "plan": map[string]any{"DiskMiB": 1}}); code != 403 {
		t.Fatal("a reseller saved a plan")
	}
	before := time.Now().Unix()
	if code, out := root.do("POST", "/api/v1/plans", map[string]any{"name": "gold", "plan": map[string]any{"DiskMiB": 51200, "MemoryMaxMiB": 2048}}); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	saved := e.calls("save-plan")
	if len(saved) != 1 || saved[0]["Name"] != "gold" || saved[0]["Plan"].(map[string]any)["DiskMiB"] != float64(51200) || saved[0]["Generation"].(float64) < float64(before) {
		t.Fatalf("save request: %v", saved)
	}
	if code, _ := root.do("POST", "/api/v1/plans/delete", map[string]any{"name": "gold"}); code != 200 {
		t.Fatal("delete")
	}
	if d := e.calls("delete-plan"); len(d) != 1 || d[0]["Generation"].(float64) <= saved[0]["Generation"].(float64) {
		t.Fatalf("delete request: %v", d)
	}

	// Limits: two accounts, 4096 MiB of plans, starter and pro only.
	if code, _ := root.do("POST", "/api/v1/resellers/limits", map[string]any{"reseller": "nobody", "max_accounts": 1}); code != 404 {
		t.Fatal("limits for an unknown reseller")
	}
	if code, _ := root.do("POST", "/api/v1/resellers/limits", map[string]any{"reseller": "seller1", "max_accounts": 2, "max_disk_mib": 4096, "plans": []string{"starter", "pro"}}); code != 200 {
		t.Fatal("set limits")
	}
	if code, out := seller.do("POST", "/api/v1/accounts", map[string]any{"account": "kate", "domain": "kate.example.test", "plan": "starter", "password": "Kate-pass-1"}); code != 201 {
		t.Fatalf("within the limits: %d %v", code, out)
	}
	code, out = seller.do("POST", "/api/v1/accounts", map[string]any{"account": "liam", "domain": "liam.example.test", "plan": "starter", "password": "Liam-pass-1"})
	if code != 403 || !strings.Contains(out["error"].(string), "all the accounts") {
		t.Fatalf("over the account limit: %d %v", code, out)
	}
	// pro has unlimited disk, which a disk pool cannot hold.
	code, out = seller.do("POST", "/api/v1/accounts/action", map[string]any{"action": "change-plan", "account": "kate", "plan": "pro"})
	if code != 403 || !strings.Contains(out["error"].(string), "disk space") {
		t.Fatalf("over the disk pool: %d %v", code, out)
	}
	_, out = seller.do("GET", "/api/v1/resellers/limits", nil)
	used := out["used"].(map[string]any)
	if used["accounts"] != float64(2) || used["disk_mib"] != float64(4096) {
		t.Fatalf("use: %v", out)
	}

	// A plan outside the list is refused, also to billing systems.
	if code, _ := root.do("POST", "/api/v1/resellers/limits", map[string]any{"reseller": "seller1", "plans": []string{"pro"}}); code != 200 {
		t.Fatal("narrow the plans")
	}
	_, out = seller.do("GET", "/api/v1/plans", nil)
	if p := out["plans"].(map[string]any); len(p) != 1 || p["pro"] == nil {
		t.Fatalf("a reseller sees only its plans: %v", p)
	}
	_, out = seller.do("POST", "/api/v1/tokens", map[string]any{"name": "whmcs"})
	if _, res := e.whm("seller1", out["token"].(string), "createacct", url.Values{"username": {"mona"}, "domain": {"mona.example.test"}, "plan": {"starter"}, "password": {"Mona-pass-1"}}); whmOK(res) {
		t.Fatal("billing created an account on a plan outside the list")
	}
	// Admins are not limited.
	if code, _ := root.do("POST", "/api/v1/accounts", map[string]any{"account": "nina", "owner": "seller1", "domain": "nina.example.test", "plan": "starter", "password": "Nina-pass-1"}); code != 201 {
		t.Fatal("an admin was limited")
	}
}

func TestMigrationObeysResellerLimits(t *testing.T) {
	e := newBillingEnv(t)
	seller := e.signIn(t, "seller1")
	root := e.signIn(t, "root")
	migrate := func(c *testClient, account, plan string, extra map[string]any) (int, map[string]any) {
		body := map[string]any{
			"run_id": "run-" + account, "account": account, "source_product": "cpanel",
			"operations": []any{map[string]any{
				"Action": "create-account", "Account": account, "Owner": "seller1",
				"Domain": account + ".example.test", "Plan": plan, "Generation": 2,
			}},
		}
		for k, v := range extra {
			body[k] = v
		}
		return c.do("POST", "/api/v1/migrations/execute", body)
	}
	refused := func(what string, code, want int, out map[string]any, text string) {
		t.Helper()
		msg, _ := out["error"].(string)
		if code != want || !strings.Contains(msg, text) || len(e.calls("create-snapshot")) != 0 {
			t.Fatalf("%s: %d %v", what, code, out)
		}
	}

	// seller1 already has erin: one account, on starter only.
	if code, _ := root.do("POST", "/api/v1/resellers/limits", map[string]any{"reseller": "seller1", "max_accounts": 1, "plans": []string{"starter"}}); code != 200 {
		t.Fatal("set limits")
	}
	code, out := migrate(seller, "frank", "starter", nil)
	refused("past the account limit", code, 403, out, "all the accounts")
	code, out = migrate(seller, "frank", "pro", nil)
	refused("a plan outside the list", code, 403, out, "may not use the plan")
	// The panel records the plan the agent is told to use.
	code, out = migrate(seller, "frank", "starter", map[string]any{"plan": "pro"})
	refused("two plans", code, 400, out, "inconsistent plan")
	code, out = migrate(root, "seller1", "starter", map[string]any{"owner": "seller1"})
	refused("a reseller's login name", code, 409, out, "login has this name")

	// Running erin's migration again is not one more account.
	if code, out := migrate(seller, "erin", "starter", nil); code != 200 {
		t.Fatalf("a second run: %d %v", code, out)
	}
	// Admins are not limited.
	if code, out := migrate(root, "gina", "pro", map[string]any{"owner": "seller1"}); code != 200 {
		t.Fatalf("an admin was limited: %d %v", code, out)
	}
	if a, err := e.auth.GetManagedAccount(context.Background(), "gina"); err != nil || a.Owner != "seller1" || a.Plan != "pro" {
		t.Fatalf("recorded plan: %+v %v", a, err)
	}
}
