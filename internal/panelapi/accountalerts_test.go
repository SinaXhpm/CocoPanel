package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// ownerAlertEnv: reseller seller1 has the accounts alice and erin, seller2
// has bob; each account has its own login. Every login has an address,
// root's included; the admins' alerts go to ops@example.test.
type ownerAlertEnv struct {
	auth    *panelauth.Store
	srv     *Server
	h       http.Handler
	secrets map[string]string
	clients map[string]*testClient
	mu      sync.Mutex
	usage   map[string]map[string]any // what the agent reports, by account
	disk    int                       // the server's own disk, in percent
	mails   []map[string]any
}

func newOwnerAlertEnv(t *testing.T) *ownerAlertEnv {
	t.Helper()
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	e := &ownerAlertEnv{auth: auth, secrets: map[string]string{}, clients: map[string]*testClient{},
		usage: map[string]map[string]any{}, disk: 50}
	for _, u := range []struct{ name, role, owner string }{
		{"root", panelauth.RoleAdmin, "root"}, {"seller1", panelauth.RoleReseller, "seller1"}, {"seller2", panelauth.RoleReseller, "seller2"},
	} {
		sec, err := auth.CreateUser(ctx, u.name, u.role, u.owner, "Password-1234!", "")
		if err != nil {
			t.Fatal(err)
		}
		code, _ := panelauth.ComputeTOTP(sec, time.Now())
		if err := auth.EnableTOTP(ctx, u.name, code); err != nil {
			t.Fatal(err)
		}
		e.secrets[u.name] = sec
		if err := auth.SetUserEmail(ctx, u.name, u.name+"@example.test"); err != nil {
			t.Fatal(err)
		}
	}
	st := panelauth.DefaultAlertSettings()
	st.Emails = []string{"ops@example.test"}
	if err := auth.SaveAlertSettings(ctx, st); err != nil {
		t.Fatal(err)
	}
	e.srv, err = NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock",
		BlocklistDNS: fakeDNS{},
		LocalIPs:     func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("46.4.10.20")} },
		ReadUsage: func(context.Context) ([]byte, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			rows := []map[string]any{}
			for _, name := range slices.Sorted(maps.Keys(e.usage)) {
				rows = append(rows, e.usage[name])
			}
			return json.Marshal(rows)
		},
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			e.mu.Lock()
			defer e.mu.Unlock()
			var d any
			switch m["Action"] {
			case "host-health":
				d = map[string]any{"hostname": "web1.example.net", "failed_units": []string{},
					"disks":      []map[string]any{{"path": "/", "used_percent": e.disk, "inodes_used_percent": 10, "free_bytes": 8 << 30}},
					"mail_queue": map[string]any{"total": 0, "deferred": 0}}
			case "send-alert-mail":
				e.mails = append(e.mails, m)
				d = map[string]any{"sent": 1}
			}
			raw, _ := json.Marshal(d)
			return agentclient.Response{OK: true, Details: raw}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.h = e.srv.Handler()
	for _, a := range [][2]string{{"alice", "seller1"}, {"erin", "seller1"}, {"bob", "seller2"}} {
		e.addAccount(t, a[0], a[1])
	}
	return e
}

// addAccount makes an account with its login and address.
func (e *ownerAlertEnv) addAccount(t *testing.T, name, owner string) {
	t.Helper()
	ctx := context.Background()
	if err := e.auth.UpsertManagedAccount(ctx, panelauth.ManagedAccount{Account: name, Owner: owner, Domain: name + ".example.test",
		Plan: "starter", Shell: "sftp", Gen: 3, Domains: "[]"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.auth.CreateUser(ctx, name, panelauth.RoleUser, owner, "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.auth.SetUserEmail(ctx, name, name+"@mail.example.test"); err != nil {
		t.Fatal(err)
	}
}

// setDomains gives an account these domains besides its main one.
func (e *ownerAlertEnv) setDomains(t *testing.T, account string, domains ...string) {
	t.Helper()
	ctx := context.Background()
	a, err := e.auth.GetManagedAccount(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(domains)
	a.Domains = string(raw)
	if err := e.auth.UpsertManagedAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
}

// use sets what the agent reports for an account, in percent of its
// monthly traffic and disk space; 100 is all of it. A negative traffic
// reports nothing.
func (e *ownerAlertEnv) use(account string, traffic, disk int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if traffic < 0 {
		delete(e.usage, account)
		return
	}
	e.usage[account] = map[string]any{"user": account, "monthly_bandwidth_bytes": int64(traffic) << 20 * 1024 / 100, "traffic_limit_mib": 1024,
		"traffic_percent": traffic, "traffic_exceeded": traffic >= 100, "quota_percent": disk, "exceeded_100": disk >= 100}
}

func (e *ownerAlertEnv) check(t *testing.T, at time.Time) {
	t.Helper()
	if _, err := e.srv.checkAlerts(context.Background(), at); err != nil {
		t.Fatal(err)
	}
}

// take returns the mails sent since the last take, by recipient.
func (e *ownerAlertEnv) take() map[string][]map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string][]map[string]any{}
	for _, m := range e.mails {
		for _, to := range m["To"].([]any) {
			out[to.(string)] = append(out[to.(string)], m)
		}
	}
	e.mails = nil
	return out
}

// client signs a login in once; a 2FA code works only once.
func (e *ownerAlertEnv) client(t *testing.T, name string) *testClient {
	t.Helper()
	if c, ok := e.clients[name]; ok {
		return c
	}
	code := ""
	if sec, ok := e.secrets[name]; ok {
		code, _ = panelauth.ComputeTOTP(sec, time.Now().Add(30*time.Second))
	}
	c := login(t, e.h, name, "Password-1234!", code)
	e.clients[name] = c
	return c
}

func (e *ownerAlertEnv) bearer(token, method, path string, body any) int {
	var b strings.Builder
	if body != nil {
		_ = json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(b.String()))
	r.RemoteAddr = here
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w.Code
}

func recipients(got map[string][]map[string]any) []string {
	return slices.Sorted(maps.Keys(got))
}

// one returns the only mail to addr.
func one(t *testing.T, got map[string][]map[string]any, addr string) (subject, body string) {
	t.Helper()
	if len(got[addr]) != 1 {
		t.Fatalf("mails to %s: %d (recipients %v)", addr, len(got[addr]), recipients(got))
	}
	return got[addr][0]["Subject"].(string), got[addr][0]["Body"].(string)
}

func wantIn(t *testing.T, what, text string, want []string, not []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Fatalf("%s lacks %q:\n%s", what, w, text)
		}
	}
	for _, n := range not {
		if strings.Contains(text, n) {
			t.Fatalf("%s has %q:\n%s", what, n, text)
		}
	}
}

// alertList returns the keys and titles of a login's open alerts, the
// keys of its solved ones, and the whole answer.
func alertList(t *testing.T, c *testClient, query string) (open, titles, solved []string, out map[string]any) {
	t.Helper()
	code, out := c.do("GET", "/api/v1/alerts"+query, nil)
	if code != 200 {
		t.Fatalf("alerts%s: %d %v", query, code, out)
	}
	for _, a := range out["open"].([]any) {
		m := a.(map[string]any)
		open, titles = append(open, m["key"].(string)), append(titles, m["title"].(string))
	}
	for _, a := range out["resolved"].([]any) {
		solved = append(solved, a.(map[string]any)["key"].(string))
	}
	slices.Sort(open)
	slices.Sort(titles)
	slices.Sort(solved)
	return open, titles, solved, out
}

func TestOwnerAlertScope(t *testing.T) {
	e := newOwnerAlertEnv(t)
	ctx := context.Background()
	now := time.Now()
	// alice and bob both list shared.example.test; alice's certificate
	// records also name a domain she does not list. dave's account is the
	// admins' own.
	e.setDomains(t, "alice", "shared.example.test")
	e.setDomains(t, "bob", "shared.example.test")
	e.addAccount(t, "dave", "root")
	e.use("alice", 100, 10)
	e.use("erin", 10, 95)
	e.use("bob", 10, 100)
	e.use("dave", 10, 100)
	e.use("carol", 10, 100) // no account of the panel's
	e.disk = 91
	for _, d := range []string{"alice.example.test", "shared.example.test", "stray.example.test"} {
		_ = e.auth.SaveTLSCert(ctx, panelauth.TLSCert{Domain: d, Account: "alice", Source: "acme", State: "failed",
			NotAfter: now.Add(5*24*time.Hour + time.Hour).Unix()})
	}
	e.check(t, now)

	want := map[string][]string{
		"alice":   {"cert:alice.example.test", "traffic:alice"},
		"erin":    {"quota:erin"},
		"bob":     {"quota:bob"},
		"dave":    {"quota:dave"},
		"seller1": {"cert:alice.example.test", "quota:erin", "traffic:alice"},
		"seller2": {"quota:bob"},
	}
	for name, keys := range want {
		got, _, _, out := alertList(t, e.client(t, name), "")
		if !slices.Equal(got, keys) {
			t.Errorf("%s sees %v, want %v", name, got, keys)
		}
		for _, k := range []string{"delivery", "server"} {
			if _, ok := out[k]; ok {
				t.Errorf("%s got the admins' %q: %v", name, k, out[k])
			}
		}
		if m, _ := out["mail"].(map[string]any); m["enabled"] != true || !strings.HasPrefix(m["email"].(string), name+"@") {
			t.Errorf("%s's mail setting: %v", name, out["mail"])
		}
		// The card says whether problems are checked and how often a
		// reminder comes, as the admins set it.
		if out["checking"] != true || out["reminder_hours"] != float64(24) {
			t.Errorf("%s: checking %v, reminders every %v hours", name, out["checking"], out["reminder_hours"])
		}
	}
	// Owners read their own words, resellers the staff's.
	if _, titles, _, _ := alertList(t, e.client(t, "alice"), ""); !slices.Equal(titles, []string{
		"Your account has used all of its monthly traffic", "Your site alice.example.test's certificate expires in 5 days"}) {
		t.Fatalf("alice's titles: %v", titles)
	}
	if _, titles, _, _ := alertList(t, e.client(t, "seller1"), ""); !slices.Equal(titles, []string{
		"Account alice has used all of its monthly traffic", "Account erin has used 95% of its disk space", "The certificate for alice.example.test expires in 5 days"}) {
		t.Fatalf("seller1's titles: %v", titles)
	}
	// One account at a time, within the caller's own.
	for _, c := range []struct {
		who, query string
		code       int
		keys       []string
	}{
		{"alice", "?account=alice", 200, want["alice"]},
		{"alice", "?account=bob", 403, nil},
		{"alice", "?account=erin", 403, nil},
		{"seller1", "?account=erin", 200, []string{"quota:erin"}},
		{"seller1", "?account=bob", 403, nil},
		{"seller1", "?account=dave", 403, nil},
		{"seller2", "?account=alice", 403, nil},
		{"seller1", "?account=nosuch", 404, nil},
		{"seller1", "?account=Bad-Name", 400, nil},
		{"root", "?account=alice", 200, want["alice"]},
	} {
		code, out := e.client(t, c.who).do("GET", "/api/v1/alerts"+c.query, nil)
		if code != c.code {
			t.Fatalf("%s %s: %d %v", c.who, c.query, code, out)
		}
		if code == 200 {
			if got, _, _, _ := alertList(t, e.client(t, c.who), c.query); !slices.Equal(got, c.keys) {
				t.Fatalf("%s %s: %v", c.who, c.query, got)
			}
		}
	}
	if _, titles, _, out := alertList(t, e.client(t, "root"), "?account=alice"); titles[0] != "Account alice has used all of its monthly traffic" || out["mail"] != nil || out["checking"] != nil {
		t.Fatalf("root's view of alice: %v %v", titles, out)
	}
	// Admins still see everything, the server's own problems included.
	all, _, _, out := alertList(t, e.client(t, "root"), "")
	if !slices.Equal(all, []string{"cert:alice.example.test", "cert:shared.example.test", "cert:stray.example.test", "disk:/",
		"quota:bob", "quota:carol", "quota:dave", "quota:erin", "traffic:alice"}) || out["server"] != "web1.example.net" {
		t.Fatalf("root sees %v", all)
	}

	// Mail: one to each login about its own accounts, none to root.
	got := e.take()
	if r := recipients(got); !slices.Equal(r, []string{"alice@mail.example.test", "bob@mail.example.test", "dave@mail.example.test",
		"erin@mail.example.test", "ops@example.test", "seller1@example.test", "seller2@example.test"}) {
		t.Fatalf("recipients: %v", r)
	}
	for addr, list := range got {
		if addr == "ops@example.test" {
			continue
		}
		for _, m := range list {
			wantIn(t, "the mail to "+addr, m["Subject"].(string)+"\n"+m["Body"].(string), nil,
				[]string{"Disk /", "carol", "shared.example.test", "stray.example.test", "web1.example.net: "})
		}
	}
	_, body := one(t, got, "seller2@example.test")
	wantIn(t, "seller2's mail", body, []string{"Account: bob"}, []string{"alice", "erin", "dave"})

	// Solved problems stay within the scope too.
	e.use("bob", 10, 10)
	e.check(t, now.Add(10*time.Minute))
	for name, solved := range map[string][]string{"bob": {"quota:bob"}, "seller2": {"quota:bob"}, "alice": nil, "seller1": nil} {
		if _, _, got, _ := alertList(t, e.client(t, name), ""); !slices.Equal(got, solved) {
			t.Fatalf("%s's solved: %v", name, got)
		}
	}

	// An API token reads its login's alerts, but cannot turn the mail off.
	tok, err := e.auth.CreateAPIToken(ctx, "alice", "monitor", false, "", now.Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if code := e.bearer(tok, "GET", "/api/v1/alerts", nil); code != 200 {
		t.Fatalf("token read: %d", code)
	}
	if code := e.bearer(tok, "GET", "/api/v1/alerts?account=bob", nil); code != 403 {
		t.Fatalf("token read of bob: %d", code)
	}
	if code := e.bearer(tok, "POST", "/api/v1/alerts/mail", map[string]any{"enabled": false}); code != 403 {
		t.Fatalf("token turned the mail off: %d", code)
	}
	if u, _ := e.auth.GetUser(ctx, "alice"); !u.AlertMail {
		t.Fatal("the token's request changed the setting")
	}
}

func TestOwnerAlertMails(t *testing.T) {
	e := newOwnerAlertEnv(t)
	ctx := context.Background()
	t0 := time.Now()
	e.use("alice", 100, 10)
	e.use("erin", 10, 95)
	e.use("bob", 10, 100)
	e.disk = 91
	_ = e.auth.SaveTLSCert(ctx, panelauth.TLSCert{Domain: "alice.example.test", Account: "alice", Source: "acme", State: "failed",
		NotAfter: t0.Add(5*24*time.Hour + time.Hour).Unix(), LastError: "alice.example.test has no address in DNS yet"})

	// Each login gets one mail about what is new in its accounts.
	e.check(t, t0)
	got := e.take()
	if r := recipients(got); !slices.Equal(r, []string{"alice@mail.example.test", "bob@mail.example.test", "erin@mail.example.test",
		"ops@example.test", "seller1@example.test", "seller2@example.test"}) {
		t.Fatalf("recipients: %v", r)
	}
	subject, body := one(t, got, "alice@mail.example.test")
	if subject != "Your hosting account alice: 2 new problems" {
		t.Fatalf("alice's subject: %q", subject)
	}
	wantIn(t, "alice's mail", body, []string{"New:\n", "[HIGH] Your account has used all of its monthly traffic",
		"[WARNING] Your site alice.example.test's certificate expires in 5 days", "Last error: alice.example.test has no address in DNS yet",
		"Open now: 2.", "turn off \"Email me about these problems\"", "This is about your hosting account alice."},
		[]string{"Disk /", "erin", "bob", "Account: "})
	if subject, _ := one(t, got, "erin@mail.example.test"); subject != "Your account has used 95% of its disk space" {
		t.Fatalf("erin's subject: %q", subject)
	}
	if subject, _ := one(t, got, "bob@mail.example.test"); subject != "Your account is out of disk space" {
		t.Fatalf("bob's subject: %q", subject)
	}
	subject, body = one(t, got, "seller1@example.test")
	if subject != "Your hosting accounts: 3 new problems" {
		t.Fatalf("seller1's subject: %q", subject)
	}
	wantIn(t, "seller1's mail", body, []string{"[HIGH] Account alice has used all of its monthly traffic", "Account: alice", "Account: erin",
		"Open now: 3.", "the hosting accounts you manage on web1.example.net"}, []string{"bob", "Your account"})
	if subject, _ := one(t, got, "seller2@example.test"); subject != "Account bob is out of disk space" {
		t.Fatalf("seller2's subject: %q", subject)
	}
	if subject, _ := one(t, got, "ops@example.test"); subject != "AdiosPanel web1.example.net: 5 new problems" {
		t.Fatalf("the admins' report changed: %q", subject)
	}

	// The same problems again: nothing to say.
	e.check(t, t0.Add(5*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("told twice: %v", recipients(got))
	}

	// Worse: erin's disk fills up. Only erin and her reseller hear of it.
	e.use("erin", 10, 100)
	e.check(t, t0.Add(10*time.Minute))
	got = e.take()
	if r := recipients(got); !slices.Equal(r, []string{"erin@mail.example.test", "ops@example.test", "seller1@example.test"}) {
		t.Fatalf("worse, recipients: %v", r)
	}
	subject, body = one(t, got, "erin@mail.example.test")
	if subject != "Your account is out of disk space" || !strings.HasPrefix(body, "Worse:\n") {
		t.Fatalf("worse, erin: %q\n%s", subject, body)
	}
	if subject, _ := one(t, got, "seller1@example.test"); subject != "Account erin is out of disk space" {
		t.Fatalf("worse, seller1: %q", subject)
	}

	// Better is no news; full again is worse again.
	e.use("erin", 10, 95)
	e.check(t, t0.Add(20*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("better: %v", recipients(got))
	}
	e.use("erin", 10, 100)
	e.check(t, t0.Add(30*time.Minute))
	if r := recipients(e.take()); !slices.Equal(r, []string{"erin@mail.example.test", "ops@example.test", "seller1@example.test"}) {
		t.Fatalf("worse again, recipients: %v", r)
	}

	// erin and seller1 had three mails this hour: a fourth waits for the
	// hour to pass.
	e.use("erin", 85, 100)
	e.check(t, t0.Add(40*time.Minute))
	if r := recipients(e.take()); !slices.Equal(r, []string{"ops@example.test"}) {
		t.Fatalf("over the hourly limit, recipients: %v", r)
	}
	e.check(t, t0.Add(50*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("still over the limit: %v", recipients(got))
	}
	e.check(t, t0.Add(61*time.Minute))
	got = e.take()
	if r := recipients(got); !slices.Equal(r, []string{"erin@mail.example.test", "seller1@example.test"}) {
		t.Fatalf("after the hour, recipients: %v", r)
	}
	if subject, _ := one(t, got, "erin@mail.example.test"); subject != "Your account has used 85% of its monthly traffic" {
		t.Fatalf("after the hour, erin: %q", subject)
	}

	// A day after a login was told, it is reminded of what is still open.
	e.check(t, t0.Add(24*time.Hour))
	got = e.take()
	if r := recipients(got); !slices.Equal(r, []string{"alice@mail.example.test", "bob@mail.example.test", "ops@example.test",
		"seller1@example.test", "seller2@example.test"}) {
		t.Fatalf("reminders, recipients: %v", r)
	}
	subject, body = one(t, got, "alice@mail.example.test")
	if subject != "Your hosting account alice: 2 problems still open" || !strings.HasPrefix(body, "Still open:\n") {
		t.Fatalf("alice's reminder: %q\n%s", subject, body)
	}
	if subject, _ := one(t, got, "bob@mail.example.test"); subject != "Still open: Your account is out of disk space" {
		t.Fatalf("bob's reminder: %q", subject)
	}
	if subject, body := one(t, got, "seller1@example.test"); subject != "Your hosting accounts: 2 problems still open" || strings.Contains(body, "erin") {
		t.Fatalf("seller1's reminder (erin's were told later): %q\n%s", subject, body)
	}

	// Solved: alice and seller1 are told once.
	e.use("alice", 10, 10)
	e.check(t, t0.Add(24*time.Hour+10*time.Minute))
	got = e.take()
	if r := recipients(got); !slices.Equal(r, []string{"alice@mail.example.test", "ops@example.test", "seller1@example.test"}) {
		t.Fatalf("solved, recipients: %v", r)
	}
	subject, body = one(t, got, "alice@mail.example.test")
	if subject != "Solved: Your account has used all of its monthly traffic" {
		t.Fatalf("solved, alice: %q", subject)
	}
	wantIn(t, "alice's solved mail", body, []string{"Solved:\n  [HIGH] Your account has used all of its monthly traffic\n", "Open now: 1."}, []string{"Your plan decides"})
	if subject, _ := one(t, got, "seller1@example.test"); subject != "Solved: Account alice has used all of its monthly traffic" {
		t.Fatalf("solved, seller1: %q", subject)
	}
	e.check(t, t0.Add(24*time.Hour+20*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("solved twice: %v", recipients(got))
	}
	// Each mail is in the audit log.
	all, _ := e.auth.ListAudit(ctx, 200)
	sent := 0
	for _, a := range all {
		if a.Action == "alert-mail" && a.Actor == "system" && a.Status == "sent" {
			sent++
		}
	}
	if sent != 17 {
		t.Fatalf("audited mails: %d", sent)
	}
}

func TestOwnerAlertMailSettings(t *testing.T) {
	e := newOwnerAlertEnv(t)
	ctx := context.Background()
	t0 := time.Now()
	alice := e.client(t, "alice")
	if code, out := alice.do("POST", "/api/v1/alerts/mail", map[string]any{"enabled": false}); code != 200 || out["enabled"] != false {
		t.Fatalf("off: %d %v", code, out)
	}
	for _, bad := range []map[string]any{{}, {"enabled": "no"}, {"enabled": nil}} {
		if code, _ := alice.do("POST", "/api/v1/alerts/mail", bad); code != 400 {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	if code, _ := e.client(t, "root").do("POST", "/api/v1/alerts/mail", map[string]any{"enabled": false}); code != 403 {
		t.Fatalf("an admin: %d", code)
	}
	if _, _, _, out := alertList(t, alice, ""); out["mail"].(map[string]any)["enabled"] != false {
		t.Fatalf("the setting: %v", out["mail"])
	}
	audited := false
	all, _ := e.auth.ListAudit(ctx, 200)
	for _, a := range all {
		audited = audited || (a.Action == "alert-mail-setting" && a.Actor == "alice" && a.Target == "alice" && a.Status == "off")
	}
	if !audited {
		t.Fatal("the change is not in the audit log")
	}

	// Mail off, or no address: no mail, and nothing kept as told. The
	// reseller still hears of both.
	if err := e.auth.SetUserEmail(ctx, "erin", ""); err != nil {
		t.Fatal(err)
	}
	e.use("alice", 100, 10)
	e.use("erin", 10, 95)
	e.check(t, t0)
	got := e.take()
	if r := recipients(got); !slices.Equal(r, []string{"ops@example.test", "seller1@example.test"}) {
		t.Fatalf("recipients: %v", r)
	}
	if subject, _ := one(t, got, "seller1@example.test"); subject != "Your hosting accounts: 2 new problems" {
		t.Fatalf("seller1: %q", subject)
	}
	notices, _ := e.auth.AlertNotices(ctx)
	for _, n := range notices {
		if n.Username != "seller1" {
			t.Fatalf("kept as told: %+v", n)
		}
	}
	// Turned on again, or given an address: the next mail lists what is open.
	if code, _ := alice.do("POST", "/api/v1/alerts/mail", map[string]any{"enabled": true}); code != 200 {
		t.Fatal("on")
	}
	e.check(t, t0.Add(5*time.Minute))
	got = e.take()
	if r := recipients(got); !slices.Equal(r, []string{"alice@mail.example.test"}) {
		t.Fatalf("on again, recipients: %v", r)
	}
	if subject, _ := one(t, got, "alice@mail.example.test"); subject != "Your account has used all of its monthly traffic" {
		t.Fatalf("on again: %q", subject)
	}
	if err := e.auth.SetUserEmail(ctx, "erin", "erin@mail.example.test"); err != nil {
		t.Fatal(err)
	}
	e.check(t, t0.Add(10*time.Minute))
	got = e.take()
	if r := recipients(got); !slices.Equal(r, []string{"erin@mail.example.test"}) {
		t.Fatalf("with an address, recipients: %v", r)
	}
	// A reseller can turn its own off; its accounts' owners still get theirs.
	if code, _ := e.client(t, "seller1").do("POST", "/api/v1/alerts/mail", map[string]any{"enabled": false}); code != 200 {
		t.Fatal("seller1 off")
	}
	e.use("alice", 100, 95)
	e.check(t, t0.Add(20*time.Minute))
	if r := recipients(e.take()); !slices.Equal(r, []string{"alice@mail.example.test", "ops@example.test"}) {
		t.Fatalf("seller1 off, recipients: %v", r)
	}
	// What it was told is forgotten; on again, it hears of all that is open.
	notices, _ = e.auth.AlertNotices(ctx)
	for _, n := range notices {
		if n.Username == "seller1" {
			t.Fatalf("seller1 keeps a notice with its mail off: %+v", n)
		}
	}
	if code, _ := e.client(t, "seller1").do("POST", "/api/v1/alerts/mail", map[string]any{"enabled": true}); code != 200 {
		t.Fatal("seller1 on")
	}
	e.check(t, t0.Add(30*time.Minute))
	got = e.take()
	if r := recipients(got); !slices.Equal(r, []string{"seller1@example.test"}) {
		t.Fatalf("seller1 on again, recipients: %v", r)
	}
	if subject, _ := one(t, got, "seller1@example.test"); subject != "Your hosting accounts: 3 new problems" {
		t.Fatalf("seller1 on again: %q", subject)
	}
	// With the admins' alerts off, nothing is checked or mailed, and the
	// card says so; it also names the admins' reminder time.
	st, _ := e.auth.GetAlertSettings(ctx)
	st.Enabled, st.ReminderHours = false, 6
	if err := e.auth.SaveAlertSettings(ctx, st); err != nil {
		t.Fatal(err)
	}
	e.use("bob", 100, 100)
	e.check(t, t0.Add(40*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("alerts off, recipients: %v", recipients(got))
	}
	if _, _, _, out := alertList(t, alice, ""); out["checking"] != false || out["reminder_hours"] != float64(6) {
		t.Fatalf("alerts off: checking %v, reminders every %v hours", out["checking"], out["reminder_hours"])
	}
}

func TestOwnerAlertsFollowTheAccount(t *testing.T) {
	e := newOwnerAlertEnv(t)
	ctx := context.Background()
	t0 := time.Now()
	e.use("alice", 100, 95)
	e.use("bob", 10, 100)
	e.check(t, t0)
	e.take()
	// One of alice's problems is solved before anything else happens.
	e.use("alice", 100, 10)
	e.check(t, t0.Add(10*time.Minute))
	if r := recipients(e.take()); !slices.Equal(r, []string{"alice@mail.example.test", "ops@example.test", "seller1@example.test"}) {
		t.Fatalf("solved, recipients: %v", r)
	}

	// bob moves to seller1: seller1 hears of his problem; seller2 stops
	// hearing of it, and bob is not told again.
	acct, err := e.auth.GetManagedAccount(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	acct.Owner = "seller1"
	if err := e.auth.UpsertManagedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	e.check(t, t0.Add(20*time.Minute))
	got := e.take()
	if r := recipients(got); !slices.Equal(r, []string{"seller1@example.test"}) {
		t.Fatalf("moved, recipients: %v", r)
	}
	if subject, _ := one(t, got, "seller1@example.test"); subject != "Account bob is out of disk space" {
		t.Fatalf("moved, seller1: %q", subject)
	}
	if open, _, _, _ := alertList(t, e.client(t, "seller2"), ""); len(open) != 0 {
		t.Fatalf("seller2 still sees %v", open)
	}
	notices, _ := e.auth.AlertNotices(ctx)
	for _, n := range notices {
		if n.Username == "seller2" {
			t.Fatalf("seller2 keeps a notice of bob's problem: %+v", n)
		}
	}
	if open, _, solved, _ := alertList(t, e.client(t, "seller1"), ""); !slices.Equal(open, []string{"quota:bob", "traffic:alice"}) ||
		!slices.Equal(solved, []string{"quota:alice"}) {
		t.Fatalf("seller1 sees %v and %v", open, solved)
	}

	// alice is terminated: her problems, open and solved, are the admins'
	// alone, and nobody is told they are solved.
	if code, out := e.client(t, "seller1").do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "alice"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	e.use("alice", -1, 0)
	e.check(t, t0.Add(30*time.Minute))
	if r := recipients(e.take()); !slices.Equal(r, []string{"ops@example.test"}) {
		t.Fatalf("terminated, recipients: %v", r)
	}
	if open, _, solved, _ := alertList(t, e.client(t, "seller1"), ""); !slices.Equal(open, []string{"quota:bob"}) || len(solved) != 0 {
		t.Fatalf("after terminating, seller1 sees %v and %v", open, solved)
	}
	if _, _, solved, _ := alertList(t, e.client(t, "root"), ""); !slices.Equal(solved, []string{"quota:alice", "traffic:alice"}) {
		t.Fatalf("the admins lost alice's alerts: %v", solved)
	}
	// A new account of the same name sees nothing of the old one's.
	e.addAccount(t, "alice", "seller2")
	delete(e.clients, "alice")
	if open, _, solved, _ := alertList(t, e.client(t, "alice"), ""); len(open)+len(solved) != 0 {
		t.Fatalf("the new alice sees %v and %v", open, solved)
	}
	if open, _, solved, _ := alertList(t, e.client(t, "seller2"), ""); len(open)+len(solved) != 0 {
		t.Fatalf("seller2 sees %v and %v of the old alice", open, solved)
	}
	e.check(t, t0.Add(40*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("after re-creating, recipients: %v", recipients(got))
	}
}

// At most 20 mails go out a round, oldest news first; the rest go in a
// later round.
func TestOwnerAlertMailsPerRound(t *testing.T) {
	e := newOwnerAlertEnv(t)
	t0 := time.Now()
	for i := range 21 {
		name := fmt.Sprintf("acct%02d", i)
		e.addAccount(t, name, "seller2")
		e.use(name, 10, 100)
	}
	e.check(t, t0)
	got := e.take()
	delete(got, "ops@example.test")
	if len(got) != 20 || len(got["acct20@mail.example.test"])+len(got["seller2@example.test"]) != 0 {
		t.Fatalf("first round: %v", recipients(got))
	}
	// Twenty newer problems: the two mails that waited go first.
	for i := range 20 {
		e.use(fmt.Sprintf("acct%02d", i), 100, 100)
	}
	e.check(t, t0.Add(5*time.Minute))
	got = e.take()
	delete(got, "ops@example.test")
	if len(got) != 20 || len(got["acct20@mail.example.test"]) != 1 || len(got["seller2@example.test"]) != 1 ||
		len(got["acct18@mail.example.test"])+len(got["acct19@mail.example.test"]) != 0 {
		t.Fatalf("second round: %v", recipients(got))
	}
	e.check(t, t0.Add(10*time.Minute))
	if r := recipients(e.take()); !slices.Equal(r, []string{"acct18@mail.example.test", "acct19@mail.example.test"}) {
		t.Fatalf("third round: %v", r)
	}
	e.check(t, t0.Add(15*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("fourth round: %v", recipients(got))
	}
}

func TestOwnerAlertsAfterAnUpgrade(t *testing.T) {
	e := newOwnerAlertEnv(t)
	ctx := context.Background()
	t0 := time.Now()
	st, _ := e.auth.GetAlertSettings(ctx)
	// An older release opened these, and mailed the owners itself; its
	// alerts name no account.
	e.use("alice", 100, 10)
	e.use("bob", 10, 100)
	conds, unknown := e.srv.collectAlerts(ctx, st, t0)
	if _, err := e.srv.reconcileAlerts(ctx, conds, unknown, t0, st); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		if err := e.auth.DetachAccountAlerts(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	// The first round after the upgrade tells nobody of them again, but
	// shows them to their accounts...
	e.check(t, t0.Add(5*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("old problems were sent as new: %v", recipients(got))
	}
	if open, titles, _, _ := alertList(t, e.client(t, "alice"), ""); !slices.Equal(open, []string{"traffic:alice"}) ||
		titles[0] != "Your account has used all of its monthly traffic" {
		t.Fatalf("after the upgrade, alice sees %v %v", open, titles)
	}
	// ...what is new since then goes out...
	e.use("alice", 100, 95)
	e.check(t, t0.Add(10*time.Minute))
	got := e.take()
	if r := recipients(got); !slices.Equal(r, []string{"alice@mail.example.test", "ops@example.test", "seller1@example.test"}) {
		t.Fatalf("new, recipients: %v", r)
	}
	if subject, body := one(t, got, "alice@mail.example.test"); subject != "Your account has used 95% of its disk space" || !strings.Contains(body, "Open now: 2.") {
		t.Fatalf("new, alice: %q\n%s", subject, body)
	}
	// ...and the old ones come with the reminder, when the admins get theirs.
	e.check(t, t0.Add(24*time.Hour))
	got = e.take()
	if subject, _ := one(t, got, "alice@mail.example.test"); subject != "Still open: Your account has used all of its monthly traffic" {
		t.Fatalf("reminder, alice: %q", subject)
	}
	if subject, _ := one(t, got, "bob@mail.example.test"); subject != "Still open: Your account is out of disk space" {
		t.Fatalf("reminder, bob: %q", subject)
	}
}

func TestOwnerAlertTexts(t *testing.T) {
	e := newOwnerAlertEnv(t)
	ctx := context.Background()
	t0 := time.Now()
	// A name with a right-to-left override, a zero-width space and an
	// escape, and an error with a bell, line breaks and a bidi mark.
	evil := "shop\u202egnp\u200b\x1b.example.test"
	sites := []string{evil}
	for i := range 22 {
		sites = append(sites, fmt.Sprintf("site%02d.example.test", i))
	}
	e.setDomains(t, "erin", sites...)
	_ = e.auth.SaveTLSCert(ctx, panelauth.TLSCert{Domain: evil, Account: "erin", Source: "acme", State: "failed",
		NotAfter: t0.Add(2*24*time.Hour + time.Hour).Unix(), LastError: "bad\u202e error\x07\nline two\u2028three"})
	for _, d := range sites[1:] {
		_ = e.auth.SaveTLSCert(ctx, panelauth.TLSCert{Domain: d, Account: "erin", Source: "custom", State: "ok", NotAfter: t0.Add(6*24*time.Hour + time.Hour).Unix()})
	}
	e.check(t, t0)
	got := e.take()
	for addr, list := range got {
		for _, m := range list {
			subject, body := m["Subject"].(string), m["Body"].(string)
			if subject == "" || len(subject) > 200 || strings.IndexFunc(subject, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
				t.Fatalf("the subject to %s is not one line of plain ASCII: %q", addr, subject)
			}
			if i := strings.IndexFunc(body, func(r rune) bool { return r != '\n' && hiddenRune(r) }); i >= 0 {
				t.Fatalf("the mail to %s hides text at %d: %q", addr, i, body)
			}
		}
	}
	subject, body := one(t, got, "erin@mail.example.test")
	if subject != "Your hosting account erin: 23 new problems" {
		t.Fatalf("erin's subject: %q", subject)
	}
	// The worst first; twenty in full, the rest counted.
	wantIn(t, "erin's mail", body, []string{"New:\n  [CRITICAL] Your site shopgnp.example.test's certificate expires in 2 days\n",
		"Last error: bad error line two three\n", "And 3 more; the panel shows them all under Monitoring.", "Open now: 23."}, nil)
	if n := strings.Count(body, "\n  ["); n != 20 {
		t.Fatalf("erin's mail lists %d problems", n)
	}
	_, body = one(t, got, "ops@example.test")
	wantIn(t, "the admins' mail", body, []string{"The certificate for shopgnp.example.test expires in 2 days"}, nil)
	_, titles, _, _ := alertList(t, e.client(t, "erin"), "")
	if !slices.Contains(titles, "Your site shopgnp.example.test's certificate expires in 2 days") {
		t.Fatalf("erin's titles: %v", titles)
	}
	// All of them count as told, the ones only counted too.
	e.check(t, t0.Add(5*time.Minute))
	if got := e.take(); len(got) != 0 {
		t.Fatalf("told again: %v", recipients(got))
	}

	for in, want := range map[string]string{
		"Your site bücher.example's certificate": "Your site b?cher.example's certificate",
		"\u202e\u200b\x1b":                       "A problem in your hosting account",
		"  a\tb\r\n  ":                           "a b",
	} {
		if got := mailSubject(in); got != want {
			t.Errorf("mailSubject(%q) = %q, want %q", in, got, want)
		}
	}
	if got := mailSubject(strings.Repeat("x", 300)); len(got) != 200 || !strings.HasSuffix(got, "...") {
		t.Errorf("a long subject: %d %q", len(got), got)
	}
	if got := daysLeft(30 * time.Hour); got != "1 day" {
		t.Errorf("daysLeft: %q", got)
	}
	if got := daysLeft(5 * time.Hour); got != "less than a day" {
		t.Errorf("daysLeft: %q", got)
	}
}
