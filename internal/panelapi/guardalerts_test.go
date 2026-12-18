package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

type guardAlertEnv struct {
	auth  *panelauth.Store
	guard *fakeGuard
	mu    sync.Mutex
	mails []map[string]any
}

func newGuardAlertEnv(t *testing.T, accounts ...panelauth.ManagedAccount) *guardAlertEnv {
	t.Helper()
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	for _, a := range accounts {
		a.Plan, a.Shell, a.Gen = "starter", "sftp", 1
		if err := auth.UpsertManagedAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
		if _, err := auth.CreateUser(ctx, a.Account, panelauth.RoleUser, a.Owner, "Password-1234!", ""); err != nil {
			t.Fatal(err)
		}
	}
	st := panelauth.DefaultAlertSettings()
	st.Emails = []string{"ops@example.com"}
	if msg := validateAlertSettings(&st); msg != "" {
		t.Fatalf("settings: %s", msg)
	}
	if err := auth.SaveAlertSettings(ctx, st); err != nil {
		t.Fatal(err)
	}
	return &guardAlertEnv{auth: auth, guard: &fakeGuard{}}
}

// server is a panel on the env's store, with or without the guard.
func (e *guardAlertEnv) server(t *testing.T, guarded bool) *Server {
	t.Helper()
	cfg := Config{Auth: e.auth, AgentSocket: "/run/adios-agent.sock",
		// One public address, on no blocklist.
		BlocklistDNS: fakeDNS{},
		LocalIPs:     func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("46.4.10.20")} },
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			switch m["Action"] {
			case "send-alert-mail":
				e.mu.Lock()
				e.mails = append(e.mails, m)
				e.mu.Unlock()
			case "host-health":
				return agentclient.Response{OK: true, Details: json.RawMessage(`{"hostname":"web1.example.net"}`)}, nil
			}
			return agentclient.Response{OK: true}, nil
		}}
	if guarded {
		cfg.GuardSocket, cfg.GuardCall = "/run/adios-guard/control.sock", e.guard.call
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func (e *guardAlertEnv) sent() []map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.mails)
}

// incidentCalls are the guard's "incidents" calls so far.
func (e *guardAlertEnv) incidentCalls() []map[string]any {
	var out []map[string]any
	for _, c := range e.guard.calls {
		if c["op"] == "incidents" {
			out = append(out, c)
		}
	}
	return out
}

func alertKeys(list []panelauth.Alert) []string {
	var keys []string
	for _, a := range list {
		keys = append(keys, a.Key+"="+a.Severity)
	}
	slices.Sort(keys)
	return keys
}

func TestGuardAlerts(t *testing.T) {
	e := newGuardAlertEnv(t,
		panelauth.ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example", Domains: `["shop.example"]`},
		panelauth.ManagedAccount{Account: "bob", Owner: "seller1", Domain: "bob.example", Domains: `[]`},
		panelauth.ManagedAccount{Account: "carol", Owner: "seller2", Domain: "carol.example", Domains: `[]`})
	ctx := context.Background()
	_ = e.auth.SetUserEmail(ctx, "alice", "owner@alice.example.test")
	_ = e.auth.SetUserEmail(ctx, "bob", "owner@bob.example.test")
	if _, err := e.auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	srv := e.server(t, true)
	t0 := time.Now().Truncate(time.Second)
	base := t0.Unix()
	check := func(srv *Server, at time.Time) alertReport {
		t.Helper()
		rep, err := srv.checkAlerts(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	e.guard.records = []map[string]any{
		authIncident(base-7200, "credential-stuffing", "panel", "198.51.100.99", "admin", "ban", 900), // before the first hour
		authIncident(base-3000, "brute-force", "ssh", "198.51.100.1", "carol", "ban", 900),
		authIncident(base-2900, "brute-force", "ssh", "198.51.100.2", "root", "ban", 900),
		authIncident(base-600, "distributed-attack", "panel", "", "root", "", 0),
		authIncident(base-590, "distributed-attack", "cms-login", "", "www.alice.example", "", 0),
		authIncident(base-580, "distributed-attack", "ssh", "", "bob", "", 0),
		authIncident(base-570, "distributed-attack", "ssh", "", "http://evil.example/x", "", 0),
		authIncident(base-560, "credential-stuffing", "mail", "198.51.100.20", "x@bob.example", "ban", 900),
		authIncident(base-550, "brute-force", "panel", "198.51.100.30", "admin", "ban", 900),
		authIncident(base-540, "brute-force", "mail", "198.51.100.40", "info@shop.example", "ban", 900),
		authIncident(base-540, "brute-force", "mail", "198.51.100.41", "www.evil.example@shop.example", "ban", 900),
		{"kind": "waf", "at": base - 530, "client_ip": "198.51.100.42", "host": "shop.example", "method": "GET", "path": "/", "status": 403, "blocked": true, "hits": []any{}},
		{"kind": "php", "at": base - 530, "account": "alice", "client_ip": "198.51.100.43", "feature": "disabled_function", "action": "drop", "message": "exec", "location": nil},
	}

	// The first round reads the last hour.
	rep := check(srv, t0)
	want := []string{"guard:attack:accounts=high", "guard:attack:other=warning", "guard:attack:panel=critical", "guard:panel-bans=warning", "guard:stuffing=warning"}
	if got := alertKeys(rep.Opened); !slices.Equal(got, want) {
		t.Fatalf("opened %v, want %v", got, want)
	}
	if c := e.incidentCalls(); len(c) != 1 || c[0]["since"] != float64(base-3600) || c[0]["limit"] != float64(maxGuardIncidents) {
		t.Fatalf("first read: %v", c)
	}
	mails := e.sent()
	if len(mails) != 5 {
		t.Fatalf("%d mails, want the report and four owner notices", len(mails))
	}
	report := mails[0]["Body"].(string)
	if !strings.HasSuffix(mails[0]["Subject"].(string), ": 5 new problems") || mails[0]["To"].([]any)[0] != "ops@example.com" {
		t.Fatalf("report: %v", mails[0])
	}
	for _, s := range []string{"[CRITICAL] The panel's logins are under a distributed attack", "Logins tried: root (panel).",
		"[HIGH] 2 accounts are under a distributed attack", "bob: bob (SSH)", "alice: www.alice.example (website login)",
		"[WARNING] Distributed login attacks on names that belong to no account", "Tried: names shown only under Security.",
		"[WARNING] 1 address tried many login names in the last hour", "Services: mail.",
		"[WARNING] The guard blocked 1 address from the panel and every other service in the last hour", "198.51.100.30 tried admin (panel)"} {
		if !strings.Contains(report, s) {
			t.Fatalf("report lacks %q:\n%s", s, report)
		}
	}
	for _, s := range []string{"198.51.100.99", "carol", "198.51.100.2 ", "exists here"} {
		if strings.Contains(report, s) {
			t.Fatalf("report shows %q:\n%s", s, report)
		}
	}

	// Owners: oldest first, only about their own account; carol has no address.
	type notice struct{ to, subject string }
	var notices []notice
	for _, m := range mails[1:] {
		notices = append(notices, notice{m["To"].([]any)[0].(string), m["Subject"].(string)})
	}
	wantNotices := []notice{
		{"owner@alice.example.test", "Your hosting account alice: Many addresses attacked its logins at once"},
		{"owner@bob.example.test", "Your hosting account bob: Many addresses attacked its logins at once"},
		{"owner@bob.example.test", "Your hosting account bob: An address trying many login names was stopped"},
		{"owner@alice.example.test", "Your hosting account alice: Password guessing on its logins was stopped"},
	}
	if !slices.Equal(notices, wantNotices) {
		t.Fatalf("notices %v", notices)
	}
	for i, m := range mails[1:] {
		body := m["Body"].(string)
		own, other := "alice", "bob"
		if strings.Contains(notices[i].to, "bob") {
			own, other = "bob", "alice"
		}
		if !strings.HasSuffix(body, "This is about your hosting account "+own+".") || strings.Contains(body, other) || strings.Contains(body, "carol") {
			t.Fatalf("notice %d:\n%s", i, body)
		}
	}
	for _, s := range []string{"Attacked: info@shop.example (mail), an address at shop.example (mail)", "From: 198.51.100.40, 198.51.100.41",
		"First seen: " + time.Unix(base-540, 0).UTC().Format("2006-01-02 15:04") + " UTC", "at most one message like this a day"} {
		if !strings.Contains(mails[4]["Body"].(string), s) {
			t.Fatalf("alice's notice lacks %q:\n%s", s, mails[4]["Body"])
		}
	}
	if b := mails[1]["Body"].(string); !strings.Contains(b, "Attacked: www.alice.example (website login)") || strings.Contains(b, "From:") {
		t.Fatalf("alice's attack notice:\n%s", b)
	}
	// Names attackers chose stay out of every message.
	for _, m := range mails {
		if raw, _ := json.Marshal(m); strings.Contains(string(raw), "evil") {
			t.Fatalf("an attacker's name in a mail: %s", raw)
		}
	}

	// The next round reads on from the cursor: nothing is reported twice,
	// and alice heard of password guessing today already.
	cursor := base - 530
	e.guard.records = append(e.guard.records, authIncident(base+200, "brute-force", "ssh", "198.51.100.50", "alice", "ban", 900))
	if rep := check(srv, t0.Add(5*time.Minute)); !rep.empty() {
		t.Fatalf("second round: %+v", rep)
	}
	if c := e.incidentCalls(); c[len(c)-1]["since"] != float64(cursor) {
		t.Fatalf("second read: %v", c[len(c)-1])
	}
	if n := len(e.sent()); n != 5 {
		t.Fatalf("%d mails after the second round", n)
	}

	// Worse: stuffing on panel logins, and a block for a login that exists.
	e.guard.records = append(e.guard.records, authIncident(base+500, "credential-stuffing", "panel", "198.51.100.60", "root", "ban", 3600))
	rep = check(srv, t0.Add(10*time.Minute))
	if got := alertKeys(rep.Worse); len(rep.Opened) != 0 || !slices.Equal(got, []string{"guard:panel-bans=high", "guard:stuffing=high"}) {
		t.Fatalf("worse: opened %v, worse %v", alertKeys(rep.Opened), got)
	}
	mails = e.sent()
	if len(mails) != 6 || !strings.HasSuffix(mails[5]["Subject"].(string), ": 2 new problems") ||
		!strings.Contains(mails[5]["Body"].(string), "198.51.100.60 tried root (panel), a login that exists here") {
		t.Fatalf("worse report: %d mails, %v", len(mails), mails[len(mails)-1])
	}

	// A restarted panel keeps the cursor and what owners were told.
	srv2 := e.server(t, true)
	if rep := check(srv2, t0.Add(15*time.Minute)); !rep.empty() {
		t.Fatalf("after a restart: %+v", rep)
	}
	if c := e.incidentCalls(); c[len(c)-1]["since"] != float64(base+500) || len(e.sent()) != 6 {
		t.Fatalf("after a restart: read %v, %d mails", c[len(c)-1], len(e.sent()))
	}

	// A guard that does not answer is a problem in itself, and its alerts
	// are not solved while it cannot be asked, long as that takes.
	e.guard.err = errors.New("connection refused")
	before := len(e.incidentCalls())
	rep = check(srv2, t0.Add(2*time.Hour))
	if got := alertKeys(rep.Opened); !slices.Equal(got, []string{"guard=high"}) || len(rep.Resolved) != 0 {
		t.Fatalf("guard down: opened %v, resolved %v", got, alertKeys(rep.Resolved))
	}
	if n := len(e.incidentCalls()) - before; n != 2 {
		t.Fatalf("asked the guard %d times, want one retry", n)
	}
	if !strings.Contains(e.sent()[6]["Body"].(string), "connection refused") {
		t.Fatalf("guard down report: %v", e.sent()[6])
	}
	// No guard configured: nothing is solved either.
	if rep := check(e.server(t, false), t0.Add(2*time.Hour+15*time.Minute)); !rep.empty() {
		t.Fatalf("guard unconfigured: %+v", rep)
	}

	// The guard answers again: the attacks ended more than an hour ago.
	e.guard.err = nil
	rep = check(srv2, t0.Add(2*time.Hour+30*time.Minute))
	if got := alertKeys(rep.Resolved); len(got) != 6 || len(rep.Open) != 0 {
		t.Fatalf("solved %v, open %v", got, alertKeys(rep.Open))
	}
	if c := e.incidentCalls(); c[len(c)-1]["since"] != float64(t0.Add(90*time.Minute).Unix()) {
		t.Fatalf("a stale cursor should start an hour back: %v", c[len(c)-1])
	}

	// With alerts off the guard is not asked.
	st, _ := e.auth.GetAlertSettings(ctx)
	st.Enabled = false
	_ = e.auth.SaveAlertSettings(ctx, st)
	before = len(e.guard.calls)
	e.guard.records = append(e.guard.records, authIncident(t0.Add(3*time.Hour).Unix(), "distributed-attack", "panel", "", "root", "", 0))
	check(srv2, t0.Add(3*time.Hour))
	if len(e.guard.calls) != before {
		t.Fatal("the guard was asked with alerts off")
	}
}

func TestGuardOwnerNoticeLimits(t *testing.T) {
	var accounts []panelauth.ManagedAccount
	for i := range 25 {
		name := fmt.Sprintf("acct%02d", i)
		accounts = append(accounts, panelauth.ManagedAccount{Account: name, Owner: "seller1", Domain: name + ".example", Domains: `[]`})
	}
	e := newGuardAlertEnv(t, accounts...)
	ctx := context.Background()
	for _, a := range accounts {
		_ = e.auth.SetUserEmail(ctx, a.Account, "owner@"+a.Account+".example.test")
	}
	srv := e.server(t, true)
	t0 := time.Now().Truncate(time.Second)
	for i, a := range accounts {
		e.guard.records = append(e.guard.records,
			authIncident(t0.Unix()-100+int64(i), "brute-force", "ssh", fmt.Sprintf("198.51.100.%d", i), a.Account, "ban", 900))
	}
	// count runs a round and counts the notices to owners in it.
	count := func(at time.Time) int {
		t.Helper()
		before := len(e.sent())
		if _, err := srv.checkAlerts(ctx, at); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, m := range e.sent()[before:] {
			if m["To"].([]any)[0] != "ops@example.com" {
				n++
			}
		}
		return n
	}
	// Twenty a round, the rest in the next one, none twice.
	if n := count(t0); n != maxGuardNotices {
		t.Fatalf("first round sent %d", n)
	}
	if n := count(t0.Add(5 * time.Minute)); n != 5 {
		t.Fatalf("second round sent %d", n)
	}
	got := map[string]int{}
	for _, m := range e.sent() {
		got[m["To"].([]any)[0].(string)]++
	}
	if len(got) != 25 || got["owner@acct00.example.test"] != 1 {
		t.Fatalf("notices: %v", got)
	}
	// Once a day per account and kind.
	e.guard.records = append(e.guard.records, authIncident(t0.Unix()+500, "brute-force", "ssh", "192.0.2.1", "acct00", "ban", 900))
	if n := count(t0.Add(10 * time.Minute)); n != 0 {
		t.Fatalf("sent %d again the same day", n)
	}
	e.guard.records = append(e.guard.records, authIncident(t0.Unix()+600, "credential-stuffing", "ssh", "192.0.2.2", "acct00", "ban", 900))
	if n := count(t0.Add(11 * time.Minute)); n != 1 {
		t.Fatalf("another kind: %d", n)
	}
	next := t0.Add(25 * time.Hour)
	e.guard.records = append(e.guard.records, authIncident(next.Unix()-60, "brute-force", "ssh", "192.0.2.3", "acct00", "ban", 900))
	if n := count(next); n != 1 {
		t.Fatalf("the next day: %d", n)
	}
}

func TestGuardAlertParts(t *testing.T) {
	// The cursor: the guard counts whole seconds.
	at := func(secs ...int64) []guardIncident {
		var out []guardIncident
		for _, s := range secs {
			out = append(out, guardIncident{Kind: "auth", At: s})
		}
		return out
	}
	for _, c := range []struct {
		recs           []guardIncident
		at             int64
		read           int
		fresh          int
		newAt, newRead int64
	}{
		{at(100, 100, 100, 101), 100, 2, 2, 101, 1},
		{at(100, 100), 100, 2, 0, 100, 2},
		{at(100, 100, 100), 100, 2, 1, 100, 3},
		{nil, 100, 2, 0, 100, 2},
		{at(99, 100), 100, 0, 1, 100, 1},
	} {
		fresh, newAt, newRead := newIncidents(c.recs, c.at, c.read)
		if len(fresh) != c.fresh || newAt != c.newAt || int64(newRead) != c.newRead {
			t.Fatalf("%v from %d/%d: %d fresh, cursor %d/%d", c.recs, c.at, c.read, len(fresh), newAt, newRead)
		}
	}

	// What alerts show of a target.
	for _, c := range []struct {
		family, target, account, want string
	}{
		{"ssh", "root", "", "root (SSH)"},
		{"panel", "-", "", ""},
		{"ssh", "http://evil.example/x", "", ""},
		{"ssh", "www.evil.example", "", ""},
		{"mail", "info@evil.example", "", ""},
		{"mail", "info@Shop.Example", "alice", "info@shop.example (mail)"},
		{"mail", "a.b@shop.example", "alice", "an address at shop.example (mail)"},
		{"ftp", "deploy@shop.example", "alice", "deploy@shop.example (FTP)"},
		{"cms-login", "evil.example", "", ""},
		{"xmlrpc", "Shop.Example", "alice", "shop.example (WordPress XML-RPC)"},
		{"ssh", strings.Repeat("a", 64), "", ""},
	} {
		if got := shownTarget(guardIncident{Family: c.family, Target: c.target}, c.account); got != c.want {
			t.Fatalf("%s %q: %q, want %q", c.family, c.target, got, c.want)
		}
	}

	// A flood on one alert does not push out the others' events.
	now := time.Unix(2_000_000_000, 0)
	w := guardWatch{Told: map[string]int64{"a/brute-force": now.Unix() - 90000}, Pending: map[string]*guardNotice{}}
	w.Events = append(w.Events, guardEvent{At: now.Unix() - 4000, Key: "guard:panel-bans", Family: "panel", Source: "192.0.2.1"})
	w.Events = append(w.Events, guardEvent{At: now.Unix() - 100, Key: "guard:attack:panel", Family: "panel", Target: "root (panel)"})
	for i := range 300 {
		w.Events = append(w.Events, guardEvent{At: now.Unix() - 50, Key: "guard:stuffing", Family: "ssh", Source: fmt.Sprintf("198.51.%d.%d", i/250, i%250)})
	}
	w.prune(now)
	if len(w.Events) != 101 || w.Events[0].Key != "guard:attack:panel" || len(w.Told) != 0 {
		t.Fatalf("kept %d events, first %v, told %v", len(w.Events), w.Events[0], w.Told)
	}
	titles := map[string]string{}
	guardConditions(w.Events, func(key, _, title, _ string) { titles[key] = title })
	if len(titles) != 2 || titles["guard:stuffing"] != "100 or more addresses tried many login names in the last hour" {
		t.Fatalf("conditions: %v", titles)
	}
}
