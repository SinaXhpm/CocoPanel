package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

type fakeRule struct {
	zone string
	cfRule
}

// serveRules answers the IP Access rules of a zone. Like Cloudflare it
// takes one rule for an address, and writes IPv6 networks in full.
func (f *fakeCloudflare) serveRules(w http.ResponseWriter, r *http.Request, token string, parts []string, body []byte) {
	i := slices.IndexFunc(f.zones, func(z cfZone) bool { return z.ID == parts[1] })
	if i < 0 || !slices.Contains(f.sees[token], f.zones[i].Name) || f.noRules[token] {
		cfReply(w, http.StatusForbidden, nil, "Authentication error")
		return
	}
	zone := parts[1]
	switch {
	case r.Method == http.MethodPost && len(parts) == 5:
		var in cfRule
		if json.Unmarshal(body, &in) != nil || !slices.Contains([]string{"block", "managed_challenge"}, in.Mode) || in.Notes == "" {
			cfReply(w, http.StatusBadRequest, nil, "invalid rule")
			return
		}
		p, ok := parseSource(in.Configuration.Value)
		if want := map[bool]string{true: "ip", false: "ip_range"}[p.Addr().Is4()]; !ok || in.Configuration.Target != want {
			cfReply(w, http.StatusBadRequest, nil, "firewallaccessrules.api.validation_error")
			return
		}
		if p.Addr().Is6() {
			in.Configuration.Value = p.Addr().StringExpanded() + "/64"
		}
		for _, x := range f.rules {
			if x.zone == zone && x.Configuration == in.Configuration {
				cfReply(w, http.StatusBadRequest, nil, "firewallaccessrules.api.duplicate_of_existing")
				return
			}
		}
		f.next++
		f.writes++
		in.ID = fmt.Sprintf("%032x", f.next)
		if f.rules == nil {
			f.rules = map[string]fakeRule{}
		}
		f.rules[in.ID] = fakeRule{zone, in}
		cfReply(w, http.StatusOK, in)
	case r.Method == http.MethodGet && len(parts) == 5:
		out := []cfRule{}
		want, _ := parseSource(r.URL.Query().Get("configuration.value"))
		for _, x := range f.rules {
			if got, _ := parseSource(x.Configuration.Value); x.zone == zone && got == want {
				out = append(out, x.cfRule)
			}
		}
		cfReply(w, http.StatusOK, out)
	case r.Method == http.MethodDelete && len(parts) == 6:
		if x, ok := f.rules[parts[5]]; !ok || x.zone != zone {
			cfReply(w, http.StatusNotFound, nil, "firewallaccessrules.api.not_found")
			return
		}
		f.writes++
		delete(f.rules, parts[5])
		cfReply(w, http.StatusOK, map[string]string{"id": parts[5]})
	default:
		cfReply(w, http.StatusMethodNotAllowed, nil, "Method not allowed")
	}
}

// ruleList is "zone mode address" of every rule, sorted.
func (f *fakeCloudflare) ruleList() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, x := range f.rules {
		i := slices.IndexFunc(f.zones, func(z cfZone) bool { return z.ID == x.zone })
		out = append(out, f.zones[i].Name+" "+x.Mode+" "+x.Configuration.Value)
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

func (f *fakeCloudflare) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// bans sets a fake guard's list and incidents.
type fakeBan struct {
	source, family, target string // no target: a ban the admin set
	site, via, flag        string
	secs, at               int64
}

func (f *fakeGuard) setBans(bans ...fakeBan) {
	rows := []string{}
	f.records = nil
	for _, b := range bans {
		reason := "brute-force"
		if b.target == "" {
			reason = "manual"
		} else {
			in := authIncident(b.at, reason, b.family, b.source, b.target, "ban", b.secs)
			if b.via != "" {
				in["via"] = b.via
			}
			f.records = append(f.records, in)
		}
		row := fmt.Sprintf(`{"source":%q,"decision":{"step":{"step":"ban","secs":%d},"scope":"services","family":%q,"reason":%q,"until":%d,"offence":3}`,
			b.source, b.secs, b.family, reason, b.at+b.secs)
		if b.site != "" {
			row += fmt.Sprintf(`,"site":%q,"via":%q`, b.site, b.via)
		}
		if b.flag != "" {
			row += fmt.Sprintf(`,%q:true`, b.flag)
		}
		rows = append(rows, row+"}")
	}
	f.active = "[" + strings.Join(rows, ",") + "]"
}

func TestUpstreamSources(t *testing.T) {
	for text, public := range map[string]bool{
		"203.0.113.5": true, "2001:db8:1:2::/64": true,
		"10.0.0.1": false, "100.64.0.1": false, "127.0.0.1": false, "240.0.0.1": false, "0.1.2.3": false, "224.0.0.1": false, "fd00::/64": false, "fe80::/64": false,
	} {
		p, ok := parseSource(text)
		if !ok || publicSource(p) != public || sourceText(p) != text {
			t.Errorf("%s: %v %v %s", text, ok, publicSource(p), sourceText(p))
		}
	}
	for _, text := range []string{"", "x", "203.0.113.0/24", "2001:db8::1", "2001:db8::/48", "2001:db8::1/64", "::ffff:203.0.113.5"} {
		if _, ok := parseSource(text); ok {
			t.Errorf("%q was taken", text)
		}
	}
}

// The same text as protocol.rs (parses_go_client_under_attack_requests).
func TestNullRouteWireFormat(t *testing.T) {
	got, _ := json.Marshal(agentclient.NullRouteRequest{Action: "null-route", Owner: "root",
		Add: []string{"203.0.113.5"}, Remove: []string{"2001:db8:1:2::/64"}, Generation: 1})
	want := `{"Action":"null-route","Owner":"root","Add":["203.0.113.5"],"Remove":["2001:db8:1:2::/64"],"Generation":1}`
	if string(got) != want {
		t.Fatalf("wire format changed:\n got %s\nwant %s", got, want)
	}
}

func TestCloudflareBlocks(t *testing.T) {
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"), testZone("second.example", "active", "full"), testZone("other.example", "active", "full"))
	cf.noRules = map[string]bool{cfOtherToken: true}
	cf.sees[cfOtherToken] = cf.sees[cfTestToken]
	guard := &fakeGuard{}
	e := newCertEnv(t, Config{CloudflareAPI: cf.url(), GuardSocket: "/run/coco-guard/control.sock", GuardCall: guard.call,
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("198.51.100.200")} }})
	ctx := context.Background()
	alice := panelauth.ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example.test", Domains: `["second.example","elsewhere.example"]`, Plan: "starter", Shell: "sftp", Gen: 5}
	_ = e.auth.UpsertManagedAccount(ctx, alice)
	const path = "/api/v1/security/cloudflare"
	on := map[string]any{"account": "alice", "on": true}
	save := func(token string) {
		t.Helper()
		if err := e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: token}); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Now().Truncate(time.Second)
	rules := func(what string, at time.Time, want ...string) {
		t.Helper()
		e.srv.checkUpstream(ctx, at)
		if got := cf.ruleList(); got != strings.Join(want, "\n") {
			st, _, _ := e.srv.cloudflareBlockState(ctx, "alice")
			t.Fatalf("%s:\n%s\nwant:\n%s\n(error %q)", what, got, strings.Join(want, "\n"), st.Error)
		}
	}

	// It needs a token that may change the rules, and tries it.
	if code, out := e.alice.do("POST", path, on); code != 400 || !strings.Contains(fmt.Sprint(out), "token first") {
		t.Fatalf("without a token: %d %v", code, out)
	}
	save(cfOtherToken)
	if code, out := e.alice.do("POST", path, on); code != 400 || !strings.Contains(fmt.Sprint(out), "Firewall Services") || strings.Contains(fmt.Sprint(out), cfOtherToken) {
		t.Fatalf("a token without the right: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", path, map[string]any{"account": "bob", "on": true}); code != 403 {
		t.Fatalf("another account: %d", code)
	}
	if code, _ := e.alice.do("GET", path+"?account=bob", nil); code != 403 {
		t.Fatalf("another account: %d", code)
	}
	b := t0.Unix() - 60
	guard.setBans(
		fakeBan{source: "203.0.113.1", family: "ssh", target: "alice", secs: 3600, at: b},
		fakeBan{source: "2001:db8:1:2::/64", family: "mail", target: "info@second.example", secs: 7200, at: b},
		// Known from Cloudflare's header only: a check, in that site's zone.
		fakeBan{source: "203.0.113.2", family: "cms-login", target: "www.second.example", site: "www.second.example", via: "visitor", secs: 3600, at: b},
		// None of these is alice's to see, or to block.
		fakeBan{source: "203.0.113.3", family: "ssh", target: "bob", secs: 3600, at: b},
		fakeBan{source: "203.0.113.4", family: "ssh", secs: 86400, at: b},
		fakeBan{source: "203.0.113.5", family: "ssh", target: "root", secs: 86400, at: b},
		fakeBan{source: "192.0.2.77", family: "cms-login", target: "second.example", site: "second.example", via: "visitor", flag: "trusted", secs: 3600, at: b},
		fakeBan{source: "172.68.1.2", family: "cms-login", target: "second.example", site: "second.example", via: "edge", flag: "cloudflare", secs: 3600, at: b},
		fakeBan{source: "198.51.100.200", family: "ssh", target: "alice", secs: 3600, at: b},
		fakeBan{source: "10.1.2.3", family: "ssh", target: "alice", secs: 3600, at: b},
		fakeBan{source: "203.0.113.6", family: "ssh", target: "alice", secs: 500, at: b},
	)
	rules("while it is off", t0)

	save(cfTestToken)
	code, out := e.alice.do("POST", path, on)
	if code != 200 || out["on"] != true || fmt.Sprint(out["zones"]) != "[alice.example.test second.example]" {
		t.Fatalf("on: %d %v", code, out)
	}
	if got := cf.ruleList(); got != "" || cf.writes != 4 {
		t.Fatalf("the try left %q after %d writes", got, cf.writes)
	}
	all := []string{
		"alice.example.test block 2001:0db8:0001:0002:0000:0000:0000:0000/64",
		"alice.example.test block 203.0.113.1",
		"second.example block 2001:0db8:0001:0002:0000:0000:0000:0000/64",
		"second.example block 203.0.113.1",
		"second.example managed_challenge 203.0.113.2",
	}
	rules("on", t0, all...)
	_, out = e.alice.do("GET", path+"?account=alice", nil)
	if blocks := out["blocks"].([]any); len(blocks) != 5 || out["error"] != "" || out["token_set"] != true || strings.Contains(fmt.Sprint(out), cfTestToken) {
		t.Fatalf("view: %v", out)
	}
	writes := cf.writes
	rules("nothing changed", t0.Add(time.Minute), all...)
	if cf.writes != writes {
		t.Fatal("rules were written again")
	}

	// The guard restarted and forgot why it banned: the rules stay. It does
	// not answer: they stay too, but not longer than the bans.
	incidents := guard.records
	guard.records = nil
	rules("the guard restarted", t0.Add(2*time.Minute), all...)
	guard.err = errors.New("connection refused")
	rules("no guard", t0.Add(3*time.Minute), all...)
	rules("no guard, an hour later", t0.Add(time.Hour), all[0], all[2])
	guard.err, guard.records = nil, incidents
	rules("the guard is back", t0.Add(4*time.Minute), all...)

	// A direct attack too: a block takes the place of the check. The owner's
	// own rule for an address is never touched.
	cf.set(func() {
		for id, x := range cf.rules {
			if x.Configuration.Value == "203.0.113.1" && x.zone == testZone("second.example", "", "").ID {
				delete(cf.rules, id)
			}
		}
		own := cfRule{ID: strings.Repeat("e", 32), Mode: "whitelist", Notes: "my office"}
		own.Configuration.Target, own.Configuration.Value = "ip", "203.0.113.9"
		cf.rules[own.ID] = fakeRule{testZone("alice.example.test", "", "").ID, own}
	})
	one := fakeBan{source: "203.0.113.2", family: "ftp", target: "alice", secs: 7200, at: b}
	guard.setBans(one, fakeBan{source: "203.0.113.9", family: "ftp", target: "alice", secs: 7200, at: b})
	rules("a direct attack", t0.Add(5*time.Minute), "alice.example.test block 203.0.113.2", "alice.example.test whitelist 203.0.113.9",
		"second.example block 203.0.113.2", "second.example block 203.0.113.9")
	guard.setBans(one)
	rules("one was lifted", t0.Add(6*time.Minute), "alice.example.test block 203.0.113.2", "alice.example.test whitelist 203.0.113.9", "second.example block 203.0.113.2")

	// Cloudflare is down: the panel says so, waits, and goes on.
	guard.setBans()
	cf.set(func() { cf.down = true })
	e.srv.checkUpstream(ctx, t0.Add(7*time.Minute))
	calls, _ := cf.count()
	e.srv.checkUpstream(ctx, t0.Add(8*time.Minute))
	if again, _ := cf.count(); again != calls {
		t.Fatal("asked again at once")
	}
	if _, out = e.alice.do("GET", path+"?account=alice", nil); !strings.Contains(fmt.Sprint(out["error"]), "Cloudflare") {
		t.Fatalf("no error shown: %v", out)
	}
	cf.set(func() { cf.down = false })
	rules("Cloudflare is back", t0.Add(13*time.Minute), "alice.example.test whitelist 203.0.113.9")

	// The panel stopped after Cloudflare took a rule, before it noted the ID.
	guard.setBans(one)
	e.srv.checkUpstream(ctx, t0.Add(14*time.Minute))
	rows, _ := e.auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, "alice")
	if len(rows) != 2 {
		t.Fatalf("notes: %+v", rows)
	}
	for _, r := range rows {
		r.RemoteID = ""
		_ = e.auth.UpdateUpstreamBlock(ctx, r)
	}
	writes = cf.writes
	both := []string{"alice.example.test block 203.0.113.2", "alice.example.test whitelist 203.0.113.9", "second.example block 203.0.113.2"}
	rules("after a crash", t0.Add(15*time.Minute), both...)
	if cf.writes != writes {
		t.Fatal("a rule was added twice")
	}

	// A domain leaves the account: its zone is left alone from then on.
	alice.Domains = `[]`
	_ = e.auth.UpsertManagedAccount(ctx, alice)
	rules("a domain less", t0.Add(16*time.Minute), both[0], both[1])

	// Off takes everything back at once, and so does removing the token.
	if code, out := e.alice.do("POST", path, map[string]any{"account": "alice", "on": false}); code != 200 || out["on"] != false || fmt.Sprint(out["left_behind"]) != "[]" {
		t.Fatalf("off: %d %v", code, out)
	}
	rules("off", t0.Add(17*time.Minute), both[1])
	if code, out := e.alice.do("POST", path, on); code != 200 {
		t.Fatalf("on again: %d %v", code, out)
	}
	rules("on again", t0.Add(18*time.Minute), both[0], both[1])
	if code, out := e.alice.do("POST", "/api/v1/ssl/cloudflare", map[string]any{"account": "alice", "remove": true}); code != 200 || fmt.Sprint(out["left_behind"]) != "[]" {
		t.Fatalf("remove the token: %d %v", code, out)
	}
	rules("without a token", t0.Add(19*time.Minute), both[1])
	if rows, _ := e.auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, "alice"); len(rows) != 0 {
		t.Fatalf("notes left: %+v", rows)
	}
	if st, err := e.srv.cloudflareBlockStates(ctx); err != nil || len(st) != 0 {
		t.Fatalf("settings left: %v %v", st, err)
	}
}

func TestCloudflareBlocksAreBounded(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	zones := []cfBlockZone{{ID: "a", Name: "a.example"}, {ID: "b", Name: "b.example"}}
	var bans []upstreamBan
	for i := range 700 {
		bans = append(bans, upstreamBan{Source: netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(113 + i/250), byte(i % 250)}), 32), Account: "alice", Secs: 7200, Until: now.Unix() + 7200})
	}
	if w := cloudflareWants("alice", zones, bans, nil, now); len(w) != 1400 {
		t.Fatalf("%d", len(w))
	}
	if w := cloudflareWants("bob", zones, bans, nil, now); len(w) != 0 {
		t.Fatalf("bob: %d", len(w))
	}
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"))
	e := newCertEnv(t, Config{CloudflareAPI: cf.url(), GuardSocket: "/x", GuardCall: (&fakeGuard{}).call})
	ctx := context.Background()
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken})
	_ = e.srv.saveCloudflareBlockState(ctx, "alice", cfBlockState{On: true})
	round := func(want int) {
		t.Helper()
		if err := e.srv.syncCloudflareBlocks(ctx, "alice", bans, true, now); err != nil {
			t.Fatal(err)
		}
		if len(cf.rules) != want {
			t.Fatalf("%d rules, want %d", len(cf.rules), want)
		}
	}
	round(cfBlockPerRound)
	// As if the rounds before had placed all but 20.
	for _, b := range bans[cfBlockPerRound : cfBlockMaxRules-20] {
		if _, err := e.auth.AddUpstreamBlock(ctx, panelauth.UpstreamBlock{Kind: panelauth.UpstreamCloudflare, Account: "alice",
			ZoneID: testZone("alice.example.test", "", "").ID, Source: sourceText(b.Source), Mode: cfModeBlock, RemoteID: strings.Repeat("a", 32), Until: b.Until}); err != nil {
			t.Fatal(err)
		}
	}
	round(cfBlockPerRound + 20)
	round(cfBlockPerRound + 20)
}

// A new token may not reach every zone the old one did. The others go on,
// and what cannot be removed is given up after a week.
func TestCloudflareBlocksOfAClosedZone(t *testing.T) {
	cf := newFakeCloudflare(t, testZone("alice.example.test", "active", "full"), testZone("second.example", "active", "full"))
	e := newCertEnv(t, Config{CloudflareAPI: cf.url(), GuardSocket: "/x", GuardCall: (&fakeGuard{}).call})
	ctx := context.Background()
	acct := panelauth.ManagedAccount{Account: "alice", Domain: "second.example", Domains: `["alice.example.test"]`, Plan: "starter", Shell: "sftp", Gen: 5}
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	_ = e.auth.SaveDNSToken(ctx, "cloudflare", "alice", panelauth.DNSToken{Token: cfTestToken})
	_ = e.srv.saveCloudflareBlockState(ctx, "alice", cfBlockState{On: true})
	now := time.Now().Truncate(time.Second)
	ban := func(last byte, d time.Duration) upstreamBan {
		return upstreamBan{Source: netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, last}), 32), Account: "alice", Secs: 7200, Until: now.Add(d).Unix()}
	}
	if err := e.srv.syncCloudflareBlocks(ctx, "alice", []upstreamBan{ban(1, time.Hour), ban(2, time.Hour)}, true, now); err != nil || len(cf.rules) != 4 {
		t.Fatalf("%v, %d rules", err, len(cf.rules))
	}
	cf.set(func() { cf.sees[cfTestToken] = []string{"alice.example.test"} })
	err := e.srv.syncCloudflareBlocks(ctx, "alice", []upstreamBan{ban(3, 2*time.Hour)}, true, now.Add(time.Hour))
	if err == nil || !strings.HasPrefix(err.Error(), "second.example: ") {
		t.Fatalf("error: %v", err)
	}
	want := "alice.example.test block 203.0.113.3\nsecond.example block 203.0.113.1\nsecond.example block 203.0.113.2"
	if got := cf.ruleList(); got != want {
		t.Fatalf("got:\n%s", got)
	}
	// The zones are read again after a day; the lost one is not among them.
	for _, day := range []int{2, 8} {
		err = e.srv.syncCloudflareBlocks(ctx, "alice", nil, true, now.Add(time.Duration(day)*24*time.Hour))
		rows, _ := e.auth.ListUpstreamBlocks(ctx, panelauth.UpstreamCloudflare, "alice")
		if want := map[int]int{2: 2, 8: 0}[day]; len(rows) != want || (err == nil) != (want == 0) {
			t.Fatalf("day %d: %d notes, %v", day, len(rows), err)
		}
	}
}

// Turned off while a round is running, the addresses are still taken back.
func TestNullRouteTurnedOffDuringARound(t *testing.T) {
	e := newCertEnv(t, Config{GuardSocket: "/x", GuardCall: (&fakeGuard{}).call})
	ctx := context.Background()
	held := map[string]bool{}
	turnOff := func() {}
	e.hook = func(m map[string]any) (agentclient.Response, error) {
		res := agentclient.NullRouteResult{Script: true}
		for _, verb := range []string{"Remove", "Add"} {
			list, _ := m[verb].([]any)
			for _, x := range list {
				held[x.(string)] = verb == "Add"
				res.Done = append(res.Done, x.(string))
			}
		}
		turnOff()
		raw, _ := json.Marshal(res)
		return agentclient.Response{OK: true, Details: raw}, nil
	}
	set := func(on bool) {
		if _, err := e.srv.noteNullRoute(ctx, func(n *nullRouteSettings) { n.Left, n.On = n.Left || n.On, on }); err != nil {
			t.Error(err)
		}
	}
	set(true)
	turnOff = func() { turnOff = func() {}; set(false) }
	now := time.Now()
	bans := []upstreamBan{{Source: netip.MustParsePrefix("203.0.113.1/32"), Secs: 86400, Until: now.Unix() + 86400}}
	for range 2 {
		n, _ := e.srv.loadNullRoute(ctx)
		if !n.active() {
			t.Fatal("nobody takes the address back")
		}
		if err := e.srv.syncNullRoute(ctx, bans, true, now); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := e.srv.loadNullRoute(ctx); n.active() || len(held) != 1 || held["203.0.113.1"] {
		t.Fatalf("%+v %v", n, held)
	}
}

func TestNullRoute(t *testing.T) {
	guard := &fakeGuard{}
	e := newCertEnv(t, Config{GuardSocket: "/run/coco-guard/control.sock", GuardCall: guard.call,
		LocalIPs: func() []netip.Addr { return nil }})
	ctx := context.Background()
	const path = "/api/v1/security/null-route"
	// The script: what it holds, and what it refuses.
	held, problem, refuse := map[string]bool{}, "/etc/coco/hooks/null-route does not exist", map[string]string{}
	calls := 0
	e.hook = func(m map[string]any) (agentclient.Response, error) {
		if m["Action"] != "null-route" {
			return agentclient.Response{OK: true}, nil
		}
		calls++
		res := agentclient.NullRouteResult{Script: problem == "", Reason: problem, Failed: map[string]string{}}
		for _, verb := range []string{"Remove", "Add"} {
			list, _ := m[verb].([]any)
			for _, x := range list {
				ip := x.(string)
				switch why, bad := refuse[ip]; {
				case problem != "":
				case bad:
					res.Failed[ip] = why
				default:
					res.Done = append(res.Done, ip)
					if held[ip] = true; verb == "Remove" {
						delete(held, ip)
					}
				}
			}
			if len(list) > nullRouteBatch {
				t.Errorf("%d addresses at once", len(list))
			}
		}
		raw, _ := json.Marshal(res)
		return agentclient.Response{OK: true, Details: raw}, nil
	}
	boot := "boot-1"
	e.srv.bootID = func() string { return boot }
	root := e.root(t)
	t0 := time.Now().Truncate(time.Second)
	b := t0.Unix() - 60
	want := func(what string, at time.Time, ips ...string) {
		t.Helper()
		e.srv.checkUpstream(ctx, at)
		got := []string{}
		for ip := range held {
			got = append(got, ip)
		}
		slices.Sort(got)
		if !slices.Equal(got, ips) {
			n, _ := e.srv.loadNullRoute(ctx)
			t.Fatalf("%s: %v, want %v (error %q)", what, got, ips, n.Error)
		}
	}

	set := map[string]any{"on": true, "min_secs": 86400, "max": 2}
	if code, _ := e.alice.do("POST", path, set); code != 403 {
		t.Fatalf("a user: %d", code)
	}
	if code, _ := e.alice.do("GET", path, nil); code != 403 {
		t.Fatalf("a user: %d", code)
	}
	if code, out := root.do("POST", path, set); code != 400 || !strings.Contains(fmt.Sprint(out), "does not exist") {
		t.Fatalf("without a script: %d %v", code, out)
	}
	problem = ""
	for _, bad := range []map[string]any{{}, {"on": true}, {"on": true, "min_secs": 60, "max": 5}, {"on": true, "min_secs": 86400, "max": 5000}} {
		if code, _ := root.do("POST", path, bad); code != 400 {
			t.Fatalf("%v: %d", bad, code)
		}
	}
	const day = 86400
	bans := []fakeBan{
		{source: "203.0.113.1", family: "ssh", target: "root", secs: day, at: b},
		{source: "2001:db8:1:2::/64", family: "ssh", secs: 7 * day, at: b}, // set by hand
		{source: "203.0.113.2", family: "ssh", target: "alice", secs: 3600, at: b},
		{source: "203.0.113.3", family: "cms-login", target: "alice.example.test", site: "alice.example.test", via: "visitor", secs: day, at: b},
		{source: "172.68.1.2", family: "ssh", flag: "cloudflare", secs: day, at: b},
		{source: "192.0.2.7", family: "ssh", flag: "trusted", secs: day, at: b},
	}
	guard.setBans(bans...)
	want("off", t0)
	if calls != 1 {
		t.Fatalf("%d calls while off", calls)
	}
	if code, out := root.do("POST", path, set); code != 200 || out["on"] != true {
		t.Fatalf("on: %d %v", code, out)
	}
	want("on", t0, "2001:db8:1:2::/64", "203.0.113.1")
	calls = 0
	want("nothing changed", t0.Add(time.Minute), "2001:db8:1:2::/64", "203.0.113.1")
	if calls != 0 {
		t.Fatal("the script ran again for nothing")
	}
	// Two at most: a longer ban does not push out one that is in place.
	guard.setBans(append(bans, fakeBan{source: "203.0.113.4", family: "ssh", secs: 30 * day, at: b})...)
	want("at the limit", t0.Add(2*time.Minute), "2001:db8:1:2::/64", "203.0.113.1")
	guard.setBans(append(bans[1:], fakeBan{source: "203.0.113.4", family: "ssh", secs: 30 * day, at: b})...)
	want("one lifted, one more", t0.Add(3*time.Minute), "2001:db8:1:2::/64", "203.0.113.4")

	// The server started again: routes on the server itself are gone.
	clear(held)
	boot = "boot-2"
	want("after a restart", t0.Add(4*time.Minute), "2001:db8:1:2::/64", "203.0.113.4")

	// The guard does not answer: only what has ended goes.
	guard.err = errors.New("connection refused")
	want("no guard", t0.Add(5*time.Minute), "2001:db8:1:2::/64", "203.0.113.4")
	want("no guard, 8 days later", t0.Add(8*24*time.Hour), "203.0.113.4")
	guard.err = nil

	// The provider refuses to take one back: an alert, once it lasts.
	alerts := func(at time.Time) (n int) {
		e.srv.nullRouteAlert(ctx, at, func(key, sev, title, detail string) {
			if n++; key != "null-route" || sev != "warning" || !strings.Contains(detail, "quota exceeded") {
				t.Errorf("alert: %s %s %s", key, sev, detail)
			}
		})
		return n
	}
	guard.setBans()
	refuse["203.0.113.4"] = "remove (exit status: 1): quota\nexceeded"
	t1 := t0.Add(time.Hour)
	want("refused", t1, "203.0.113.4")
	calls = 0
	want("not again at once", t1.Add(time.Minute), "203.0.113.4")
	if calls != 0 || alerts(t1.Add(time.Minute)) != 0 {
		t.Fatalf("%d calls", calls)
	}
	want("still refused", t1.Add(20*time.Minute), "203.0.113.4")
	if alerts(t1.Add(20*time.Minute)) != 1 {
		t.Fatal("no alert")
	}
	// Turned off, what is left is still taken back, and then no more.
	if code, out := root.do("POST", path, map[string]any{"on": false}); code != 200 || out["on"] != false {
		t.Fatalf("off: %d %v", code, out)
	}
	delete(refuse, "203.0.113.4")
	want("off", t1.Add(30*time.Minute))
	guard.setBans(bans...)
	calls = 0
	want("stays off", t1.Add(40*time.Minute))
	if n, _ := e.srv.loadNullRoute(ctx); calls != 0 || n.active() || n.MinSecs != day || alerts(t1.Add(50*time.Minute)) != 0 {
		t.Fatalf("%d calls, %+v", calls, n)
	}
}
