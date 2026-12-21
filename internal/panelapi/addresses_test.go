package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// emptyStore is a store without accounts.
func emptyStore(t *testing.T) *panelauth.Store {
	t.Helper()
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	return auth
}

// zoneRec is a record as the agent reports it.
func zoneRec(name, typ, value string) map[string]any {
	r := map[string]any{"name": name, "type": typ, "ttl": 3600, "value": value}
	if typ == "MX" {
		r["priority"] = 0
	}
	return r
}

func TestAddressMove(t *testing.T) {
	rec := func(name, typ, value string) dnsRecord {
		return dnsRecord{Name: name, Type: typ, TTL: 3600, Value: value, raw: value}
	}
	zone := []dnsRecord{
		rec("@", "SOA", "ns1.host.test. hostmaster.shop.test. 1 2 3 4 5"),
		rec("@", "NS", "ns1.shop.test"),
		rec("@", "A", "203.0.113.10"),
		rec("@", "AAAA", "2001:db8::10"),
		rec("@", "TXT", "v=spf1 a mx ~all"),
		rec("@", "TXT", "google-site-verification=x"),
		rec("www", "A", "203.0.113.10"),
		rec("ns1", "A", "203.0.113.10"),
		rec("panel", "A", "203.0.113.10"),
		rec("office", "A", "198.51.100.7"),
	}
	m := addressMove{from: []string{"203.0.113.10", "2001:db8::10"}, to4: "203.0.113.5", keep: []string{"panel.shop.test"},
		spfAdd: []string{"ip4:203.0.113.5", "ip4:203.0.113.10"}}
	out, n := m.apply("shop.test", zone)
	want := map[string]string{
		"@ A": "203.0.113.5", "www A": "203.0.113.5",
		"@ AAAA":   "2001:db8::10", // no IPv6 address was given
		"ns1 A":    "203.0.113.10", // the registry has this address
		"panel A":  "203.0.113.10", // the server's own name
		"office A": "198.51.100.7", // somewhere else on purpose
	}
	for _, r := range out {
		if v, ok := want[r.Name+" "+r.Type]; ok && r.Value != v {
			t.Errorf("%s %s = %s, want %s", r.Name, r.Type, r.Value, v)
		}
		if strings.HasPrefix(r.Value, "v=spf1") && r.Value != "v=spf1 ip4:203.0.113.5 ip4:203.0.113.10 a mx ~all" {
			t.Errorf("SPF = %s", r.Value)
		}
	}
	if n != 3 || zone[2].Value != "203.0.113.10" {
		t.Fatalf("%d changes, or the original was changed", n)
	}
	if text := zoneText("shop.test", out); !strings.Contains(text, "shop.test. 3600 IN A 203.0.113.5\n") ||
		!strings.Contains(text, `shop.test. 3600 IN TXT "v=spf1 ip4:203.0.113.5 ip4:203.0.113.10 a mx ~all"`+"\n") {
		t.Fatalf("zone text:\n%s", text)
	}
	if _, n := m.apply("shop.test", out); n != 0 {
		t.Fatalf("a second run changed %d records", n)
	}

	for _, c := range []struct{ name, record, want string }{
		{"sends elsewhere", "v=spf1 include:_spf.mail.test -all", "v=spf1 include:_spf.mail.test -all"},
		{"listed by address", "v=spf1 ip4:203.0.113.10 -all", "v=spf1 ip4:203.0.113.5 ip4:203.0.113.10 -all"},
		{"both there already", "v=spf1 +ip4:203.0.113.5 ip4:203.0.113.10 a -all", "v=spf1 +ip4:203.0.113.5 ip4:203.0.113.10 a -all"},
	} {
		if got, _ := m.spf(c.record); got != c.want {
			t.Errorf("%s: %s", c.name, got)
		}
	}
	back := addressMove{from: []string{"203.0.113.10", "203.0.113.5"}, to4: "203.0.113.10",
		spfDrop: []string{"ip4:203.0.113.5"}, spfAdd: []string{"ip4:203.0.113.10"}}
	if got, ok := back.spf("v=spf1 ip4:203.0.113.5 ip4:203.0.113.10 a mx ~all"); !ok || got != "v=spf1 ip4:203.0.113.10 a mx ~all" {
		t.Errorf("back: %s", got)
	}
	// Two SPF records are an error only the owner can solve.
	two := append(slices.Clone(zone), rec("@", "TXT", "v=spf1 -all"))
	out, _ = m.apply("shop.test", two)
	if out[4].Value != "v=spf1 a mx ~all" {
		t.Errorf("one of two SPF records was changed: %s", out[4].Value)
	}
}

// addressEnv is a server with two accounts, spare addresses, and an agent
// that keeps zones and answers what the endpoints ask.
type addressEnv struct {
	*certEnv
	zones map[string][]map[string]any
	dns   *fakeDNS
	fail  map[string]error // agent actions that fail
}

func newAddressEnv(t *testing.T) *addressEnv {
	ips := func(l ...string) (out []netip.Addr) {
		for _, a := range l {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	dns := &fakeDNS{host: map[string][]string{}, txt: map[string][]string{}, ptr: map[string][]string{}}
	// A spare address comes first on the interface.
	e := &addressEnv{dns: dns, fail: map[string]error{}, zones: map[string][]map[string]any{
		"alice.example.test": {
			zoneRec("alice.example.test.", "NS", "ns1.host.test."),
			zoneRec("alice.example.test.", "A", "203.0.113.10"),
			zoneRec("alice.example.test.", "AAAA", "2001:db8::10"),
			zoneRec("mail.alice.example.test.", "A", "203.0.113.10"),
			zoneRec("alice.example.test.", "MX", "mail.alice.example.test."),
			zoneRec("alice.example.test.", "TXT", `"v=spf1 ip4:203.0.113.10 ~all"`),
		},
	}}
	e.certEnv = newCertEnv(t, Config{
		DoctorDNS: dns,
		LocalIPs: func() []netip.Addr {
			return ips("203.0.113.5", "203.0.113.10", "203.0.113.6", "2001:db8::10", "2001:db8::5")
		},
		HostAddrs: func() (all, own []netip.Addr) {
			return ips("203.0.113.5", "203.0.113.10", "203.0.113.6", "10.0.0.7", "2001:db8::10", "2001:db8::5"), ips("203.0.113.10", "2001:db8::10")
		},
	})
	ctx := context.Background()
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Domains = `["away.example.test","old.example.test"]`
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		action, _ := req["Action"].(string)
		if err := e.fail[action]; err != nil {
			return agentclient.Response{}, err
		}
		details := func(v any) (agentclient.Response, error) {
			b, _ := json.Marshal(v)
			return agentclient.Response{OK: true, Details: b}, nil
		}
		switch action {
		case "account-details":
			domains := []map[string]any{{"domain": "bob.example.test", "kind": "main", "dns_here": false}}
			if req["Account"] == "alice" {
				domains = []map[string]any{
					{"domain": "alice.example.test", "kind": "main", "dns_here": true},
					{"domain": "away.example.test", "kind": "addon", "dns_here": false},
					{"domain": "old.example.test", "kind": "redirect", "dns_here": false},
				}
			}
			return details(map[string]any{"services": map[string]bool{"mail": true, "dns": true}, "domains": domains})
		case "dns-zone-records":
			return details(map[string]any{"records": e.zones[req["Domain"].(string)]})
		case "configure-dns-zone":
			var records []map[string]any
			for _, l := range strings.Split(strings.TrimSpace(req["ZoneText"].(string)), "\n") {
				f := strings.SplitN(l, " ", 5)
				if f[3] == "MX" {
					f[4] = strings.TrimPrefix(f[4], "0 ")
				}
				records = append(records, zoneRec(f[0], f[3], f[4]))
			}
			e.zones[req["Domain"].(string)] = records
		case "host-health":
			return details(map[string]any{"fqdn": "server.host.test"})
		}
		return agentclient.Response{OK: true}, nil
	}
	return e
}

// values are the values of one kind of record of a name.
func (e *addressEnv) values(domain, name, typ string) (out []string) {
	for _, r := range e.zones[domain] {
		if r["name"] == name && r["type"] == typ {
			out = append(out, r["value"].(string))
		}
	}
	return out
}

func (e *addressEnv) lastAddresses(t *testing.T) string {
	t.Helper()
	l := e.actions("configure-addresses")
	if len(l) == 0 {
		t.Fatal("the agent was not asked")
	}
	b, _ := json.Marshal(l[len(l)-1]["Addresses"])
	return string(b)
}

func TestAccountAddresses(t *testing.T) {
	e := newAddressEnv(t)
	ctx := context.Background()
	root := e.root(t)
	alice := "alice.example.test"

	code, out := root.do("GET", "/api/v1/addresses", nil)
	uses := map[string]string{}
	for _, r := range out["addresses"].([]any) {
		row := r.(map[string]any)
		uses[row["address"].(string)] = row["use"].(string)
	}
	want := map[string]string{"203.0.113.5": "free", "203.0.113.10": "server", "203.0.113.6": "free", "10.0.0.7": "free", "2001:db8::10": "server", "2001:db8::5": "free"}
	if code != 200 || !reflect.DeepEqual(uses, want) {
		t.Fatalf("list: %d %v", code, uses)
	}
	if got := e.srv.primaryIP(ctx); got != "203.0.113.10" {
		t.Fatalf("a spare address is shown as the server's: %s", got)
	}

	// Both addresses, with mail: the sites and the zone follow at once, mail
	// waits for DNS.
	set := map[string]any{"account": "alice", "ipv4": "203.0.113.5", "ipv6": "2001:db8::5", "mail": true}
	code, out = root.do("POST", "/api/v1/addresses", set)
	if code != 200 || out["working"] != false {
		t.Fatalf("set: %d %v", code, out)
	}
	if got := e.lastAddresses(t); got != `{"Ipv4":"203.0.113.5","Ipv6":"2001:db8::5"}` {
		t.Fatalf("agent got %s", got)
	}
	if a, six := e.values(alice, "mail."+alice+".", "A"), e.values(alice, alice+".", "AAAA"); !slices.Equal(a, []string{"203.0.113.5"}) || !slices.Equal(six, []string{"2001:db8::5"}) {
		t.Fatalf("zone: %v %v", a, six)
	}
	if spf := e.values(alice, alice+".", "TXT"); !slices.Equal(spf, []string{`"v=spf1 ip4:203.0.113.5 ip6:2001:db8::10 ip4:203.0.113.10 ~all"`}) {
		t.Fatalf("SPF: %v", spf)
	}
	state := out["address"].(map[string]any)["state"].(map[string]any)
	dns := state["dns"].([]any)
	if s := dns[0].(map[string]any); s["state"] != "updated" {
		t.Fatalf("dns: %v", dns)
	}
	if s := dns[1].(map[string]any); s["state"] != "elsewhere" || s["note"] != "its DNS is not on this server; set its A record to 203.0.113.5 and AAAA record to 2001:db8::5 there, and let its SPF record list ip4:203.0.113.5" {
		t.Fatalf("dns elsewhere: %v", dns)
	}
	if note, _ := state["mail_note"].(string); !strings.Contains(note, "no reverse DNS") || !strings.Contains(note, "mail.alice.example.test") {
		t.Fatalf("mail note: %q", note)
	}

	// The address now counts as the server's, but no longer as shared.
	if ips := e.srv.sharedIPs(ctx); slices.Contains(ips, netip.MustParseAddr("203.0.113.5")) || ips[0].String() != "203.0.113.10" {
		t.Fatalf("shared: %v", ips)
	}
	if !slices.Contains(e.srv.serverIPs(ctx), netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("the account's address is not the server's any more")
	}
	if a, b := e.srv.accountIP(ctx, "alice"), e.srv.accountIP(ctx, "bob"); a != "203.0.113.5" || b != "203.0.113.10" {
		t.Fatalf("shown for accounts: %s, %s", a, b)
	}

	// Reverse DNS that does not lead back is not enough.
	e.dns.ptr["203.0.113.5"] = []string{"mail.alice.example.test."}
	check := func() panelauth.AddressState {
		t.Helper()
		e.srv.refreshAddressMail(ctx, time.Now())
		a, ok, err := e.auth.GetAccountAddress(ctx, "alice")
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return a.State
	}
	sent := len(e.actions("configure-addresses"))
	if st := check(); !strings.Contains(st.MailNote, "does not lead to 203.0.113.5") {
		t.Fatalf("one-way reverse DNS: %+v", st)
	}
	// Then only the domain whose SPF record lists the address moves.
	e.dns.host["mail.alice.example.test"] = []string{"203.0.113.5"}
	e.dns.txt[alice] = []string{"v=spf1 ip4:203.0.113.5 ip4:203.0.113.10 ~all"}
	e.dns.txt["away.example.test"] = []string{"v=spf1 ip4:203.0.113.10 -all"}
	st := check()
	if !slices.Equal(st.MailDomains, []string{alice}) || st.Helo != "mail.alice.example.test" || st.MailNote != "" ||
		len(st.MailWaiting) != 1 || st.MailWaiting[0].Domain != "away.example.test" || !strings.Contains(st.MailWaiting[0].Reason, "does not list 203.0.113.5") {
		t.Fatalf("ready: %+v", st)
	}
	if got := e.lastAddresses(t); got != `{"Helo":"mail.alice.example.test","Ipv4":"203.0.113.5","Ipv6":"2001:db8::5","MailDomains":["alice.example.test"]}` {
		t.Fatalf("agent got %s", got)
	}
	if len(st.DNS) != 3 {
		t.Fatalf("the check lost what is known about DNS: %+v", st.DNS)
	}
	// Nothing new: the agent is not asked again.
	check()
	if n := len(e.actions("configure-addresses")); n != sent+1 {
		t.Fatalf("%d requests for one change", n-sent)
	}
	// Mail checks look at the address the domain sends from.
	for ip, want := range map[string]bool{"203.0.113.5": true, "203.0.113.10": false} {
		if got := e.srv.sendsFrom(ctx, "alice", alice, netip.MustParseAddr(ip)); got != want {
			t.Errorf("alice sends from %s: %v", ip, got)
		}
		if got := e.srv.sendsFrom(ctx, "bob", "bob.example.test", netip.MustParseAddr(ip)); got == want {
			t.Errorf("bob sends from %s: %v", ip, got)
		}
	}

	// Without an answer from DNS nothing moves.
	e.srv.cfg.DoctorDNS = brokenDNS{}
	if st := check(); !slices.Equal(st.MailDomains, []string{alice}) || !strings.Contains(st.MailNote, "did not answer") {
		t.Fatalf("DNS down: %+v", st)
	}
	e.srv.cfg.DoctorDNS = e.dns
	// The same request again keeps the mail where it is.
	if code, _ := root.do("POST", "/api/v1/addresses", set); code != 200 || !strings.Contains(e.lastAddresses(t), `"MailDomains":["alice.example.test"]`) {
		t.Fatalf("repeated: %d %s", code, e.lastAddresses(t))
	}
	// An SPF record that no longer lists the address takes the mail back.
	e.dns.txt[alice] = []string{"v=spf1 ip4:203.0.113.10 -all"}
	if st := check(); len(st.MailDomains) != 0 || len(st.MailWaiting) != 2 || strings.Contains(e.lastAddresses(t), "MailDomains") {
		t.Fatalf("SPF changed: %+v", st)
	}

	// The owner sees the account's addresses and cannot change them.
	if code, out := e.alice.do("GET", "/api/v1/addresses?account=alice", nil); code != 200 || out["own"] != true || out["address"].(map[string]any)["ipv4"] != "203.0.113.5" {
		t.Fatalf("owner's view: %d %v", code, out)
	}
	if code, _ := e.alice.do("GET", "/api/v1/addresses?account=bob", nil); code != 403 {
		t.Fatalf("another account's addresses: %d", code)
	}
	if code, _ := e.alice.do("GET", "/api/v1/addresses", nil); code == 200 {
		t.Fatal("an owner got the server's list")
	}
	if code, _ := e.alice.do("POST", "/api/v1/addresses", map[string]any{"account": "alice"}); code != 403 {
		t.Fatalf("an owner changed addresses: %d", code)
	}

	// Taken away, everything leads to the shared addresses again.
	if code, out := root.do("POST", "/api/v1/addresses", map[string]any{"account": "alice"}); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	if got := e.lastAddresses(t); got != `{}` {
		t.Fatalf("agent got %s", got)
	}
	if a, six, spf := e.values(alice, alice+".", "A"), e.values(alice, alice+".", "AAAA"), e.values(alice, alice+".", "TXT"); !slices.Equal(a, []string{"203.0.113.10"}) ||
		!slices.Equal(six, []string{"2001:db8::10"}) || !slices.Equal(spf, []string{`"v=spf1 ip6:2001:db8::10 ip4:203.0.113.10 ~all"`}) {
		t.Fatalf("zone afterwards: %v %v %v", a, six, spf)
	}
	if _, ok, _ := e.auth.GetAccountAddress(ctx, "alice"); ok {
		t.Fatal("the addresses are still the account's")
	}
}

func TestAccountAddressRefusals(t *testing.T) {
	e := newAddressEnv(t)
	ctx := context.Background()
	root := e.root(t)
	if code, out := root.do("POST", "/api/v1/addresses", map[string]any{"account": "bob", "ipv4": "203.0.113.6"}); code != 200 {
		t.Fatalf("bob: %d %v", code, out)
	}
	for _, c := range []struct {
		in   map[string]any
		code int
		why  string
	}{
		{map[string]any{"ipv4": "203.0.113.99"}, 400, "not on this server"},
		{map[string]any{"ipv4": "203.0.113.10"}, 409, "the server's own address"},
		{map[string]any{"ipv6": "2001:db8::10"}, 409, "the server's own address"},
		{map[string]any{"ipv4": "203.0.113.6"}, 409, "another account"},
		{map[string]any{"ipv4": "10.0.0.7"}, 400, "public_ipv4"},
		{map[string]any{"ipv4": "10.0.0.7", "public_ipv4": "203.0.113.10"}, 409, "the server's own address"},
		{map[string]any{"ipv4": "10.0.0.7", "public_ipv4": "203.0.113.6"}, 409, "another account"},
		{map[string]any{"ipv4": "203.0.113.5", "public_ipv4": "198.51.100.5"}, 400, "public itself"},
		{map[string]any{"ipv4": "2001:db8::5"}, 400, "not an IPv4 address"},
		{map[string]any{"ipv6": "203.0.113.5"}, 400, "not an IPv6 address"},
		{map[string]any{"ipv4": "127.0.0.1"}, 400, "not an IPv4 address"},
		{map[string]any{"ipv4": "203.0.113.5\nx"}, 400, "not an IPv4 address"},
		{map[string]any{"ipv6": "2001:db8::5", "mail": true}, 400, "need an IPv4 address"},
	} {
		c.in["account"] = "alice"
		before := len(e.actions("configure-addresses"))
		code, out := root.do("POST", "/api/v1/addresses", c.in)
		if msg, _ := out["error"].(string); code != c.code || !strings.Contains(msg, c.why) {
			t.Errorf("%v: %d %v", c.in, code, out)
		}
		if len(e.actions("configure-addresses")) != before {
			t.Errorf("%v reached the agent", c.in)
		}
	}

	// Behind NAT the zones get the public address, the server its own.
	if code, out := root.do("POST", "/api/v1/addresses", map[string]any{"account": "alice", "ipv4": "10.0.0.7", "public_ipv4": "198.51.100.5"}); code != 200 {
		t.Fatalf("NAT: %d %v", code, out)
	}
	if got := e.lastAddresses(t); got != `{"Ipv4":"10.0.0.7"}` {
		t.Fatalf("agent got %s", got)
	}
	if a := e.values("alice.example.test", "alice.example.test.", "A"); !slices.Equal(a, []string{"198.51.100.5"}) {
		t.Fatalf("zone: %v", a)
	}
	if !slices.Contains(e.srv.serverIPs(ctx), netip.MustParseAddr("198.51.100.5")) {
		t.Fatal("certificates would not find the domain here")
	}

	// What the agent refuses leaves the panel's list as it was.
	e.fail["configure-addresses"] = errors.New("nginx: configuration file test failed")
	if code, _ := root.do("POST", "/api/v1/addresses", map[string]any{"account": "alice", "ipv4": "203.0.113.5"}); code == 200 {
		t.Fatal("a refusal was reported as done")
	}
	if a, ok, _ := e.auth.GetAccountAddress(ctx, "alice"); !ok || a.IPv4 != "10.0.0.7" {
		t.Fatalf("after a refusal: %+v", a)
	}
	delete(e.fail, "configure-addresses")

	// A zone that cannot be changed is reported, and tried again next time.
	e.fail["configure-dns-zone"] = errors.New("the zone is not valid")
	_, out := root.do("POST", "/api/v1/addresses", map[string]any{"account": "alice", "ipv4": "203.0.113.5"})
	dns := out["address"].(map[string]any)["state"].(map[string]any)["dns"].([]any)
	if s := dns[0].(map[string]any); s["state"] != "failed" {
		t.Fatalf("dns: %v", dns)
	}
	delete(e.fail, "configure-dns-zone")

	// A deleted account's address is free again.
	if code, out := root.do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "bob"}); code != 200 {
		t.Fatalf("terminate: %d %v", code, out)
	}
	if code, out := root.do("POST", "/api/v1/addresses", map[string]any{"account": "alice", "ipv4": "203.0.113.6"}); code != 200 {
		t.Fatalf("a deleted account's address: %d %v", code, out)
	}
}

// A new domain's zone leads to the account's own address from the start.
func TestNewZoneOfAccountWithAddress(t *testing.T) {
	e := newAddressEnv(t)
	ctx := context.Background()
	_ = e.auth.SetMeta(ctx, dnsSettingsKey(""), `{"nameservers":["ns1.host.test","ns2.host.test"]}`)
	if err := e.auth.SaveAccountAddress(ctx, panelauth.AccountAddress{Account: "alice", IPv4: "203.0.113.5", PublicIPv4: "203.0.113.5"}); err != nil {
		t.Fatal(err)
	}
	if made, err := e.srv.ensureZone(ctx, "alice", "alice.example.test"); err != nil || !made {
		t.Fatal(made, err)
	}
	tpl := e.actions("create-default-zone")[0]["Template"].(map[string]any)
	if tpl["Ipv4"] != "203.0.113.10" {
		t.Fatalf("template: %v", tpl)
	}
	if a := e.values("alice.example.test", "alice.example.test.", "A"); !slices.Equal(a, []string{"203.0.113.5"}) {
		t.Fatalf("zone: %v", a)
	}
	// Another account's zone stays on the shared address.
	e.zones["bob.example.test"] = []map[string]any{zoneRec("bob.example.test.", "A", "203.0.113.10")}
	if _, err := e.srv.ensureZone(ctx, "bob", "bob.example.test"); err != nil || len(e.actions("configure-dns-zone")) != 1 {
		t.Fatalf("bob's zone was changed too: %v", err)
	}
}
