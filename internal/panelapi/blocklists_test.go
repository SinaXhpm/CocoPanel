package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// listsDNS answers blocklist lookups from maps the test changes, and keeps
// the names it was asked.
type listsDNS struct {
	mu     sync.Mutex
	answer map[string][]string
	fail   map[string]error
	asked  []string
}

func (d *listsDNS) LookupMX(_ context.Context, n string) ([]*net.MX, error) { return nil, notFound(n) }
func (d *listsDNS) LookupTXT(_ context.Context, n string) ([]string, error) { return nil, notFound(n) }
func (d *listsDNS) LookupNS(_ context.Context, n string) ([]*net.NS, error) { return nil, notFound(n) }
func (d *listsDNS) LookupAddr(context.Context, string) ([]string, error)    { return nil, nil }
func (d *listsDNS) LookupHost(_ context.Context, n string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, n)
	if err := d.fail[n]; err != nil {
		return nil, err
	}
	if v, ok := d.answer[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}

// set makes a name answer addresses, fail with err, or (both nil) not exist.
func (d *listsDNS) set(name string, answer []string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.answer == nil {
		d.answer, d.fail = map[string][]string{}, map[string]error{}
	}
	delete(d.answer, name)
	delete(d.fail, name)
	if answer != nil {
		d.answer[name] = answer
	}
	if err != nil {
		d.fail[name] = err
	}
}

func (d *listsDNS) names() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.asked)
}

func TestDNSBLNames(t *testing.T) {
	if got := dnsblName(netip.MustParseAddr("46.4.10.20"), "zen.spamhaus.org."); got != "20.10.4.46.zen.spamhaus.org." {
		t.Fatalf("IPv4: %s", got)
	}
	// IPv6: the 32 hex digits of the full address, reversed.
	ip := netip.MustParseAddr("2a01:4f8:1:2::3")
	digits := []byte(strings.ReplaceAll(ip.StringExpanded(), ":", ""))
	slices.Reverse(digits)
	want := strings.Join(strings.Split(string(digits), ""), ".") + ".zen.spamhaus.org."
	if got := dnsblName(ip, "zen.spamhaus.org."); got != want || !strings.HasPrefix(got, "3."+strings.Repeat("0.", 15)+"2.0.0.0.1.0.0.0.8.f.4.0.1.0.a.2.") {
		t.Fatalf("IPv6:\n got %s\nwant %s", got, want)
	}
	// Spamhaus's examples for DQS ("Blocklists via DNS Query Requests").
	zone := "abcdefghijklmnop1234567890." + dqsZone
	if got := dnsblName(netip.MustParseAddr("203.0.113.79"), zone); got != "79.113.0.203.abcdefghijklmnop1234567890.zen.dq.spamhaus.net." {
		t.Fatalf("DQS, IPv4: %s", got)
	}
	if got := dnsblName(netip.MustParseAddr("2001:db8:7ca6:22::45"), zone); got != "5.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.2.0.0.6.a.c.7.8.b.d.0.1.0.0.2."+zone {
		t.Fatalf("DQS, IPv6: %s", got)
	}
}

func TestBlocklistAddrs(t *testing.T) {
	var in []netip.Addr
	for _, s := range []string{
		"10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "0.1.2.3",
		"192.0.0.8", "192.0.2.10", "198.51.100.10", "203.0.113.10", "198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::1", "fe80::1", "fd12::1", "2001:db8::1", "3fff::1", "2001:0:4136:e378::1", "ff02::1", "64:ff9b::808:808",
		"46.4.10.21", "::ffff:46.4.10.20", "46.4.10.20", "2a01:4f8:1:2::3", "2a01:4f8:1:2::3",
	} {
		in = append(in, netip.MustParseAddr(s))
	}
	got, skipped := blocklistAddrs(in)
	var names []string
	for _, a := range got {
		names = append(names, a.String())
	}
	if strings.Join(names, " ") != "46.4.10.20 46.4.10.21 2a01:4f8:1:2::3" || skipped != 0 {
		t.Fatalf("public addresses: %v (%d skipped)", names, skipped)
	}
	var many []netip.Addr
	for i := range 40 {
		many = append(many, netip.AddrFrom4([4]byte{46, 4, 11, byte(40 - i)}))
	}
	got, skipped = blocklistAddrs(many)
	if len(got) != blocklistMaxAddrs || skipped != 8 || got[0].String() != "46.4.11.1" || got[31].String() != "46.4.11.32" {
		t.Fatalf("limit: %v, %d skipped", got, skipped)
	}
}

func TestBlocklistAnswers(t *testing.T) {
	zen, spamcop, psbl := "20.10.4.46.zen.spamhaus.org.", "20.10.4.46.bl.spamcop.net.", "20.10.4.46.psbl.surriel.com."
	for _, tc := range []struct {
		list   string
		answer []string
		err    error
		state  string
		reason string
	}{
		{"spamhaus-zen", nil, nil, "not_listed", ""},
		{"spamhaus-zen", []string{"127.0.0.2"}, nil, "listed", "SBL (127.0.0.2): Spamhaus lists the address as a source of spam"},
		{"spamhaus-zen", []string{"127.0.0.10", "127.0.0.4", "127.0.0.2", "127.0.0.4"}, nil, "listed", "SBL (127.0.0.2)"},
		{"spamhaus-zen", []string{"127.0.0.3"}, nil, "listed", "CSS (127.0.0.3)"},
		{"spamhaus-zen", []string{"127.0.0.9", "127.0.0.2"}, nil, "listed", "DROP (127.0.0.9)"},
		{"spamhaus-zen", []string{"127.0.0.11"}, nil, "listed", "PBL (127.0.0.11): Spamhaus marks"},
		{"spamhaus-zen", []string{"127.0.0.30"}, nil, "listed", "BCL (127.0.0.30)"},
		{"spamhaus-zen", []string{"127.0.0.99"}, nil, "listed", "Listed (127.0.0.99) in a Spamhaus list the panel does not know"},
		{"spamhaus-zen", []string{"127.255.255.254"}, nil, "unknown", "(127.255.255.254): its free lists do not answer public or open resolvers"},
		{"spamhaus-zen", []string{"127.255.255.252"}, nil, "unknown", "mistyped"},
		{"spamhaus-zen", []string{"127.255.255.255"}, nil, "unknown", "too many queries"},
		{"spamhaus-zen", []string{"127.255.255.250"}, nil, "unknown", "(127.255.255.250): it answered with an error"},
		{"spamhaus-zen", []string{"127.0.0.2", "127.255.255.254"}, nil, "unknown", "127.255.255.254"},
		{"spamhaus-zen", []string{"127.1.0.2"}, nil, "unknown", "undocumented answer (127.1.0.2)"},
		{"spamhaus-zen", []string{"127.0.0.2", "198.51.100.7"}, nil, "unknown", "outside 127.0.0.0/8 (198.51.100.7)"},
		{"spamhaus-zen", []string{"::ffff:127.0.0.2"}, nil, "unknown", "outside 127.0.0.0/8"},
		{"spamhaus-zen", []string{"listed"}, nil, "unknown", "not an address"},
		{"spamhaus-zen", []string{}, nil, "unknown", "empty"},
		{"spamhaus-zen", nil, &net.DNSError{Err: "i/o timeout", Name: zen, IsTimeout: true}, "unknown", "did not answer in time"},
		{"spamhaus-zen", nil, context.DeadlineExceeded, "unknown", "did not answer in time"},
		{"spamhaus-zen", nil, &net.DNSError{Err: "server misbehaving", Name: zen, IsTemporary: true}, "unknown", "lookup failed"},
		{"spamhaus-zen", nil, errors.New("dial udp 127.0.0.1:5335: connect: connection refused " + zen), "unknown", "lookup failed"},
		{"spamcop", nil, nil, "not_listed", ""},
		{"spamcop", []string{"127.0.0.2"}, nil, "listed", "SpamCop (127.0.0.2): people reported spam"},
		{"spamcop", []string{"127.0.1.2"}, nil, "unknown", "unexpected answer (127.0.1.2)"},
		{"spamcop", []string{"127.255.255.254"}, nil, "unknown", "unexpected answer"},
		{"psbl", nil, nil, "not_listed", ""},
		{"psbl", []string{"127.0.0.2"}, nil, "listed", "PSBL (127.0.0.2): its spam traps"},
		{"psbl", []string{"127.0.0.3"}, nil, "unknown", "unexpected answer (127.0.0.3)"},
		{"psbl", nil, &net.DNSError{Err: "i/o timeout", Name: psbl, IsTimeout: true}, "unknown", "did not answer in time"},
	} {
		dns := &listsDNS{}
		name := zen
		switch tc.list {
		case "spamcop":
			name = spamcop
		case "psbl":
			name = psbl
		}
		dns.set(name, tc.answer, tc.err)
		s, _ := NewServer(Config{Auth: emptyStore(t), BlocklistDNS: dns})
		r := blocklistResult{Address: "46.4.10.20", List: tc.list}
		l, _ := blocklistByID(tc.list)
		s.askBlocklist(context.Background(), l, &r)
		if r.State != tc.state || !strings.Contains(r.Reason, tc.reason) {
			t.Errorf("%s %v %v: %s %q", tc.list, tc.answer, tc.err, r.State, r.Reason)
		}
		// The lookup's own error text names the query; it is never kept.
		if strings.Contains(r.Reason, "spamhaus.org") || strings.Contains(r.Reason, "spamcop.net") || strings.Contains(r.Reason, "surriel.com") || strings.Contains(r.Reason, "refused") {
			t.Errorf("the error text leaked: %q", r.Reason)
		}
		if got := dns.names(); len(got) != 1 || got[0] != name {
			t.Errorf("asked %v", got)
		}
	}
	// Several datasets: each one's meaning, in order, and each code once.
	dns := &listsDNS{}
	dns.set(zen, []string{"127.0.0.10", "127.0.0.4", "127.0.0.2", "127.0.0.4"}, nil)
	s, _ := NewServer(Config{Auth: emptyStore(t), BlocklistDNS: dns})
	r := blocklistResult{Address: "46.4.10.20", List: "spamhaus-zen"}
	l, _ := blocklistByID("spamhaus-zen")
	s.askBlocklist(context.Background(), l, &r)
	lines := strings.Split(r.Reason, "\n")
	if strings.Join(r.Codes, " ") != "127.0.0.2 127.0.0.4 127.0.0.10" || len(lines) != 3 ||
		!strings.HasPrefix(lines[0], "SBL") || !strings.HasPrefix(lines[1], "XBL") || !strings.HasPrefix(lines[2], "PBL (127.0.0.10)") {
		t.Fatalf("codes %v, reason %q", r.Codes, r.Reason)
	}
}

func TestBlocklistAlerts(t *testing.T) {
	e := newAlertEnv(t)
	dns := &listsDNS{}
	e.srv.cfg.BlocklistDNS = dns
	e.srv.cfg.LocalIPs = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("46.4.10.10"), netip.MustParseAddr("46.4.10.1"),
			netip.MustParseAddr("2a01:4f8:1:2::3"), netip.MustParseAddr("10.0.0.5")}
	}
	ctx := context.Background()
	zen1, zen10, cop10 := "1.10.4.46.zen.spamhaus.org.", "10.10.4.46.zen.spamhaus.org.", "10.10.4.46.bl.spamcop.net."
	zen6 := dnsblName(netip.MustParseAddr("2a01:4f8:1:2::3"), "zen.spamhaus.org.")
	timeout := &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	dns.set(zen10, []string{"127.0.0.4", "127.0.0.2"}, nil)
	dns.set(cop10, []string{"127.0.0.2"}, nil)
	dns.set(zen1, nil, timeout)
	dns.set(zen6, []string{"127.255.255.254"}, nil)
	blocklisted := func(list []panelauth.Alert) map[string]panelauth.Alert {
		out := map[string]panelauth.Alert{}
		for _, a := range list {
			if strings.HasPrefix(a.Key, "blocklist:") {
				out[a.Key] = a
			}
		}
		return out
	}
	now := time.Now()
	check := func(at time.Time) alertReport {
		rep, err := e.srv.checkAlerts(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	// The two listings of 46.4.10.10 are critical alerts; what could not
	// be asked raises nothing. 10.0.0.5 is private, and SpamCop has no IPv6.
	opened := blocklisted(check(now).Opened)
	zenKey, copKey := "blocklist:spamhaus-zen:46.4.10.10", "blocklist:spamcop:46.4.10.10"
	if len(opened) != 2 || opened[zenKey].Severity != "critical" || opened[copKey].Severity != "critical" {
		t.Fatalf("opened: %+v", opened)
	}
	z := opened[zenKey]
	if z.Title != "46.4.10.10 is on the Spamhaus ZEN blocklist" || !strings.Contains(z.Detail, "SBL (127.0.0.2)") ||
		!strings.Contains(z.Detail, "XBL (127.0.0.4)") || !strings.Contains(z.Detail, "https://spamhaus.org/query/ip/46.4.10.10") {
		t.Fatalf("alert: %+v", z)
	}
	if c := opened[copKey]; c.Title != "46.4.10.10 is on the SpamCop blocklist" || !strings.Contains(c.Detail, "https://spamcop.net/bl.shtml?46.4.10.10") {
		t.Fatalf("alert: %+v", c)
	}
	asked := dns.names()
	slices.Sort(asked)
	if want := []string{"1.10.4.46.bl.spamcop.net.", "1.10.4.46.psbl.surriel.com.", zen1, cop10, "10.10.4.46.psbl.surriel.com.", zen10, zen6}; !slices.Equal(asked, want) {
		t.Fatalf("asked:\n%v\nwant\n%v", asked, want)
	}
	e.mu.Lock()
	body := e.mails[len(e.mails)-1]["Body"].(string)
	e.mu.Unlock()
	if !strings.Contains(body, "[CRITICAL] 46.4.10.10 is on the Spamhaus ZEN blocklist") {
		t.Fatalf("the report does not name the listing:\n%s", body)
	}

	// "Check now" and the rounds within the hour do not ask again; the
	// listings stay open although the lists changed meanwhile.
	next, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now().Add(30*time.Second))
	root := login(t, e.srv.Handler(), "root", "Password-1234!", next)
	if code, _ := root.do("POST", "/api/v1/alerts/check", nil); code != 200 {
		t.Fatalf("check now: %d", code)
	}
	dns.set(zen10, nil, nil)
	dns.set(cop10, nil, timeout)
	rep := check(now.Add(30 * time.Minute))
	if len(dns.names()) != 7 || len(blocklisted(rep.Resolved)) != 0 || len(blocklisted(rep.Open)) != 2 {
		t.Fatalf("asked %d times; resolved %+v", len(dns.names()), blocklisted(rep.Resolved))
	}

	// An hour later: 46.4.10.10 left ZEN, so that alert is solved, even
	// though 46.4.10.1 (whose key begins the same way) could not be asked.
	// SpamCop did not answer about it, so that alert stays open.
	rep = check(now.Add(61 * time.Minute))
	if len(dns.names()) != 14 {
		t.Fatalf("asked %d times", len(dns.names()))
	}
	if solved := blocklisted(rep.Resolved); len(solved) != 1 || solved[zenKey].Key == "" {
		t.Fatalf("solved: %+v", solved)
	}
	if open := blocklisted(rep.Open); len(open) != 1 || open[copKey].Key == "" {
		t.Fatalf("open: %+v", open)
	}
	if rep := check(now.Add(75 * time.Minute)); len(blocklisted(rep.Resolved)) != 0 {
		t.Fatal("a listing that could not be checked was solved")
	}

	// SpamCop answers again: not listed, solved.
	dns.set(cop10, nil, nil)
	if solved := blocklisted(check(now.Add(122 * time.Minute)).Resolved); len(solved) != 1 || solved[copKey].Key == "" {
		t.Fatalf("solved: %+v", solved)
	}

	// The status for the Monitoring page; admins only.
	alice := login(t, e.srv.Handler(), "alice", "Password-1234!", "")
	if code, _ := alice.do("GET", "/api/v1/alerts/blocklists", nil); code != 403 {
		t.Fatal("a user read the blocklist status")
	}
	code, out := root.do("GET", "/api/v1/alerts/blocklists", nil)
	if code != 200 || out["checked_at"] != float64(now.Add(122*time.Minute).Unix()) || out["next_at"] != float64(now.Add(182*time.Minute).Unix()) {
		t.Fatalf("status: %d %v", code, out)
	}
	states := map[string]string{}
	for _, r := range out["results"].([]any) {
		r := r.(map[string]any)
		states[r["list"].(string)+" "+r["address"].(string)] = r["state"].(string)
		if r["list"] == "spamhaus-zen" && r["address"] == "2a01:4f8:1:2::3" &&
			(r["list_name"] != "Spamhaus ZEN" || r["lookup"] != "https://spamhaus.org/query/ip/2a01:4f8:1:2::3" || !strings.Contains(r["reason"].(string), "127.255.255.254")) {
			t.Fatalf("row: %v", r)
		}
	}
	if len(states) != 7 || states["psbl 46.4.10.1"] != "not_listed" || states["psbl 46.4.10.10"] != "not_listed" || states["spamhaus-zen 46.4.10.1"] != "unknown" || states["spamhaus-zen 46.4.10.10"] != "not_listed" ||
		states["spamcop 46.4.10.10"] != "not_listed" || states["spamhaus-zen 2a01:4f8:1:2::3"] != "unknown" {
		t.Fatalf("states: %v", states)
	}
}

// With a DQS key the key's test entry is asked first, then each address.
// No result holds the key or a query name, although the resolver's errors
// name the query.
func TestBlocklistDQSAnswers(t *testing.T) {
	const key = "abcdefghijklmnop1234567890"
	zone := key + "." + dqsZone
	test, zen, cop, psbl := "2.0.0.127."+zone, "20.10.4.46."+zone, "20.10.4.46.bl.spamcop.net.", "20.10.4.46.psbl.surriel.com."
	works := []string{"127.0.0.10", "127.0.0.2", "127.0.0.4"}
	// Through Unbound, a query Spamhaus refuses fails with SERVFAIL.
	servfail := func(name string) error {
		return &net.DNSError{Err: "server misbehaving", Name: name, Server: SpamResolverAddr, IsTemporary: true}
	}
	run := func(what string, filter panelauth.SpamFilterSettings, filterErr error, set func(*listsDNS), state, reason string, want ...string) blocklistStatus {
		t.Helper()
		dns := &listsDNS{}
		dns.set(cop, []string{"127.0.0.2"}, nil)
		set(dns)
		s, _ := NewServer(Config{Auth: emptyStore(t), BlocklistDNS: dns,
			LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("46.4.10.20")} }})
		st := s.checkBlocklists(context.Background(), time.Now(), filter, filterErr)
		if len(st.Results) != 3 || st.Results[0].List != "spamhaus-zen" || st.Results[1].List != "spamcop" || st.Results[2].List != "psbl" || st.Results[2].State != "not_listed" {
			t.Fatalf("%s: results %+v", what, st.Results)
		}
		if z := st.Results[0]; z.State != state || !strings.Contains(z.Reason, reason) {
			t.Errorf("%s: %s %q", what, z.State, z.Reason)
		}
		if c := st.Results[1]; c.State != "listed" {
			t.Errorf("%s: SpamCop %s %q", what, c.State, c.Reason)
		}
		raw, _ := json.Marshal(st)
		if strings.Contains(string(raw), key) || strings.Contains(string(raw), "spamhaus.net") || strings.Contains(string(raw), "refused") ||
			(filter.DQSKey != "" && strings.Contains(string(raw), filter.DQSKey)) {
			t.Errorf("%s: the key or a query name was kept: %s", what, raw)
		}
		asked := dns.names()
		want = append(want, psbl)
		slices.Sort(asked)
		slices.Sort(want)
		if !slices.Equal(asked, want) {
			t.Errorf("%s: asked %v, want %v", what, asked, want)
		}
		return st
	}
	withKey := panelauth.SpamFilterSettings{DQSKey: key, DQSKeyGen: 2}

	// The key works: each address is read as on the public mirror, but
	// with DQS's error answers, which concern the key.
	for _, tc := range []struct {
		answer        []string
		err           error
		state, reason string
	}{
		{nil, nil, "not_listed", ""},
		{[]string{"127.0.0.2"}, nil, "listed", "SBL (127.0.0.2): Spamhaus lists the address as a source of spam"},
		{[]string{"127.0.0.9", "127.0.0.3"}, nil, "listed", "CSS (127.0.0.3)"},
		{[]string{"127.0.0.4", "127.0.0.10"}, nil, "listed", "PBL (127.0.0.10)"},
		{[]string{"127.0.0.11"}, nil, "listed", "PBL (127.0.0.11)"},
		{[]string{"127.0.0.30"}, nil, "listed", "BCL (127.0.0.30)"},
		{[]string{"127.0.0.99"}, nil, "listed", "Listed (127.0.0.99) in a Spamhaus list the panel does not know"},
		{[]string{"127.255.255.250"}, nil, "unknown", "Spamhaus did not check the address (127.255.255.250): the DQS key is disabled. " + dqsKeyHint},
		{[]string{"127.255.255.251"}, nil, "unknown", "(127.255.255.251): Spamhaus reports the DQS key as illegally used. " + dqsKeyHint},
		{[]string{"127.255.255.252"}, nil, "unknown", "(127.255.255.252): the list's name was mistyped. " + dqsKeyHint},
		{[]string{"127.255.255.254"}, nil, "unknown", "(127.255.255.254): it answered with an error. " + dqsKeyHint},
		{[]string{"127.0.0.2", "127.255.255.250"}, nil, "unknown", "the DQS key is disabled"},
		{[]string{"127.1.0.2"}, nil, "unknown", "undocumented answer (127.1.0.2)"},
		{[]string{"127.0.0.2", "198.51.100.7"}, nil, "unknown", "outside 127.0.0.0/8 (198.51.100.7)"},
		{[]string{}, nil, "unknown", "empty"},
		{nil, &net.DNSError{Err: "i/o timeout", Name: zen, IsTimeout: true}, "unknown", "did not answer in time"},
		{nil, servfail(zen), "unknown", "The lookup failed: the spam filter's resolver (Unbound on 127.0.0.1:5335) is down or could not reach the list. " +
			"Spamhaus also refuses all queries with a DQS key that may not ask its IP lists. " + dqsKeyHint},
	} {
		st := run(fmt.Sprint(tc.answer, tc.err), withKey, nil, func(d *listsDNS) {
			d.set(test, works, nil)
			d.set(zen, tc.answer, tc.err)
		}, tc.state, tc.reason, test, zen, cop)
		if !st.DQS || st.DQSKeyGen != 2 {
			t.Errorf("DQS %v, key changes %d", st.DQS, st.DQSKeyGen)
		}
	}

	// The key's test entry is not listed: no address is asked, and every
	// ZEN result says why.
	for _, tc := range []struct {
		answer []string
		err    error
		reason string
	}{
		{[]string{"127.255.255.250"}, nil, "Spamhaus did not check the address (127.255.255.250): the DQS key is disabled. " + dqsKeyHint},
		{[]string{"127.255.255.251"}, nil, "Spamhaus reports the DQS key as illegally used. " + dqsKeyHint},
		{[]string{"127.255.255.252"}, nil, "mistyped. " + dqsKeyHint},
		{nil, nil, "Spamhaus has no listing for its test address 127.0.0.2 with the DQS key, though every key that works gets one: " +
			"the key is probably mistyped or no longer valid. " + dqsKeyHint},
		{nil, servfail(test), "Spamhaus also refuses all queries with a DQS key that may not ask its IP lists. " + dqsKeyHint},
		{nil, &net.DNSError{Err: "i/o timeout", Name: test, IsTimeout: true}, "did not answer in time"},
		{nil, context.DeadlineExceeded, "did not answer in time"},
		{[]string{}, nil, "empty"},
		{[]string{"127.1.0.2"}, nil, "undocumented answer (127.1.0.2)"},
		{[]string{"192.0.2.1"}, nil, "outside 127.0.0.0/8"},
		{[]string{"listed"}, nil, "not an address"},
	} {
		run(fmt.Sprint("test entry ", tc.answer, tc.err), withKey, nil, func(d *listsDNS) {
			d.set(test, tc.answer, tc.err)
			d.set(zen, []string{"127.0.0.2"}, nil)
		}, "unknown", tc.reason, test, cop)
	}

	// Without a key: the public mirror, as before.
	pub := "20.10.4.46.zen.spamhaus.org."
	if st := run("no key", panelauth.SpamFilterSettings{DQSKeyGen: 3}, nil, func(d *listsDNS) {
		d.set(test, works, nil)
		d.set(pub, []string{"127.0.0.2"}, nil)
	}, "listed", "SBL (127.0.0.2)", pub, cop); st.DQS || st.DQSKeyGen != 3 {
		t.Errorf("no key: DQS %v, key changes %d", st.DQS, st.DQSKeyGen)
	}

	// A key the agent would refuse, or settings that cannot be read: ZEN
	// is not asked at all.
	for _, tc := range []struct {
		key    string
		err    error
		reason string
	}{
		{"bad key", nil, "The saved Spamhaus DQS key is not valid: it should be the 26 letters and digits Spamhaus gave. " + dqsKeyHint},
		{"abcdef123456", nil, "is not valid"},
		{strings.Repeat("a", 64), nil, "is not valid"},
		{"ABCDEFGHIJKLMNOP1234567890", nil, "is not valid"},
		{"abcdefghijklmnop-234567890", nil, "is not valid"},
		{"abcdefghijklmnop.example.net", nil, "is not valid"},
		{"", errors.New("sealed secret cannot be opened with this key"), "The spam filter settings, which hold the Spamhaus DQS key, could not be read."},
	} {
		run("key "+tc.key, panelauth.SpamFilterSettings{DQSKey: tc.key}, tc.err, func(d *listsDNS) {
			d.set(pub, []string{"127.0.0.2"}, nil)
		}, "unknown", tc.reason, cop)
	}
}

// With a DQS key the hourly check asks Spamhaus through DQS, again as soon
// as the key changes, under the same alert keys, and the key reaches
// nothing the panel keeps, shows or sends.
func TestBlocklistDQSAlerts(t *testing.T) {
	e := newAlertEnv(t)
	dns := &listsDNS{}
	e.srv.cfg.BlocklistDNS = dns
	v6 := netip.MustParseAddr("2a01:4f8:1:2::3")
	e.srv.cfg.LocalIPs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("46.4.10.10"), v6} }
	ctx := context.Background()
	const key, key2 = "abcdefghijklmnop1234567890", "zyxwvutsrqponmlk0987654321"
	pub, pub6, cop := "10.10.4.46.zen.spamhaus.org.", dnsblName(v6, "zen.spamhaus.org."), "10.10.4.46.bl.spamcop.net."
	psbl := "10.10.4.46.psbl.surriel.com."
	names := func(k string) (string, string, string) {
		zone := k + "." + dqsZone
		return "2.0.0.127." + zone, "10.10.4.46." + zone, dnsblName(v6, zone)
	}
	test1, dq4, dq6 := names(key)
	test2, dq4b, dq6b := names(key2)
	works := []string{"127.0.0.2", "127.0.0.4", "127.0.0.10"}
	dns.set(pub, []string{"127.0.0.2"}, nil)
	dns.set(test1, works, nil)
	dns.set(dq4, []string{"127.0.0.3"}, nil)
	dns.set(dq6, nil, &net.DNSError{Err: "server misbehaving", Name: dq6, Server: SpamResolverAddr, IsTemporary: true})
	dns.set(test2, works, nil)
	askedSince := func(n int, want ...string) {
		t.Helper()
		got := slices.Clone(dns.names()[n:])
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("asked:\n%v\nwant\n%v", got, want)
		}
	}
	now := time.Now()
	check := func(at time.Time) alertReport {
		t.Helper()
		rep, err := e.srv.checkAlerts(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	zenKey := "blocklist:spamhaus-zen:46.4.10.10"
	alert := func(list []panelauth.Alert) panelauth.Alert {
		for _, a := range list {
			if a.Key == zenKey {
				return a
			}
		}
		return panelauth.Alert{}
	}
	open := func() []panelauth.Alert {
		list, _ := e.auth.OpenAlerts(ctx)
		return list
	}

	// Without a key: the public mirror.
	first := alert(check(now).Opened)
	if first.Title != "46.4.10.10 is on the Spamhaus ZEN blocklist" {
		t.Fatalf("public listing: %+v", first)
	}
	askedSince(0, pub, pub6, cop, psbl)

	// A key is saved. The status says the next round checks again, and
	// "Check now" does, through DQS: the same alert, now with DQS's answer.
	next, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now().Add(30*time.Second))
	root := login(t, e.srv.Handler(), "root", "Password-1234!", next)
	save := func(body map[string]any) {
		t.Helper()
		if code, out := root.do("POST", "/api/v1/email/spam-filter", body); code != 200 {
			t.Fatalf("spam filter: %d %v", code, out)
		}
	}
	save(map[string]any{"spamhaus_dqs_key": " ABCDEFGHIJKLMNOP1234567890 "})
	if _, out := root.do("GET", "/api/v1/alerts/blocklists", nil); out["dqs"] != false ||
		out["next_at"].(float64) < float64(now.Unix()) || out["next_at"].(float64) > float64(time.Now().Unix()) {
		t.Fatalf("status after the key changed: %v", out)
	}
	n := len(dns.names())
	if code, out := root.do("POST", "/api/v1/alerts/check", nil); code != 200 || out["new"] != float64(0) || out["solved"] != float64(0) {
		t.Fatalf("check now: %d %v", code, out)
	}
	askedSince(n, test1, dq4, dq6, cop, psbl)
	if a := alert(open()); a.ID != first.ID || a.Title != "46.4.10.10 is on the Spamhaus ZEN (DQS) blocklist" ||
		!strings.Contains(a.Detail, "CSS (127.0.0.3)") || strings.Contains(a.Detail, "SBL") || !strings.Contains(a.Detail, "https://spamhaus.org/query/ip/46.4.10.10") {
		t.Fatalf("alert: %+v", a)
	}

	// Rounds within the hour repeat the stored answers.
	n = len(dns.names())
	check(now.Add(20 * time.Minute))
	askedSince(n)
	_, out := root.do("GET", "/api/v1/alerts/blocklists", nil)
	if out["dqs"] != true || out["next_at"] != out["checked_at"].(float64)+3600 {
		t.Fatalf("status: %v", out)
	}
	rows := map[string]map[string]any{}
	for _, r := range out["results"].([]any) {
		r := r.(map[string]any)
		rows[r["list"].(string)+" "+r["address"].(string)] = r
	}
	if r := rows["spamhaus-zen 46.4.10.10"]; len(rows) != 4 || rows["psbl 46.4.10.10"]["lookup"] != "https://psbl.org/listing?ip=46.4.10.10" || r["list_name"] != "Spamhaus ZEN (DQS)" || r["state"] != "listed" ||
		r["lookup"] != "https://spamhaus.org/query/ip/46.4.10.10" || r["codes"].([]any)[0] != "127.0.0.3" {
		t.Fatalf("rows: %v", rows)
	}
	if r := rows["spamhaus-zen 2a01:4f8:1:2::3"]; r["list_name"] != "Spamhaus ZEN (DQS)" || r["state"] != "unknown" ||
		!strings.Contains(r["reason"].(string), "refuses all queries with a DQS key") {
		t.Fatalf("IPv6 row: %v", r)
	}
	if r := rows["spamcop 46.4.10.10"]; r["list_name"] != "SpamCop" || r["state"] != "not_listed" {
		t.Fatalf("SpamCop row: %v", r)
	}
	if m := e.srv.metricsText(ctx, now.Add(20*time.Minute)); !strings.Contains(m, `coco_blocklist_status{address="46.4.10.10",list="spamhaus-zen",status="listed"} 1`) ||
		!strings.Contains(m, `coco_blocklist_status{address="2a01:4f8:1:2::3",list="spamhaus-zen",status="unknown"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}

	// An hour later Spamhaus has disabled the key: no address is asked,
	// every ZEN result is "not checked", and the listing stays open.
	dns.set(test1, []string{"127.255.255.250"}, nil)
	n = len(dns.names())
	rep := check(now.Add(75 * time.Minute))
	askedSince(n, test1, cop, psbl)
	if len(rep.Resolved) != 0 || alert(rep.Open).ID != first.ID {
		t.Fatalf("solved %+v", rep.Resolved)
	}
	st, _ := e.srv.blocklistStatus(ctx)
	for _, r := range st.Results {
		if r.List == "spamhaus-zen" && (r.State != "unknown" || !strings.HasSuffix(r.Reason, "the DQS key is disabled. "+dqsKeyHint)) {
			t.Fatalf("disabled key: %+v", r)
		}
	}

	// Another key is asked at once. 46.4.10.10 is not listed there, so the
	// alert is solved.
	save(map[string]any{"spamhaus_dqs_key": key2})
	n = len(dns.names())
	if a := alert(check(now.Add(80 * time.Minute)).Resolved); a.ID != first.ID {
		t.Fatal("the listing was not solved")
	}
	askedSince(n, test2, dq4b, dq6b, cop, psbl)

	// Saving other settings keeps the key and does not check again.
	save(map[string]any{"global_allow": []string{"partner.test"}})
	n = len(dns.names())
	check(now.Add(85 * time.Minute))
	askedSince(n)

	// Without the key: the public mirror again, at once.
	save(map[string]any{"spamhaus_dqs_key": ""})
	dns.set(pub, nil, nil)
	n = len(dns.names())
	check(now.Add(90 * time.Minute))
	askedSince(n, pub, pub6, cop, psbl)
	_, out = root.do("GET", "/api/v1/alerts/blocklists", nil)
	for _, r := range out["results"].([]any) {
		if r := r.(map[string]any); out["dqs"] != false || (r["list"] == "spamhaus-zen" && r["list_name"] != "Spamhaus ZEN") {
			t.Fatalf("status without the key: %v", out)
		}
	}

	// Neither key is in anything the panel keeps, shows or sends.
	seen := map[string]string{"metrics": e.srv.metricsText(ctx, now.Add(90*time.Minute))}
	keep := func(what string, v any) {
		raw, _ := json.Marshal(v)
		seen[what] = string(raw)
	}
	for _, path := range []string{"/api/v1/alerts/blocklists", "/api/v1/alerts", "/api/v1/email/spam-filter"} {
		_, out := root.do("GET", path, nil)
		keep(path, out)
	}
	solved, _ := e.auth.ResolvedAlertsSince(ctx, 0)
	audit, _ := e.auth.ListAudit(ctx, 1000)
	keep("open alerts", open())
	keep("solved alerts", solved)
	keep("audit log", audit)
	e.mu.Lock()
	keep("alert mails", e.mails)
	keep("webhooks", e.hooks)
	keep("Telegram", e.telegrams)
	e.mu.Unlock()
	files, err := os.ReadDir(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(e.dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		seen[f.Name()] = string(raw)
	}
	if len(solved) == 0 || len(seen["alert mails"]) < 100 || seen["panel.sqlite3"] == "" {
		t.Fatalf("nothing to look at: %d solved, %d files", len(solved), len(files))
	}
	for what, text := range seen {
		if strings.Contains(text, key) || strings.Contains(text, key2) || strings.Contains(text, "dq.spamhaus.net") {
			t.Errorf("a DQS key or query name reached %s", what)
		}
	}
}
