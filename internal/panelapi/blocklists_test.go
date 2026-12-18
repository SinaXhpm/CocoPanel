package panelapi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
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
	zen, spamcop := "20.10.4.46.zen.spamhaus.org.", "20.10.4.46.bl.spamcop.net."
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
	} {
		dns := &listsDNS{}
		name := zen
		if tc.list == "spamcop" {
			name = spamcop
		}
		dns.set(name, tc.answer, tc.err)
		s, _ := NewServer(Config{Auth: &panelauth.Store{}, BlocklistDNS: dns})
		r := blocklistResult{Address: "46.4.10.20", List: tc.list}
		s.askBlocklist(context.Background(), &r)
		if r.State != tc.state || !strings.Contains(r.Reason, tc.reason) {
			t.Errorf("%s %v %v: %s %q", tc.list, tc.answer, tc.err, r.State, r.Reason)
		}
		// The lookup's own error text names the query; it is never kept.
		if strings.Contains(r.Reason, "spamhaus.org") || strings.Contains(r.Reason, "spamcop.net") || strings.Contains(r.Reason, "refused") {
			t.Errorf("the error text leaked: %q", r.Reason)
		}
		if got := dns.names(); len(got) != 1 || got[0] != name {
			t.Errorf("asked %v", got)
		}
	}
	// Several datasets: each one's meaning, in order, and each code once.
	dns := &listsDNS{}
	dns.set(zen, []string{"127.0.0.10", "127.0.0.4", "127.0.0.2", "127.0.0.4"}, nil)
	s, _ := NewServer(Config{Auth: &panelauth.Store{}, BlocklistDNS: dns})
	r := blocklistResult{Address: "46.4.10.20", List: "spamhaus-zen"}
	s.askBlocklist(context.Background(), &r)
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
	if want := []string{"1.10.4.46.bl.spamcop.net.", zen1, cop10, zen10, zen6}; !slices.Equal(asked, want) {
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
	if len(dns.names()) != 5 || len(blocklisted(rep.Resolved)) != 0 || len(blocklisted(rep.Open)) != 2 {
		t.Fatalf("asked %d times; resolved %+v", len(dns.names()), blocklisted(rep.Resolved))
	}

	// An hour later: 46.4.10.10 left ZEN, so that alert is solved, even
	// though 46.4.10.1 (whose key begins the same way) could not be asked.
	// SpamCop did not answer about it, so that alert stays open.
	rep = check(now.Add(61 * time.Minute))
	if len(dns.names()) != 10 {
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
	if len(states) != 5 || states["spamhaus-zen 46.4.10.1"] != "unknown" || states["spamhaus-zen 46.4.10.10"] != "not_listed" ||
		states["spamcop 46.4.10.10"] != "not_listed" || states["spamhaus-zen 2a01:4f8:1:2::3"] != "unknown" {
		t.Fatalf("states: %v", states)
	}
}
