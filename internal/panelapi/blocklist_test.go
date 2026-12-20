package panelapi

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// blDNS answers blocklist queries and records which names were asked.
type blDNS struct {
	host  map[string][]string
	txt   map[string][]string
	bad   map[string]bool // names whose lookup breaks
	mu    sync.Mutex
	asked []string
}

func (d *blDNS) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, nil }

func (d *blDNS) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := d.txt[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}

func (d *blDNS) LookupHost(_ context.Context, n string) ([]string, error) {
	d.mu.Lock()
	d.asked = append(d.asked, n)
	d.mu.Unlock()
	if d.bad[n] {
		return nil, &net.DNSError{Err: "server misbehaving", Name: n, IsTemporary: true}
	}
	if v, ok := d.host[n]; ok {
		return v, nil
	}
	return nil, notFound(n)
}

func (d *blDNS) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.asked)
}

// sawAny reports whether any asked name holds s.
func (d *blDNS) sawAny(s string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range d.asked {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

func TestDNSBLName(t *testing.T) {
	if got := dnsblName(netip.MustParseAddr("203.0.113.10"), "zen.spamhaus.org"); got != "10.113.0.203.zen.spamhaus.org" {
		t.Fatalf("IPv4 query = %q", got)
	}
	// The same order ip6.arpa uses: every nibble, lowest first.
	want := "5.0." + strings.Repeat("0.0.", 11) + "8.b.d.0.1.0.0.2.zen.spamhaus.org"
	if got := dnsblName(netip.MustParseAddr("2001:db8::5"), "zen.spamhaus.org"); got != want {
		t.Fatalf("IPv6 query = %q, want %q", got, want)
	}
	// A v4 address written as ::ffff:203.0.113.10 is still a v4 query.
	if got := dnsblName(netip.MustParseAddr("::ffff:203.0.113.10"), "psbl.surriel.com"); got != "10.113.0.203.psbl.surriel.com" {
		t.Fatalf("mapped query = %q", got)
	}
}

func blServer(t *testing.T, dns DNSResolver, ips ...string) *Server {
	t.Helper()
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, netip.MustParseAddr(ip))
	}
	srv, err := NewServer(Config{Auth: &panelauth.Store{}, BlocklistDNS: dns,
		LocalIPs: func() []netip.Addr { return addrs }})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func TestBlocklistAlerts(t *testing.T) {
	dns := &blDNS{
		host: map[string][]string{
			"10.113.0.203.zen.spamhaus.org": {"127.0.0.2"},
			"10.113.0.203.bl.spamcop.net":   {"127.255.255.254"}, // the list refused the query
		},
		txt: map[string][]string{"10.113.0.203.psbl.surriel.com": {"never asked"}},
		bad: map[string]bool{"10.113.0.203.psbl.surriel.com": true},
	}
	// The private address is the server's own too, and is asked about nowhere.
	srv := blServer(t, dns, "203.0.113.10", "192.168.1.5")
	now := time.Now()
	var got []alertCondition
	add := func(key, sev, title, detail string) {
		got = append(got, alertCondition{Key: key, Severity: sev, Title: title, Detail: detail})
	}
	unknown := srv.blocklistAlerts(context.Background(), now, add)
	if len(got) != 1 {
		t.Fatalf("alerts = %+v, want only the Spamhaus listing", got)
	}
	a := got[0]
	if a.Key != "blocklist:zen.spamhaus.org:203.0.113.10" || a.Severity != "high" {
		t.Fatalf("alert = %q %q", a.Key, a.Severity)
	}
	for _, want := range []string{"203.0.113.10 is on the Spamhaus blocklist"} {
		if !strings.Contains(a.Title, want) {
			t.Fatalf("title %q misses %q", a.Title, want)
		}
	}
	for _, want := range []string{"a spam source (SBL)", "127.0.0.2", "check.spamhaus.org"} {
		if !strings.Contains(a.Detail, want) {
			t.Fatalf("detail %q misses %q", a.Detail, want)
		}
	}
	// A refused query and a broken lookup leave those lists unchecked, so
	// their alerts are neither raised nor counted as solved.
	wantUnknown := []string{"blocklist:bl.spamcop.net:", "blocklist:psbl.surriel.com:"}
	if strings.Join(unknown, ",") != strings.Join(wantUnknown, ",") {
		t.Fatalf("unchecked = %v, want %v", unknown, wantUnknown)
	}
	if dns.sawAny("192.168") {
		t.Fatalf("a private address was asked about: %v", dns.asked)
	}
	// The answer is kept for six hours: the next alert round repeats it
	// without asking again, and after six hours it looks again.
	asked := dns.count()
	got = nil
	if unknown = srv.blocklistAlerts(context.Background(), now.Add(5*time.Minute), add); len(got) != 1 || len(unknown) != 2 {
		t.Fatalf("second round: %+v %v", got, unknown)
	}
	if dns.count() != asked {
		t.Fatalf("looked again after 5 minutes: %d queries, was %d", dns.count(), asked)
	}
	if srv.blocklistAlerts(context.Background(), now.Add(7*time.Hour), add); dns.count() <= asked {
		t.Fatalf("did not look again after 7 hours: %d queries", dns.count())
	}
}

func TestBlocklistPolicyListingIsOnlyAWarning(t *testing.T) {
	dns := &blDNS{host: map[string][]string{"10.113.0.203.zen.spamhaus.org": {"127.0.0.10"}}}
	srv := blServer(t, dns, "203.0.113.10")
	var got []alertCondition
	srv.blocklistAlerts(context.Background(), time.Now(), func(key, sev, title, detail string) {
		got = append(got, alertCondition{Key: key, Severity: sev, Title: title, Detail: detail})
	})
	if len(got) != 1 || got[0].Severity != "warning" {
		t.Fatalf("alerts = %+v, want one warning", got)
	}
	if !strings.Contains(got[0].Detail, "smart host") {
		t.Fatalf("detail %q does not say what to do about a policy listing", got[0].Detail)
	}
}

func TestBlocklistEndpoint(t *testing.T) {
	dns := &blDNS{
		host: map[string][]string{"10.113.0.203.zen.spamhaus.org": {"127.0.0.4"}},
		txt:  map[string][]string{"10.113.0.203.zen.spamhaus.org": {"see https://check.spamhaus.org/\r\nSubject: x"}},
	}
	e := newCertEnv(t, Config{BlocklistDNS: dns,
		LocalIPs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.10")} }})
	code, out := e.root(t).do("GET", "/api/v1/security/blocklist", nil)
	if code != 200 {
		t.Fatalf("admin: %d %v", code, out)
	}
	listed, _ := out["listed"].([]any)
	if len(listed) != 1 {
		t.Fatalf("listed = %v", out["listed"])
	}
	hit, _ := listed[0].(map[string]any)
	if hit["ip"] != "203.0.113.10" || hit["name"] != "Spamhaus" || hit["reason"] != "an infected machine or open proxy (XBL)" {
		t.Fatalf("hit = %v", hit)
	}
	if ips, _ := out["ips"].([]any); len(ips) != 1 {
		t.Fatalf("ips = %v", out["ips"])
	}
	// Account owners never see the server's own addresses.
	if code, _ := e.alice.do("GET", "/api/v1/security/blocklist", nil); code != 403 {
		t.Fatalf("an account read the blocklist status: %d", code)
	}
}

func TestBlocklistTextIsCutToASCII(t *testing.T) {
	// A list's own TXT record reaches a mail subject's body, so line breaks
	// and control characters are taken out of it.
	dns := &blDNS{
		host: map[string][]string{"10.113.0.203.psbl.surriel.com": {"127.0.0.2"}},
		txt:  map[string][]string{"10.113.0.203.psbl.surriel.com": {"listed\r\nSubject: free money"}},
	}
	srv := blServer(t, dns, "203.0.113.10")
	rep := srv.blocklistCheck(context.Background(), time.Now(), true)
	var hit blocklistHit
	for _, h := range rep.Listed {
		if h.Zone == "psbl.surriel.com" {
			hit = h
		}
	}
	if hit.Reason != "listed??Subject: free money" {
		t.Fatalf("reason = %q", hit.Reason)
	}
}
