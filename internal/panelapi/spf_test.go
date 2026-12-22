package panelapi

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestCheckSPF(t *testing.T) {
	var deep []string // eleven records, each including the next
	txt := map[string][]string{
		"v4.test":        {"google-site-verification=x", "v=spf1 ip4:203.0.113.5 -all"},
		"net.test":       {"V=SPF1 IP4:203.0.113.0/24 ~all"},
		"six.test":       {"v=spf1 ip6:2001:db8::/32 -all"},
		"a.test":         {"v=spf1 a -all"},
		"mask.test":      {"v=spf1 a:a.test/24//64 -all"},
		"badmask.test":   {"v=spf1 a/99 -all"},
		"mx.test":        {"v=spf1 mx ~all"},
		"include.test":   {"v=spf1 include:_spf.mail.test ~all"},
		"_spf.mail.test": {"v=spf1 ip4:203.0.113.5 -all"},
		"inner.test":     {"v=spf1 include:other.test ip4:203.0.113.5 -all"},
		"other.test":     {"v=spf1 ip4:198.51.100.1 -all"},
		"redirect.test":  {"v=spf1 redirect=v4.test"},
		"late.test":      {"v=spf1 -all ip4:203.0.113.5"},
		"soft.test":      {"v=spf1 ~ip4:203.0.113.5 +all"},
		"exp.test":       {"v=spf1 exp=why.test ip4:203.0.113.5 -all"},
		"none.test":      {"hello"},
		"two.test":       {"v=spf1 ip4:203.0.113.5 -all", "v=spf1 a -all"},
		"missing.test":   {"v=spf1 include:nowhere.test ip4:203.0.113.5 -all"},
		"typo.test":      {"v=spf1 ipv4:203.0.113.5 -all"},
		"macro.test":     {"v=spf1 exists:%{i}.spf.test -all"},
		"d11.test":       {"v=spf1 ip4:203.0.113.5 -all"},
		"spf10.test":     {"v=spf10 ip4:203.0.113.5"},
	}
	for i := 0; i <= 10; i++ {
		deep = append(deep, "d"+string(rune('a'+i))+".test")
	}
	for i, d := range deep {
		next := "d11.test"
		if i+1 < len(deep) {
			next = deep[i+1]
		}
		txt[d] = []string{"v=spf1 include:" + next + " -all"}
	}
	dns := fakeDNS{txt: txt,
		mx:   map[string][]*net.MX{"mx.test": {{Host: "mail.mx.test.", Pref: 1}}},
		host: map[string][]string{"a.test": {"203.0.113.9", "2001:db8::9"}, "mail.mx.test": {"203.0.113.5"}}}
	four, six := netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")
	for _, c := range []struct {
		domain string
		ip     netip.Addr
		want   spfResult
		why    string
	}{
		{"v4.test", four, spfPass, ""},
		{"v4.test", six, spfFail, "does not list 2001:db8::5"},
		{"net.test", four, spfPass, ""},
		{"six.test", six, spfPass, ""},
		{"six.test", four, spfFail, "does not list"},
		{"a.test", four, spfFail, "does not list"},
		{"mask.test", four, spfPass, ""},
		{"mask.test", six, spfPass, ""},
		{"badmask.test", four, spfFail, "invalid mask"},
		{"mx.test", four, spfPass, ""},
		{"include.test", four, spfPass, ""},
		{"inner.test", four, spfPass, ""}, // another record's -all does not end this one
		{"redirect.test", four, spfPass, ""},
		{"late.test", four, spfFail, "does not list"},
		{"soft.test", four, spfFail, "does not list"},
		{"exp.test", four, spfPass, ""},
		{"none.test", four, spfFail, "no SPF record"},
		{"nothing.test", four, spfFail, "no SPF record"},
		{"spf10.test", four, spfFail, "no SPF record"},
		{"two.test", four, spfFail, "more than one"},
		{"missing.test", four, spfFail, "nowhere.test has no SPF record"},
		{"typo.test", four, spfFail, "unknown part"},
		{"macro.test", four, spfUnknown, "cannot follow"},
		{"da.test", four, spfFail, "more than 10"},
		{"db.test", four, spfPass, ""},
	} {
		got, why := checkSPF(context.Background(), dns, c.domain, c.ip)
		if got != c.want || !strings.Contains(why, c.why) || (c.why == "") != (why == "") {
			t.Errorf("%s for %s: %v %q", c.domain, c.ip, got, why)
		}
	}
}

func TestCheckSPFWithoutDNS(t *testing.T) {
	if got, why := checkSPF(context.Background(), deadDNS{}, "alice.test", netip.MustParseAddr("203.0.113.5")); got != spfUnknown || why == "" {
		t.Fatalf("an unanswered lookup decided: %v %q", got, why)
	}
}

// deadDNS answers nothing.
type deadDNS struct{}

func (deadDNS) fail() error {
	return &net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true}
}
func (d deadDNS) LookupMX(context.Context, string) ([]*net.MX, error)  { return nil, d.fail() }
func (d deadDNS) LookupTXT(context.Context, string) ([]string, error)  { return nil, d.fail() }
func (d deadDNS) LookupHost(context.Context, string) ([]string, error) { return nil, d.fail() }
func (d deadDNS) LookupAddr(context.Context, string) ([]string, error) { return nil, d.fail() }
func (d deadDNS) LookupNS(context.Context, string) ([]*net.NS, error)  { return nil, d.fail() }
