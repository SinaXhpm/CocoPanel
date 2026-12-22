package panelapi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Whether a domain's SPF record (RFC 7208) lets an address send its mail,
// asked before the domain's mail moves to another address. Receivers answer
// the same question later, so whatever they could read differently counts
// as unknown here.

type spfResult int

const (
	spfUnknown spfResult = iota // DNS did not answer, or macros decide
	spfPass
	spfFail
)

// spfMaxLookups is RFC 7208's limit of DNS lookups for one check.
const spfMaxLookups = 10

type spfCheck struct {
	res     DNSResolver
	ip      netip.Addr
	lookups int
}

// checkSPF tells whether ip may send mail of domain, with the reason if not.
func checkSPF(ctx context.Context, res DNSResolver, domain string, ip netip.Addr) (spfResult, string) {
	c := &spfCheck{res: res, ip: ip}
	r, why := c.record(ctx, domain)
	if r == spfFail && why == "" {
		why = "its SPF record does not list " + ip.String()
	}
	return r, why
}

// noSuchName tells a clear "there is none" from a lookup that went wrong.
func noSuchName(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

const spfUnanswered = "DNS did not answer about its SPF record"

func (c *spfCheck) record(ctx context.Context, domain string) (spfResult, string) {
	txts, err := c.res.LookupTXT(ctx, domain)
	if err != nil && !noSuchName(err) {
		return spfUnknown, spfUnanswered
	}
	var records []string
	for _, t := range txts {
		if l := strings.ToLower(t); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			records = append(records, l)
		}
	}
	switch len(records) {
	case 0:
		return spfFail, domain + " has no SPF record"
	case 1:
	default:
		return spfFail, domain + " has more than one SPF record, which counts as none"
	}
	redirect := ""
	for _, term := range strings.Fields(records[0])[1:] {
		if to, ok := strings.CutPrefix(term, "redirect="); ok {
			redirect = to
			continue
		}
		mech := strings.TrimLeft(term, "+-~?")
		if name, _, _ := strings.Cut(mech, "="); name != mech && !strings.ContainsAny(name, ":/") {
			continue // another modifier, such as exp=
		}
		match, why := c.mechanism(ctx, mech, domain)
		switch match {
		case spfUnknown:
			return spfUnknown, why
		case spfPass:
			if term[0] == '-' || term[0] == '~' || term[0] == '?' {
				return spfFail, ""
			}
			return spfPass, ""
		}
		if why != "" { // the record itself is broken
			return spfFail, why
		}
	}
	if redirect != "" {
		if strings.Contains(redirect, "%") {
			return spfUnknown, "its SPF record uses macros, which this check cannot follow"
		}
		if why := c.lookup(); why != "" {
			return spfFail, why
		}
		return c.record(ctx, strings.TrimSuffix(redirect, "."))
	}
	return spfFail, ""
}

// lookup counts one towards the limit.
func (c *spfCheck) lookup() string {
	if c.lookups++; c.lookups > spfMaxLookups {
		return "its SPF record needs more than 10 DNS lookups, so receivers ignore it"
	}
	return ""
}

// mechanism tells whether one matches: spfPass if so, spfFail if not, with
// a reason only when the whole record is invalid.
func (c *spfCheck) mechanism(ctx context.Context, mech, domain string) (spfResult, string) {
	name, arg, _ := strings.Cut(mech, ":")
	name, mask, masked := strings.Cut(name, "/")
	if masked {
		mask = "/" + mask
	} else if name != "ip4" && name != "ip6" {
		if i := strings.IndexByte(arg, '/'); i >= 0 {
			arg, mask = arg[:i], arg[i:]
		}
	}
	yes := func(b bool) (spfResult, string) {
		if b {
			return spfPass, ""
		}
		return spfFail, ""
	}
	switch name {
	case "all":
		return yes(true)
	case "ip4", "ip6":
		if !strings.Contains(arg, "/") {
			a, err := netip.ParseAddr(arg)
			if err != nil {
				return spfFail, "its SPF record has an invalid address: " + truncate(arg, 60)
			}
			return yes(a == c.ip)
		}
		p, err := netip.ParsePrefix(arg)
		if err != nil {
			return spfFail, "its SPF record has an invalid address: " + truncate(arg, 60)
		}
		return yes(p.Contains(c.ip))
	case "a", "mx", "include", "exists", "ptr":
	default:
		return spfFail, "its SPF record has an unknown part: " + truncate(mech, 60)
	}
	if why := c.lookup(); why != "" {
		return spfFail, why
	}
	if strings.Contains(arg, "%") || name == "exists" || name == "ptr" {
		return spfUnknown, "its SPF record uses parts this check cannot follow: " + truncate(mech, 60)
	}
	target := strings.TrimSuffix(arg, ".")
	if target == "" {
		if name == "include" {
			return spfFail, "its SPF record has an include without a name"
		}
		target = domain
	}
	switch name {
	case "include":
		r, why := c.record(ctx, target)
		if r == spfFail && why != "" {
			return spfFail, why
		}
		return r, why
	case "a":
		return c.hosts(ctx, []string{target}, mask)
	default: // mx
		mxs, err := c.res.LookupMX(ctx, target)
		if err != nil && !noSuchName(err) {
			return spfUnknown, spfUnanswered
		}
		var hosts []string
		for _, mx := range mxs {
			hosts = append(hosts, strings.TrimSuffix(mx.Host, "."))
		}
		if len(hosts) > spfMaxLookups {
			return spfFail, "its SPF record names a domain with more than 10 mail servers"
		}
		return c.hosts(ctx, hosts, mask)
	}
}

// hosts tells whether one of the hosts has the address, or its network
// under a mask such as "/24", "/24//64" or "//64".
func (c *spfCheck) hosts(ctx context.Context, hosts []string, mask string) (spfResult, string) {
	four, six, _ := strings.Cut(mask, "//")
	bits, text := c.ip.BitLen(), strings.TrimPrefix(four, "/")
	if c.ip.Is6() {
		text = six
	}
	if text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 0 || n > bits {
			return spfFail, "its SPF record has an invalid mask: " + truncate(mask, 20)
		}
		bits = n
	}
	unanswered := false
	for _, h := range hosts {
		if h == "" { // null MX
			continue
		}
		addrs, err := c.res.LookupHost(ctx, h)
		if err != nil && !noSuchName(err) {
			unanswered = true
		}
		for _, s := range addrs {
			a, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			if p, err := a.Unmap().Prefix(bits); err == nil && a.Unmap().Is4() == c.ip.Is4() && p.Contains(c.ip) {
				return spfPass, ""
			}
		}
	}
	if unanswered {
		return spfUnknown, spfUnanswered
	}
	return spfFail, ""
}
