package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Blocklists. Once an hour the alert checks ask public blocklists, through
// the spam filter's own resolver, whether one of this server's public
// addresses is listed. A listing is a critical alert naming the address,
// the list and what its answer means. A list that refuses to answer, an
// unexpected answer or a failed lookup counts as not checked: it neither
// raises an alert nor solves one.

const (
	blocklistEvery    = time.Hour
	blocklistTimeout  = 15 * time.Second
	blocklistMaxAddrs = 32
	blocklistMeta     = "blocklist_status"
)

// dnsbl is a public blocklist that needs no registration.
type dnsbl struct {
	ID, Name string
	// Zone is rooted, so the resolver never tries search domains.
	Zone string
	IPv6 bool
	// Page looks the address up and explains removal; the address goes at
	// the end.
	Page string
	read func(answers []netip.Addr) (state, reason string)
}

// Spamhaus ZEN combines SBL, CSS, XBL and PBL and answers for IPv6 too.
// SpamCop is free, IPv4 only, and one of the two lists cPanel's Exim asks
// by default. Barracuda needs the resolver's address registered first,
// and Mailspike's answers mix good and bad reputation, so they are left out.
var blocklists = []dnsbl{
	{ID: "spamhaus-zen", Name: "Spamhaus ZEN", Zone: "zen.spamhaus.org.", IPv6: true,
		Page: "https://spamhaus.org/query/ip/", read: readSpamhaus},
	{ID: "spamcop", Name: "SpamCop", Zone: "bl.spamcop.net.",
		Page: "https://spamcop.net/bl.shtml?", read: readSpamCop},
}

func blocklistByID(id string) (dnsbl, bool) {
	for _, l := range blocklists {
		if l.ID == id {
			return l, true
		}
	}
	return dnsbl{}, false
}

// spamhausCodes are ZEN's answers (docs.spamhaus.com, "Available Zones").
var spamhausCodes = map[string]string{
	"127.0.0.2":  "SBL (127.0.0.2): Spamhaus lists the address as a source of spam. Usually the network's owner has to ask for removal once the cause is gone.",
	"127.0.0.3":  "CSS (127.0.0.3): the address sent low-reputation mail, often from a hacked mailbox, script or contact form. Stop it and check the reverse DNS and HELO name, then ask for removal.",
	"127.0.0.4":  "XBL (127.0.0.4): the address shows signs of a hacked or infected machine (malware, a proxy or a botnet). Clean it up, then ask for removal.",
	"127.0.0.9":  "DROP (127.0.0.9): the address is in a network Spamhaus treats as hijacked or run by criminals. Only the network's owner can get it removed.",
	"127.0.0.10": "PBL (127.0.0.10): the network's owner marks the address as not meant to send mail directly. Ask the provider, or take it out yourself on the lookup page.",
	"127.0.0.11": "PBL (127.0.0.11): Spamhaus marks the address as not meant to send mail directly. A mail server with proper reverse DNS can take it out on the lookup page.",
	"127.0.0.30": "BCL (127.0.0.30): the address is listed as a botnet controller. Find and stop the malware, then ask for removal.",
}

// spamhausErrors are answers in 127.255.255.0/24: Spamhaus did not check.
var spamhausErrors = map[string]string{
	"127.255.255.252": "the list's name was mistyped",
	"127.255.255.254": "its free lists do not answer public or open resolvers, or addresses with generic reverse DNS",
	"127.255.255.255": "too many queries came from this server's resolver",
}

var (
	loopback4      = netip.MustParsePrefix("127.0.0.0/8")
	spamhausListed = netip.MustParsePrefix("127.0.0.0/16")
	spamhausError  = netip.MustParsePrefix("127.255.255.0/24")
	spamcopListed  = netip.MustParsePrefix("127.0.0.0/24")
)

// readSpamhaus reads every answer: one error code or unexpected answer
// makes the whole lookup "not checked".
func readSpamhaus(answers []netip.Addr) (string, string) {
	var meanings []string
	for _, a := range answers {
		code := a.String()
		switch {
		case spamhausError.Contains(a):
			why, ok := spamhausErrors[code]
			if !ok {
				why = "it answered with an error"
			}
			return "unknown", "Spamhaus did not check the address (" + code + "): " + why + "."
		case spamhausListed.Contains(a):
			m, ok := spamhausCodes[code]
			if !ok {
				m = "Listed (" + code + ") in a Spamhaus list the panel does not know; the lookup page says which."
			}
			meanings = append(meanings, m)
		case loopback4.Contains(a):
			return "unknown", "Spamhaus gave an undocumented answer (" + code + ")."
		default:
			return "unknown", "An answer outside 127.0.0.0/8 (" + code + "): something between this server and Spamhaus changes DNS answers."
		}
	}
	return "listed", strings.Join(meanings, "\n")
}

// readSpamCop: an answer in 127.0.0.0/24 (127.0.0.2) means listed.
func readSpamCop(answers []netip.Addr) (string, string) {
	codes := make([]string, 0, len(answers))
	for _, a := range answers {
		if !spamcopListed.Contains(a) {
			return "unknown", "SpamCop gave an unexpected answer (" + a.String() + ")."
		}
		codes = append(codes, a.String())
	}
	return "listed", "SpamCop (" + strings.Join(codes, ", ") + "): people reported spam from this address in the last days. The listing ends by itself about a day after the reports stop."
}

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, p := range list {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// IPv4 ranges never asked about: "this network", private, shared (CGNAT),
// loopback, link-local, protocol assignments, documentation, benchmarking,
// multicast and reserved. IPv6: only global unicast, without the protocol
// assignments (Teredo and others) and the documentation ranges.
var (
	notPublic4 = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")
	global6    = netip.MustParsePrefix("2000::/3")
	notPublic6 = prefixes("2001::/23", "2001:db8::/32", "3fff::/20")
)

func publicAddr(ip netip.Addr) bool {
	in := func(p netip.Prefix) bool { return p.Contains(ip) }
	switch {
	case ip.Is4():
		return !slices.ContainsFunc(notPublic4, in)
	case ip.Is6():
		return global6.Contains(ip) && !slices.ContainsFunc(notPublic6, in)
	}
	return false
}

// blocklistAddrs picks the addresses to check: public ones only, without
// duplicates, sorted, at most blocklistMaxAddrs. It also returns how many
// were left out over that limit.
func blocklistAddrs(ips []netip.Addr) ([]netip.Addr, int) {
	var out []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap().WithZone("")
		if publicAddr(ip) && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	if len(out) > blocklistMaxAddrs {
		return out[:blocklistMaxAddrs], len(out) - blocklistMaxAddrs
	}
	return out, 0
}

// dnsblName is the name to look up: the address's bytes (IPv4) or its 32
// hex digits (IPv6) in reverse order, then the list's zone.
func dnsblName(ip netip.Addr, zone string) string {
	var b strings.Builder
	if ip.Is4() {
		a := ip.As4()
		for i := 3; i >= 0; i-- {
			b.WriteString(strconv.Itoa(int(a[i])) + ".")
		}
	} else {
		const hexDigits = "0123456789abcdef"
		a := ip.As16()
		for i := 15; i >= 0; i-- {
			b.Write([]byte{hexDigits[a[i]&0xf], '.', hexDigits[a[i]>>4], '.'})
		}
	}
	return b.String() + zone
}

// blocklistResult is one list's answer about one address.
type blocklistResult struct {
	Address string   `json:"address"`
	List    string   `json:"list"`
	State   string   `json:"state"` // listed, not_listed, or unknown (not checked)
	Codes   []string `json:"codes,omitempty"`
	Reason  string   `json:"reason,omitempty"`
}

// blocklistStatus is the last check, kept in panel_meta.
type blocklistStatus struct {
	CheckedAt int64             `json:"checked_at"`
	Skipped   int               `json:"skipped,omitempty"`
	Results   []blocklistResult `json:"results"`
}

func (s *Server) blocklistStatus(ctx context.Context) (blocklistStatus, error) {
	var st blocklistStatus
	raw, err := s.cfg.Auth.GetMeta(ctx, blocklistMeta)
	if err != nil || raw == "" {
		return st, err
	}
	err = json.Unmarshal([]byte(raw), &st)
	return st, err
}

// checkBlocklists asks every list about every public address, eight
// lookups at a time, all within blocklistTimeout.
func (s *Server) checkBlocklists(ctx context.Context, now time.Time) blocklistStatus {
	addrs, skipped := blocklistAddrs(s.cfg.LocalIPs())
	st := blocklistStatus{CheckedAt: now.Unix(), Skipped: skipped, Results: []blocklistResult{}}
	for _, ip := range addrs {
		for _, l := range blocklists {
			if ip.Is4() || l.IPv6 {
				st.Results = append(st.Results, blocklistResult{Address: ip.String(), List: l.ID})
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, blocklistTimeout)
	defer cancel()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i := range st.Results {
		r := &st.Results[i]
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			s.askBlocklist(ctx, r)
		})
	}
	wg.Wait()
	return st
}

// askBlocklist looks one address up in one list. Only "no such name" means
// not listed. The lookup's error text holds the query name and is never kept.
func (s *Server) askBlocklist(ctx context.Context, r *blocklistResult) {
	l, _ := blocklistByID(r.List)
	ip, _ := netip.ParseAddr(r.Address)
	answers, err := s.cfg.BlocklistDNS.LookupHost(ctx, dnsblName(ip, l.Zone))
	var dnsErr *net.DNSError
	switch {
	case err != nil && asDNSError(err, &dnsErr) && dnsErr.IsNotFound:
		r.State = "not_listed"
		return
	case err != nil && (errors.Is(err, context.DeadlineExceeded) || (asDNSError(err, &dnsErr) && dnsErr.IsTimeout)):
		r.State, r.Reason = "unknown", "The spam filter's resolver (Unbound on "+SpamResolverAddr+") did not answer in time."
		return
	case err != nil:
		r.State, r.Reason = "unknown", "The lookup failed: the spam filter's resolver (Unbound on "+SpamResolverAddr+") is down or could not reach the list."
		return
	}
	var codes []netip.Addr
	for _, a := range answers {
		c, err := netip.ParseAddr(a)
		if err != nil {
			r.State, r.Reason = "unknown", "The answer was not an address."
			return
		}
		codes = append(codes, c)
	}
	slices.SortFunc(codes, netip.Addr.Compare)
	codes = slices.Compact(codes)
	if len(codes) == 0 {
		r.State, r.Reason = "unknown", "The answer was empty."
		return
	}
	for _, c := range codes {
		r.Codes = append(r.Codes, c.String())
	}
	r.State, r.Reason = l.read(codes)
}

// blocklistAlerts raises a critical alert for each listing and returns the
// keys it could not check. The lists are asked at most once an hour; the
// rounds in between repeat the stored answers, so an alert stays open
// until a check finds the address no longer listed.
func (s *Server) blocklistAlerts(ctx context.Context, now time.Time, add func(key, sev, title, detail string)) []string {
	st, err := s.blocklistStatus(ctx)
	if age := now.Unix() - st.CheckedAt; err != nil || st.CheckedAt == 0 || age < 0 || age >= int64(blocklistEvery/time.Second) {
		st = s.checkBlocklists(ctx, now)
		if raw, err := json.Marshal(st); err == nil {
			_ = s.cfg.Auth.SetMeta(ctx, blocklistMeta, string(raw))
		}
	}
	var unknown []string
	for _, r := range st.Results {
		l, ok := blocklistByID(r.List)
		key := "blocklist:" + r.List + ":" + r.Address
		switch {
		case !ok:
		case r.State == "listed":
			add(key, "critical", r.Address+" is on the "+l.Name+" blocklist",
				r.Reason+"\nMany providers refuse mail from listed addresses. Lookup and removal: "+l.Page+r.Address)
		case r.State == "unknown":
			unknown = append(unknown, key)
		}
	}
	return unknown
}

// GET /api/v1/alerts/blocklists (admin): the last blocklist check of this
// server's public addresses.
func (s *Server) handleBlocklistStatus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, err := s.blocklistStatus(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the blocklist status")
		return
	}
	type row struct {
		blocklistResult
		ListName string `json:"list_name"`
		Lookup   string `json:"lookup"`
	}
	rows := []row{}
	for _, res := range st.Results {
		if l, ok := blocklistByID(res.List); ok {
			rows = append(rows, row{res, l.Name, l.Page + res.Address})
		}
	}
	out := map[string]any{"ok": true, "checked_at": st.CheckedAt, "skipped": st.Skipped, "results": rows}
	if st.CheckedAt > 0 {
		out["next_at"] = st.CheckedAt + int64(blocklistEvery/time.Second)
	}
	writeJSON(w, http.StatusOK, out)
}
