package panelapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Whether the server's own addresses are on a public mail blocklist. One
// listing stops mail for every account on the server, and the admin usually
// hears about it from customers first, so the panel asks a few lists every
// six hours and raises a problem while an address is on one. The Mail
// Doctor asks Spamhaus about one address on demand; this is the standing
// check behind the alerts.
//
// The lists answer the spam filter's own resolver (`SpamResolverAddr`) and
// refuse shared public ones. A refusal is not a clean answer, so it leaves
// that list unchecked rather than counting as "not listed".

const blocklistRecheck = 6 * time.Hour

// dnsbl is one public blocklist: the zone to ask, its name in plain words,
// and where an address is taken off it again.
type dnsbl struct {
	Zone, Name, Removal string
}

// dnsbls are the lists worth asking: wide reach, free queries, and a
// removal path a hosting admin can actually walk.
var dnsbls = []dnsbl{
	{"zen.spamhaus.org", "Spamhaus", "check.spamhaus.org"},
	{"bl.spamcop.net", "SpamCop", "spamcop.net/bl.shtml"},
	{"psbl.surriel.com", "PSBL", "psbl.org/remove"},
}

// spamhausCodes turn Spamhaus' answer into words. Anything else is still a
// listing, only without an explanation.
var spamhausCodes = map[string]string{
	"127.0.0.2":  "a spam source (SBL)",
	"127.0.0.3":  "a new or snowshoe spam source (CSS)",
	"127.0.0.4":  "an infected machine or open proxy (XBL)",
	"127.0.0.5":  "an infected machine or open proxy (XBL)",
	"127.0.0.6":  "an infected machine or open proxy (XBL)",
	"127.0.0.7":  "an infected machine or open proxy (XBL)",
	"127.0.0.9":  "part of a hijacked network (DROP)",
	"127.0.0.10": "an address its provider says must not send mail directly (PBL)",
	"127.0.0.11": "an address its provider says must not send mail directly (PBL)",
}

// blocklistHit is one address on one list.
type blocklistHit struct {
	IP      string   `json:"ip"`
	Zone    string   `json:"zone"`
	Name    string   `json:"name"`
	Codes   []string `json:"codes"`
	Reason  string   `json:"reason,omitempty"`
	Removal string   `json:"removal,omitempty"`
}

// policyOnly is true when a hit is only the provider's "this address does
// not send mail directly" rule, which is normal behind NAT or on a home
// line and is fixed by the provider or a smart host, not by cleaning up.
func (h blocklistHit) policyOnly() bool {
	if h.Zone != "zen.spamhaus.org" || len(h.Codes) == 0 {
		return false
	}
	for _, c := range h.Codes {
		if c != "127.0.0.10" && c != "127.0.0.11" {
			return false
		}
	}
	return true
}

// blocklistSkip is a list that could not be asked this time.
type blocklistSkip struct {
	Zone string `json:"zone"`
	Name string `json:"name"`
	Why  string `json:"why"`
}

// blocklistReport is the last look at every address of the server.
type blocklistReport struct {
	at      time.Time
	IPs     []string        `json:"ips"`
	Listed  []blocklistHit  `json:"listed"`
	Skipped []blocklistSkip `json:"skipped,omitempty"`
}

type blocklistState struct {
	mu   sync.Mutex
	last blocklistReport
}

// dnsblName reverses an address into a query: 203.0.113.10 on
// zen.spamhaus.org becomes 10.113.0.203.zen.spamhaus.org, and an IPv6
// address becomes its 32 nibbles in reverse.
func dnsblName(ip netip.Addr, zone string) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.%s", b[3], b[2], b[1], b[0], zone)
	}
	b := ip.As16()
	var q strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		fmt.Fprintf(&q, "%x.%x.", b[i]&0xf, b[i]>>4)
	}
	return q.String() + zone
}

// askDNSBL asks one list about one address. A name that does not exist
// means "not listed" (no hit, no error); `127.255.255.x` is the lists' way
// of refusing a query, which answers nothing either way.
func (s *Server) askDNSBL(ctx context.Context, ip netip.Addr, bl dnsbl) (*blocklistHit, error) {
	if s.cfg.BlocklistDNS == nil {
		return nil, errors.New("no resolver is configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	name := dnsblName(ip, bl.Zone)
	codes, err := s.cfg.BlocklistDNS.LookupHost(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if asDNSError(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, nil
		}
		return nil, errors.New("the lookup failed: " + safeCut(errText(err), 120))
	}
	if len(codes) == 0 {
		return nil, nil
	}
	for _, c := range codes {
		if strings.HasPrefix(c, "127.255.255.") {
			return nil, errors.New("the list refused the query (" + c + "), so this server's own resolver has to ask it")
		}
	}
	sort.Strings(codes)
	hit := &blocklistHit{IP: ip.String(), Zone: bl.Zone, Name: bl.Name, Codes: codes, Removal: bl.Removal}
	for _, c := range codes {
		if why, ok := spamhausCodes[c]; ok && bl.Zone == "zen.spamhaus.org" {
			hit.Reason = why
			break
		}
	}
	if hit.Reason == "" {
		if txt, err := s.cfg.BlocklistDNS.LookupTXT(ctx, name); err == nil && len(txt) > 0 {
			hit.Reason = safeCut(txt[0], 200)
		}
	}
	return hit, nil
}

// blocklistCheck returns the last look, repeating it when it is older than
// six hours or when asked to. The lists are asked at the same time, so one
// slow list does not hold up the alert round, and only one check runs at
// once.
func (s *Server) blocklistCheck(ctx context.Context, now time.Time, force bool) blocklistReport {
	s.bl.mu.Lock()
	defer s.bl.mu.Unlock()
	if !force && !s.bl.last.at.IsZero() && now.Sub(s.bl.last.at) < blocklistRecheck {
		return s.bl.last
	}
	var ips []netip.Addr
	rep := blocklistReport{at: now}
	for _, ip := range s.cfg.LocalIPs() {
		ip = ip.Unmap()
		// A private or loopback address is on no public list, and asking
		// about it only tells the list what this server runs on.
		if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		ips = append(ips, ip)
		rep.IPs = append(rep.IPs, ip.String())
	}
	if len(ips) == 0 {
		s.bl.last = rep
		return rep
	}
	type answer struct {
		hit *blocklistHit
		bl  dnsbl
		err error
	}
	out := make(chan answer, len(ips)*len(dnsbls))
	var wg sync.WaitGroup
	for _, ip := range ips {
		for _, bl := range dnsbls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				hit, err := s.askDNSBL(ctx, ip, bl)
				out <- answer{hit, bl, err}
			}()
		}
	}
	wg.Wait()
	close(out)
	skipped := map[string]bool{}
	for a := range out {
		switch {
		case a.err != nil:
			if !skipped[a.bl.Zone] {
				skipped[a.bl.Zone] = true
				rep.Skipped = append(rep.Skipped, blocklistSkip{Zone: a.bl.Zone, Name: a.bl.Name, Why: a.err.Error()})
			}
		case a.hit != nil:
			rep.Listed = append(rep.Listed, *a.hit)
		}
	}
	sort.Slice(rep.Listed, func(i, j int) bool {
		if rep.Listed[i].IP != rep.Listed[j].IP {
			return rep.Listed[i].IP < rep.Listed[j].IP
		}
		return rep.Listed[i].Zone < rep.Listed[j].Zone
	})
	sort.Slice(rep.Skipped, func(i, j int) bool { return rep.Skipped[i].Zone < rep.Skipped[j].Zone })
	s.bl.last = rep
	return rep
}

// blocklistAlerts raises every list the server's addresses are on, and
// returns the keys of the lists that could not be asked, whose alerts then
// stay as they are rather than look solved.
func (s *Server) blocklistAlerts(ctx context.Context, now time.Time, add func(key, sev, title, detail string)) []string {
	if s.cfg.LocalIPs == nil || s.cfg.BlocklistDNS == nil {
		return nil
	}
	rep := s.blocklistCheck(ctx, now, false)
	for _, h := range rep.Listed {
		detail := "Mail from this server is refused or sent to the spam folder by many providers while the address is listed."
		if h.Reason != "" {
			detail += " " + h.Name + " calls it " + h.Reason + "."
		}
		detail += " Answer: " + strings.Join(h.Codes, ", ") + "."
		sev := "high"
		if h.policyOnly() {
			sev = "warning"
			detail += " This is normal for home and dynamic ranges: ask the provider to free the address, or send mail through a smart host."
		} else {
			detail += " Look for a hacked mailbox or website sending spam and stop it"
			if h.Removal != "" {
				detail += ", then ask for removal at " + h.Removal
			}
			detail += "."
		}
		add("blocklist:"+h.Zone+":"+h.IP, sev,
			"The server's address "+h.IP+" is on the "+h.Name+" blocklist", detail)
	}
	var unknown []string
	for _, sk := range rep.Skipped {
		unknown = append(unknown, "blocklist:"+sk.Zone+":")
	}
	return unknown
}

// handleSecurityBlocklist answers `GET /api/v1/security/blocklist`: which of
// the server's addresses are on a public mail blocklist, from the last look
// (`?recheck=1` looks again). Admins only — the addresses and the listings
// are the server's own, not one account's.
func (s *Server) handleSecurityBlocklist(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	rep := s.blocklistCheck(r.Context(), time.Now(), r.URL.Query().Get("recheck") == "1")
	lists := make([]string, 0, len(dnsbls))
	for _, bl := range dnsbls {
		lists = append(lists, bl.Name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checked": rep.at.Unix(), "lists": lists,
		"ips": rep.IPs, "listed": rep.Listed, "skipped": rep.Skipped})
}
