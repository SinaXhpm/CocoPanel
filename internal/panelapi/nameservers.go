package panelapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// The wait for a check record at an outside DNS host asks the zone's own
// name servers, as the CA does. A caching resolver asked before the host
// published the record remembers that there is none, for as long as the
// zone's SOA says (often an hour), and the wait would fail although the CA
// would find the record. Hosts that publish slowly, such as Linode, make
// that likely.

const (
	// At most this many name servers of a zone, and addresses of each,
	// are asked.
	nsMaxHosts = 8
	nsMaxAddrs = 4
	nsTimeout  = 4 * time.Second
)

type nsAnswer int8

const (
	nsSilent nsAnswer = iota // no answer, or not one a name server gives
	nsLacks                  // answered without every value
	nsShows                  // answered with every value
)

// nsView is what a zone's name servers show of the TXT records at a name.
type nsView struct {
	// answered counts the addresses that answered.
	answered int
	// lagging names a name server that answered without every value.
	lagging string
}

// askNameServers asks each name server of zone, at each of its public
// addresses, for the TXT records at name. An address that does not answer
// is left out: this server may not reach it (over IPv6, say), and the CA
// may.
func (s *Server) askNameServers(ctx context.Context, zone, name string, values []string) nsView {
	ns, err := s.cfg.DoctorDNS.LookupNS(ctx, zone)
	if err != nil {
		return nsView{}
	}
	ns = ns[:min(len(ns), nsMaxHosts)]
	answers := make([][]nsAnswer, len(ns))
	var wg sync.WaitGroup
	for i, n := range ns {
		wg.Go(func() {
			addrs := s.nameServerAddrs(ctx, n.Host)
			answers[i] = make([]nsAnswer, len(addrs))
			var each sync.WaitGroup
			for j, a := range addrs {
				each.Go(func() { answers[i][j] = s.askNameServer(ctx, a, name, values) })
			}
			each.Wait()
		})
	}
	wg.Wait()
	var view nsView
	for i, as := range answers {
		for _, a := range as {
			if a == nsSilent {
				continue
			}
			view.answered++
			if a == nsLacks && view.lagging == "" {
				view.lagging = nsHost(ns[i].Host)
			}
		}
	}
	return view
}

// nameServerAddrs returns a name server's public addresses. No CA asks
// any other, and asking one would reach into this server's own networks.
func (s *Server) nameServerAddrs(ctx context.Context, host string) []netip.Addr {
	found, err := s.cfg.DoctorDNS.LookupHost(ctx, nsHost(host))
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range found {
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			continue
		}
		ip = ip.Unmap()
		if ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.Contains(out, ip) && len(out) < nsMaxAddrs {
			out = append(out, ip)
		}
	}
	return out
}

// askNameServer asks one name server address for the TXT records at name.
func (s *Server) askNameServer(ctx context.Context, addr netip.Addr, name string, values []string) nsAnswer {
	ctx, cancel := context.WithTimeout(ctx, nsTimeout)
	defer cancel()
	server := netip.AddrPortFrom(addr, 53).String()
	dial := s.cfg.NameServerDial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	// Go's own resolver, sent to this server whatever the system's
	// resolver settings name.
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dial(ctx, network, server)
	}}
	got, err := r.LookupTXT(ctx, name+".")
	var de *net.DNSError
	switch {
	case err == nil:
	case errors.As(err, &de) && de.IsNotFound:
		got = nil
	default:
		return nsSilent
	}
	if hasAll(got, values) {
		return nsShows
	}
	return nsLacks
}

// hasAll tells whether got holds every value.
func hasAll(got, values []string) bool {
	return !slices.ContainsFunc(values, func(v string) bool { return !slices.Contains(got, v) })
}

// waitZoneTXT returns once the name servers of zone show every value at
// _acme-challenge.<domain>, waiting at most wait (Config.ACMEDNSWait when
// set). When none of them answers from here, public DNS decides, as in
// waitTXT, and hint says what to check if it does not show the record.
func (s *Server) waitZoneTXT(ctx context.Context, zone, domain string, values []string, wait time.Duration, hint string) error {
	if s.cfg.ACMEDNSWait > 0 {
		wait = s.cfg.ACMEDNSWait
	}
	name := "_acme-challenge." + domain
	poll := min(max(wait/120, 5*time.Second), wait/10)
	deadline := time.Now().Add(wait)
	// A record takes a few seconds to reach all of a host's servers, and a
	// resolver that asks too early remembers "no such name" for long.
	next := 2 * poll
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(next):
		}
		next = poll
		view := s.askNameServers(ctx, zone, name, values)
		if view.answered > 0 && view.lagging == "" {
			return nil
		}
		if view.answered == 0 {
			if got, _ := s.cfg.DoctorDNS.LookupTXT(ctx, name); hasAll(got, values) {
				return nil
			}
		}
		if time.Now().After(deadline) {
			if view.lagging != "" {
				return fmt.Errorf("the name server %s does not show the check record yet", view.lagging)
			}
			return errors.New("public DNS does not show the check record yet; " + hint)
		}
	}
}
