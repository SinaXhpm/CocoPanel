package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Sites behind Cloudflare. nginx sees Cloudflare's servers instead of such a
// site's visitors, and Cloudflare names the visitor in a header. The guard
// believes the header only for sites whose public address is Cloudflare's.
// It has no network, so the panel looks up the sites it asks about.

const (
	proxiedInterval = time.Minute
	// Batches in one round; the guard names at most 50 sites in each.
	maxProxiedBatches = 20
	proxiedLookups    = 8
)

// RunProxiedSites answers the guard's questions every minute until ctx ends.
func (s *Server) RunProxiedSites(ctx context.Context) {
	if s.cfg.GuardSocket == "" {
		return
	}
	t := time.NewTicker(proxiedInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		// A guard that does not answer is one of the alerts.
		_ = s.checkProxiedSites(ctx)
	}
}

func (s *Server) checkProxiedSites(ctx context.Context) error {
	var ix accountIndex
	for batch := range maxProxiedBatches {
		out, err := s.guard(ctx, map[string]any{"op": "proxied"})
		if err != nil {
			return err
		}
		var hosts []string
		if err := json.Unmarshal(out["hosts"], &hosts); err != nil {
			return errors.New("malformed guard reply")
		}
		if len(hosts) == 0 {
			return nil
		}
		if batch == 0 {
			if ix, err = s.loadAccountIndex(ctx); err != nil {
				return err
			}
		}
		var wg sync.WaitGroup
		slots := make(chan struct{}, proxiedLookups)
		found := make([][]netip.Addr, len(hosts))
		for i, host := range hosts {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				found[i] = s.siteAddresses(ctx, ix, host)
			})
		}
		wg.Wait()
		for i, host := range hosts {
			// Without an answer the guard keeps what it knows and asks again.
			if found[i] == nil {
				continue
			}
			if _, err := s.guard(ctx, map[string]any{"op": "confirm-proxied", "host": host, "addresses": found[i]}); err != nil {
				return err
			}
		}
	}
	return nil
}

// siteAddresses returns every public address of a site: an empty list for a
// name without one or that is no site of this server, and nil when DNS did
// not answer.
func (s *Server) siteAddresses(ctx context.Context, ix accountIndex, host string) []netip.Addr {
	list := []netip.Addr{}
	if ix.site(host) == "" {
		return list
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The dot keeps the resolver from trying the server's search domains.
	addrs, err := s.cfg.DoctorDNS.LookupHost(ctx, normDomain(host)+".")
	if err != nil {
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			return list
		}
		return nil
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return nil
		}
		list = append(list, ip.Unmap())
	}
	return list
}
