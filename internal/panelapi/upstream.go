package panelapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Blocks outside this server. A flood larger than the server's link, and
// visitors that come through Cloudflare, cannot be stopped by the server's
// own firewall. So the panel passes on the guard's bans, and takes them
// back when they end or are lifted:
//
//   - to Cloudflare, for an account that turned it on (cloudflareblocks.go);
//   - to the administrator's null-route script, for the long ones
//     (nullroute.go).
//
// The guard has no network and knows no accounts, so this is the panel's
// work. Every minute it compares the guard's list with what it has asked for.

const (
	upstreamInterval = time.Minute
	// After an error, how long an account's zones or the script are left
	// alone.
	upstreamPause = 5 * time.Minute
	// How long one account or the script may hold up a round.
	upstreamSyncTime = 25 * time.Second
	// A block that cannot be taken back for this long is forgotten.
	upstreamGiveUp = 7 * 24 * time.Hour
	// A ban that ends sooner is not worth passing on.
	upstreamShortest = 10 * time.Minute
)

type upstreamState struct {
	// sync lets one comparison run at a time; meta guards the settings.
	sync, meta sync.Mutex
	// paused holds, by account ("" for the script), when to try again.
	paused map[string]time.Time
}

// upstreamBan is a ban of the guard that may be passed on.
type upstreamBan struct {
	Source netip.Prefix
	// Site is set when it holds for one site behind Cloudflare, whose
	// header named the address.
	Site string
	// Account is whom the attack was aimed at, "" when nobody's or more
	// than one's.
	Account     string
	Secs, Until int64
}

var (
	sharedNet   = netip.MustParsePrefix("100.64.0.0/10")
	reservedNet = netip.MustParsePrefix("240.0.0.0/4")
	thisNet     = netip.MustParsePrefix("0.0.0.0/8")
)

// parseSource reads an IPv4 address or an IPv6 /64.
func parseSource(text string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(text)
	if err != nil {
		a, err := netip.ParseAddr(text)
		if err != nil || !a.Is4() {
			return p, false
		}
		return netip.PrefixFrom(a, 32), true
	}
	return p, (p.Addr().Is4() && p.Bits() == 32 || p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() == 64) && p == p.Masked()
}

func publicSource(p netip.Prefix) bool {
	a := p.Addr()
	return !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() ||
		sharedNet.Contains(a) || reservedNet.Contains(a) || thisNet.Contains(a))
}

// sourceText is a source as the guard writes it.
func sourceText(p netip.Prefix) string {
	if p.Addr().Is4() {
		return p.Addr().String()
	}
	return p.String()
}

// upstreamBans reads the guard's bans that may be passed on: of public
// addresses that are neither this server's, nor on its allow list, nor
// Cloudflare's own.
func (s *Server) upstreamBans(ctx context.Context, now time.Time) ([]upstreamBan, error) {
	ix, err := s.loadAccountIndex(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.guard(ctx, map[string]any{"op": "list"})
	if err != nil {
		return nil, err
	}
	list, err := decodeList(out["active"])
	if err != nil {
		return nil, errors.New("malformed guard reply")
	}
	incidents, err := s.guardIncidents(ctx, 0, maxGuardIncidents)
	if err != nil {
		return nil, err
	}
	cause, err := ix.causes(incidents, func(account string) bool { return account != "" })
	if err != nil {
		return nil, errors.New("malformed guard reply")
	}
	local := s.cfg.LocalIPs()
	var bans []upstreamBan
	for _, one := range list {
		var b guardBlock
		if json.Unmarshal(one, &b) != nil || b.Decision == nil || b.Decision.Step.Step != "ban" ||
			b.Decision.Until <= now.Unix() || b.Trusted || b.Cloudflare || b.Via == "edge" {
			continue
		}
		p, ok := parseSource(b.Source)
		if !ok || !publicSource(p) || slices.ContainsFunc(local, p.Contains) {
			continue
		}
		bans = append(bans, upstreamBan{Source: p, Site: normDomain(b.Site), Account: cause[b.key()],
			Secs: b.Decision.Step.Secs, Until: b.Decision.Until})
	}
	// The longest first: they matter most when there are too many.
	slices.SortStableFunc(bans, func(a, b upstreamBan) int {
		if a.Until != b.Until {
			return cmp.Compare(b.Until, a.Until)
		}
		return strings.Compare(sourceText(a.Source), sourceText(b.Source))
	})
	return bans, nil
}

// RunUpstreamBlocks passes the guard's bans on every minute until ctx ends.
func (s *Server) RunUpstreamBlocks(ctx context.Context) {
	if s.cfg.GuardSocket == "" {
		return
	}
	t := time.NewTicker(upstreamInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.checkUpstream(ctx, time.Now())
	}
}

// checkUpstream is one round. Without the guard's list, nothing new is
// passed on and only what has ended is taken back.
func (s *Server) checkUpstream(ctx context.Context, now time.Time) {
	accounts, err := s.cloudflareBlockStates(ctx)
	if err != nil {
		return
	}
	nullRoute, err := s.loadNullRoute(ctx)
	if err != nil {
		return
	}
	if len(accounts) == 0 && !nullRoute.active() {
		return
	}
	bans, err := s.upstreamBans(ctx, now)
	known := err == nil
	if nullRoute.active() {
		s.upstreamStep(ctx, "", now, func(ctx context.Context) error { return s.syncNullRoute(ctx, bans, known, now) })
	}
	for account := range accounts {
		s.upstreamStep(ctx, account, now, func(ctx context.Context) error { return s.syncCloudflareBlocks(ctx, account, bans, known, now) })
	}
}

// upstreamStep runs one comparison, unless the last one failed a short
// while ago.
func (s *Server) upstreamStep(ctx context.Context, key string, now time.Time, step func(context.Context) error) {
	s.upstream.sync.Lock()
	defer s.upstream.sync.Unlock()
	if now.Before(s.upstream.paused[key]) || ctx.Err() != nil {
		return
	}
	if s.upstream.paused == nil {
		s.upstream.paused = map[string]time.Time{}
	}
	delete(s.upstream.paused, key)
	if step(ctx) != nil {
		s.upstream.paused[key] = now.Add(upstreamPause)
	}
}

// bootID changes with every start of the server; "" when it is unknown.
func bootID() string {
	raw, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(raw))
}
