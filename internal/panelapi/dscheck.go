package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Whether the registrar published a signed zone's DS record. A DS record
// that does not match the zone's keys, or one left at the registrar after
// DNSSEC was turned off, makes the domain unreachable for validating
// resolvers; both raise a critical alert. The parent's DS records come
// from dig (bind9-dnsutils), through the server's own resolver.

// dnssecWatch is a zone whose DS the alerts check: signed ones, and those
// turned off until the registrar drops their DS. panel_meta "dnssec_watch".
type dnssecWatch struct {
	Account string `json:"account"`
	Signed  bool   `json:"signed"`
	Since   int64  `json:"since"`
}

// dsCheck is the last look at one zone, kept for a few hours.
type dsCheck struct {
	at     time.Time
	ours   []string
	parent []string
	err    error
}

type dsState struct {
	mu     sync.Mutex
	checks map[string]dsCheck
}

const dsRecheck = 6 * time.Hour

var dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// normalizeDS turns "12345 13 2 ABCD EF01" or "example.com. 3600 IN DS
// 12345 13 2 abcdef01 ; ( SHA256 digest )" into "12345 13 2 ABCDEF01".
func normalizeDS(line string) (string, bool) {
	line, _, _ = strings.Cut(line, ";")
	f := strings.Fields(line)
	if i := slices.Index(f, "DS"); i >= 0 {
		f = f[i+1:]
	}
	if len(f) < 4 {
		return "", false
	}
	for _, n := range f[:3] {
		if strings.Trim(n, "0123456789") != "" {
			return "", false
		}
	}
	digest := strings.ToUpper(strings.Join(f[3:], ""))
	if digest == "" || strings.Trim(digest, "0123456789ABCDEF") != "" {
		return "", false
	}
	return f[0] + " " + f[1] + " " + f[2] + " " + digest, true
}

// digDS asks the server's resolver for a domain's DS records.
func digDS(ctx context.Context, domain string) ([]string, error) {
	if !dnsName.MatchString(domain) {
		return nil, errors.New("not a domain name")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/dig", "+short", "+time=3", "+tries=2", "DS", domain+".").Output()
	text := strings.TrimSpace(string(out))
	if err != nil || strings.HasPrefix(text, ";;") {
		if text == "" && err != nil {
			text = err.Error()
		}
		return nil, errors.New("the DS lookup failed: " + strings.TrimPrefix(strings.SplitN(text, "\n", 2)[0], ";; "))
	}
	var ds []string
	for _, line := range strings.Split(text, "\n") {
		if d, ok := normalizeDS(line); ok {
			ds = append(ds, d)
		}
	}
	sort.Strings(ds)
	return ds, nil
}

// dsStatus compares the zone's DS records with the parent's: "published"
// (one matches), "missing" (the parent has none) or "mismatch".
func dsStatus(ours, parent []string) string {
	if len(parent) == 0 {
		return "missing"
	}
	for _, p := range parent {
		if slices.Contains(ours, p) {
			return "published"
		}
	}
	return "mismatch"
}

func (s *Server) lookupDS(ctx context.Context, domain string) ([]string, error) {
	if s.cfg.LookupDS != nil {
		return s.cfg.LookupDS(ctx, domain)
	}
	return digDS(ctx, domain)
}

// zoneDS is the DS records of a signed zone, from the agent.
func (s *Server) zoneDS(ctx context.Context, account, owner, domain string, gen int64) ([]string, error) {
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.DnssecDsRequest{
		Action: "dnssec-ds", Account: account, Owner: owner, Domain: domain, Generation: gen,
	})
	if err != nil {
		return nil, err
	}
	var d struct {
		DS []string `json:"ds"`
	}
	_ = json.Unmarshal(resp.Details, &d)
	var out []string
	for _, l := range d.DS {
		if n, ok := normalizeDS(l); ok {
			out = append(out, n)
		}
	}
	return out, nil
}

func (s *Server) readDNSSECWatch(ctx context.Context) map[string]dnssecWatch {
	w := map[string]dnssecWatch{}
	if raw, err := s.cfg.Auth.GetMeta(ctx, "dnssec_watch"); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &w)
	}
	return w
}

// watchDNSSEC records a zone signed or turned off.
func (s *Server) watchDNSSEC(ctx context.Context, account, domain string, signed bool, now time.Time) {
	s.ds.mu.Lock()
	defer s.ds.mu.Unlock()
	w := s.readDNSSECWatch(ctx)
	w[domain] = dnssecWatch{Account: account, Signed: signed, Since: now.Unix()}
	delete(s.ds.checks, domain) // look again at the next check
	if raw, err := json.Marshal(w); err == nil {
		_ = s.cfg.Auth.SetMeta(ctx, "dnssec_watch", string(raw))
	}
}

// dnssecAlerts checks the watched zones (each at most every six hours, 20
// per run) and raises the dangerous cases, as the problem of the zone's
// account when it still lists the domain. Zones turned off leave the
// watch once the registrar has dropped their DS.
func (s *Server) dnssecAlerts(ctx context.Context, now time.Time, ix accountIndex, put func(alertCondition)) (unknown bool) {
	s.ds.mu.Lock()
	defer s.ds.mu.Unlock()
	if s.ds.checks == nil {
		s.ds.checks = map[string]dsCheck{}
	}
	watch := s.readDNSSECWatch(ctx)
	rolls := map[string]panelauth.DNSSECRollover{}
	if rows, err := s.cfg.Auth.ListDNSSECRollovers(ctx, ""); err == nil {
		for _, r := range rows {
			rolls[r.Domain] = r
		}
	}
	changed := false
	for d, w := range watch {
		// A terminated account's domains may live elsewhere now.
		if _, err := s.cfg.Auth.GetManagedAccount(ctx, w.Account); err != nil {
			delete(watch, d)
			delete(s.ds.checks, d)
			changed = true
		}
	}
	domains := make([]string, 0, len(watch))
	for d := range watch {
		domains = append(domains, d)
	}
	// The oldest looks first, so every zone gets its turn.
	sort.Slice(domains, func(i, j int) bool { return s.ds.checks[domains[i]].at.Before(s.ds.checks[domains[j]].at) })
	looked := 0
	for _, d := range domains {
		w := watch[d]
		c, seen := s.ds.checks[d]
		if !seen || now.Sub(c.at) >= dsRecheck {
			if looked >= 20 {
				if !seen {
					continue
				}
			} else {
				looked++
				c = dsCheck{at: now}
				c.parent, c.err = s.lookupDS(ctx, d)
				if c.err == nil && w.Signed {
					if acct, err := s.cfg.Auth.GetManagedAccount(ctx, w.Account); err == nil {
						c.ours, c.err = s.zoneDS(ctx, acct.Account, acct.Owner, d, acct.Gen)
					}
				}
				s.ds.checks[d] = c
			}
		}
		if c.err != nil {
			unknown = true
			continue
		}
		cond, dom := alertCondition{Key: "dnssec:" + d, Severity: "critical"}, cleanName(d)
		if ix.owns(w.Account, d) {
			cond.Account = w.Account
		}
		switch {
		case w.Signed && len(c.ours) > 0 && dsStatus(c.ours, c.parent) == "mismatch":
			cond.Title = "The registrar's DS record for " + dom + " does not match its keys"
			cond.Detail = "Validating resolvers cannot reach " + dom + ". Give the registrar the DS records the panel shows for the domain now (after a restore or a move, the keys are new), or remove the DS there."
			cond.OwnerTitle = "Your domain " + dom + "'s DS record at the registrar does not match its keys"
			cond.OwnerDetail = "Visitors whose resolvers check DNSSEC cannot reach " + dom + ". Give your registrar the DS records the panel shows for the domain now (after a restore or a move, the keys are new), or remove the DS there."
			put(cond)
		case !w.Signed && len(c.parent) > 0:
			cond.Title = dom + " has DNSSEC off, but the registrar still publishes a DS record"
			cond.Detail = "Validating resolvers cannot reach " + dom + " until the DS record is removed at the registrar, or DNSSEC is turned on again."
			cond.OwnerTitle = "Your domain " + dom + " has DNSSEC off, but the registrar still publishes a DS record"
			cond.OwnerDetail = "Visitors whose resolvers check DNSSEC cannot reach " + dom + " until you remove the DS record at your registrar, or turn DNSSEC on again."
			put(cond)
		case !w.Signed:
			delete(watch, d)
			delete(s.ds.checks, d)
			changed = true
		}
		// A new key with the SEP flag signs: the registrar needs its DS
		// before the old key can retire.
		if r, ok := rolls[d]; ok && w.Signed && r.Account == w.Account && r.Kind == "ksk" && r.Phase == "active" &&
			len(r.NewDS) > 0 && !hasDS(c.parent, r.NewDS) {
			ds := strings.Join(normDSList(r.NewDS), ", ")
			put(alertCondition{Key: "dnssec:" + d + ":newds", Severity: "warning", Account: cond.Account,
				Title:       "The registrar needs the new DS record of " + dom,
				Detail:      "A new key signs " + dom + " beside the old one, which goes on signing until the registrar publishes the new key's DS record: " + ds + ". The old DS record may stay; the panel retires the old key two days after the new DS shows.",
				OwnerTitle:  "Give your registrar the new DS record of " + dom,
				OwnerDetail: "A new key signs " + dom + " beside the old one. Add this DS record for " + dom + " at your registrar: " + ds + ". The old DS record may stay; the old key retires two days after the new DS shows.",
			})
		}
	}
	if changed {
		if raw, err := json.Marshal(watch); err == nil {
			_ = s.cfg.Auth.SetMeta(ctx, "dnssec_watch", string(raw))
		}
	}
	return unknown
}

// unwatchDNSSEC forgets a domain that left the server, and its rollover.
func (s *Server) unwatchDNSSEC(ctx context.Context, domain string) {
	_ = s.cfg.Auth.DeleteDNSSECRollover(ctx, domain, 0)
	s.ds.mu.Lock()
	defer s.ds.mu.Unlock()
	w := s.readDNSSECWatch(ctx)
	if _, ok := w[domain]; !ok {
		return
	}
	delete(w, domain)
	delete(s.ds.checks, domain)
	if raw, err := json.Marshal(w); err == nil {
		_ = s.cfg.Auth.SetMeta(ctx, "dnssec_watch", string(raw))
	}
}
