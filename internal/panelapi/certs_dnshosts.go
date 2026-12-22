package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// DNS-01 at outside DNS hosts (dnshosts.go): an account may save an API token
// for each. A wildcard, or a domain that does not point here (for example
// behind Cloudflare's proxy), is then checked with TXT records the panel
// adds in the domain's zone at that host, when the token reaches a zone
// that holds the domain and that public DNS asks the host for. Each record
// is noted before it is added and removed after the check, passed or
// failed; records left by a crash or a restart are removed by the next
// sweep.

const (
	dnsTokenChecksPerHour = 10
	dnsAPIMaxDomains      = 100
	// A leftover record that cannot be removed for this long is forgotten.
	dnsAPIGiveUp = 7 * 24 * time.Hour
)

type dnsHostState struct {
	mu sync.Mutex
	// live holds the noted records that a running job removes itself.
	live map[int64]bool
	// sweep lets one sweep run at a time.
	sweep sync.Mutex
}

// planChecks picks the names a domain's certificate covers and how the CA
// checks them: over HTTP when the domain points here; otherwise over DNS,
// at an outside DNS host when the account's token there reaches the
// domain's zone, or in the zone on this server for a wildcard.
func (s *Server) planChecks(ctx context.Context, account, domain string, wildcard bool, is *acmeissue.Issuer) ([]string, error) {
	var api *apiDNS
	if wildcard || s.pointsHere(ctx, domain) != nil {
		var err error
		if api, err = s.outsideDNS(ctx, account, domain); err != nil {
			return nil, err
		}
	}
	switch {
	case api != nil:
		is.DNS, is.DNSWait = api, api.wait
		if wildcard {
			return []string{domain, "*." + domain}, nil
		}
		return s.outsideNames(ctx, domain), nil
	case wildcard:
		// Checked over DNS, so the names need no address yet: a site can
		// get its certificate before it moves here.
		is.DNS, is.DNSWait = agentDNS{s: s, account: account}, s.waitTXT
		return []string{domain, "*." + domain}, nil
	}
	return s.certNames(ctx, domain)
}

// outsideDNS returns a solver for domain at the first outside DNS host
// where the account's token reaches a zone that holds it, or nil. When a
// lookup fails (the host does not answer, or the token stopped working), a
// domain the token reached when it was saved fails with the reason; any
// other domain goes on the usual way.
func (s *Server) outsideDNS(ctx context.Context, account, domain string) (*apiDNS, error) {
	for i := range dnsProviders {
		p := &dnsProviders[i]
		tok, ok, err := s.cfg.Auth.GetDNSToken(ctx, p.id, account)
		if err != nil {
			return nil, fmt.Errorf("the account's %s token: %w", p.name, err)
		}
		if !ok {
			continue
		}
		h := p.host(s, tok.Token)
		zone, err := zoneFor(ctx, h, domain, nil)
		if err != nil {
			if slices.Contains(tok.Domains, domain) {
				return nil, err
			}
			continue
		}
		if zone == nil {
			continue
		}
		s.sweepDNSHost(ctx, account, p, h)
		return &apiDNS{s: s, p: p, h: h, account: account, zone: *zone, made: map[string][]*panelauth.ACMEDNSRecord{}}, nil
	}
	return nil, nil
}

// outsideNames returns the domain with its www and mail names that go
// where the domain goes (for example through Cloudflare's proxy) or to
// this server. A name that points elsewhere may have its own CA rules
// (CAA) and could fail the whole order.
func (s *Server) outsideNames(ctx context.Context, domain string) []string {
	base, _ := s.cfg.DoctorDNS.LookupHost(ctx, domain)
	out := []string{domain}
	for _, name := range []string{"www." + domain, "mail." + domain} {
		addrs, err := s.cfg.DoctorDNS.LookupHost(ctx, name)
		same := err == nil && len(addrs) > 0 && !slices.ContainsFunc(addrs, func(a string) bool { return !slices.Contains(base, a) })
		if same || s.pointsHere(ctx, name) == nil {
			out = append(out, name)
		}
	}
	return out
}

// apiDNS publishes DNS-01 answers in a zone at an outside DNS host. It adds
// records next to any that exist and removes only its own.
type apiDNS struct {
	s       *Server
	p       *dnsProvider
	h       dnsHost
	account string
	zone    dnsZone
	made    map[string][]*panelauth.ACMEDNSRecord
}

func (d *apiDNS) Present(ctx context.Context, domain string, values []string) error {
	name := "_acme-challenge." + domain
	if !strings.HasSuffix(name, "."+d.zone.Name) {
		return fmt.Errorf("%s is not in the %s zone %s", domain, d.p.name, d.zone.Name)
	}
	if slices.ContainsFunc(values, func(v string) bool { return !acmeValueRe.MatchString(v) }) {
		return errors.New("unusable check value")
	}
	for _, v := range values {
		rec := &panelauth.ACMEDNSRecord{Account: d.account, Provider: d.p.id, ZoneID: d.zone.ID, Name: name, Content: v}
		var err error
		if rec.ID, err = d.s.noteDNSRecord(ctx, *rec); err != nil {
			return err
		}
		d.made[name] = append(d.made[name], rec)
		rec.RecordID, err = d.h.addTXT(ctx, d.zone.ID, name, v)
		if rec.RecordID != "" {
			_ = d.s.cfg.Auth.SetACMEDNSRecordID(ctx, rec.ID, rec.RecordID)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *apiDNS) CleanUp(ctx context.Context, domain string) error {
	name := "_acme-challenge." + domain
	var first error
	for _, rec := range d.made[name] {
		if err := d.s.dropDNSRecord(ctx, d.h, *rec); err != nil && first == nil {
			first = err
		}
		// From here on a sweep removes it, if it is still there.
		d.s.releaseDNSRecord(rec.ID)
	}
	delete(d.made, name)
	return first
}

func (d *apiDNS) wait(ctx context.Context, domain string, values []string) error {
	return d.s.waitZoneTXT(ctx, d.zone.Name, domain, values, d.p.publishWait(), "the domain's name servers must be "+d.p.name+"'s")
}

// certJobTime is how long a certificate job for account may take: longer
// when the account has a token at a DNS host that is slow to publish.
func (s *Server) certJobTime(account string) time.Duration {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d := certJobTimeout
	for i := range dnsProviders {
		p := &dnsProviders[i]
		longer := certJobTimeout + p.publishWait() - dnsPublishWait
		if longer <= d {
			continue
		}
		if _, ok, err := s.cfg.Auth.GetDNSToken(ctx, p.id, account); err == nil && ok {
			d = longer
		}
	}
	return d
}

func (s *Server) noteDNSRecord(ctx context.Context, r panelauth.ACMEDNSRecord) (int64, error) {
	s.dnsHosts.mu.Lock()
	defer s.dnsHosts.mu.Unlock()
	id, err := s.cfg.Auth.AddACMEDNSRecord(ctx, r)
	if err != nil {
		return 0, err
	}
	if s.dnsHosts.live == nil {
		s.dnsHosts.live = map[int64]bool{}
	}
	s.dnsHosts.live[id] = true
	return id, nil
}

func (s *Server) releaseDNSRecord(id int64) {
	s.dnsHosts.mu.Lock()
	delete(s.dnsHosts.live, id)
	s.dnsHosts.mu.Unlock()
}

// leftoverDNSRecords lists the noted records that no running job will
// remove: those of a job that stopped early or could not remove them.
func (s *Server) leftoverDNSRecords(ctx context.Context, account string) ([]panelauth.ACMEDNSRecord, error) {
	s.dnsHosts.mu.Lock()
	defer s.dnsHosts.mu.Unlock()
	recs, err := s.cfg.Auth.ListACMEDNSRecords(ctx, account)
	return slices.DeleteFunc(recs, func(r panelauth.ACMEDNSRecord) bool { return s.dnsHosts.live[r.ID] }), err
}

// dropDNSRecord removes a noted record at its DNS host, then forgets it. A
// record without an ID may or may not have been added; it is looked up by
// its value, which belongs to one check only.
func (s *Server) dropDNSRecord(ctx context.Context, h dnsHost, r panelauth.ACMEDNSRecord) error {
	if r.RecordID != "" {
		if err := h.deleteRecord(ctx, r.ZoneID, r.RecordID); err != nil {
			return err
		}
	} else if acmeValueRe.MatchString(r.Content) {
		recs, err := h.txtRecords(ctx, r.ZoneID, r.Name)
		if err != nil {
			return err
		}
		for _, x := range recs {
			if txtValue(x.Content) != r.Content {
				continue
			}
			if err := h.deleteRecord(ctx, r.ZoneID, x.ID); err != nil {
				return err
			}
		}
	}
	return s.cfg.Auth.DeleteACMEDNSRecord(ctx, r.ID)
}

// sweepDNSHost removes the account's leftover records at p with h, and
// returns the names it could not remove. It takes at most half a minute;
// what is left waits for the next sweep.
func (s *Server) sweepDNSHost(ctx context.Context, account string, p *dnsProvider, h dnsHost) []string {
	s.dnsHosts.sweep.Lock()
	defer s.dnsHosts.sweep.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	left := []string{}
	recs, err := s.leftoverDNSRecords(ctx, account)
	if err != nil {
		return left
	}
	for _, r := range recs {
		if r.Provider != p.id {
			continue
		}
		if err := s.dropDNSRecord(ctx, h, r); err != nil {
			if time.Since(time.Unix(r.Created, 0)) > dnsAPIGiveUp {
				_ = s.cfg.Auth.DeleteACMEDNSRecord(ctx, r.ID)
			}
			if !slices.Contains(left, r.Name) {
				left = append(left, r.Name)
			}
		}
	}
	return left
}

// sweepLeftoverDNS removes the leftover records of every account at every
// DNS host. Without the account's token there they can no longer be
// removed, and are forgotten.
func (s *Server) sweepLeftoverDNS(ctx context.Context) {
	recs, err := s.leftoverDNSRecords(ctx, "")
	if err != nil {
		return
	}
	done := map[[2]string]bool{}
	for _, r := range recs {
		key := [2]string{r.Account, r.Provider}
		if done[key] || ctx.Err() != nil {
			continue
		}
		done[key] = true
		if p := dnsProviderByID(r.Provider); p != nil {
			tok, ok, err := s.cfg.Auth.GetDNSToken(ctx, p.id, r.Account)
			if err != nil {
				continue
			}
			if ok {
				s.sweepDNSHost(ctx, r.Account, p, p.host(s, tok.Token))
				continue
			}
		}
		for _, x := range recs {
			if x.Account == r.Account && x.Provider == r.Provider {
				_ = s.cfg.Auth.DeleteACMEDNSRecord(ctx, x.ID)
			}
		}
	}
}

// forgetDNSToken removes what interrupted jobs left at p, then the
// account's token there and its notes. It returns the names left behind.
func (s *Server) forgetDNSToken(ctx context.Context, account string, p *dnsProvider) ([]string, error) {
	left := []string{}
	if tok, ok, err := s.cfg.Auth.GetDNSToken(ctx, p.id, account); err == nil && ok {
		left = s.sweepDNSHost(ctx, account, p, p.host(s, tok.Token))
	}
	if p.id == "cloudflare" {
		left = append(left, s.forgetCloudflareBlocks(ctx, account)...)
	}
	if err := s.cfg.Auth.DeleteDNSToken(ctx, p.id, account); err != nil {
		return left, err
	}
	return left, s.cfg.Auth.DeleteACMEDNSRecords(ctx, account, p.id)
}

// forgetDNSTokens does forgetDNSToken at every DNS host, for an account
// that goes.
func (s *Server) forgetDNSTokens(ctx context.Context, account string) {
	for i := range dnsProviders {
		_, _ = s.forgetDNSToken(ctx, account, &dnsProviders[i])
	}
	_ = s.cfg.Auth.DeleteACMEDNSRecords(ctx, account, "")
}

// accountDomainNames lists an account's domains, the main one first.
func accountDomainNames(acct panelauth.ManagedAccount) []string {
	var extras, out []string
	_ = json.Unmarshal([]byte(acct.Domains), &extras)
	for _, d := range append([]string{acct.Domain}, extras...) {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// dnsCoverage finds the account's domains that lie in zones at h that the
// token can see and read the records of, and those zones. At most
// dnsAPIMaxDomains domains are looked at.
func dnsCoverage(ctx context.Context, h dnsHost, acct panelauth.ManagedAccount) ([]string, []string, error) {
	zones, domains := []string{}, []string{}
	cache := map[string]*dnsZone{}
	readable := map[string]bool{}
	names := accountDomainNames(acct)
	for _, d := range names[:min(len(names), dnsAPIMaxDomains)] {
		z, err := zoneFor(ctx, h, d, cache)
		if err != nil {
			return nil, nil, err
		}
		if z == nil {
			continue
		}
		ok, seen := readable[z.ID]
		if !seen {
			// A token that may change records can read them too; one
			// that only sees zones cannot.
			_, err := h.txtRecords(ctx, z.ID, "_acme-challenge."+z.Name)
			if err != nil && !dnsAPIRefused(err) {
				return nil, nil, err
			}
			ok = err == nil
			readable[z.ID] = ok
			if ok {
				zones = append(zones, z.Name)
			}
		}
		if ok {
			domains = append(domains, d)
		}
	}
	return zones, domains, nil
}

func dnsTokenView(tok panelauth.DNSToken, set bool) map[string]any {
	if !set {
		tok = panelauth.DNSToken{Zones: []string{}, Domains: []string{}}
	}
	return map[string]any{"ok": true, "set": set, "zones": tok.Zones, "domains": tok.Domains, "updated_at": tok.UpdatedAt}
}

// GET /api/v1/ssl/{provider}?account=NAME
func (s *Server) handleGetDNSToken(p *dnsProvider) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
		acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
		if !ok {
			return
		}
		tok, set, err := s.cfg.Auth.GetDNSToken(r.Context(), p.id, acct.Account)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read the "+p.name+" token")
			return
		}
		writeJSON(w, http.StatusOK, dnsTokenView(tok, set))
	}
}

// POST /api/v1/ssl/{provider} {account, token} checks a token with the DNS
// host and saves it; {account, remove: true} removes it.
func (s *Server) handleSetDNSToken(p *dnsProvider) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
		var body struct {
			Account string `json:"account"`
			Token   string `json:"token"`
			Remove  bool   `json:"remove"`
		}
		if err := decodeJSON(r, 4<<10, &body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid request")
			return
		}
		acct, ok := s.managedAccountFor(w, r, sess, body.Account)
		if !ok {
			return
		}
		ctx, ip := r.Context(), peerIP(r).String()
		token := strings.TrimSpace(body.Token)
		if body.Remove == (token != "") {
			writeErr(w, http.StatusBadRequest, "send either a token or remove")
			return
		}
		action := "ssl-" + p.id
		if body.Remove {
			left, err := s.forgetDNSToken(ctx, acct.Account, p)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "could not remove the "+p.name+" token")
				return
			}
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, action+"-remove", acct.Account, ip, "ok")
			out := dnsTokenView(panelauth.DNSToken{}, false)
			out["left_behind"] = left
			writeJSON(w, http.StatusOK, out)
			return
		}
		if msg := p.checkToken(token); msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		old, hadOld, err := s.cfg.Auth.GetDNSToken(ctx, p.id, acct.Account)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read the "+p.name+" token")
			return
		}
		// Each check calls the DNS host from this server's address, so
		// every attempt counts, whatever came of it.
		n, err := s.cfg.Auth.CountRecentAttempts(ctx, sess.Username, action, time.Now().Add(-time.Hour))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read the audit log")
			return
		}
		if n >= dnsTokenChecksPerHour {
			writeErr(w, http.StatusTooManyRequests, "too many "+p.name+" token checks; try again in an hour")
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		tok := panelauth.DNSToken{Token: token}
		tok.Zones, tok.Domains, err = dnsCoverage(cctx, p.host(s, token), acct)
		fail := func(code int, status, msg string) {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, action, acct.Account, ip, status)
			writeErr(w, code, msg)
		}
		switch {
		case dnsAPIRefused(err):
			fail(http.StatusBadRequest, "denied", err.Error()+"; "+p.needs)
			return
		case err != nil:
			fail(http.StatusBadGateway, "failed", err.Error())
			return
		case len(tok.Domains) == 0:
			fail(http.StatusBadRequest, "denied", "the token reaches none of this account's domains at "+p.name+"; "+p.needs)
			return
		}
		if err := s.cfg.Auth.SaveDNSToken(ctx, p.id, acct.Account, tok); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save the "+p.name+" token")
			return
		}
		if p.id == "cloudflare" {
			// The new token may reach other zones.
			s.noteCloudflareBlocks(ctx, acct.Account, func(st *cfBlockState) { st.ZonesAt = 0 })
		}
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, action, acct.Account, ip, "ok")
		left := []string{}
		if hadOld {
			// Records an interrupted job added with the old token.
			left = s.sweepDNSHost(cctx, acct.Account, p, p.host(s, old.Token))
		}
		tok.UpdatedAt = time.Now().Unix()
		out := dnsTokenView(tok, true)
		out["left_behind"] = left
		writeJSON(w, http.StatusOK, out)
	}
}
