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

	"github.com/adios-panel/adiospanel/internal/acmeissue"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// DNS-01 at Cloudflare: an account may save a Cloudflare API token. A
// wildcard, or a domain that does not point here (for example behind
// Cloudflare's proxy), is then checked with TXT records the panel adds in
// the domain's zone at Cloudflare, when the token reaches an active zone
// that holds the domain. Each record is noted before it is added and
// removed after the check, passed or failed; records left by a crash or a
// restart are removed by the next sweep.

const (
	cloudflareChecksPerHour = 10
	cloudflareMaxDomains    = 100
	// A leftover record that cannot be removed for this long is forgotten.
	cloudflareGiveUp = 7 * 24 * time.Hour
)

type cloudflareState struct {
	mu sync.Mutex
	// live holds the noted records that a running job removes itself.
	live map[int64]bool
	// sweep lets one sweep run at a time.
	sweep sync.Mutex
}

// planChecks picks the names a domain's certificate covers and how the CA
// checks them: over HTTP when the domain points here; otherwise over DNS,
// at Cloudflare when the account's token reaches the domain's zone there,
// or in the zone on this server for a wildcard.
func (s *Server) planChecks(ctx context.Context, account, domain string, wildcard bool, is *acmeissue.Issuer) ([]string, error) {
	var cf *cfDNS
	if wildcard || s.pointsHere(ctx, domain) != nil {
		var err error
		if cf, err = s.cloudflareDNS(ctx, account, domain); err != nil {
			return nil, err
		}
	}
	switch {
	case cf != nil:
		is.DNS, is.DNSWait = cf, cf.wait
		if wildcard {
			return []string{domain, "*." + domain}, nil
		}
		return s.cloudflareNames(ctx, domain), nil
	case wildcard:
		// Checked over DNS, so the names need no address yet: a site can
		// get its certificate before it moves here.
		is.DNS, is.DNSWait = agentDNS{s: s, account: account}, s.waitTXT
		return []string{domain, "*." + domain}, nil
	}
	return s.certNames(ctx, domain)
}

// cloudflareDNS returns a solver for domain when the account's token reaches
// an active Cloudflare zone that holds it, or nil. When the lookup fails
// (Cloudflare does not answer, or the token stopped working), a domain the
// token reached when it was saved fails with the reason; any other domain
// goes on the usual way.
func (s *Server) cloudflareDNS(ctx context.Context, account, domain string) (*cfDNS, error) {
	tok, ok, err := s.cfg.Auth.GetCloudflareToken(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("the account's Cloudflare token: %w", err)
	}
	if !ok {
		return nil, nil
	}
	c := s.cloudflareClient(tok.Token)
	zone, err := c.zoneFor(ctx, domain, nil)
	if err != nil {
		if slices.Contains(tok.Domains, domain) {
			return nil, err
		}
		return nil, nil
	}
	if zone == nil {
		return nil, nil
	}
	s.sweepCloudflare(ctx, account, c)
	return &cfDNS{s: s, c: c, account: account, zone: *zone, made: map[string][]*panelauth.ACMEDNSRecord{}}, nil
}

// cloudflareNames returns the domain with its www and mail names that go
// where the domain goes (through Cloudflare's proxy) or to this server. A
// name that points elsewhere may have its own CA rules (CAA) and could fail
// the whole order.
func (s *Server) cloudflareNames(ctx context.Context, domain string) []string {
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

// cfDNS publishes DNS-01 answers in a zone at Cloudflare. It adds records
// next to any that exist and removes only its own.
type cfDNS struct {
	s       *Server
	c       *cfClient
	account string
	zone    cfZone
	made    map[string][]*panelauth.ACMEDNSRecord
}

func (d *cfDNS) Present(ctx context.Context, domain string, values []string) error {
	name := "_acme-challenge." + domain
	if !strings.HasSuffix(name, "."+d.zone.Name) {
		return fmt.Errorf("%s is not in the Cloudflare zone %s", domain, d.zone.Name)
	}
	if slices.ContainsFunc(values, func(v string) bool { return !acmeValueRe.MatchString(v) }) {
		return errors.New("unusable check value")
	}
	for _, v := range values {
		rec := &panelauth.ACMEDNSRecord{Account: d.account, Provider: "cloudflare", ZoneID: d.zone.ID, Name: name, Content: v}
		var err error
		if rec.ID, err = d.s.noteDNSRecord(ctx, *rec); err != nil {
			return err
		}
		d.made[name] = append(d.made[name], rec)
		if rec.RecordID, err = d.c.addTXT(ctx, d.zone.ID, name, v); err != nil {
			return err
		}
		_ = d.s.cfg.Auth.SetACMEDNSRecordID(ctx, rec.ID, rec.RecordID)
	}
	return nil
}

func (d *cfDNS) CleanUp(ctx context.Context, domain string) error {
	name := "_acme-challenge." + domain
	var first error
	for _, rec := range d.made[name] {
		if err := d.s.dropDNSRecord(ctx, d.c, *rec); err != nil && first == nil {
			first = err
		}
		// From here on a sweep removes it, if it is still there.
		d.s.releaseDNSRecord(rec.ID)
	}
	delete(d.made, name)
	return first
}

func (d *cfDNS) wait(ctx context.Context, domain string, values []string) error {
	return d.s.waitPublicTXT(ctx, domain, values, true, "the domain's name servers must be Cloudflare's")
}

func (s *Server) noteDNSRecord(ctx context.Context, r panelauth.ACMEDNSRecord) (int64, error) {
	s.cloudflare.mu.Lock()
	defer s.cloudflare.mu.Unlock()
	id, err := s.cfg.Auth.AddACMEDNSRecord(ctx, r)
	if err != nil {
		return 0, err
	}
	if s.cloudflare.live == nil {
		s.cloudflare.live = map[int64]bool{}
	}
	s.cloudflare.live[id] = true
	return id, nil
}

func (s *Server) releaseDNSRecord(id int64) {
	s.cloudflare.mu.Lock()
	delete(s.cloudflare.live, id)
	s.cloudflare.mu.Unlock()
}

// leftoverDNSRecords lists the noted records that no running job will
// remove: those of a job that stopped early or could not remove them.
func (s *Server) leftoverDNSRecords(ctx context.Context, account string) ([]panelauth.ACMEDNSRecord, error) {
	s.cloudflare.mu.Lock()
	defer s.cloudflare.mu.Unlock()
	recs, err := s.cfg.Auth.ListACMEDNSRecords(ctx, account)
	return slices.DeleteFunc(recs, func(r panelauth.ACMEDNSRecord) bool { return s.cloudflare.live[r.ID] }), err
}

// dropDNSRecord removes a noted record at Cloudflare, then forgets it. A
// record without an ID may or may not have been added; it is looked up by
// its value, which belongs to one check only.
func (s *Server) dropDNSRecord(ctx context.Context, c *cfClient, r panelauth.ACMEDNSRecord) error {
	if r.RecordID != "" {
		if err := c.deleteRecord(ctx, r.ZoneID, r.RecordID); err != nil {
			return err
		}
	} else if acmeValueRe.MatchString(r.Content) {
		recs, err := c.txtRecords(ctx, r.ZoneID, r.Name)
		if err != nil {
			return err
		}
		for _, x := range recs {
			if txtValue(x.Content) != r.Content {
				continue
			}
			if err := c.deleteRecord(ctx, r.ZoneID, x.ID); err != nil {
				return err
			}
		}
	}
	return s.cfg.Auth.DeleteACMEDNSRecord(ctx, r.ID)
}

// sweepCloudflare removes the account's leftover records at Cloudflare with
// c, and returns the names it could not remove. It takes at most half a
// minute; what is left waits for the next sweep.
func (s *Server) sweepCloudflare(ctx context.Context, account string, c *cfClient) []string {
	s.cloudflare.sweep.Lock()
	defer s.cloudflare.sweep.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	left := []string{}
	recs, err := s.leftoverDNSRecords(ctx, account)
	if err != nil {
		return left
	}
	for _, r := range recs {
		if r.Provider != "cloudflare" {
			continue
		}
		if err := s.dropDNSRecord(ctx, c, r); err != nil {
			if time.Since(time.Unix(r.Created, 0)) > cloudflareGiveUp {
				_ = s.cfg.Auth.DeleteACMEDNSRecord(ctx, r.ID)
			}
			if !slices.Contains(left, r.Name) {
				left = append(left, r.Name)
			}
		}
	}
	return left
}

// sweepLeftoverDNS removes the leftover records of every account. Without
// the account's token they can no longer be removed, and are forgotten.
func (s *Server) sweepLeftoverDNS(ctx context.Context) {
	recs, err := s.leftoverDNSRecords(ctx, "")
	if err != nil {
		return
	}
	done := map[string]bool{}
	for _, r := range recs {
		if done[r.Account] || ctx.Err() != nil {
			continue
		}
		done[r.Account] = true
		tok, ok, err := s.cfg.Auth.GetCloudflareToken(ctx, r.Account)
		switch {
		case err != nil:
		case ok:
			s.sweepCloudflare(ctx, r.Account, s.cloudflareClient(tok.Token))
		default:
			for _, x := range recs {
				if x.Account == r.Account {
					_ = s.cfg.Auth.DeleteACMEDNSRecord(ctx, x.ID)
				}
			}
		}
	}
}

// forgetCloudflare removes what interrupted jobs left at Cloudflare, then
// the account's token and notes. It returns the names left behind.
func (s *Server) forgetCloudflare(ctx context.Context, account string) ([]string, error) {
	left := []string{}
	if tok, ok, err := s.cfg.Auth.GetCloudflareToken(ctx, account); err == nil && ok {
		left = s.sweepCloudflare(ctx, account, s.cloudflareClient(tok.Token))
	}
	if err := s.cfg.Auth.DeleteCloudflareToken(ctx, account); err != nil {
		return left, err
	}
	return left, s.cfg.Auth.DeleteACMEDNSRecords(ctx, account)
}

// cfRefused tells whether Cloudflare refused a request, as opposed to not
// answering or being busy.
func cfRefused(err error) bool {
	var ce *cfError
	return errors.As(err, &ce) && ce.Status >= 400 && ce.Status < 500 && ce.Status != http.StatusTooManyRequests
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

// cloudflareCoverage finds the account's domains that lie in active zones
// the token can see and read the records of, and those zones. At most
// cloudflareMaxDomains domains are looked at.
func (s *Server) cloudflareCoverage(ctx context.Context, c *cfClient, acct panelauth.ManagedAccount) ([]string, []string, error) {
	zones, domains := []string{}, []string{}
	cache := map[string]*cfZone{}
	readable := map[string]bool{}
	names := accountDomainNames(acct)
	for _, d := range names[:min(len(names), cloudflareMaxDomains)] {
		z, err := c.zoneFor(ctx, d, cache)
		if err != nil {
			return nil, nil, err
		}
		if z == nil {
			continue
		}
		ok, seen := readable[z.ID]
		if !seen {
			// Zone > DNS > Edit can read records too; a token that only
			// sees zones cannot.
			_, err := c.txtRecords(ctx, z.ID, "_acme-challenge."+z.Name)
			if err != nil && !cfRefused(err) {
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

func cloudflareView(tok panelauth.CloudflareToken, set bool) map[string]any {
	if !set {
		tok = panelauth.CloudflareToken{Zones: []string{}, Domains: []string{}}
	}
	return map[string]any{"ok": true, "set": set, "zones": tok.Zones, "domains": tok.Domains, "updated_at": tok.UpdatedAt}
}

// GET /api/v1/ssl/cloudflare?account=NAME
func (s *Server) handleGetCloudflare(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	tok, set, err := s.cfg.Auth.GetCloudflareToken(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the Cloudflare token")
		return
	}
	writeJSON(w, http.StatusOK, cloudflareView(tok, set))
}

// POST /api/v1/ssl/cloudflare {account, token} checks a token with
// Cloudflare and saves it; {account, remove: true} removes it.
func (s *Server) handleSetCloudflare(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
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
	if body.Remove {
		left, err := s.forgetCloudflare(ctx, acct.Account)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not remove the Cloudflare token")
			return
		}
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ssl-cloudflare-remove", acct.Account, ip, "ok")
		out := cloudflareView(panelauth.CloudflareToken{}, false)
		out["left_behind"] = left
		writeJSON(w, http.StatusOK, out)
		return
	}
	if msg := checkCloudflareToken(token); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	old, hadOld, err := s.cfg.Auth.GetCloudflareToken(ctx, acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the Cloudflare token")
		return
	}
	// Each check calls Cloudflare from this server's address, so every
	// attempt counts, whatever came of it.
	n, err := s.cfg.Auth.CountRecentAttempts(ctx, sess.Username, "ssl-cloudflare", time.Now().Add(-time.Hour))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the audit log")
		return
	}
	if n >= cloudflareChecksPerHour {
		writeErr(w, http.StatusTooManyRequests, "too many Cloudflare token checks; try again in an hour")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tok := panelauth.CloudflareToken{Token: token}
	tok.Zones, tok.Domains, err = s.cloudflareCoverage(cctx, s.cloudflareClient(token), acct)
	fail := func(code int, status, msg string) {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ssl-cloudflare", acct.Account, ip, status)
		writeErr(w, code, msg)
	}
	const hint = "the token needs the permission Zone > DNS > Edit for the account's zones (and Zone > Zone > Read if that is not enough), and the zones must be active at Cloudflare"
	switch {
	case cfRefused(err):
		fail(http.StatusBadRequest, "denied", err.Error()+"; "+hint)
		return
	case err != nil:
		fail(http.StatusBadGateway, "failed", err.Error())
		return
	case len(tok.Domains) == 0:
		fail(http.StatusBadRequest, "denied", "the token reaches none of this account's domains at Cloudflare; "+hint)
		return
	}
	if err := s.cfg.Auth.SaveCloudflareToken(ctx, acct.Account, tok); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the Cloudflare token")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ssl-cloudflare", acct.Account, ip, "ok")
	left := []string{}
	if hadOld {
		// Records an interrupted job added with the old token.
		left = s.sweepCloudflare(cctx, acct.Account, s.cloudflareClient(old.Token))
	}
	tok.UpdatedAt = time.Now().Unix()
	out := cloudflareView(tok, true)
	out["left_behind"] = left
	writeJSON(w, http.StatusOK, out)
}
