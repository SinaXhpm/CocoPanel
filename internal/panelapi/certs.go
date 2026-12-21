package panelapi

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Automatic certificates: the panel runs the ACME client as its own
// unprivileged user, writes HTTP-01 answers into a folder the front web
// server serves for every domain, and hands the new certificate to the agent
// with the same install-tls-certificate action a manual upload uses.
// Wildcard certificates are checked over DNS instead (DNS-01): the agent
// puts the answer into the domain's zone on this server's PowerDNS, or the
// panel adds it at Cloudflare (certs_cloudflare.go).

const (
	certRetryAfter  = 12 * time.Hour
	certWarnBefore  = 14 * 24 * time.Hour
	certJobTimeout  = 10 * time.Minute
	certCheckPeriod = 6 * time.Hour
	// CAs limit orders per ACME account, and all tenants share this
	// server's account: one user may ask for this many certificates an hour,
	// and a working certificate is not replaced again within a day.
	certRequestsPerHour = 10
	certMinAge          = 24 * time.Hour
)

var (
	errCertTooMany = errors.New("too many certificate requests; try again in an hour")
	errCertFresh   = errors.New("this certificate was issued less than a day ago")
	errCertBusy    = errors.New("a certificate for this domain is already being issued")
)

// requestIssue starts a job on a user's behalf, within the limits above.
// wildcard asks for *.<domain> too; renewals keep that choice.
func (s *Server) requestIssue(ctx context.Context, sess panelauth.Session, ip, account, domain string, wildcard bool) error {
	domain = strings.ToLower(domain)
	n, err := s.cfg.Auth.CountRecentAudit(ctx, sess.Username, "ssl-request", time.Now().Add(-time.Hour))
	if err != nil {
		return err
	}
	if n >= certRequestsPerHour {
		return errCertTooMany
	}
	c, ok, _ := s.cfg.Auth.GetTLSCert(ctx, domain)
	if ok && c.Source == "acme" && c.State == "ok" && c.Wildcard == wildcard &&
		time.Since(time.Unix(c.NotBefore, 0)) < certMinAge {
		return errCertFresh
	}
	if s.jobBusy(domain) {
		return errCertBusy
	}
	if !ok {
		c = panelauth.TLSCert{Domain: domain, Account: account, Source: "acme", State: "none"}
	}
	if c.Wildcard != wildcard {
		c.Wildcard = wildcard
		if err := s.cfg.Auth.SaveTLSCert(ctx, c); err != nil {
			return err
		}
	}
	if !s.startIssue(account, domain, sess.Username) {
		return errCertBusy
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ssl-request", domain, ip, "ok")
	return nil
}

type certJobs struct {
	mu   sync.Mutex
	busy map[string]bool
	wg   sync.WaitGroup
	// keyMu keeps two jobs from creating two accounts at one CA.
	keyMu sync.Mutex
}

func (s *Server) acmeCatalog() []acmeissue.CA {
	if s.cfg.ACMECatalog != nil {
		return s.cfg.ACMECatalog
	}
	return acmeissue.Catalog
}

// acmeOn tells whether automatic certificates are set up and turned on.
func (s *Server) acmeOn(ctx context.Context) bool {
	if s.cfg.ACMEChallengeDir == "" {
		return false
	}
	st, err := s.cfg.Auth.GetACMESettings(ctx)
	return err == nil && st.Enabled
}

// pointsHere tells, with a plain reason, whether every address of name in
// DNS belongs to this server. The CA checks names over HTTP, so a name that
// points elsewhere would fail the whole order.
func (s *Server) pointsHere(ctx context.Context, name string) error {
	local := s.serverIPs(ctx)
	addrs, err := s.cfg.DoctorDNS.LookupHost(ctx, name)
	here, elsewhere := 0, ""
	for _, a := range addrs {
		ip, perr := netip.ParseAddr(a)
		if perr == nil && (len(local) == 0 || slices.Contains(local, ip.Unmap())) {
			here++
		} else if elsewhere == "" {
			elsewhere = a
		}
	}
	switch {
	case err == nil && here > 0 && elsewhere == "":
		return nil
	case err != nil || len(addrs) == 0:
		return fmt.Errorf("%s has no address in DNS yet; point it to this server and try again", name)
	default:
		return fmt.Errorf("%s points to %s, not to this server; update its DNS and try again", name, elsewhere)
	}
}

// certNames returns the domain and its www and service names that point to
// this server; all but the domain itself are optional.
func (s *Server) certNames(ctx context.Context, domain string) ([]string, error) {
	var out []string
	for i, name := range []string{domain, "www." + domain, "mail." + domain, "webmail." + domain, "cpanel." + domain, "whm." + domain} {
		if err := s.pointsHere(ctx, name); err != nil {
			if i == 0 {
				return nil, err
			}
			continue
		}
		out = append(out, name)
	}
	return out, nil
}

// agentDNS publishes DNS-01 answers in the account's DNS zone on this
// server, through the agent.
type agentDNS struct {
	s       *Server
	account string
}

func (a agentDNS) Present(ctx context.Context, domain string, values []string) error {
	return a.s.setChallenge(ctx, a.account, domain, values)
}

func (a agentDNS) CleanUp(ctx context.Context, domain string) error {
	return a.s.setChallenge(ctx, a.account, domain, []string{})
}

func (s *Server) setChallenge(ctx context.Context, account, domain string, values []string) error {
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
	if err != nil {
		return err
	}
	// A temporary record: the agent does not journal it, so the generation
	// is only informative.
	_, err = s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.SetAcmeChallengeRequest{
		Action: "set-acme-challenge", Account: acct.Account, Owner: acct.Owner,
		Domain: domain, Values: values, Generation: acct.Gen,
	})
	return err
}

// waitTXT returns once public DNS shows every value at
// _acme-challenge.<domain>. CAs limit failed checks, so a record nobody can
// see is reported here instead of at the CA.
func (s *Server) waitTXT(ctx context.Context, domain string, values []string) error {
	return s.waitPublicTXT(ctx, domain, values, false, "the domain's name servers must be this server's")
}

// waitPublicTXT is waitTXT with the hint given when the record does not
// show. settle waits a little before the first lookup: a record at an
// outside DNS host takes a few seconds to reach all its servers, and a
// resolver that asks too early remembers "no such name" for a long time.
func (s *Server) waitPublicTXT(ctx context.Context, domain string, values []string, settle bool, hint string) error {
	wait := s.cfg.ACMEDNSWait
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	poll := min(5*time.Second, wait/10)
	deadline := time.Now().Add(wait)
	next := time.Duration(0)
	if settle {
		next = 2 * poll
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(next):
		}
		next = poll
		got, _ := s.cfg.DoctorDNS.LookupTXT(ctx, "_acme-challenge."+domain)
		if !slices.ContainsFunc(values, func(v string) bool { return !slices.Contains(got, v) }) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("public DNS does not show the check record yet; " + hint)
		}
	}
}

// acmeAccounts returns this server's account at each CA, in the admin's
// order, creating account keys on first use.
func (s *Server) acmeAccounts(ctx context.Context, st panelauth.ACMESettings) ([]acmeissue.Account, error) {
	s.certs.keyMu.Lock()
	defer s.certs.keyMu.Unlock()
	var out []acmeissue.Account
	for _, id := range st.Order {
		ca, ok := acmeissue.Lookup(s.acmeCatalog(), id)
		if !ok {
			continue
		}
		keyPEM, err := s.cfg.Auth.GetACMEAccountKey(ctx, id)
		if err != nil {
			return nil, err
		}
		var acct acmeissue.Account
		if keyPEM == "" {
			key, pemText, err := acmeissue.NewAccountKey()
			if err != nil {
				return nil, err
			}
			if err := s.cfg.Auth.SaveACMEAccountKey(ctx, id, pemText); err != nil {
				return nil, err
			}
			acct.Key = key
		} else if acct.Key, err = acmeissue.ParseAccountKey(keyPEM); err != nil {
			return nil, err
		}
		acct.CA = ca
		if k, ok := st.EAB[id]; ok {
			acct.EAB = &acmeissue.EAB{KID: k.KID, HMACKey: k.HMACKey}
		}
		out = append(out, acct)
	}
	return out, nil
}

// installCert sends a certificate to the agent. A user action may take the
// account's next generation at the same moment, so one conflict is retried
// with fresh state.
func (s *Server) installCert(ctx context.Context, account, domain, certPEM, keyPEM string) error {
	var err error
	for range 2 {
		var acct panelauth.ManagedAccount
		if acct, err = s.cfg.Auth.GetManagedAccount(ctx, account); err != nil {
			return err
		}
		gen := acct.Gen + 1
		_, err = s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.InstallTLSRequest{
			Action: "install-tls-certificate", Account: acct.Account, Owner: acct.Owner,
			Domain: domain, CertPEM: certPEM, KeyPEM: keyPEM, Generation: gen,
		})
		if err == nil {
			acct.Gen = gen
			return s.cfg.Auth.UpsertManagedAccount(ctx, acct)
		}
	}
	return err
}

// issueCert gets a certificate for one domain and installs it. The old
// certificate stays in place until the new one is installed.
func (s *Server) issueCert(ctx context.Context, account, domain string, wildcard bool) (panelauth.TLSCert, error) {
	rec := panelauth.TLSCert{Domain: domain, Account: account, Source: "acme", Wildcard: wildcard}
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
	if err != nil || !domainBelongsToAccount(acct, domain) {
		return rec, errors.New("the domain does not belong to this account")
	}
	st, err := s.cfg.Auth.GetACMESettings(ctx)
	if err != nil {
		return rec, err
	}
	is := &acmeissue.Issuer{ChallengeDir: s.cfg.ACMEChallengeDir, HTTPClient: s.cfg.ACMEHTTPClient}
	names, err := s.planChecks(ctx, account, domain, wildcard, is)
	if err != nil {
		return rec, err
	}
	accts, err := s.acmeAccounts(ctx, st)
	if err != nil {
		return rec, err
	}
	cert, _, err := is.IssueFirst(ctx, accts, names)
	if err != nil {
		return rec, err
	}
	if err := s.installCert(ctx, account, domain, cert.CertPEM, cert.KeyPEM); err != nil {
		return rec, fmt.Errorf("the certificate was issued but not installed: %w", err)
	}
	s.fillCertTimes(ctx, &rec, cert)
	rec.CA, rec.Names, rec.State = cert.CA, cert.Names, "ok"
	return rec, nil
}

// fillCertTimes records a new certificate's dates, its ID for renewal hints,
// and when to renew it.
func (s *Server) fillCertTimes(ctx context.Context, rec *panelauth.TLSCert, cert *acmeissue.Certificate) {
	rec.NotBefore, rec.NotAfter = cert.NotBefore.Unix(), cert.NotAfter.Unix()
	rec.CertID, _ = acmeissue.CertID(cert.Leaf)
	var window *acmeissue.Window
	if ca, ok := acmeissue.Lookup(s.acmeCatalog(), cert.CA); ok && rec.CertID != "" {
		if w, ok, err := acmeissue.RenewalWindow(ctx, s.cfg.ACMEHTTPClient, ca.Directory, rec.CertID); err == nil && ok {
			window = &w
		}
	}
	rec.RenewAt = acmeissue.RenewAt(cert.NotBefore, cert.NotAfter, window).Unix()
}

// runIssue runs one certificate job and records the result. It returns
// false when a job for the domain is already running.
func (s *Server) runIssue(account, domain, actor string) bool {
	domain = strings.ToLower(domain)
	s.certs.mu.Lock()
	if s.certs.busy == nil {
		s.certs.busy = map[string]bool{}
	}
	if s.certs.busy[domain] {
		s.certs.mu.Unlock()
		return false
	}
	s.certs.busy[domain] = true
	s.certs.mu.Unlock()
	defer func() {
		s.certs.mu.Lock()
		delete(s.certs.busy, domain)
		s.certs.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), certJobTimeout)
	defer cancel()
	prev, _, _ := s.cfg.Auth.GetTLSCert(ctx, domain)
	mark := prev
	mark.Domain, mark.Account, mark.State, mark.LastError = domain, account, "issuing", ""
	if mark.Source == "" {
		mark.Source = "acme"
	}
	_ = s.cfg.Auth.SaveTLSCert(ctx, mark)

	rec, err := s.issueCert(ctx, account, domain, prev.Wildcard)
	if err != nil {
		// Keep what is installed; try again later.
		failed := prev
		failed.Domain, failed.Account, failed.State = domain, account, "failed"
		if failed.Source == "" {
			failed.Source = "acme"
		}
		failed.LastError = truncate(err.Error(), 500)
		failed.RenewAt = time.Now().Add(certRetryAfter).Unix()
		_ = s.cfg.Auth.SaveTLSCert(ctx, failed)
		_ = s.cfg.Auth.AppendAudit(ctx, actor, "system", "ssl-issue", domain, "", "failed")
		return true
	}
	_ = s.cfg.Auth.SaveTLSCert(ctx, rec)
	_ = s.cfg.Auth.AppendAudit(ctx, actor, "system", "ssl-issue", domain, "", "ok")
	return true
}

// startIssue runs a certificate job in the background.
func (s *Server) startIssue(account, domain, actor string) bool {
	domain = strings.ToLower(domain)
	s.certs.mu.Lock()
	busy := s.certs.busy[domain]
	s.certs.mu.Unlock()
	if busy {
		return false
	}
	s.certs.wg.Go(func() { s.runIssue(account, domain, actor) })
	return true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// RunCertRenewals renews certificates in the background until ctx ends.
func (s *Server) RunCertRenewals(ctx context.Context) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.renewDue(ctx, time.Now())
		s.refreshMailRoutes(ctx, time.Now())
		s.refreshAddressMail(ctx, time.Now())
		t.Reset(certCheckPeriod)
	}
}

// renewDue renews what is due, one domain at a time, warns about
// certificates close to expiry, and forgets domains that are gone.
func (s *Server) renewDue(ctx context.Context, now time.Time) {
	certs, err := s.cfg.Auth.ListTLSCerts(ctx, "")
	if err != nil {
		return
	}
	on := s.acmeOn(ctx)
	for _, c := range certs {
		if ctx.Err() != nil {
			return
		}
		acct, err := s.cfg.Auth.GetManagedAccount(ctx, c.Account)
		if err != nil || !domainBelongsToAccount(acct, c.Domain) {
			_ = s.cfg.Auth.DeleteTLSCert(ctx, c.Domain)
			continue
		}
		if c.NotAfter > 0 && !c.Warned && time.Unix(c.NotAfter, 0).Sub(now) < certWarnBefore {
			c.Warned = true
			_ = s.cfg.Auth.SaveTLSCert(ctx, c)
			_ = s.cfg.Auth.AppendAudit(ctx, "system", "system", "ssl-expiring", c.Domain, "",
				"expires "+time.Unix(c.NotAfter, 0).UTC().Format(time.DateOnly))
		}
		if c.Source != "acme" || !on || acct.Suspended {
			continue
		}
		// The CA may move the renewal window earlier, for example before
		// revoking certificates. Pick a new time only when the planned one
		// is past the new window's end; re-picking every time could only
		// push renewal later.
		if c.State == "ok" && c.CertID != "" {
			if ca, ok := acmeissue.Lookup(s.acmeCatalog(), c.CA); ok {
				if w, ok, err := acmeissue.RenewalWindow(ctx, s.cfg.ACMEHTTPClient, ca.Directory, c.CertID); err == nil && ok && w.End.Unix() <= c.RenewAt {
					c.RenewAt = acmeissue.RenewAt(time.Unix(c.NotBefore, 0), time.Unix(c.NotAfter, 0), &w).Unix()
					_ = s.cfg.Auth.SaveTLSCert(ctx, c)
				}
			}
		}
		// A job still running is skipped by runIssue; "issuing" left
		// behind by a restart must not block renewal for good.
		if now.Unix() >= c.RenewAt {
			s.runIssue(c.Account, c.Domain, "system")
		}
	}
	s.renewHost(ctx, now)
	s.sweepLeftoverDNS(ctx)
}

// recordCustomCert remembers an uploaded certificate, so it is not renewed
// automatically but its expiry is still watched.
func (s *Server) recordCustomCert(ctx context.Context, account, domain, certPEM string) {
	rec := panelauth.TLSCert{Domain: domain, Account: account, Source: "custom", State: "ok", Names: []string{}}
	if block, _ := pem.Decode([]byte(certPEM)); block != nil {
		if leaf, err := x509.ParseCertificate(block.Bytes); err == nil {
			rec.Names = leaf.DNSNames
			rec.NotBefore, rec.NotAfter = leaf.NotBefore.Unix(), leaf.NotAfter.Unix()
		}
	}
	_ = s.cfg.Auth.SaveTLSCert(ctx, rec)
}

// GET /api/v1/ssl?account=NAME
func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	recs, err := s.cfg.Auth.ListTLSCerts(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read certificates")
		return
	}
	byDomain := map[string]panelauth.TLSCert{}
	for _, c := range recs {
		byDomain[c.Domain] = c
	}
	domains := []string{strings.ToLower(acct.Domain)}
	var extras []string
	_ = json.Unmarshal([]byte(acct.Domains), &extras)
	for _, d := range extras {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" && !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	out := []panelauth.TLSCert{}
	for _, d := range domains {
		c, ok := byDomain[d]
		if !ok {
			c = panelauth.TLSCert{Domain: d, Account: acct.Account, State: "none", Names: []string{}}
		}
		out = append(out, c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auto": s.acmeOn(r.Context()), "certificates": out})
}

// POST /api/v1/ssl/issue {account, domain, wildcard}
func (s *Server) handleIssueCert(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string `json:"account"`
		Domain   string `json:"domain"`
		Wildcard bool   `json:"wildcard"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if !s.acmeOn(r.Context()) {
		writeErr(w, http.StatusConflict, "automatic certificates are turned off; an admin can turn them on in the SSL settings")
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(body.Domain)), ".")
	if !domainBelongsToAccount(acct, domain) {
		writeErr(w, http.StatusBadRequest, "the domain does not belong to this account")
		return
	}
	if acct.Suspended {
		writeErr(w, http.StatusConflict, "the account is suspended")
		return
	}
	if err := s.requestIssue(r.Context(), sess, peerIP(r).String(), acct.Account, domain, body.Wildcard); err != nil {
		code := http.StatusConflict
		if errors.Is(err, errCertTooMany) {
			code = http.StatusTooManyRequests
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "state": "issuing"})
}

type caView struct {
	acmeissue.CA
	EABSet bool `json:"eab_set"`
}

// GET /api/v1/ssl/settings (admin)
func (s *Server) handleGetACMESettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, err := s.cfg.Auth.GetACMESettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the SSL settings")
		return
	}
	cas := []caView{}
	for _, ca := range s.acmeCatalog() {
		_, set := st.EAB[ca.ID]
		cas = append(cas, caView{CA: ca, EABSet: set})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "enabled": st.Enabled, "order": st.Order, "cas": cas,
		"available": s.cfg.ACMEChallengeDir != "",
	})
}

// POST /api/v1/ssl/settings (admin)
// {enabled, order: [ca ids], eab: {ca: {kid, hmac_key}}, clear_eab: [ca ids]}
func (s *Server) handleSetACMESettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Enabled  bool                        `json:"enabled"`
		Order    []string                    `json:"order"`
		EAB      map[string]panelauth.EABKey `json:"eab"`
		ClearEAB []string                    `json:"clear_eab"`
	}
	if err := decodeJSON(r, 32<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid SSL settings")
		return
	}
	st, err := s.cfg.Auth.GetACMESettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the SSL settings")
		return
	}
	order := []string{}
	for _, id := range body.Order {
		if _, ok := acmeissue.Lookup(s.acmeCatalog(), id); !ok {
			writeErr(w, http.StatusBadRequest, "unknown certificate authority "+id)
			return
		}
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	if body.Enabled && len(order) == 0 {
		writeErr(w, http.StatusBadRequest, "choose at least one certificate authority")
		return
	}
	for _, id := range body.ClearEAB {
		delete(st.EAB, id)
	}
	for id, k := range body.EAB {
		if _, ok := acmeissue.Lookup(s.acmeCatalog(), id); !ok {
			writeErr(w, http.StatusBadRequest, "unknown certificate authority "+id)
			return
		}
		k.KID, k.HMACKey = strings.TrimSpace(k.KID), strings.TrimSpace(k.HMACKey)
		mac, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.HMACKey, "="))
		if k.KID == "" || len(k.KID) > 256 || len(k.HMACKey) > 512 || err != nil || len(mac) < 16 {
			writeErr(w, http.StatusBadRequest, "the EAB key for "+id+" is not valid: paste the KID and the HMAC key exactly as the CA shows them")
			return
		}
		st.EAB[id] = k
	}
	st.Enabled, st.Order = body.Enabled, order
	if err := s.cfg.Auth.SaveACMESettings(r.Context(), st); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the SSL settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "ssl-settings", strings.Join(order, ","), peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
