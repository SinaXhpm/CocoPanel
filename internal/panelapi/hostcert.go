package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/acmeissue"
	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The server's own certificate covers its hostname and the panel's
// addresses. The agent installs it for the management web server (ports
// 2083 and 2087), and for Postfix and Dovecot on mail hostnames without a
// certificate of their own. It is issued over HTTP-01 and renewed like a
// domain's certificate; the first one comes by itself once automatic
// certificates are on and the hostname points here.

// hostJob is the server certificate's key among the running jobs; domain
// names cannot contain underscores.
const hostJob = "__host__"

const maxHostExtraNames = 10

// validHostName accepts a lowercase DNS name with at least two labels that
// is not an IP address.
func validHostName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// serverFQDN asks the agent for the server's full hostname.
func (s *Server) serverFQDN(ctx context.Context) (string, error) {
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.HostRequest{Action: "host-health", Owner: "root", Generation: 1})
	if err != nil {
		return "", err
	}
	var h struct {
		FQDN     string `json:"fqdn"`
		Hostname string `json:"hostname"`
	}
	_ = json.Unmarshal(resp.Details, &h)
	name := strings.ToLower(h.FQDN)
	if name == "" {
		name = strings.ToLower(h.Hostname)
	}
	if !validHostName(name) {
		return "", fmt.Errorf("the server's hostname %q is not a full domain name; set one with: hostnamectl set-hostname server.example.com", name)
	}
	return name, nil
}

// hostNames returns the names for the server certificate: the hostname
// first, then the admin's extra names, keeping those that point here.
func (s *Server) hostNames(ctx context.Context, extra []string) (names, skipped []string, err error) {
	fqdn, err := s.serverFQDN(ctx)
	if err != nil {
		return nil, nil, err
	}
	var first error
	for _, n := range append([]string{fqdn}, extra...) {
		if slices.Contains(names, n) || slices.Contains(skipped, n) {
			continue
		}
		if err := s.pointsHere(ctx, n); err != nil {
			skipped = append(skipped, n)
			if first == nil {
				first = err
			}
			continue
		}
		names = append(names, n)
	}
	if len(names) == 0 {
		return nil, skipped, first
	}
	return names, skipped, nil
}

// issueHostCert gets the server certificate and has the agent install it.
// The returned record carries the generation used, also on failure.
func (s *Server) issueHostCert(ctx context.Context, h panelauth.HostCert) (panelauth.HostCert, error) {
	st, err := s.cfg.Auth.GetACMESettings(ctx)
	if err != nil {
		return h, err
	}
	names, skipped, err := s.hostNames(ctx, h.Extra)
	h.Skipped = skipped
	if err != nil {
		return h, err
	}
	accts, err := s.acmeAccounts(ctx, st)
	if err != nil {
		return h, err
	}
	is := &acmeissue.Issuer{ChallengeDir: s.cfg.ACMEChallengeDir, HTTPClient: s.cfg.ACMEHTTPClient}
	cert, _, err := is.IssueFirst(ctx, accts, names)
	if err != nil {
		return h, err
	}
	// The agent journals a request before running it, so every request
	// needs a new generation, even after a failure. The clock keeps it
	// ahead of the agent's journal if the panel's database is restored.
	h.Gen = max(h.Gen+1, time.Now().Unix())
	if _, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.InstallHostCertificateRequest{
		Action: "install-host-certificate", Owner: "root",
		CertPEM: cert.CertPEM, KeyPEM: cert.KeyPEM, Generation: h.Gen,
	}); err != nil {
		return h, fmt.Errorf("the certificate was issued but not installed: %w", err)
	}
	var rec panelauth.TLSCert
	s.fillCertTimes(ctx, &rec, cert)
	h.CA, h.Names, h.State, h.LastError = cert.CA, cert.Names, "ok", ""
	h.NotBefore, h.NotAfter, h.RenewAt, h.CertID = rec.NotBefore, rec.NotAfter, rec.RenewAt, rec.CertID
	return h, nil
}

// lockJob marks a certificate job as running; false when it already is.
func (s *Server) lockJob(key string) bool {
	s.certs.mu.Lock()
	defer s.certs.mu.Unlock()
	if s.certs.busy == nil {
		s.certs.busy = map[string]bool{}
	}
	if s.certs.busy[key] {
		return false
	}
	s.certs.busy[key] = true
	return true
}

func (s *Server) jobBusy(key string) bool {
	s.certs.mu.Lock()
	defer s.certs.mu.Unlock()
	return s.certs.busy[key]
}

func (s *Server) unlockJob(key string) {
	s.certs.mu.Lock()
	delete(s.certs.busy, key)
	s.certs.mu.Unlock()
}

// runHostIssue issues and installs the server certificate, and records the
// result. The certificate in place stays until a new one is installed.
func (s *Server) runHostIssue(actor string) {
	if !s.lockJob(hostJob) {
		return
	}
	defer s.unlockJob(hostJob)
	ctx, cancel := context.WithTimeout(context.Background(), certJobTimeout)
	defer cancel()
	prev, err := s.cfg.Auth.GetHostCert(ctx)
	if err != nil {
		return
	}
	mark := prev
	mark.State, mark.LastError = "issuing", ""
	_ = s.cfg.Auth.SaveHostCert(ctx, mark)

	next, err := s.issueHostCert(ctx, prev)
	if err != nil {
		failed := prev
		failed.Gen, failed.Skipped = next.Gen, next.Skipped
		failed.State, failed.LastError = "failed", truncate(err.Error(), 500)
		failed.RenewAt = time.Now().Add(certRetryAfter).Unix()
		next = failed
	}
	// The admin may have changed the extra names meanwhile.
	if cur, err := s.cfg.Auth.GetHostCert(ctx); err == nil {
		next.Extra = cur.Extra
	}
	_ = s.cfg.Auth.SaveHostCert(ctx, next)
	result := "ok"
	if next.State != "ok" {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(ctx, actor, "system", "ssl-host-issue", strings.Join(next.Names, ","), "", result)
}

// renewHost issues the first server certificate, and renews it when due.
func (s *Server) renewHost(ctx context.Context, now time.Time) {
	if !s.acmeOn(ctx) || s.agentReady() != nil {
		return
	}
	h, err := s.cfg.Auth.GetHostCert(ctx)
	if err != nil {
		return
	}
	if h.State == "ok" && h.CertID != "" {
		if ca, ok := acmeissue.Lookup(s.acmeCatalog(), h.CA); ok {
			if w, ok, err := acmeissue.RenewalWindow(ctx, s.cfg.ACMEHTTPClient, ca.Directory, h.CertID); err == nil && ok && w.End.Unix() <= h.RenewAt {
				h.RenewAt = acmeissue.RenewAt(time.Unix(h.NotBefore, 0), time.Unix(h.NotAfter, 0), &w).Unix()
				_ = s.cfg.Auth.SaveHostCert(ctx, h)
			}
		}
	}
	if now.Unix() >= h.RenewAt {
		s.runHostIssue("system")
	}
}

// GET /api/v1/ssl/host (admin)
func (s *Server) handleGetHostCert(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	h, err := s.cfg.Auth.GetHostCert(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the server certificate")
		return
	}
	out := map[string]any{"ok": true, "auto": s.acmeOn(r.Context()), "certificate": h}
	if s.agentReady() == nil {
		if name, err := s.serverFQDN(r.Context()); err == nil {
			out["hostname"] = name
		} else {
			out["hostname_error"] = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/ssl/host {extra_names} (admin)
func (s *Server) handleSetHostCert(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Extra []string `json:"extra_names"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	extra := []string{}
	for _, n := range body.Extra {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n == "" || slices.Contains(extra, n) {
			continue
		}
		if !validHostName(n) {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("%q is not a host name such as panel.example.com", n))
			return
		}
		extra = append(extra, n)
	}
	if len(extra) > maxHostExtraNames {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("at most %d extra names", maxHostExtraNames))
		return
	}
	h, err := s.cfg.Auth.GetHostCert(r.Context())
	if err == nil {
		h.Extra = extra
		err = s.cfg.Auth.SaveHostCert(r.Context(), h)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the server certificate settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "ssl-host-settings", strings.Join(extra, ","), peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "extra_names": extra})
}

// POST /api/v1/ssl/host/issue (admin)
func (s *Server) handleIssueHostCert(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if !s.acmeOn(r.Context()) {
		writeErr(w, http.StatusConflict, "automatic certificates are turned off; turn them on in the SSL settings")
		return
	}
	h, err := s.cfg.Auth.GetHostCert(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the server certificate")
		return
	}
	// CAs limit repeated certificates for the same names.
	covered := !slices.ContainsFunc(h.Extra, func(n string) bool {
		return !slices.Contains(h.Names, n) && !slices.Contains(h.Skipped, n)
	})
	if h.State == "ok" && covered && time.Since(time.Unix(h.NotBefore, 0)) < certMinAge {
		writeErr(w, http.StatusConflict, errCertFresh.Error())
		return
	}
	if s.jobBusy(hostJob) {
		writeErr(w, http.StatusConflict, "the server certificate is already being issued")
		return
	}
	s.certs.wg.Go(func() { s.runHostIssue(sess.Username) })
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "ssl-host-request", "", peerIP(r).String(), "ok")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "state": "issuing"})
}
