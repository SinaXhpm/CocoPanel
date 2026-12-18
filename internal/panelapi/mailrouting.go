package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Email routing, as cPanel's: a domain's mail is handled here (local) or by
// another server (remote, such as Google Workspace). A remote domain is not
// a local mail domain, so mail sent from this server (website forms, other
// accounts) follows its MX instead of landing in an unused local mailbox.
// "auto", the default, follows the domain's MX and is checked every few
// hours; it changes nothing while DNS cannot tell.

// applyAccountChange sends an account-scoped agent request built for the
// account's next generation. A user action may take that generation at the
// same moment, so one conflict is retried with fresh state.
func (s *Server) applyAccountChange(ctx context.Context, account string, build func(acct panelauth.ManagedAccount, gen int64) any) error {
	return s.applyAccountChangeDetails(ctx, account, build, nil)
}

// applyAccountChangeDetails is applyAccountChange that also returns the
// agent's details.
func (s *Server) applyAccountChangeDetails(ctx context.Context, account string, build func(acct panelauth.ManagedAccount, gen int64) any, details *json.RawMessage) error {
	var err error
	for range 2 {
		var acct panelauth.ManagedAccount
		if acct, err = s.cfg.Auth.GetManagedAccount(ctx, account); err != nil {
			return err
		}
		gen := acct.Gen + 1
		var resp agentclient.Response
		if resp, err = s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, build(acct, gen)); err == nil {
			if details != nil {
				*details = resp.Details
			}
			acct.Gen = gen
			return s.cfg.Auth.UpsertManagedAccount(ctx, acct)
		}
	}
	return err
}

// accountDomainList returns an account's domains, main first.
func accountDomainList(acct panelauth.ManagedAccount) []string {
	out := []string{strings.ToLower(acct.Domain)}
	var extras []string
	_ = json.Unmarshal([]byte(acct.Domains), &extras)
	for _, d := range extras {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// detectRoute reads a domain's MX: local when its best MX points to this
// server (or it has none), remote when it points elsewhere. decided is
// false when DNS or this server's addresses cannot tell.
func (s *Server) detectRoute(ctx context.Context, domain string) (effective, note string, decided bool) {
	mxs, err := s.cfg.DoctorDNS.LookupMX(ctx, domain)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return "local", "no MX record: mail goes to the domain's own address", true
		}
		return "", "", false
	}
	if len(mxs) == 0 {
		return "local", "no MX record: mail goes to the domain's own address", true
	}
	local := s.cfg.LocalIPs()
	if len(local) == 0 {
		return "", "", false
	}
	sort.SliceStable(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })
	best := mxs[0].Pref
	first := strings.TrimSuffix(mxs[0].Host, ".")
	if first == "" {
		return "remote", "the domain accepts no mail (null MX)", true
	}
	for _, mx := range mxs {
		if mx.Pref != best {
			break
		}
		host := strings.TrimSuffix(mx.Host, ".")
		addrs, err := s.cfg.DoctorDNS.LookupHost(ctx, host)
		if err != nil {
			return "", "", false
		}
		for _, a := range addrs {
			if ip, err := netip.ParseAddr(a); err == nil && slices.Contains(local, ip.Unmap()) {
				return "local", "MX " + host + " points to this server", true
			}
		}
	}
	return "remote", "MX " + first + " points to another server", true
}

// applyRoute decides a domain's route for its mode and tells the agent
// when the result changed.
func (s *Server) applyRoute(ctx context.Context, r panelauth.MailRoute, now time.Time) (panelauth.MailRoute, error) {
	want := r.Effective
	switch r.Mode {
	case "local", "remote":
		want, r.Note = r.Mode, ""
	default:
		if eff, note, ok := s.detectRoute(ctx, r.Domain); ok {
			want, r.Note = eff, note
		}
		r.CheckedAt = now.Unix()
	}
	if want != r.Effective || r.Effective == "" {
		err := s.applyAccountChange(ctx, r.Account, func(acct panelauth.ManagedAccount, gen int64) any {
			return agentclient.ConfigureMailRoutingRequest{
				Action: "configure-mail-routing", Account: acct.Account, Owner: acct.Owner,
				Domain: r.Domain, Remote: want == "remote", Generation: gen,
			}
		})
		if err != nil {
			return r, err
		}
		r.Effective = want
	}
	return r, s.cfg.Auth.SaveMailRoute(ctx, r)
}

// refreshMailRoutes re-checks every "auto" domain and forgets routes of
// domains that are gone.
func (s *Server) refreshMailRoutes(ctx context.Context, now time.Time) {
	if s.agentReady() != nil {
		return
	}
	accts, err := s.cfg.Auth.ListManagedAccounts(ctx, panelauth.RoleAdmin, "")
	if err != nil {
		return
	}
	live := map[string]bool{}
	for _, acct := range accts {
		for _, d := range accountDomainList(acct) {
			live[d] = true
			if ctx.Err() != nil {
				return
			}
			r, ok, err := s.cfg.Auth.GetMailRoute(ctx, d)
			if err != nil {
				continue
			}
			if !ok || r.Account != acct.Account {
				r = panelauth.DefaultMailRoute(d, acct.Account)
			}
			if r.Mode == "auto" {
				_, _ = s.applyRoute(ctx, r, now)
			}
		}
	}
	if routes, err := s.cfg.Auth.ListMailRoutes(ctx); err == nil {
		for _, r := range routes {
			if !live[r.Domain] {
				_ = s.cfg.Auth.DeleteMailRoute(ctx, r.Domain)
			}
		}
	}
}

// GET /api/v1/email/routing?account=NAME
func (s *Server) handleGetMailRouting(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	out := []panelauth.MailRoute{}
	for _, d := range accountDomainList(acct) {
		rt, found, err := s.cfg.Auth.GetMailRoute(r.Context(), d)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read the mail routes")
			return
		}
		if !found || rt.Account != acct.Account {
			rt = panelauth.DefaultMailRoute(d, acct.Account)
		}
		out = append(out, rt)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "routes": out})
}

// POST /api/v1/email/routing {account, domain, mode: auto|local|remote}
func (s *Server) handleSetMailRouting(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Domain  string `json:"domain"`
		Mode    string `json:"mode"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(body.Domain)), ".")
	if !slices.Contains(accountDomainList(acct), domain) {
		writeErr(w, http.StatusBadRequest, "the domain does not belong to this account")
		return
	}
	switch body.Mode {
	case "auto", "local", "remote":
	default:
		writeErr(w, http.StatusBadRequest, "mode must be auto, local or remote")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	rt, found, err := s.cfg.Auth.GetMailRoute(r.Context(), domain)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the mail route")
		return
	}
	if !found || rt.Account != acct.Account {
		rt = panelauth.DefaultMailRoute(domain, acct.Account)
	}
	rt.Mode = body.Mode
	rt, err = s.applyRoute(r.Context(), rt, time.Now())
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-routing", domain, ip, "failed")
		writeErr(w, http.StatusBadGateway, "the server refused the change: "+err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "mail-routing", domain, ip, "ok "+rt.Mode+" -> "+rt.Effective)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "route": rt})
}
