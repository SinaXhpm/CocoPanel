package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// DNS settings and automatic zones. A new account or domain gets a zone on
// this server's PowerDNS made from a template, as on cPanel: SOA and NS for
// the name servers set here, CAA for the certificate authorities the panel
// uses, and every record mail needs. Resellers may set their own name
// servers. Owners can sign their zones with DNSSEC and give the DS record
// to their registrar.

type dnsSettings struct {
	Nameservers []string `json:"nameservers"`
}

func dnsSettingsKey(owner string) string {
	if owner == "" {
		return "dns_settings"
	}
	return "dns_settings:" + owner
}

func (s *Server) readDNSSettings(ctx context.Context, owner string) (dnsSettings, error) {
	var st dnsSettings
	raw, err := s.cfg.Auth.GetMeta(ctx, dnsSettingsKey(owner))
	if err != nil || raw == "" {
		return st, err
	}
	return st, json.Unmarshal([]byte(raw), &st)
}

// nameserversFor returns a reseller's own name servers, else the server's.
func (s *Server) nameserversFor(ctx context.Context, owner string) []string {
	if owner != "" && owner != "root" {
		if st, err := s.readDNSSettings(ctx, owner); err == nil && len(st.Nameservers) > 0 {
			return st.Nameservers
		}
	}
	st, _ := s.readDNSSettings(ctx, "")
	return st.Nameservers
}

// zoneTemplate is the template for an owner's new zones; false while no
// name servers are set.
func (s *Server) zoneTemplate(ctx context.Context, owner string) (agentclient.ZoneTemplate, bool) {
	t := agentclient.ZoneTemplate{Nameservers: s.nameserversFor(ctx, owner)}
	if len(t.Nameservers) == 0 {
		return t, false
	}
	for _, ip := range s.sharedIPs(ctx) {
		switch {
		case ip.Is4() && t.Ipv4 == "":
			t.Ipv4 = ip.String()
		case ip.Is6() && !ip.Is4In6() && t.Ipv6 == "":
			t.Ipv6 = ip.String()
		}
	}
	// Only the authorities the panel may use can certify the domain.
	if s.acmeOn(ctx) {
		if st, err := s.cfg.Auth.GetACMESettings(ctx); err == nil {
			for _, id := range st.Order {
				if ca, ok := acmeissue.Lookup(s.acmeCatalog(), id); ok && ca.CAA != "" && !slices.Contains(t.CaaIssuers, ca.CAA) {
					t.CaaIssuers = append(t.CaaIssuers, ca.CAA)
				}
			}
		}
	}
	return t, true
}

// ensureZone gives a domain a zone from the template when name servers are
// set; a zone that already exists is left alone.
func (s *Server) ensureZone(ctx context.Context, account, domain string) (bool, error) {
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
	if err != nil {
		return false, err
	}
	tpl, ok := s.zoneTemplate(ctx, acct.Owner)
	if !ok {
		return false, nil
	}
	err = s.applyAccountChange(ctx, account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.CreateDefaultZoneRequest{
			Action: "create-default-zone", Account: a.Account, Owner: a.Owner,
			Domain: domain, Template: tpl, Generation: gen,
		}
	})
	if err != nil {
		if strings.Contains(err.Error(), "already has a DNS zone") {
			return false, nil
		}
		return false, err
	}
	// The zone of an account with an address of its own leads there.
	if a, ok, err := s.cfg.Auth.GetAccountAddress(ctx, account); err == nil && ok {
		if _, err := s.moveZone(ctx, account, domain, s.moveFor(ctx, panelauth.AccountAddress{}, a)); err != nil {
			return true, fmt.Errorf("the zone is there, but does not lead to the account's own address yet: %w", err)
		}
	}
	return true, nil
}

// GET /api/v1/dns/settings: admins see the server's name servers,
// resellers their own and the server's.
func (s *Server) handleGetDNSSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusForbidden, "reseller or admin role required")
		return
	}
	server, err := s.readDNSSettings(r.Context(), "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the DNS settings")
		return
	}
	out := map[string]any{"ok": true, "nameservers": nonNil(server.Nameservers)}
	if sess.Role == panelauth.RoleReseller {
		own, _ := s.readDNSSettings(r.Context(), sess.Owner)
		out["own_nameservers"] = nonNil(own.Nameservers)
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/dns/settings {nameservers}: the server's (admin) or the
// reseller's own; an empty list removes a reseller's own.
func (s *Server) handleSetDNSSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusForbidden, "reseller or admin role required")
		return
	}
	var body struct {
		Nameservers []string `json:"nameservers"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ns := []string{}
	for _, n := range body.Nameservers {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n == "" || slices.Contains(ns, n) {
			continue
		}
		if !validHostName(n) {
			writeErr(w, http.StatusBadRequest, n+" is not a name server name such as ns1.example.com")
			return
		}
		ns = append(ns, n)
	}
	if len(ns) > 6 {
		writeErr(w, http.StatusBadRequest, "at most 6 name servers")
		return
	}
	if len(ns) == 1 {
		writeErr(w, http.StatusBadRequest, "registrars ask for at least two name servers")
		return
	}
	owner := ""
	if sess.Role == panelauth.RoleReseller {
		owner = sess.Owner
	}
	raw, _ := json.Marshal(dnsSettings{Nameservers: ns})
	if err := s.cfg.Auth.SetMeta(r.Context(), dnsSettingsKey(owner), string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the DNS settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "dns-settings", strings.Join(ns, ","), peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nameservers": ns})
}

// POST /api/v1/dns/zone/default {account, domain}: makes the domain's zone
// from the template (for domains added before name servers were set).
func (s *Server) handleDefaultZone(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Domain  string `json:"domain"`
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
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if _, set := s.zoneTemplate(r.Context(), acct.Owner); !set {
		writeErr(w, http.StatusConflict, "set the name servers first (DNS settings)")
		return
	}
	made, err := s.ensureZone(r.Context(), acct.Account, domain)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "the server refused the zone: "+err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "dns-default-zone", domain, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "created": made})
}

// POST /api/v1/dns/dnssec {account, domain, enabled}
func (s *Server) handleSetDNSSEC(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Domain  string `json:"domain"`
		Enabled bool   `json:"enabled"`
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
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(body.Domain)), ".")
	var details json.RawMessage
	err := s.applyAccountChangeDetails(r.Context(), acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureDnssecRequest{
			Action: "configure-dnssec", Account: a.Account, Owner: a.Owner,
			Domain: domain, Enabled: body.Enabled, Generation: gen,
		}
	}, &details)
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "dnssec", domain, ip, "failed")
		writeErr(w, http.StatusBadGateway, "the server refused: "+err.Error())
		return
	}
	state := "off"
	if body.Enabled {
		state = "on"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "dnssec", domain, ip, "ok "+state)
	// The rollover goes before the watch says off (syncRollovers).
	now := s.rollClock()
	if body.Enabled {
		_ = s.cfg.Auth.EnsureDNSSECRollover(r.Context(), domain, acct.Account, now)
	} else {
		_ = s.cfg.Auth.DeleteDNSSECRollover(r.Context(), domain, 0)
	}
	s.watchDNSSEC(r.Context(), acct.Account, domain, body.Enabled, now)
	var d struct {
		DS []string `json:"ds"`
	}
	_ = json.Unmarshal(details, &d)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": body.Enabled, "ds": nonNil(d.DS)})
}

// GET /api/v1/dns/dnssec?account=&domain=: the DS records to give the
// registrar, and whether it has them: registrar.status is "published",
// "missing", "mismatch" (validating resolvers then fail) or "unknown".
func (s *Server) handleGetDNSSEC(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))), ".")
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.DnssecDsRequest{
		Action: "dnssec-ds", Account: acct.Account, Owner: acct.Owner, Domain: domain, Generation: acct.Gen,
	})
	parent, lookErr := s.lookupDS(r.Context(), domain)
	registrar := map[string]any{"parent_ds": nonNil(parent)}
	if err != nil {
		// Off here: a DS left at the registrar breaks the domain.
		registrar["status"] = "none"
		if lookErr != nil {
			registrar["status"], registrar["error"] = "unknown", lookErr.Error()
		} else if len(parent) > 0 {
			registrar["status"] = "mismatch"
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": false, "ds": []string{}, "reason": err.Error(), "registrar": registrar})
		return
	}
	var d struct {
		DS []string `json:"ds"`
	}
	_ = json.Unmarshal(resp.Details, &d)
	var ours []string
	for _, l := range d.DS {
		if n, ok := normalizeDS(l); ok {
			ours = append(ours, n)
		}
	}
	if lookErr != nil {
		registrar["status"], registrar["error"] = "unknown", lookErr.Error()
	} else {
		registrar["status"] = dsStatus(ours, parent)
	}
	out := map[string]any{"ok": true, "enabled": true, "ds": nonNil(d.DS), "registrar": registrar}
	if roll, found, _ := s.cfg.Auth.GetDNSSECRollover(r.Context(), domain); found && roll.Account == acct.Account {
		set, _ := s.cfg.Auth.GetDNSSECRolloverSettings(r.Context())
		v := rolloverView(roll, set, sess)
		if ds, _ := v["new_ds"].([]string); len(ds) > 0 && lookErr == nil {
			v["new_ds_published"] = hasDS(parent, ds)
		}
		out["rollover"] = v
	}
	writeJSON(w, http.StatusOK, out)
}
