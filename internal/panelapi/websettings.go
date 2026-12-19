package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// A domain's web settings, as cPanel's Directory Privacy, Hotlink
// Protection, IP Blocker and Error Pages: folders behind a password,
// file types other sites may not embed, blocked addresses, and custom
// error pages. Passwords are hashed here and never stored by the panel;
// the agent keeps them in password files only.

type webDirUser struct {
	Name     string `json:"name"`
	Password string `json:"password,omitempty"` // empty keeps the current one
}

type webProtectedDir struct {
	Path  string       `json:"path"`
	Realm string       `json:"realm"`
	Users []webDirUser `json:"users"`
}

type webHotlink struct {
	Extensions   []string `json:"extensions"`
	AllowedSites []string `json:"allowed_sites"`
	AllowDirect  bool     `json:"allow_direct"`
}

type webErrorPage struct {
	Code int    `json:"code"`
	Path string `json:"path"`
}

type webSettings struct {
	ProtectedDirs []webProtectedDir `json:"protected_dirs"`
	Hotlink       *webHotlink       `json:"hotlink,omitempty"`
	DenyIPs       []string          `json:"deny_ips"`
	ErrorPages    []webErrorPage    `json:"error_pages"`
	// Changed only through /api/v1/web/under-attack (underattack.go).
	UnderAttack *webUnderAttack `json:"under_attack,omitempty"`
}

func (w *webSettings) normalize() {
	if w.ProtectedDirs == nil {
		w.ProtectedDirs = []webProtectedDir{}
	}
	if w.DenyIPs == nil {
		w.DenyIPs = []string{}
	}
	if w.ErrorPages == nil {
		w.ErrorPages = []webErrorPage{}
	}
	w.UnderAttack = normalUnderAttack(w.UnderAttack)
}

func webSettingsKey(domain string) string { return "web_settings:" + domain }

// loadWebSettings returns a domain's stored settings, or none.
func (s *Server) loadWebSettings(ctx context.Context, domain string) webSettings {
	var ws webSettings
	if raw, err := s.cfg.Auth.GetMeta(ctx, webSettingsKey(domain)); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &ws)
	}
	ws.normalize()
	return ws
}

// accountDomain returns a domain of the account, normalized, or writes 400.
func accountDomain(w http.ResponseWriter, acct panelauth.ManagedAccount, raw string) (string, bool) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if !slices.Contains(accountDomainList(acct), domain) {
		writeErr(w, http.StatusBadRequest, "the domain does not belong to this account")
		return "", false
	}
	return domain, true
}

// agentSettings turns settings into the agent's, hashing new folder
// passwords and taking them out of ws, which never stores them.
func agentSettings(ws *webSettings) (agentclient.WebSettings, error) {
	req := agentclient.WebSettings{DenyIps: ws.DenyIPs, ProtectedDirs: []agentclient.ProtectedDir{}, ErrorPages: []agentclient.ErrorPage{}}
	for i, d := range ws.ProtectedDirs {
		pd := agentclient.ProtectedDir{Path: d.Path, Realm: d.Realm, Users: []agentclient.DirUser{}}
		for j, u := range d.Users {
			du := agentclient.DirUser{Name: u.Name}
			if u.Password != "" {
				if len(u.Password) < 8 || len(u.Password) > 128 {
					return req, errors.New("folder passwords are 8 to 128 characters")
				}
				h, err := agentclient.HashPasswordSHA512(u.Password)
				if err != nil {
					return req, errors.New("invalid password")
				}
				du.PasswordHash = h
			}
			pd.Users = append(pd.Users, du)
			ws.ProtectedDirs[i].Users[j].Password = "" // never stored
		}
		req.ProtectedDirs = append(req.ProtectedDirs, pd)
	}
	if h := ws.Hotlink; h != nil {
		req.Hotlink = &agentclient.Hotlink{Extensions: h.Extensions, AllowedSites: h.AllowedSites, AllowDirect: h.AllowDirect}
		if req.Hotlink.AllowedSites == nil {
			req.Hotlink.AllowedSites = []string{}
		}
	}
	for _, p := range ws.ErrorPages {
		req.ErrorPages = append(req.ErrorPages, agentclient.ErrorPage{Code: p.Code, Path: p.Path})
	}
	if u := ws.UnderAttack; u != nil {
		req.UnderAttack = &agentclient.UnderAttack{On: u.On, ExemptPaths: slices.Clone(u.ExemptPaths)}
		if req.UnderAttack.ExemptPaths == nil {
			req.UnderAttack.ExemptPaths = []string{}
		}
	}
	return req, nil
}

// saveWebSettings sends a domain's complete settings to the agent and, once
// it took them, stores them.
func (s *Server) saveWebSettings(ctx context.Context, acct panelauth.ManagedAccount, domain string, ws webSettings, req agentclient.WebSettings) error {
	err := s.applyAccountChange(ctx, acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureWebProtectionRequest{
			Action: "configure-web-protection", Account: a.Account, Owner: a.Owner,
			Domain: domain, Settings: req, Generation: gen,
		}
	})
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(ws)
	_ = s.cfg.Auth.SetMeta(ctx, webSettingsKey(domain), string(raw))
	return nil
}

// GET /api/v1/web/settings?account=&domain=
func (s *Server) handleGetWebSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	domain, ok := accountDomain(w, acct, r.URL.Query().Get("domain"))
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": domain, "settings": s.loadWebSettings(r.Context(), domain)})
}

// POST /api/v1/web/settings {account, domain, protected_dirs, hotlink, deny_ips, error_pages}:
// replaces the domain's settings. A folder user without a password keeps
// the one it has. Under-attack mode stays as it is: under_attack, when
// sent, must be the stored one.
func (s *Server) handleSetWebSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Domain  string `json:"domain"`
		webSettings
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	domain, ok := accountDomain(w, acct, body.Domain)
	if !ok {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	s.webSettingsMu.Lock()
	defer s.webSettingsMu.Unlock()
	ws := body.webSettings
	sent := ws.UnderAttack != nil
	ws.normalize()
	kept := s.loadWebSettings(r.Context(), domain).UnderAttack
	if sent && !reflect.DeepEqual(ws.UnderAttack, kept) {
		writeErr(w, http.StatusBadRequest, "under-attack mode is changed under /api/v1/web/under-attack")
		return
	}
	ws.UnderAttack = kept
	if kept != nil {
		if err := checkExemptPaths(kept.ExemptPaths, ws.ProtectedDirs); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error()+"; take it out of the paths that skip the browser check first")
			return
		}
	}
	req, err := agentSettings(&ws)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := peerIP(r).String()
	if err := s.saveWebSettings(r.Context(), acct, domain, ws, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "web-settings", domain, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the server refused the settings: "+err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "web-settings", domain, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": ws})
}
