package panelapi

import (
	"encoding/json"
	"net/http"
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
}

func webSettingsKey(domain string) string { return "web_settings:" + domain }

// GET /api/v1/web/settings?account=&domain=
func (s *Server) handleGetWebSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain"))), ".")
	if !slices.Contains(accountDomainList(acct), domain) {
		writeErr(w, http.StatusBadRequest, "the domain does not belong to this account")
		return
	}
	var ws webSettings
	if raw, err := s.cfg.Auth.GetMeta(r.Context(), webSettingsKey(domain)); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &ws)
	}
	ws.normalize()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domain": domain, "settings": ws})
}

// POST /api/v1/web/settings {account, domain, protected_dirs, hotlink, deny_ips, error_pages}:
// replaces the domain's settings. A folder user without a password keeps
// the one it has.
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
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(body.Domain)), ".")
	if !slices.Contains(accountDomainList(acct), domain) {
		writeErr(w, http.StatusBadRequest, "the domain does not belong to this account")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	ws := body.webSettings
	ws.normalize()
	req := agentclient.WebSettings{DenyIps: ws.DenyIPs, ProtectedDirs: []agentclient.ProtectedDir{}, ErrorPages: []agentclient.ErrorPage{}}
	for i, d := range ws.ProtectedDirs {
		pd := agentclient.ProtectedDir{Path: d.Path, Realm: d.Realm, Users: []agentclient.DirUser{}}
		for j, u := range d.Users {
			du := agentclient.DirUser{Name: u.Name}
			if u.Password != "" {
				if len(u.Password) < 8 || len(u.Password) > 128 {
					writeErr(w, http.StatusBadRequest, "folder passwords are 8 to 128 characters")
					return
				}
				h, err := agentclient.HashPasswordSHA512(u.Password)
				if err != nil {
					writeErr(w, http.StatusBadRequest, "invalid password")
					return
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
	err := s.applyAccountChange(r.Context(), acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureWebProtectionRequest{
			Action: "configure-web-protection", Account: a.Account, Owner: a.Owner,
			Domain: domain, Settings: req, Generation: gen,
		}
	})
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "web-settings", domain, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the server refused the settings: "+err.Error())
		return
	}
	raw, _ := json.Marshal(ws)
	_ = s.cfg.Auth.SetMeta(r.Context(), webSettingsKey(domain), string(raw))
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "web-settings", domain, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": ws})
}
