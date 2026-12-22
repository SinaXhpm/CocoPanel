package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Under-attack mode: every visitor of a site passes the guard's browser
// check before the site sees a request. Owners switch their own sites,
// resellers their accounts' sites, admins any site and, with one switch,
// every site of the server. A site's switch and the paths that skip the
// check are part of its web settings, which the agent renders into the
// front web server. The check needs the guard: while it does not answer,
// sites in the mode are closed, and an alert says so.

const (
	// maxExemptPaths is coco_guard_core::gate::MAX_EXEMPT_PATHS.
	maxExemptPaths    = 10
	underAttackAllKey = "under_attack_all"
)

type webUnderAttack struct {
	On          bool     `json:"on"`
	ExemptPaths []string `json:"exempt_paths"`
}

// underAttackAll is panel_meta "under_attack_all": the switch for every
// site as the agent last took it, and the generation last sent.
type underAttackAll struct {
	On         bool   `json:"on"`
	At         int64  `json:"at,omitempty"`
	By         string `json:"by,omitempty"`
	Generation int64  `json:"generation"`
}

// normalUnderAttack is nil for a mode that is off with no paths, else a
// copy of u with a list of paths.
func normalUnderAttack(u *webUnderAttack) *webUnderAttack {
	if u == nil || (!u.On && len(u.ExemptPaths) == 0) {
		return nil
	}
	c := webUnderAttack{On: u.On, ExemptPaths: slices.Clone(u.ExemptPaths)}
	if c.ExemptPaths == nil {
		c.ExemptPaths = []string{}
	}
	return &c
}

// validExemptPath is the agent's rule (coco_guard_core::gate::
// valid_exempt_path): "/" and segments of letters, digits, ".", "_", "~"
// and "-" (not "." or ".."), at most 200 bytes; not /.well-known (always
// exempt), the guard's own /__coco paths, or a login URL.
func validExemptPath(p string) bool {
	rest, ok := strings.CutPrefix(p, "/")
	if !ok || rest == "" || len(p) > 200 {
		return false
	}
	lower := strings.ToLower(p)
	first, _, _ := strings.Cut(lower[1:], "/")
	if first == ".well-known" || strings.HasPrefix(first, "__coco") {
		return false
	}
	// Also with more path behind the script, which still runs it.
	for _, login := range []string{"/wp-login.php/", "/xmlrpc.php/", "/administrator/index.php/"} {
		if strings.Contains(lower+"/", login) {
			return false
		}
	}
	if strings.HasSuffix(lower, "/user/login") {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._~-", c) >= 0) {
				return false
			}
		}
	}
	return true
}

// checkExemptPaths checks paths as the agent does: a path inside a
// protected folder would skip the folder's password too.
func checkExemptPaths(paths []string, dirs []webProtectedDir) error {
	if len(paths) > maxExemptPaths {
		return fmt.Errorf("at most %d paths may skip the browser check", maxExemptPaths)
	}
	for i, p := range paths {
		if !validExemptPath(p) {
			return fmt.Errorf("%q is not a path such as /api that may skip the browser check (/.well-known/ always does; login pages never do)", p)
		}
		if slices.Contains(paths[:i], p) {
			return fmt.Errorf("%s is listed twice", p)
		}
		for _, d := range dirs {
			if d.Path != "/" && (p == d.Path || strings.HasPrefix(p, d.Path+"/")) {
				return fmt.Errorf("%s is in the protected folder %s, which cannot skip the browser check", p, d.Path)
			}
		}
	}
	return nil
}

func (s *Server) loadUnderAttackAll(ctx context.Context) (underAttackAll, error) {
	var all underAttackAll
	raw, err := s.cfg.Auth.GetMeta(ctx, underAttackAllKey)
	if err == nil && raw != "" {
		err = json.Unmarshal([]byte(raw), &all)
	}
	return all, err
}

func (s *Server) saveUnderAttackAll(ctx context.Context, all underAttackAll) error {
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return s.cfg.Auth.SetMeta(ctx, underAttackAllKey, string(raw))
}

// guardState is "ok" while the guard answers, "down" when it does not, and
// "off" when the panel has none.
func (s *Server) guardState(ctx context.Context) string {
	_, err := s.guard(ctx, map[string]any{"op": "status"})
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, errGuardOff):
		return "off"
	}
	return "down"
}

// guardReady refuses to turn the mode on without a guard that answers: the
// sites would be closed at once.
func (s *Server) guardReady(ctx context.Context, w http.ResponseWriter) bool {
	switch s.guardState(ctx) {
	case "ok":
		return true
	case "off":
		writeErr(w, http.StatusServiceUnavailable, "under-attack mode needs the security guard, which this panel does not use")
	default:
		writeErr(w, http.StatusServiceUnavailable, "the security guard does not answer: in under-attack mode the site would be closed until it does")
	}
	return false
}

type underAttackSite struct {
	Account     string   `json:"account"`
	Domain      string   `json:"domain"`
	On          bool     `json:"on"`
	ExemptPaths []string `json:"exempt_paths"`
}

// GET /api/v1/web/under-attack[?account=]: the caller's sites with their
// switch and the paths that skip the check, the switch for every site, and
// whether the guard answers ("ok", "down", or "off" without one).
func (s *Server) handleUnderAttack(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var accounts []panelauth.ManagedAccount
	if name := r.URL.Query().Get("account"); name != "" {
		acct, ok := s.managedAccountFor(w, r, sess, name)
		if !ok {
			return
		}
		accounts = []panelauth.ManagedAccount{acct}
	} else {
		filter := sess.Owner
		if sess.Role == panelauth.RoleUser {
			filter = sess.Username
		}
		rows, err := s.cfg.Auth.ListManagedAccounts(r.Context(), sess.Role, filter)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "failed to load accounts")
			return
		}
		accounts = rows
	}
	stored, err := s.cfg.Auth.MetaWithPrefix(r.Context(), webSettingsKey(""))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load web settings")
		return
	}
	all, err := s.loadUnderAttackAll(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load web settings")
		return
	}
	sites := []underAttackSite{}
	for _, a := range accounts {
		for _, d := range accountDomainList(a) {
			site := underAttackSite{Account: a.Account, Domain: d, ExemptPaths: []string{}}
			var ws webSettings
			if raw := stored[d]; raw != "" && json.Unmarshal([]byte(raw), &ws) == nil {
				if u := normalUnderAttack(ws.UnderAttack); u != nil {
					site.On, site.ExemptPaths = u.On, u.ExemptPaths
				}
			}
			sites = append(sites, site)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "all_sites": all.On, "guard": s.guardState(r.Context()),
		"max_exempt_paths": maxExemptPaths, "sites": sites,
	})
}

// POST /api/v1/web/under-attack {account, domain, on, exempt_paths}: a
// site's switch and the paths that skip the check, kept while it is off.
func (s *Server) handleSetUnderAttack(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account     string   `json:"account"`
		Domain      string   `json:"domain"`
		On          bool     `json:"on"`
		ExemptPaths []string `json:"exempt_paths"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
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
	s.webSettingsMu.Lock()
	defer s.webSettingsMu.Unlock()
	ws := s.loadWebSettings(r.Context(), domain)
	if err := checkExemptPaths(body.ExemptPaths, ws.ProtectedDirs); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if body.On && !s.guardReady(r.Context(), w) {
		return
	}
	ws.UnderAttack = normalUnderAttack(&webUnderAttack{On: body.On, ExemptPaths: body.ExemptPaths})
	req, err := agentSettings(&ws)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := peerIP(r).String()
	if err := s.saveWebSettings(r.Context(), acct, domain, ws, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "under-attack", domain, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the server refused the change: "+err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "under-attack", domain, ip, "ok "+onOff(body.On))
	site := underAttackSite{Account: acct.Account, Domain: domain, On: body.On, ExemptPaths: []string{}}
	if ws.UnderAttack != nil {
		site.ExemptPaths = ws.UnderAttack.ExemptPaths
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "site": site})
}

// POST /api/v1/web/under-attack/all {on}: every site of the server at
// once, each with its own exempt paths (admins).
func (s *Server) handleUnderAttackAll(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		On bool `json:"on"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if body.On && !s.guardReady(r.Context(), w) {
		return
	}
	s.underAttackMu.Lock()
	defer s.underAttackMu.Unlock()
	all, err := s.loadUnderAttackAll(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load web settings")
		return
	}
	// Each request gets a newer generation, also after a failed one.
	all.Generation = max(time.Now().Unix(), all.Generation+1)
	if err := s.saveUnderAttackAll(r.Context(), all); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to save web settings")
		return
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.SetUnderAttackAllRequest{
		Action: "set-under-attack-all", Owner: sess.Owner, On: body.On, Generation: all.Generation,
	})
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "under-attack", "all sites", ip, "failed")
		writeErr(w, http.StatusBadRequest, "the server refused the change: "+err.Error())
		return
	}
	all.On, all.At, all.By = body.On, time.Now().Unix(), sess.Username
	_ = s.saveUnderAttackAll(r.Context(), all)
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "under-attack", "all sites", ip, "ok "+onOff(body.On))
	out := struct {
		Accounts int      `json:"accounts"`
		Failed   []string `json:"failed"`
	}{}
	_ = json.Unmarshal(resp.Details, &out)
	if out.Failed == nil {
		out.Failed = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "all_sites": body.On, "accounts": out.Accounts, "failed": out.Failed})
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// underAttackSites lists the sites switched to under-attack mode one by
// one, of accounts that still have them, sorted.
func (s *Server) underAttackSites(ctx context.Context, ix accountIndex) ([]string, error) {
	stored, err := s.cfg.Auth.MetaWithPrefix(ctx, webSettingsKey(""))
	if err != nil {
		return nil, err
	}
	var sites []string
	for d, raw := range stored {
		var ws webSettings
		if _, live := ix.domains[d]; !live || json.Unmarshal([]byte(raw), &ws) != nil {
			continue
		}
		if ws.UnderAttack != nil && ws.UnderAttack.On {
			sites = append(sites, d)
		}
	}
	slices.Sort(sites)
	return sites, nil
}

// closedSitesTitle names the sites a guard that does not answer closes, as
// the end of an alert's title: "" when no site is in under-attack mode.
func (s *Server) closedSitesTitle(ctx context.Context, ix accountIndex) string {
	if all, err := s.loadUnderAttackAll(ctx); err == nil && all.On {
		return "every site is closed (under-attack mode for all sites)"
	}
	sites, err := s.underAttackSites(ctx, ix)
	switch {
	case err != nil || len(sites) == 0:
		return ""
	case len(sites) == 1:
		return cleanName(sites[0]) + " is closed (under-attack mode)"
	}
	return fmt.Sprintf("%d sites in under-attack mode are closed", len(sites))
}
