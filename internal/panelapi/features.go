package panelapi

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Feature lists (cPanel's Feature Manager): a plan's DisabledFeatures keep
// its accounts' own logins from parts of the panel. Admins and resellers
// still manage those parts for the account. The names match the agent's
// PLAN_FEATURES, which checks them when a plan is saved.

type planFeature struct {
	Name  string   `json:"name"`
	Title string   `json:"title"`
	Paths []string `json:"-"`
}

var planFeatures = []planFeature{
	{"files", "File manager", []string{"/api/v1/files"}},
	{"web-disk", "Web Disk (the files as a network drive)", []string{"/api/v1/webdisk"}},
	{"git", "Git deployment", []string{"/api/v1/git"}},
	{"apps", "Node.js, Python, Rust and Laravel apps, static sites and containers", []string{"/api/v1/apps"}},
	{"wordpress", "WordPress manager", []string{"/api/v1/wordpress"}},
	{"backups", "Backups and restores", []string{"/api/v1/backups"}},
	{"logs", "Logs and statistics", []string{"/api/v1/logs", "/api/v1/stats"}},
	{"web-settings", "Protected folders, hotlink protection, IP blocker, error pages and under-attack mode", []string{"/api/v1/web/settings", "/api/v1/web/under-attack"}},
	{"dns", "DNS zone editor and DNSSEC", []string{"/api/v1/dns"}},
	{"processes", "Process list", []string{"/api/v1/system/processes"}},
	{"terminal", "Terminal (for plans with a shell)", []string{"/api/v1/terminal"}},
	{"api-tokens", "API tokens", []string{"/api/v1/tokens"}},
	{"ai", "AI assistant", []string{"/api/v1/ai"}},
}

// featureForPath names the feature an API path belongs to, if any.
func featureForPath(p string) (planFeature, bool) {
	for _, f := range planFeatures {
		for _, prefix := range f.Paths {
			if p == prefix || strings.HasPrefix(p, prefix+"/") {
				return f, true
			}
		}
	}
	return planFeature{}, false
}

// disabledFeatures lists what an account's plan leaves out.
func (s *Server) disabledFeatures(ctx context.Context, account string) []string {
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
	if err != nil {
		return nil
	}
	return s.knownPlans(ctx)[acct.Plan].DisabledFeatures
}

// knownPlans returns the hosting plans. When the agent cannot answer, the
// plans it gave last still count.
func (s *Server) knownPlans(ctx context.Context) map[string]planLimits {
	s.plans.mu.Lock()
	plans, recentFailure := s.plans.plans, time.Since(s.plans.failedAt) < 15*time.Second
	s.plans.mu.Unlock()
	if !recentFailure {
		if fresh, err := s.listPlans(ctx); err == nil {
			plans = fresh
		} else {
			s.plans.mu.Lock()
			s.plans.failedAt = time.Now()
			s.plans.mu.Unlock()
		}
	}
	return plans
}

// featureGate keeps an account's own login, and its API tokens, from what
// the account's plan leaves out.
func (s *Server) featureGate(next authedHandler) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sess panelauth.Session, token string) {
		_, bearer := bearerToken(r)
		f, gated := featureForPath(r.URL.Path)
		if sess.Role == panelauth.RoleUser && (bearer || gated) {
			off := s.disabledFeatures(r.Context(), sess.Username)
			if bearer && slices.Contains(off, "api-tokens") {
				writeErr(w, http.StatusForbidden, "your hosting plan does not include API tokens")
				return
			}
			if gated && slices.Contains(off, f.Name) {
				writeErr(w, http.StatusForbidden, "your hosting plan does not include this: "+f.Title)
				return
			}
		}
		next(w, r, sess, token)
	}
}

// leftOut refuses a customer what their plan leaves out, for an address that
// serves more than one feature.
func (s *Server) leftOut(w http.ResponseWriter, r *http.Request, sess panelauth.Session, name string) bool {
	if sess.Role != panelauth.RoleUser || !slices.Contains(s.disabledFeatures(r.Context(), sess.Username), name) {
		return false
	}
	title := name
	for _, f := range planFeatures {
		if f.Name == name {
			title = f.Title
		}
	}
	writeErr(w, http.StatusForbidden, "your hosting plan does not include this: "+title)
	return true
}

// GET /api/v1/plans/features: the features a plan can leave out.
func (s *Server) handlePlanFeatures(w http.ResponseWriter, _ *http.Request, _ panelauth.Session, _ string) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "features": planFeatures})
}
