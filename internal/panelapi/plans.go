package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Plans (cPanel's packages) and reseller limits. Admins add, change and
// delete plans; the agent keeps them and re-applies a changed plan to its
// accounts in the background. Admins limit each reseller: how many
// accounts, how much disk their plans may add up to (a disk pool), and
// which plans they may use.

// plansRaw reads every plan with all its fields.
func (s *Server) plansRaw(ctx context.Context) (map[string]json.RawMessage, error) {
	if err := s.agentReady(); err != nil {
		return nil, err
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.HostRequest{Action: "list-plans", Owner: "root", Generation: 1})
	if err != nil {
		return nil, err
	}
	var d struct {
		Plans map[string]json.RawMessage `json:"plans"`
	}
	if err := json.Unmarshal(resp.Details, &d); err != nil {
		return nil, err
	}
	if d.Plans == nil {
		d.Plans = map[string]json.RawMessage{}
	}
	return d.Plans, nil
}

// planGen is the next generation for plan changes, kept ahead of the
// agent's journal even if the panel's database is restored.
func (s *Server) planGen(ctx context.Context) (int64, error) {
	raw, err := s.cfg.Auth.GetMeta(ctx, "plans_gen")
	if err != nil {
		return 0, err
	}
	prev, _ := strconv.ParseInt(raw, 10, 64)
	gen := max(prev+1, time.Now().Unix())
	return gen, s.cfg.Auth.SetMeta(ctx, "plans_gen", strconv.FormatInt(gen, 10))
}

// resellerLimits caps one reseller. Zero means no limit; no plans means
// every plan.
type resellerLimits struct {
	MaxAccounts int      `json:"max_accounts"`
	MaxDiskMiB  int64    `json:"max_disk_mib"`
	Plans       []string `json:"plans"`
}

func (s *Server) getResellerLimits(ctx context.Context, reseller string) (resellerLimits, error) {
	var l resellerLimits
	raw, err := s.cfg.Auth.GetMeta(ctx, "reseller_limits:"+reseller)
	if err != nil || raw == "" {
		return l, err
	}
	return l, json.Unmarshal([]byte(raw), &l)
}

// resellerUse counts a reseller's accounts and the disk their plans grant,
// without the given account (when it changes plan).
func (s *Server) resellerUse(ctx context.Context, reseller, without string) (accounts int, diskMiB int64, err error) {
	rows, err := s.cfg.Auth.ListManagedAccounts(ctx, panelauth.RoleReseller, reseller)
	if err != nil {
		return 0, 0, err
	}
	plans, err := s.listPlans(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, a := range rows {
		if a.Owner != reseller || a.Account == without {
			continue
		}
		accounts++
		diskMiB += int64(plans[a.Plan].DiskMiB)
	}
	return accounts, diskMiB, nil
}

// checkResellerLimits refuses an account (or a plan change) that would take
// a reseller past their limits. Admins are not limited.
func (s *Server) checkResellerLimits(ctx context.Context, sess panelauth.Session, plan, changing string) error {
	if sess.Role != panelauth.RoleReseller {
		return nil
	}
	l, err := s.getResellerLimits(ctx, sess.Owner)
	if err != nil {
		return err
	}
	if len(l.Plans) > 0 && !slices.Contains(l.Plans, plan) {
		return errCode(http.StatusForbidden, "your reseller account may not use the plan "+plan)
	}
	if l.MaxAccounts == 0 && l.MaxDiskMiB == 0 {
		return nil
	}
	n, disk, err := s.resellerUse(ctx, sess.Owner, changing)
	if err != nil {
		return err
	}
	if changing == "" && l.MaxAccounts > 0 && n >= l.MaxAccounts {
		return errCode(http.StatusForbidden, "your reseller account has all the accounts it may have ("+strconv.Itoa(l.MaxAccounts)+")")
	}
	if l.MaxDiskMiB > 0 {
		plans, err := s.listPlans(ctx)
		if err != nil {
			return err
		}
		p, ok := plans[plan]
		if !ok {
			return errCode(http.StatusBadRequest, "unknown plan "+plan)
		}
		if p.DiskMiB == 0 || disk+int64(p.DiskMiB) > l.MaxDiskMiB {
			return errCode(http.StatusForbidden, "this would take your reseller account past its disk space ("+strconv.FormatInt(l.MaxDiskMiB, 10)+" MiB)")
		}
	}
	return nil
}

// GET /api/v1/plans: every plan (admins), or those a reseller may use.
func (s *Server) handleListPlans(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusForbidden, "reseller or admin role required")
		return
	}
	plans, err := s.plansRaw(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the plans: "+err.Error())
		return
	}
	if sess.Role == panelauth.RoleReseller {
		if l, err := s.getResellerLimits(r.Context(), sess.Owner); err == nil && len(l.Plans) > 0 {
			for name := range plans {
				if !slices.Contains(l.Plans, name) {
					delete(plans, name)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "plans": plans})
}

// POST /api/v1/plans {name, plan} (admin): plan holds the fields as the
// agent names them (DiskMiB, MemoryMaxMiB, MaxMailboxes, MonthlyTrafficMiB,
// TrafficOver, ...). Accounts on a changed plan get it in the background.
func (s *Server) handleSavePlan(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Name string          `json:"name"`
		Plan json.RawMessage `json:"plan"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil || len(body.Plan) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.planChange(w, r, sess, "plan-save", body.Name, func(gen int64) any {
		return agentclient.SavePlanRequest{Action: "save-plan", Owner: "root", Name: strings.TrimSpace(body.Name), Plan: body.Plan, Generation: gen}
	})
}

// POST /api/v1/plans/delete {name} (admin): only a plan no account uses.
func (s *Server) handleDeletePlan(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.planChange(w, r, sess, "plan-delete", body.Name, func(gen int64) any {
		return agentclient.DeletePlanRequest{Action: "delete-plan", Owner: "root", Name: strings.TrimSpace(body.Name), Generation: gen}
	})
}

func (s *Server) planChange(w http.ResponseWriter, r *http.Request, sess panelauth.Session, action, name string, build func(gen int64) any) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	gen, err := s.planGen(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not number the change")
		return
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, build(gen))
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, name, ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.plans.mu.Lock()
	s.plans.plans = nil // read them again
	s.plans.mu.Unlock()
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, name, ip, "ok")
	var d map[string]any
	_ = json.Unmarshal(resp.Details, &d)
	out := map[string]any{"ok": true}
	if v, ok := d["applying"]; ok {
		out["applying"] = v
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/resellers/limits?reseller=: a reseller's limits and use
// (admins any reseller, resellers their own).
func (s *Server) handleGetResellerLimits(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	reseller := r.URL.Query().Get("reseller")
	switch sess.Role {
	case panelauth.RoleAdmin:
	case panelauth.RoleReseller:
		reseller = sess.Owner
	default:
		writeErr(w, http.StatusForbidden, "reseller or admin role required")
		return
	}
	l, err := s.getResellerLimits(r.Context(), reseller)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the limits")
		return
	}
	n, disk, _ := s.resellerUse(r.Context(), reseller, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reseller": reseller, "limits": l,
		"used": map[string]any{"accounts": n, "disk_mib": disk}})
}

// POST /api/v1/resellers/limits {reseller, max_accounts, max_disk_mib, plans} (admin)
func (s *Server) handleSetResellerLimits(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Reseller string `json:"reseller"`
		resellerLimits
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	u, err := s.cfg.Auth.GetUser(r.Context(), body.Reseller)
	if err != nil || u.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusNotFound, "unknown reseller")
		return
	}
	if body.MaxAccounts < 0 || body.MaxDiskMiB < 0 || len(body.Plans) > 100 {
		writeErr(w, http.StatusBadRequest, "limits must be 0 (none) or more")
		return
	}
	if body.Plans == nil {
		body.Plans = []string{}
	}
	raw, _ := json.Marshal(body.resellerLimits)
	if err := s.cfg.Auth.SetMeta(r.Context(), "reseller_limits:"+u.Owner, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the limits")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "reseller-limits", u.Owner, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "limits": body.resellerLimits})
}
