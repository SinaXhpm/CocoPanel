package panelapi

// The host firewall, for admins: rules on trial, saved profiles and
// country blocks. The agent keeps the record and undoes a change nobody
// confirmed by itself, with a systemd timer (cmd/coco-agent/src/firewall.rs),
// so a lost browser or a panel restart changes nothing. API tokens cannot
// reach these endpoints (tokenBlocked).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

var trialIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// firewallCall sends one firewall request. What the agent refused (a bad
// spec, no country data, a lockout, another change on trial, too late) is
// written as 409 with its reason, and false returned with the agent's
// answer; false and nil mean the agent could not be asked.
func (s *Server) firewallCall(w http.ResponseWriter, r *http.Request, req any) (map[string]any, bool) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return nil, false
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "the agent could not do this; its log says why")
		return nil, false
	}
	var out map[string]any
	if json.Unmarshal(resp.Details, &out) != nil || out == nil {
		out = map[string]any{}
	}
	if why, _ := out["refused"].(string); why != "" {
		reply := map[string]any{"ok": false, "error": cleanLine(why)}
		for _, k := range []string{"lockout", "warnings", "pending"} {
			if v, ok := out[k]; ok {
				reply[k] = v
			}
		}
		writeJSON(w, http.StatusConflict, reply)
		return out, false
	}
	return out, true
}

func trialTarget(id, label string) string {
	if label != "" {
		return "trial " + id + " (" + cleanLine(label) + ")"
	}
	return "trial " + id
}

// GET /api/v1/firewall: the rules in force, a change on trial, the last
// undo, the country data, and the saved profiles.
func (s *Server) handleGetFirewall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, ok := s.firewallCall(w, r, agentclient.HostRequest{Action: "firewall-status", Owner: sess.Owner, Generation: 1})
	if !ok {
		return
	}
	s.noteFirewallUndo(r.Context(), st)
	profiles, err := s.cfg.Auth.ListFirewallProfiles(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the firewall profiles")
		return
	}
	list := make([]map[string]any, 0, len(profiles))
	for _, p := range profiles {
		var spec any
		_ = json.Unmarshal([]byte(p.SpecJSON), &spec)
		list = append(list, map[string]any{"name": p.Name, "spec": spec, "updated_at": p.UpdatedAt, "updated_by": p.UpdatedBy})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st, "profiles": list, "client_ip": peerIP(r).String()})
}

// POST /api/v1/firewall {spec, port, dry_run, accept_lockout}: checks the
// rules, or puts them in force on trial. port is the panel port the
// browser uses; with it the agent checks that the admin's address keeps
// reaching the panel, and refuses (409, lockout) unless accept_lockout.
func (s *Server) handleApplyFirewall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Spec          *agentclient.FirewallSpec `json:"spec"`
		Port          uint16                    `json:"port"`
		DryRun        bool                      `json:"dry_run"`
		AcceptLockout bool                      `json:"accept_lockout"`
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil || body.Spec == nil {
		writeErr(w, http.StatusBadRequest, "invalid firewall settings")
		return
	}
	if !body.DryRun && body.Port == 0 {
		writeErr(w, http.StatusBadRequest, "port (the panel port your browser uses) is required")
		return
	}
	s.applyFirewall(w, r, sess, *body.Spec, "", body.Port, body.DryRun, body.AcceptLockout)
}

func (s *Server) applyFirewall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, spec agentclient.FirewallSpec, label string, port uint16, dryRun, acceptLockout bool) {
	if spec.TCPPorts == nil && spec.UDPPorts == nil {
		// Everything not named is closed. A request that names no ports, as the
		// panel's older form sends it, means the usual ones: without them every
		// site, mailbox and DNS zone would be unreachable.
		spec.TCPPorts, spec.UDPPorts, spec.EnableFTPPassive = slices.Clone(serviceTCPPorts), slices.Clone(serviceUDPPorts), true
	}
	ip := peerIP(r).String()
	req := agentclient.ApplyFirewallRequest{Action: "apply-firewall", Owner: sess.Owner, Spec: spec, Label: label,
		DryRun: dryRun, AcceptLockout: acceptLockout}
	if port > 0 {
		req.ClientIP, req.ClientPort = ip, port
	}
	out, ok := s.firewallCall(w, r, req)
	if !ok {
		if out != nil && !dryRun {
			target := "rules"
			if label != "" {
				target = "profile " + cleanLine(label)
			}
			_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-apply", target, ip, "refused")
		}
		return
	}
	if dryRun {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "warnings": out["warnings"], "lockout": out["lockout"], "counts": out["counts"]})
		return
	}
	trial, _ := out["trial"].(map[string]any)
	id, _ := trial["id"].(string)
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-apply", trialTarget(id, label), ip, "on trial")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "trial": out["trial"], "warnings": out["warnings"]})
}

// POST /api/v1/firewall/confirm {trial, port}: keeps the change on trial.
// The request itself shows the browser still reaches the panel; the agent
// checks that a new connection from this address to port would too.
func (s *Server) handleConfirmFirewall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Trial string `json:"trial"`
		Port  uint16 `json:"port"`
	}
	if err := decodeJSON(r, 1<<10, &body); err != nil || !trialIDRe.MatchString(body.Trial) || body.Port == 0 {
		writeErr(w, http.StatusBadRequest, "trial and port (the panel port your browser uses) are required")
		return
	}
	ip := peerIP(r).String()
	out, ok := s.firewallCall(w, r, agentclient.ConfirmFirewallRequest{Action: "confirm-firewall", Owner: sess.Owner,
		Trial: body.Trial, ClientIP: ip, ClientPort: body.Port})
	if !ok {
		if out != nil {
			_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-confirm", trialTarget(body.Trial, ""), ip, "refused")
		}
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-confirm", trialTarget(body.Trial, ""), ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "committed": out["committed"]})
}

// POST /api/v1/firewall/undo {trial}: takes the change on trial back now.
func (s *Server) handleUndoFirewall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Trial string `json:"trial"`
	}
	if err := decodeJSON(r, 1<<10, &body); err != nil || !trialIDRe.MatchString(body.Trial) {
		writeErr(w, http.StatusBadRequest, "trial required")
		return
	}
	// The undo is the panel's, so noteFirewallUndo must not copy it: no
	// status read in the meantime gets there first.
	s.firewallNotes.Lock()
	_, ok := s.firewallCall(w, r, agentclient.UndoFirewallRequest{Action: "undo-firewall", Owner: sess.Owner, Trial: body.Trial})
	if ok {
		_, _ = s.markFirewallUndo(r.Context(), body.Trial)
	}
	s.firewallNotes.Unlock()
	if !ok {
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-undo", trialTarget(body.Trial, ""), peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

const firewallUndosSeen = "firewall_undos_seen"

// markFirewallUndo records that the audit log has the undo of trial id;
// false when it had it already. The last 16 ids are kept, so a status
// read before a newer undo cannot bring back an older one. The caller
// holds s.firewallNotes.
func (s *Server) markFirewallUndo(ctx context.Context, id string) (bool, error) {
	raw, err := s.cfg.Auth.GetMeta(ctx, firewallUndosSeen)
	if err != nil {
		return false, err
	}
	ids := strings.Fields(raw)
	if slices.Contains(ids, id) {
		return false, nil
	}
	ids = append(ids, id)
	if len(ids) > 16 {
		ids = ids[len(ids)-16:]
	}
	return true, s.cfg.Auth.SetMeta(ctx, firewallUndosSeen, strings.Join(ids, " "))
}

// noteFirewallUndo copies an undo the agent made by itself (the trial's
// timer, a restart, nftables refusing the rules) into the audit log, once.
func (s *Server) noteFirewallUndo(ctx context.Context, st map[string]any) {
	u, _ := st["last_undone"].(map[string]any)
	id, _ := u["id"].(string)
	if !trialIDRe.MatchString(id) {
		return
	}
	s.firewallNotes.Lock()
	defer s.firewallNotes.Unlock()
	if fresh, err := s.markFirewallUndo(ctx, id); err != nil || !fresh {
		return
	}
	reason, _ := u["reason"].(string)
	label, _ := u["label"].(string)
	_ = s.cfg.Auth.AppendAudit(ctx, "system", "system", "firewall-undo", trialTarget(id, label), "", cleanLine(reason))
}

// POST /api/v1/firewall/profiles {name, spec}: saves a profile (a new one
// or over the one of that name), once the agent has checked its spec.
func (s *Server) handleSaveFirewallProfile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Name string                    `json:"name"`
		Spec *agentclient.FirewallSpec `json:"spec"`
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil || body.Spec == nil {
		writeErr(w, http.StatusBadRequest, "name and spec required")
		return
	}
	if !panelauth.ValidFirewallProfileName(body.Name) {
		writeErr(w, http.StatusBadRequest, panelauth.ErrFirewallProfileName.Error())
		return
	}
	check := agentclient.ApplyFirewallRequest{Action: "apply-firewall", Owner: sess.Owner, Spec: *body.Spec, Label: body.Name, DryRun: true}
	if _, ok := s.firewallCall(w, r, check); !ok {
		return
	}
	raw, err := json.Marshal(body.Spec)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid firewall settings")
		return
	}
	err = s.cfg.Auth.SaveFirewallProfile(r.Context(), panelauth.FirewallProfile{Name: body.Name, SpecJSON: string(raw),
		UpdatedAt: time.Now().Unix(), UpdatedBy: sess.Username})
	if errors.Is(err, panelauth.ErrTooManyFirewallProfs) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the profile")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-profile-save", cleanLine(body.Name), peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/v1/firewall/profiles/delete {name}
func (s *Server) handleDeleteFirewallProfile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, 1<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	err := s.cfg.Auth.DeleteFirewallProfile(r.Context(), body.Name)
	if errors.Is(err, panelauth.ErrNoFirewallProfile) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not delete the profile")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-profile-delete", cleanLine(body.Name), peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/v1/firewall/profiles/apply {name, port, accept_lockout}:
// switches to a profile, on trial like any change.
func (s *Server) handleApplyFirewallProfile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Name          string `json:"name"`
		Port          uint16 `json:"port"`
		AcceptLockout bool   `json:"accept_lockout"`
	}
	if err := decodeJSON(r, 1<<10, &body); err != nil || body.Port == 0 {
		writeErr(w, http.StatusBadRequest, "name and port (the panel port your browser uses) are required")
		return
	}
	p, err := s.cfg.Auth.GetFirewallProfile(r.Context(), body.Name)
	if errors.Is(err, panelauth.ErrNoFirewallProfile) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	var spec agentclient.FirewallSpec
	if err == nil {
		err = json.Unmarshal([]byte(p.SpecJSON), &spec)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the profile")
		return
	}
	s.applyFirewall(w, r, sess, spec, p.Name, body.Port, false, body.AcceptLockout)
}

// POST /api/v1/firewall/countries/update: downloads the country data now,
// in the background. The status shows how it went.
func (s *Server) handleUpdateCountries(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	out, ok := s.firewallCall(w, r, agentclient.HostRequest{Action: "update-countries", Owner: sess.Owner, Generation: 1})
	if !ok {
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "firewall-countries-update", "host", peerIP(r).String(), "started")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": out["started"]})
}

// firewallAlerts raises a failed country data update while countries are
// blocked (the firewall keeps blocking with the data it has), and copies
// undos the agent made by itself into the audit log.
func (s *Server) firewallAlerts(ctx context.Context, raw json.RawMessage, add func(key, sev, title, detail string)) {
	var st struct {
		Committed *struct {
			Spec struct {
				BlockedCountries []string `json:"BlockedCountries"`
			} `json:"spec"`
			CountryError string `json:"country_error"`
		} `json:"committed"`
		Countries *struct {
			Release string `json:"release"`
			Error   string `json:"error"`
		} `json:"countries"`
		Update *struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		} `json:"update"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	var all map[string]any
	if json.Unmarshal(raw, &all) == nil {
		s.noteFirewallUndo(ctx, all)
	}
	if st.Committed == nil || len(st.Committed.Spec.BlockedCountries) == 0 {
		return
	}
	switch {
	case st.Committed.CountryError != "":
		add("firewall:countries", "high", "The firewall runs without its country blocks",
			"The country data could not be used: "+cleanLine(st.Committed.CountryError)+". Download it again in Security > Host firewall.")
	case st.Countries == nil:
		add("firewall:countries", "high", "The firewall's country data is missing",
			"Countries are blocked, but the data is gone: the blocks stop working the next time the rules are loaded. Download it again in Security > Host firewall.")
	case st.Countries.Error != "":
		add("firewall:countries", "high", "The firewall's country data cannot be read",
			cleanLine(st.Countries.Error)+". The blocks stop working the next time the rules are loaded. Download it again in Security > Host firewall.")
	case st.Update != nil && !st.Update.OK:
		kept := "the data it has"
		if st.Countries != nil && st.Countries.Release != "" {
			kept = "the data of " + st.Countries.Release
		}
		add("firewall:countries", "warning", "The firewall's country data could not be updated",
			"Country blocks go on with "+kept+". Last error: "+cleanLine(st.Update.Error)+". The update runs weekly; it can be started in Security > Host firewall.")
	}
}
