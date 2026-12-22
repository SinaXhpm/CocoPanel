package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Security endpoints: bans and incidents through coco-guard, and the WAF,
// PHP protection and malware actions through the root agent.

// Lifts a non-admin may make on their own address per day.
const maxOwnLiftsPerDay = 3

var errGuardOff = errors.New("security guard is not configured")

func (s *Server) guard(ctx context.Context, req any) (map[string]json.RawMessage, error) {
	if s.cfg.GuardSocket == "" {
		return nil, errGuardOff
	}
	raw, err := s.cfg.GuardCall(ctx, s.cfg.GuardSocket, req)
	if err != nil {
		return nil, err
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("malformed guard reply")
	}
	return out, nil
}

func (s *Server) guardErr(w http.ResponseWriter, err error) {
	if errors.Is(err, errGuardOff) {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeErr(w, http.StatusBadGateway, "security guard: "+err.Error())
}

func requireAdmin(w http.ResponseWriter, sess panelauth.Session) bool {
	if sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return false
	}
	return true
}

// GET /api/v1/security/overview[?account=NAME]: for admins the guard's
// counters, every active block and every target under attack. Resellers and
// users (and admins with ?account=) get only the blocks and targets of their
// own accounts, each with its "account", and no counters.
func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	sc, ok := s.securityScope(w, r, sess)
	if !ok {
		return
	}
	if sc != nil {
		s.scopedOverview(w, r, sc)
		return
	}
	status, err := s.guard(r.Context(), map[string]any{"op": "status"})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	list, err := s.guard(r.Context(), map[string]any{"op": "list"})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	attacked, err := s.guard(r.Context(), map[string]any{"op": "attacked"})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	delete(status, "ok")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"status":   status,
		"active":   list["active"],
		"attacked": attacked["attacked"],
	})
}

func (s *Server) scopedOverview(w http.ResponseWriter, r *http.Request, sc *secScope) {
	list, err := s.guard(r.Context(), map[string]any{"op": "list"})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	attacked, err := s.guard(r.Context(), map[string]any{"op": "attacked"})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	incidents, err := s.guardIncidents(r.Context(), 0, maxGuardIncidents)
	if err != nil {
		s.guardErr(w, err)
		return
	}
	active, err := sc.active(list["active"], incidents)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "security guard: malformed reply")
		return
	}
	targets, err := sc.attacked(attacked["attacked"])
	if err != nil {
		writeErr(w, http.StatusBadGateway, "security guard: malformed reply")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active": active, "attacked": targets})
}

// GET /api/v1/security/incidents?since=&limit=[&account=]: login, WAF and
// PHP events, oldest first. Admins get every event; resellers and users
// (and admins with ?account=) the newest limit of those aimed at their own
// accounts, each with its "account".
func (s *Server) handleSecurityIncidents(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	since, limit, ok := incidentQuery(w, r.URL.Query())
	if !ok {
		return
	}
	sc, ok := s.securityScope(w, r, sess)
	if !ok {
		return
	}
	if sc == nil {
		out, err := s.guard(r.Context(), map[string]any{"op": "incidents", "since": since, "limit": limit})
		if err != nil {
			s.guardErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incidents": out["incidents"]})
		return
	}
	// The guard returns its newest records; only theirs are kept.
	raw, err := s.guardIncidents(r.Context(), since, maxGuardIncidents)
	if err != nil {
		s.guardErr(w, err)
		return
	}
	list, err := sc.incidents(raw)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "security guard: malformed reply")
		return
	}
	if len(list) > limit {
		list = list[len(list)-limit:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incidents": list})
}

// handleSecurityMyIP shows any signed-in user the response on their own
// address, with "site" and "via" when it holds for one site behind Cloudflare.
func (s *Server) handleSecurityMyIP(w http.ResponseWriter, r *http.Request, _ panelauth.Session, _ string) {
	ip := peerIP(r)
	out, err := s.guard(r.Context(), map[string]any{"op": "lookup", "ip": ip.String()})
	if err != nil {
		s.guardErr(w, err)
		return
	}
	reply := map[string]any{"ok": true, "ip": ip.String(), "decision": out["decision"]}
	for _, key := range []string{"site", "via"} {
		if v, ok := out[key]; ok {
			reply[key] = v
		}
	}
	writeJSON(w, http.StatusOK, reply)
}

type guardDecision struct {
	Scope  string `json:"scope"`
	Reason string `json:"reason"`
}

// handleSecurityLift lifts a ban. Admins may lift any address. Other users may
// lift only an automatic service ban on the address they are using, a few
// times a day.
func (s *Server) handleSecurityLift(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid lift payload")
		return
	}
	caller := peerIP(r)
	target := caller
	if body.IP != "" {
		a, err := netip.ParseAddr(body.IP)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid IP address")
			return
		}
		target = a.Unmap()
	}
	action := "lift-ban"
	if sess.Role != panelauth.RoleAdmin {
		action = "lift-own-ban"
		if target != caller {
			writeErr(w, http.StatusForbidden, "you can lift a block only on the address you are using")
			return
		}
		look, err := s.guard(r.Context(), map[string]any{"op": "lookup", "ip": target.String()})
		if err != nil {
			s.guardErr(w, err)
			return
		}
		var d *guardDecision
		_ = json.Unmarshal(look["decision"], &d)
		if d == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "lifted": nil})
			return
		}
		if d.Reason == "manual" || d.Scope == "all" {
			writeErr(w, http.StatusForbidden, "this block was set by an administrator or protects the panel itself")
			return
		}
		n, err := s.cfg.Auth.CountRecentAudit(r.Context(), sess.Username, action, time.Now().Add(-24*time.Hour))
		if err != nil || n >= maxOwnLiftsPerDay {
			writeErr(w, http.StatusTooManyRequests, "daily limit for lifting your own block reached")
			return
		}
	}
	out, err := s.guard(r.Context(), map[string]any{"op": "lift", "ip": target.String()})
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, target.String(), caller.String(), "failed")
		s.guardErr(w, err)
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, target.String(), caller.String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "lifted": out["lifted"]})
}

func (s *Server) handleSecurityBan(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		IP       string `json:"ip"`
		Secs     uint32 `json:"secs"`
		AllPorts bool   `json:"all_ports"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ban payload")
		return
	}
	a, err := netip.ParseAddr(body.IP)
	if err != nil || body.Secs < 60 || body.Secs > 365*24*3600 {
		writeErr(w, http.StatusBadRequest, "need a valid IP address and 60 seconds to 1 year")
		return
	}
	if a.Unmap() == peerIP(r) {
		writeErr(w, http.StatusBadRequest, "refusing to block the address you are using")
		return
	}
	out, err := s.guard(r.Context(), map[string]any{"op": "ban", "ip": a.Unmap().String(), "secs": body.Secs, "all_ports": body.AllPorts})
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "ban", a.String(), ip, "failed")
		s.guardErr(w, err)
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "ban", a.String(), ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "decision": out["decision"]})
}

func generationOrNow(g int64) int64 {
	if g < 1 {
		return time.Now().Unix()
	}
	return g
}

func (s *Server) handleSecurityWaf(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Spec       agentclient.WafSpec `json:"spec"`
		Generation int64               `json:"generation"`
	}
	if err := decodeJSON(r, 2<<20, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid WAF payload")
		return
	}
	req := agentclient.ConfigureWafRequest{
		Action:     "configure-waf",
		Owner:      sess.Owner,
		Spec:       body.Spec,
		Generation: generationOrNow(body.Generation),
	}
	ip := peerIP(r).String()
	if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "configure-waf", "host", ip, "failed")
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected the WAF settings"))
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "configure-waf", "host", ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": req.Generation})
}

// managedAccountFor loads an account and checks the caller may manage it.
func (s *Server) managedAccountFor(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) (panelauth.ManagedAccount, bool) {
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), account)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown account")
		return acct, false
	}
	if !canManageAccount(sess, acct) {
		writeErr(w, http.StatusForbidden, "account outside caller scope")
		return acct, false
	}
	return acct, true
}

func (s *Server) handleSecurityPhpGuard(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusForbidden, "reseller or admin role required")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account    string                     `json:"account"`
		Policy     agentclient.PhpGuardPolicy `json:"policy"`
		Generation int64                      `json:"generation"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil || body.Account == "" {
		writeErr(w, http.StatusBadRequest, "invalid PHP protection payload")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	req := agentclient.ConfigurePhpGuardRequest{
		Action:     "configure-php-guard",
		Account:    acct.Account,
		Owner:      acct.Owner,
		Policy:     body.Policy,
		Generation: generationOrNow(body.Generation),
	}
	ip := peerIP(r).String()
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "configure-php-guard", acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected the PHP protection settings"))
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "configure-php-guard", acct.Account, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": req.Generation, "result": resp.Details})
}

func (s *Server) handleMalwareScan(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account    string `json:"account"`
		Generation int64  `json:"generation"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil || body.Account == "" {
		writeErr(w, http.StatusBadRequest, "invalid scan payload")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	req := agentclient.ScanMalwareRequest{
		Action:     "scan-malware",
		Account:    acct.Account,
		Owner:      acct.Owner,
		Generation: generationOrNow(body.Generation),
	}
	ip := peerIP(r).String()
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "scan-malware", acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, "malware scan failed")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "scan-malware", acct.Account, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": resp.Details})
}

func (s *Server) handleMalwareAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account      string `json:"account"`
		Action       string `json:"action"`
		Path         string `json:"path"`
		QuarantineID string `json:"quarantine_id"`
		Generation   int64  `json:"generation"`
	}
	if err := decodeJSON(r, 8192, &body); err != nil || body.Account == "" {
		writeErr(w, http.StatusBadRequest, "invalid file action payload")
		return
	}
	req := agentclient.MalwareFileActionRequest{
		Action:     "malware-file-action",
		FileAction: body.Action,
		Generation: generationOrNow(body.Generation),
	}
	target := body.Path
	switch body.Action {
	case "quarantine", "clean":
		if body.Path == "" || body.QuarantineID != "" {
			writeErr(w, http.StatusBadRequest, "quarantine and clean need a path only")
			return
		}
		req.Path = &body.Path
	case "restore":
		if body.QuarantineID == "" || body.Path != "" {
			writeErr(w, http.StatusBadRequest, "restore needs a quarantine ID only")
			return
		}
		req.QuarantineID = &body.QuarantineID
		target = body.QuarantineID
	default:
		writeErr(w, http.StatusBadRequest, "action must be quarantine, clean or restore")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	req.Account, req.Owner = acct.Account, acct.Owner
	ip := peerIP(r).String()
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
	auditTarget := acct.Account + ":" + target
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "malware-"+body.Action, auditTarget, ip, "failed")
		writeErr(w, http.StatusBadRequest, "file action failed")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "malware-"+body.Action, auditTarget, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": resp.Details})
}
