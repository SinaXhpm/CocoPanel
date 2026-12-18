package panelapi

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The service manager and process list. Admins see and control the
// hosting services (status, start/stop/restart/reload, recent logs) and
// every process; users and resellers see and stop their own accounts'
// processes. The agent allows only a fixed list of services, never stops
// the panel's own web server, and stops only hosting accounts' processes.

// systemCall forwards a request and answers with the agent's details.
func (s *Server) systemCall(w http.ResponseWriter, r *http.Request, req any) (json.RawMessage, bool) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return nil, false
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	return resp.Details, true
}

func writeDetails(w http.ResponseWriter, details json.RawMessage) {
	var out map[string]any
	_ = json.Unmarshal(details, &out)
	if out == nil {
		out = map[string]any{}
	}
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/system/services (admin)
func (s *Server) handleServiceStatus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	if d, ok := s.systemCall(w, r, agentclient.HostRequest{Action: "service-status", Owner: "root", Generation: 1}); ok {
		writeDetails(w, d)
	}
}

// POST /api/v1/system/services {unit, action: start|stop|restart|reload} (admin)
func (s *Server) handleServiceAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Unit   string `json:"unit"`
		Action string `json:"action"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	switch body.Action {
	case "start", "stop", "restart", "reload":
	default:
		writeErr(w, http.StatusBadRequest, "action must be start, stop, restart or reload")
		return
	}
	d, ok := s.systemCall(w, r, agentclient.ServiceActionRequest{Action: "service-action", Owner: "root", Unit: body.Unit, Verb: body.Action, Generation: 1})
	result := "ok"
	if !ok {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "service-"+body.Action, body.Unit, peerIP(r).String(), result)
	if ok {
		writeDetails(w, d)
	}
}

// GET /api/v1/system/services/logs?unit=&lines= (admin)
func (s *Server) handleServiceLogs(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 {
		lines = 100
	}
	d, ok := s.systemCall(w, r, agentclient.ServiceLogsRequest{Action: "service-logs", Owner: "root", Unit: r.URL.Query().Get("unit"), Lines: uint32(min(lines, 500)), Generation: 1})
	if ok {
		writeDetails(w, d)
	}
}

// processScope resolves the account a process request is about: admins may
// leave it out (every process); others must name one of their accounts.
func (s *Server) processScope(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) (owner, acct string, ok bool) {
	if account == "" {
		if sess.Role != panelauth.RoleAdmin {
			writeErr(w, http.StatusBadRequest, "account required")
			return "", "", false
		}
		return "root", "", true
	}
	a, found := s.managedAccountFor(w, r, sess, account)
	if !found {
		return "", "", false
	}
	return a.Owner, a.Account, true
}

// GET /api/v1/system/processes?account=
func (s *Server) handleProcessList(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	owner, acct, ok := s.processScope(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	if d, ok := s.systemCall(w, r, agentclient.ProcessListRequest{Action: "process-list", Owner: owner, Account: acct, Generation: 1}); ok {
		writeDetails(w, d)
	}
}

// POST /api/v1/system/processes/kill {pid, account}
func (s *Server) handleKillProcess(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Pid     uint32 `json:"pid"`
		Account string `json:"account"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil || body.Pid == 0 {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	owner, acct, ok := s.processScope(w, r, sess, body.Account)
	if !ok {
		return
	}
	d, ok := s.systemCall(w, r, agentclient.KillProcessRequest{Action: "kill-process", Owner: owner, Account: acct, Pid: body.Pid, Generation: 1})
	result := "ok"
	if !ok {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "kill-process", strconv.Itoa(int(body.Pid)), peerIP(r).String(), result)
	if ok {
		writeDetails(w, d)
	}
}
