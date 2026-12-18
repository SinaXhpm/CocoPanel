package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Node.js and Python apps (cPanel's "Setup Node.js App" and "Setup Python
// App"). The agent runs each as a service of the account's user and passes
// a path of one of its domains to it; it checks every setting. The panel
// keeps a copy of the list in panel_meta "apps:<account>".

type appSettings struct {
	Name    string            `json:"name"`
	Kind    string            `json:"kind"` // node or python
	Root    string            `json:"root"`
	Startup string            `json:"startup"`
	Domain  string            `json:"domain"`
	Path    string            `json:"path"`
	Env     map[string]string `json:"env"`
	Enabled bool              `json:"enabled"`
}

// agentApp is the agent's form (AppSpec).
type agentApp struct {
	Name    string            `json:"Name"`
	Kind    string            `json:"Kind"`
	Root    string            `json:"Root"`
	Startup string            `json:"Startup"`
	Domain  string            `json:"Domain"`
	Path    string            `json:"Path"`
	Env     map[string]string `json:"Env"`
	Enabled bool              `json:"Enabled"`
}

type configureAppsRequest struct {
	Action     string     `json:"Action"` // configure-apps
	Account    string     `json:"Account"`
	Owner      string     `json:"Owner"`
	Apps       []agentApp `json:"Apps"`
	Generation int64      `json:"Generation"`
}

type appActionRequest struct {
	Action     string `json:"Action"` // app-action
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Name       string `json:"Name"`
	Verb       string `json:"Verb"`
	Generation int64  `json:"Generation"`
}

var appNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func appsMetaKey(account string) string { return "apps:" + account }

func (s *Server) loadApps(ctx context.Context, account string) ([]appSettings, error) {
	raw, err := s.cfg.Auth.GetMeta(ctx, appsMetaKey(account))
	if err != nil || raw == "" {
		return []appSettings{}, err
	}
	var list []appSettings
	err = json.Unmarshal([]byte(raw), &list)
	return list, err
}

func (s *Server) appAction(ctx context.Context, acct panelauth.ManagedAccount, name, verb string) (map[string]any, error) {
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, appActionRequest{Action: "app-action", Account: acct.Account,
		Owner: acct.Owner, Name: name, Verb: verb, Generation: acct.Gen})
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	_ = json.Unmarshal(resp.Details, &out)
	return out, nil
}

// GET /api/v1/apps?account=: the apps with their state now.
func (s *Server) handleListApps(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	list, err := s.loadApps(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the apps")
		return
	}
	out := make([]map[string]any, 0, len(list))
	ready := s.agentReady() == nil
	for _, a := range list {
		v := map[string]any{"name": a.Name, "kind": a.Kind, "root": a.Root, "startup": a.Startup,
			"domain": a.Domain, "path": a.Path, "env": a.Env, "enabled": a.Enabled}
		if ready {
			if st, err := s.appAction(r.Context(), acct, a.Name, "status"); err == nil {
				v["state"], v["restarts"] = st["ActiveState"], st["NRestarts"]
			}
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apps": out})
}

// POST /api/v1/apps {account, op: save|delete, app | name}: saving an app
// with a new name adds it. The account's apps are replaced as a whole.
func (s *Server) handleSaveApps(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string      `json:"account"`
		Op      string      `json:"op"`
		App     appSettings `json:"app"`
		Name    string      `json:"name"`
	}
	if err := decodeJSON(r, 256<<10, &body); err != nil {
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
	ctx := r.Context()
	list, err := s.loadApps(ctx, acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the apps")
		return
	}
	name := body.Name
	switch body.Op {
	case "save":
		a := body.App
		if !appNameRe.MatchString(a.Name) {
			writeErr(w, http.StatusBadRequest, "an app name is 1 to 32 lowercase letters, digits and dashes")
			return
		}
		if a.Path == "" {
			a.Path = "/"
		}
		if a.Env == nil {
			a.Env = map[string]string{}
		}
		name = a.Name
		if i := slices.IndexFunc(list, func(x appSettings) bool { return x.Name == a.Name }); i >= 0 {
			list[i] = a
		} else {
			list = append(list, a)
		}
	case "delete":
		i := slices.IndexFunc(list, func(x appSettings) bool { return x.Name == body.Name })
		if i < 0 {
			writeErr(w, http.StatusNotFound, "no such app")
			return
		}
		list = slices.Delete(list, i, i+1)
	default:
		writeErr(w, http.StatusBadRequest, "op must be save or delete")
		return
	}
	apps := make([]agentApp, 0, len(list))
	for _, a := range list {
		apps = append(apps, agentApp(a))
	}
	ip := peerIP(r).String()
	err = s.applyAccountChange(ctx, acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return configureAppsRequest{Action: "configure-apps", Account: a.Account, Owner: a.Owner, Apps: apps, Generation: gen}
	})
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "app-"+body.Op, acct.Account+":"+name, ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, _ := json.Marshal(list)
	if err := s.cfg.Auth.SetMeta(ctx, appsMetaKey(acct.Account), string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "applied, but the list could not be saved")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "app-"+body.Op, acct.Account+":"+name, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apps": list})
}

// POST /api/v1/apps/action {account, name, action}: start, stop, restart,
// or install (npm, or a Python virtual environment with requirements.txt,
// in the background; see GET /api/v1/apps/install).
func (s *Server) handleAppAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Name    string `json:"name"`
		Action  string `json:"action"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !slices.Contains([]string{"start", "stop", "restart", "install"}, body.Action) {
		writeErr(w, http.StatusBadRequest, "action must be start, stop, restart or install")
		return
	}
	s.appCall(w, r, sess, body.Account, body.Name, body.Action, true)
}

// GET /api/v1/apps/logs?account=&name=: the app's last 200 log lines.
func (s *Server) handleAppLogs(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	s.appCall(w, r, sess, r.URL.Query().Get("account"), r.URL.Query().Get("name"), "logs", false)
}

// GET /api/v1/apps/install?account=&name=: whether an install runs, how it
// ended (exit) and the end of its log.
func (s *Server) handleAppInstallStatus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	s.appCall(w, r, sess, r.URL.Query().Get("account"), r.URL.Query().Get("name"), "install-status", false)
}

func (s *Server) appCall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account, name, verb string, audit bool) {
	acct, ok := s.managedAccountFor(w, r, sess, account)
	if !ok {
		return
	}
	if !appNameRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "no such app")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	out, err := s.appAction(r.Context(), acct, name, verb)
	if audit {
		result := "ok"
		if err != nil {
			result = "failed"
		}
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "app-"+verb, acct.Account+":"+name, peerIP(r).String(), result)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}
