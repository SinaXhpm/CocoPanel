package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"

	"github.com/adios-panel/adiospanel/internal/acctbackup"
	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Node.js, Python, Rust and Laravel apps (cPanel's "Setup Node.js App" and
// "Setup Python App", and its Laravel toolkit). The agent runs the parts of
// each as services of the account's user, passes a path of one of its
// domains to it, and checks every setting. The panel keeps a copy of the
// list in panel_meta "apps:<account>".

// appSettings is an app in the API and in account backups.
type appSettings acctbackup.App

// fillIn sets what a request may leave out.
func (a *appSettings) fillIn() {
	if a.Path == "" {
		a.Path = "/"
	}
	if a.Env == nil {
		a.Env = map[string]string{}
	}
	for i := range a.Workers {
		if a.Workers[i].Processes == 0 {
			a.Workers[i].Processes = 1
		}
	}
}

// agentApp and agentWorker are the agent's forms (AppSpec, WorkerSpec).
type agentApp struct {
	Name       string            `json:"Name"`
	Kind       string            `json:"Kind"`
	Root       string            `json:"Root"`
	Startup    string            `json:"Startup"`
	Domain     string            `json:"Domain"`
	Path       string            `json:"Path"`
	Env        map[string]string `json:"Env"`
	Enabled    bool              `json:"Enabled"`
	Listen     string            `json:"Listen,omitempty"`
	Args       []string          `json:"Args,omitempty"`
	Workers    []agentWorker     `json:"Workers,omitempty"`
	PHP        string            `json:"Php,omitempty"`
	Scheduler  bool              `json:"Scheduler,omitempty"`
	Websockets bool              `json:"Websockets,omitempty"`
	Migrate    bool              `json:"Migrate,omitempty"`
}

type agentWorker struct {
	Name      string   `json:"Name"`
	Run       []string `json:"Run"`
	Processes int      `json:"Processes"`
}

func (a appSettings) forAgent() agentApp {
	out := agentApp{Name: a.Name, Kind: a.Kind, Root: a.Root, Startup: a.Startup, Domain: a.Domain, Path: a.Path,
		Env: a.Env, Enabled: a.Enabled, Listen: a.Listen, Args: a.Args, PHP: a.PHP,
		Scheduler: a.Scheduler, Websockets: a.Websockets, Migrate: a.Migrate}
	for _, w := range a.Workers {
		out.Workers = append(out.Workers, agentWorker(w))
	}
	return out
}

type configureAppsRequest struct {
	Action     string     `json:"Action"` // configure-apps
	Account    string     `json:"Account"`
	Owner      string     `json:"Owner"`
	Apps       []agentApp `json:"Apps"`
	Generation int64      `json:"Generation"`
}

type appActionRequest struct {
	Action     string   `json:"Action"` // app-action
	Account    string   `json:"Account"`
	Owner      string   `json:"Owner"`
	Name       string   `json:"Name"`
	Verb       string   `json:"Verb"`
	Args       []string `json:"Args,omitempty"`
	Generation int64    `json:"Generation"`
}

var (
	appNameRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	appCommandRe = regexp.MustCompile(`^[A-Za-z0-9_./:-]{1,64}$`)
)

func appsMetaKey(account string) string { return "apps:" + account }

func (s *Server) loadApps(ctx context.Context, account string) ([]appSettings, error) {
	return readApps(ctx, s.cfg.Auth, account)
}

func readApps(ctx context.Context, store *panelauth.Store, account string) ([]appSettings, error) {
	raw, err := store.GetMeta(ctx, appsMetaKey(account))
	if err != nil || raw == "" {
		return []appSettings{}, err
	}
	var list []appSettings
	err = json.Unmarshal([]byte(raw), &list)
	return list, err
}

// withApp returns the list with a in it, in the place of the app that has its
// name, if there is one. The given list stays as it is.
func withApp(list []appSettings, a appSettings) (out []appSettings, replaced bool) {
	out = slices.Clone(list)
	if i := slices.IndexFunc(out, func(x appSettings) bool { return x.Name == a.Name }); i >= 0 {
		out[i] = a
		return out, true
	}
	return append(out, a), false
}

var errAppsNotSaved = errors.New("applied, but the list could not be saved")

// configureApps makes list the account's apps: the agent checks and applies
// it as a whole, then the panel keeps its copy.
func configureApps(ctx context.Context, store *panelauth.Store, apply ApplyFunc, account string, list []appSettings) error {
	acct, err := store.GetManagedAccount(ctx, account)
	if err != nil {
		return err
	}
	if apply == nil {
		return errors.New("the server's agent is not available")
	}
	apps := make([]agentApp, 0, len(list))
	for _, a := range list {
		apps = append(apps, a.forAgent())
	}
	gen := acct.Gen + 1
	if _, err := apply(ctx, configureAppsRequest{Action: "configure-apps", Account: acct.Account, Owner: acct.Owner, Apps: apps, Generation: gen}); err != nil {
		return err
	}
	raw, _ := json.Marshal(list)
	if store.UseGeneration(ctx, account, gen) != nil || store.SetMeta(ctx, appsMetaKey(account), string(raw)) != nil {
		return errAppsNotSaved
	}
	return nil
}

// AppRestore says what became of one app of a backup.
type AppRestore struct {
	Name     string `json:"name"`
	Restored bool   `json:"restored"`
	Replaced bool   `json:"replaced,omitempty"` // it took the place of an app with its name
	Error    string `json:"error,omitempty"`
}

// RestoreApps puts the apps of a backup into an account, next to the ones it
// has. The agent takes or refuses a list as a whole. All at once is what
// normally fits; otherwise each app is tried by itself, so that one which
// does not fit this server holds back no other and has its own reason.
func RestoreApps(ctx context.Context, store *panelauth.Store, apply ApplyFunc, account string, apps []acctbackup.App) ([]AppRestore, error) {
	list, err := readApps(ctx, store, account)
	if err != nil {
		return nil, err
	}
	results := make([]AppRestore, len(apps))
	all := list
	for i, a := range apps {
		app := appSettings(a)
		app.fillIn()
		apps[i] = acctbackup.App(app)
		results[i].Name = a.Name
		all, results[i].Replaced = withApp(all, app)
	}
	err = configureApps(ctx, store, apply, account, all)
	var refused *agentclient.Rejected
	if err == nil {
		for i := range results {
			results[i].Restored = true
		}
		return results, nil
	} else if !errors.As(err, &refused) {
		return nil, err
	}
	// An app may wait for another one: for a path that the other one gives up.
	for progress := true; progress; {
		progress = false
		for i, a := range apps {
			if results[i].Restored {
				continue
			}
			next, replaced := withApp(list, appSettings(a))
			if err := configureApps(ctx, store, apply, account, next); err == nil {
				list, progress = next, true
				results[i] = AppRestore{Name: a.Name, Restored: true, Replaced: replaced}
			} else if errors.As(err, &refused) {
				results[i] = AppRestore{Name: a.Name, Error: refused.Reason}
			} else {
				return slices.DeleteFunc(results, func(r AppRestore) bool { return !r.Restored }), err
			}
		}
	}
	return results, nil
}

// POST /api/v1/apps/restore {account, backup_id, names}: sets up the apps of
// an inspected backup again, all of them or those in names. An app that is
// there already gets the settings it has in the backup.
func (s *Server) handleRestoreApps(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string   `json:"account"`
		BackupID string   `json:"backup_id"`
		Names    []string `json:"names"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil || !backupIDRe.MatchString(body.BackupID) {
		writeErr(w, http.StatusBadRequest, "need an account and a backup ID")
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
	backup, ok := s.inspectedBackup(w, r, acct, body.BackupID)
	if !ok {
		return
	}
	if backup.restoring {
		writeErr(w, http.StatusConflict, "the files of this backup are still being restored")
		return
	}
	apps := backup.Bundle.Apps
	for _, name := range body.Names {
		if !slices.ContainsFunc(apps, func(a acctbackup.App) bool { return a.Name == name }) {
			writeErr(w, http.StatusBadRequest, "an app in names is not in this backup")
			return
		}
	}
	if len(body.Names) > 0 {
		apps = slices.DeleteFunc(apps, func(a acctbackup.App) bool { return !slices.Contains(body.Names, a.Name) })
	}
	if len(apps) == 0 {
		writeErr(w, http.StatusNotFound, "this backup has no apps")
		return
	}
	ctx, ip := r.Context(), peerIP(r).String()
	results, err := RestoreApps(ctx, s.cfg.Auth, s.agentApply(), acct.Account, apps)
	reason, restored := "", 0
	for _, a := range results {
		status := "ok"
		if a.Restored {
			restored++
		} else {
			status = "failed"
			if reason == "" {
				reason = a.Name + ": " + a.Error
			}
		}
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "app-restore", acct.Account+":"+a.Name, ip, status)
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "the apps could not be set up: " + err.Error(), "apps": results})
		return
	}
	if restored == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "no app could be set up; " + reason, "apps": results})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apps": results})
}

func (s *Server) appAction(ctx context.Context, acct panelauth.ManagedAccount, name, verb string, args ...string) (map[string]any, error) {
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, appActionRequest{Action: "app-action", Account: acct.Account,
		Owner: acct.Owner, Name: name, Verb: verb, Args: args, Generation: acct.Gen})
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	_ = json.Unmarshal(resp.Details, &out)
	return out, nil
}

// appParts turns the agent's state of an app's parts into the API's form:
// [{name: "queue-1", state: "active", restarts: "0"}, ...].
func appParts(status map[string]any) []map[string]any {
	units, _ := status["Units"].([]any)
	parts := make([]map[string]any, 0, len(units))
	for _, u := range units {
		if m, ok := u.(map[string]any); ok {
			parts = append(parts, map[string]any{"name": m["Name"], "state": m["ActiveState"], "restarts": m["NRestarts"]})
		}
	}
	return parts
}

// GET /api/v1/apps?account=: the apps with their state now, and that of
// their parts (workers, scheduler, WebSockets).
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
	type appView struct {
		appSettings
		State    any              `json:"state,omitempty"`
		Restarts any              `json:"restarts,omitempty"`
		Parts    []map[string]any `json:"parts,omitempty"`
	}
	out := make([]appView, 0, len(list))
	ready := s.agentReady() == nil
	for _, a := range list {
		v := appView{appSettings: a}
		if ready {
			if st, err := s.appAction(r.Context(), acct, a.Name, "status"); err == nil {
				v.State, v.Restarts, v.Parts = st["ActiveState"], st["NRestarts"], appParts(st)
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
		a.fillIn()
		name = a.Name
		list, _ = withApp(list, a)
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
	ip := peerIP(r).String()
	err = configureApps(ctx, s.cfg.Auth, s.agentApply(), acct.Account, list)
	if errors.Is(err, errAppsNotSaved) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "app-"+body.Op, acct.Account+":"+name, ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "app-"+body.Op, acct.Account+":"+name, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apps": list})
}

// POST /api/v1/apps/action {account, name, action, args}: start, stop or
// restart; install, the dependencies and build of the app, which restarts
// it when that went well; or run, one command of the app in args (Laravel:
// ["migrate", "--force"]). install and run work in the background; see
// GET /api/v1/apps/install and /api/v1/apps/run.
func (s *Server) handleAppAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string   `json:"account"`
		Name    string   `json:"name"`
		Action  string   `json:"action"`
		Args    []string `json:"args"`
	}
	if err := decodeJSON(r, 32<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !slices.Contains([]string{"start", "stop", "restart", "install", "run"}, body.Action) {
		writeErr(w, http.StatusBadRequest, "action must be start, stop, restart, install or run")
		return
	}
	if (body.Action == "run") != (len(body.Args) > 0) {
		writeErr(w, http.StatusBadRequest, "args is the command to run, and only for run")
		return
	}
	s.appCall(w, r, sess, body.Account, body.Name, body.Action, true, body.Args...)
}

// GET /api/v1/apps/logs?account=&name=: the last 200 log lines of the app's
// services and, for Laravel, the end of the project's own log.
func (s *Server) handleAppLogs(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	s.appCall(w, r, sess, r.URL.Query().Get("account"), r.URL.Query().Get("name"), "logs", false)
}

// GET /api/v1/apps/install?account=&name=: whether an install runs, how it
// ended (exit) and the end of its log. /api/v1/apps/run: the same for the
// last command.
func (s *Server) handleAppJob(verb string) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
		s.appCall(w, r, sess, r.URL.Query().Get("account"), r.URL.Query().Get("name"), verb, false)
	}
}

func (s *Server) appCall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account, name, verb string, audit bool, args ...string) {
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
	out, err := s.appAction(r.Context(), acct, name, verb, args...)
	if audit {
		result := "ok"
		if err != nil {
			result = "failed"
		}
		// The command's name, never its arguments: they may hold secrets.
		target := acct.Account + ":" + name
		if len(args) > 0 && appCommandRe.MatchString(args[0]) {
			target += " " + args[0]
		}
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "app-"+verb, target, peerIP(r).String(), result)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}
