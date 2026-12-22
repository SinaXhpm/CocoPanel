package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Node.js, Python, Rust and Laravel apps, sites of plain files and
// containers (cPanel's "Setup Node.js App" and "Setup Python App", its
// Laravel toolkit, and what it has no tool for). The agent runs the parts of
// each as services of the account's user with limits of their own, passes a
// path of one of its domains to it, and checks every setting. The panel keeps
// a copy of the list in panel_meta "apps:<account>".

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
	Octane     bool              `json:"Octane,omitempty"`
	Version    string            `json:"Version,omitempty"`
	Image      string            `json:"Image,omitempty"`
	Port       int               `json:"Port,omitempty"`
	Entrypoint []string          `json:"Entrypoint,omitempty"`
	User       string            `json:"User,omitempty"`
	Workdir    string            `json:"Workdir,omitempty"`
	Volumes    []agentVolume     `json:"Volumes,omitempty"`
	Services   []agentService    `json:"Services,omitempty"`
	Limits     *agentLimits      `json:"Limits,omitempty"`
}

type agentWorker struct {
	Name      string   `json:"Name"`
	Run       []string `json:"Run"`
	Processes int      `json:"Processes"`
}

type agentVolume struct {
	From     string `json:"From"`
	To       string `json:"To"`
	ReadOnly bool   `json:"ReadOnly,omitempty"`
}

type agentLimits struct {
	MemoryMiB  int `json:"MemoryMiB"`
	CPUPercent int `json:"CPUPercent"`
	Processes  int `json:"Processes"`
}

type agentService struct {
	Name       string            `json:"Name"`
	Image      string            `json:"Image"`
	Args       []string          `json:"Args,omitempty"`
	Entrypoint []string          `json:"Entrypoint,omitempty"`
	Env        map[string]string `json:"Env,omitempty"`
	User       string            `json:"User,omitempty"`
	Workdir    string            `json:"Workdir,omitempty"`
	Volumes    []agentVolume     `json:"Volumes,omitempty"`
	Limits     *agentLimits      `json:"Limits,omitempty"`
}

func agentVolumes(list []acctbackup.AppVolume) (out []agentVolume) {
	for _, v := range list {
		out = append(out, agentVolume(v))
	}
	return out
}

func (a appSettings) forAgent() agentApp {
	out := agentApp{Name: a.Name, Kind: a.Kind, Root: a.Root, Startup: a.Startup, Domain: a.Domain, Path: a.Path,
		Env: a.Env, Enabled: a.Enabled, Listen: a.Listen, Args: a.Args, PHP: a.PHP,
		Scheduler: a.Scheduler, Websockets: a.Websockets, Migrate: a.Migrate, Octane: a.Octane,
		Version: a.Version, Image: a.Image, Port: a.Port, Entrypoint: a.Entrypoint, User: a.User, Workdir: a.Workdir,
		Volumes: agentVolumes(a.Volumes), Limits: (*agentLimits)(a.Limits)}
	for _, w := range a.Workers {
		out.Workers = append(out.Workers, agentWorker(w))
	}
	for _, s := range a.Services {
		out.Services = append(out.Services, agentService{Name: s.Name, Image: s.Image, Args: s.Args, Entrypoint: s.Entrypoint,
			Env: s.Env, User: s.User, Workdir: s.Workdir, Volumes: agentVolumes(s.Volumes), Limits: (*agentLimits)(s.Limits)})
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

// runsInContainers: the app needs images, which no backup holds.
func (a appSettings) runsInContainers() bool {
	return a.Kind == "container" || (a.Version != "" && (a.Kind == "node" || a.Kind == "python"))
}

// FetchImages starts getting the images of those apps in names that are on
// and run in containers, each in the background as an install does. A
// backup holds no images, so after a restore on another server they are what
// is still missing. Images that are here already stay as they are, and
// nothing is built again but an image of the app's own Dockerfile: the apps
// run what they ran before. Each answer has an error when the agent refused.
func FetchImages(ctx context.Context, store *panelauth.Store, apply ApplyFunc, account string, names []string) ([]AppRestore, error) {
	acct, err := store.GetManagedAccount(ctx, account)
	if err != nil {
		return nil, err
	}
	list, err := readApps(ctx, store, account)
	if err != nil {
		return nil, err
	}
	var out []AppRestore
	for _, a := range list {
		if !slices.Contains(names, a.Name) || !a.Enabled || !a.runsInContainers() {
			continue
		}
		r := AppRestore{Name: a.Name, Restored: true}
		_, err := apply(ctx, appActionRequest{Action: "app-action", Account: account, Owner: acct.Owner, Name: a.Name, Verb: "images", Generation: acct.Gen})
		var refused *agentclient.Rejected
		switch {
		case errors.As(err, &refused):
			r.Restored, r.Error = false, refused.Reason
		case err != nil:
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}

// FetchImagesAndWait gets the images as FetchImages does, waits at most
// until the time is up, and says how it went for each app.
func FetchImagesAndWait(ctx context.Context, store *panelauth.Store, apply ApplyFunc, account string, names []string, most, every time.Duration) []string {
	what := func(name, how string) string { return "app " + name + ": " + how }
	started, err := FetchImages(ctx, store, apply, account, names)
	if err != nil {
		return []string{"the images of apps were not fetched: " + err.Error() + "; use the action images of each app"}
	}
	var notes []string
	until := time.Now().Add(most)
	for _, a := range started {
		if a.Error != "" {
			notes = append(notes, what(a.Name, "its images were not fetched: "+a.Error))
			continue
		}
		for {
			var job struct {
				Running bool   `json:"running"`
				Exit    *int   `json:"exit"`
				Log     string `json:"log"`
			}
			acct, err := store.GetManagedAccount(ctx, account)
			if err == nil {
				var resp agentclient.Response
				resp, err = apply(ctx, appActionRequest{Action: "app-action", Account: account, Owner: acct.Owner, Name: a.Name, Verb: "install-status", Generation: acct.Gen})
				if err == nil {
					err = json.Unmarshal(resp.Details, &job)
				}
			}
			switch {
			case err == nil && !job.Running && job.Exit != nil && *job.Exit == 0:
				notes = append(notes, what(a.Name, "its images were fetched, and it runs with them"))
			case err == nil && !job.Running:
				lines := strings.Split(strings.TrimSpace(job.Log), "\n")
				why := lines[max(0, len(lines)-2)]
				notes = append(notes, what(a.Name, "its images could not be fetched ("+why+"); it starts once the action images or install has them"))
			case time.Now().After(until) || ctx.Err() != nil:
				notes = append(notes, what(a.Name, "its images are still being fetched; its install log says how far"))
			default:
				select {
				case <-ctx.Done():
				case <-time.After(every):
				}
				continue
			}
			break
		}
	}
	return notes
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

// GET /api/v1/apps?account=: the apps with their state now, why one does not
// run, what it uses and may use, where the account's own programs reach it
// (address), and the state of its parts (workers, scheduler, WebSockets,
// services).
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
		Reason   any              `json:"reason,omitempty"`
		Restarts any              `json:"restarts,omitempty"`
		Address  any              `json:"address,omitempty"`
		Usage    any              `json:"usage,omitempty"`
		Parts    []map[string]any `json:"parts,omitempty"`
	}
	out := make([]appView, 0, len(list))
	ready := s.agentReady() == nil
	for _, a := range list {
		v := appView{appSettings: a}
		if ready {
			if st, err := s.appAction(r.Context(), acct, a.Name, "status"); err == nil {
				v.State, v.Reason, v.Restarts, v.Parts = st["ActiveState"], st["Reason"], st["NRestarts"], appParts(st)
				v.Address, v.Usage = st["Address"], st["Usage"]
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
// restart; install, the dependencies and build of the app or its images,
// which restarts it when that went well; images, only the images that are
// not here, as after a restore on another server; run, one command of the
// app in args (Laravel: ["migrate", "--force"]); or fix-ownership, which
// gives the files a container made to the account. All but the first three
// work in the background; see GET /api/v1/apps/install and /api/v1/apps/run.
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
	if !slices.Contains([]string{"start", "stop", "restart", "install", "images", "run", "fix-ownership"}, body.Action) {
		writeErr(w, http.StatusBadRequest, "action must be start, stop, restart, install, images, run or fix-ownership")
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

// registryRequest lists the account's logins to image registries, keeps one
// (with a user name and password) or forgets it (without).
type registryRequest struct {
	Action     string `json:"Action"` // registry-login
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Registry   string `json:"Registry,omitempty"`
	Username   string `json:"Username,omitempty"`
	Password   string `json:"Password,omitempty"`
	Generation int64  `json:"Generation"`
}

func (s *Server) registryCall(w http.ResponseWriter, r *http.Request, acct panelauth.ManagedAccount, registry, username, password string) bool {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return false
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, registryRequest{Action: "registry-login", Account: acct.Account,
		Owner: acct.Owner, Registry: registry, Username: username, Password: password, Generation: acct.Gen})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	var d struct {
		Registries map[string]string `json:"registries"`
	}
	_ = json.Unmarshal(resp.Details, &d)
	type login struct {
		Registry string `json:"registry"`
		Username string `json:"username"`
	}
	logins := []login{}
	for name, user := range d.Registries {
		logins = append(logins, login{name, user})
	}
	slices.SortFunc(logins, func(a, b login) int { return strings.Compare(a.Registry, b.Registry) })
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "registries": logins})
	return true
}

// GET /api/v1/apps/registries?account=: where the account is logged in for
// private images, and as whom. Passwords are never shown.
func (s *Server) handleListRegistries(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account")); ok {
		s.registryCall(w, r, acct, "", "", "")
	}
}

// POST /api/v1/apps/registries {account, op: save|delete, registry, username,
// password}: a login for private images. The password (better: a token that
// can only read) is kept in the account's home, where Podman looks for it,
// and nowhere in the panel.
func (s *Server) handleSaveRegistry(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string `json:"account"`
		Op       string `json:"op"`
		Registry string `json:"registry"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil || body.Registry == "" || body.Op != "save" && body.Op != "delete" {
		writeErr(w, http.StatusBadRequest, "need an account, a registry such as ghcr.io, and op save or delete")
		return
	}
	if body.Op == "delete" {
		body.Username, body.Password = "", ""
	} else if body.Username == "" || body.Password == "" {
		writeErr(w, http.StatusBadRequest, "a login needs a user name and a password or token")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	result := "failed"
	if s.registryCall(w, r, acct, body.Registry, body.Username, body.Password) {
		result = "ok"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "registry-"+body.Op, acct.Account+":"+body.Registry, peerIP(r).String(), result)
}

// containerApp is the app behind a container of the short form that
// /api/v1/services takes: an image without a website, whose folders are
// given from the home.
func containerApp(c agentclient.ContainerWorkloadSpec) appSettings {
	name := strings.Trim(strings.ReplaceAll(c.Name, "_", "-"), "-")
	a := appSettings{Name: name, Kind: "container", Root: "apps/" + name, Image: c.Image, Enabled: true, Env: c.Env,
		Limits: &acctbackup.AppLimits{MemoryMiB: int(c.MemoryMaxMiB), CPUPercent: int(c.CPUQuotaPercent), Processes: int(c.PidsLimit)}}
	for _, m := range c.Mounts {
		a.Volumes = append(a.Volumes, acctbackup.AppVolume{From: "~/" + m.SourceRel, To: m.Target, ReadOnly: m.ReadOnly})
	}
	if len(c.Ports) > 0 {
		a.Port = int(c.Ports[0].ContainerPort)
	}
	a.fillIn()
	return a
}

// deployContainers makes those containers apps of the account, next to the
// ones it has, and gets their images, which starts them.
func (s *Server) deployContainers(ctx context.Context, acct panelauth.ManagedAccount, list []agentclient.ContainerWorkloadSpec) error {
	apps, err := s.loadApps(ctx, acct.Account)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return errors.New("name a container")
	}
	for _, c := range list {
		apps, _ = withApp(apps, containerApp(c))
	}
	if err := configureApps(ctx, s.cfg.Auth, s.agentApply(), acct.Account, apps); err != nil {
		return err
	}
	if acct, err = s.cfg.Auth.GetManagedAccount(ctx, acct.Account); err != nil {
		return err
	}
	for _, c := range list {
		if _, err := s.appAction(ctx, acct, containerApp(c).Name, "install"); err != nil {
			return err
		}
	}
	return nil
}
