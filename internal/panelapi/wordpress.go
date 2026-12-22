package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// WordPress manager (cPanel's WordPress Toolkit, the WordPress part of
// Softaculous). The agent finds the sites in the account's folders and runs
// WP-CLI for them as the account's user; the panel keeps no list. An
// account has one task at a time, in the background.
//
// An install also makes a database. Until it has ended, the panel remembers
// which one in panel_meta "wordpress-db:<account>", so that a failed install
// leaves none behind.

type wordpressRequest struct {
	Action     string         `json:"Action"` // wordpress-action
	Account    string         `json:"Account"`
	Owner      string         `json:"Owner"`
	Verb       string         `json:"Verb"`
	Domain     string         `json:"Domain,omitempty"`
	Path       string         `json:"Path,omitempty"`
	Task       map[string]any `json:"Task,omitempty"`
	User       uint64         `json:"User,omitempty"`
	Generation int64          `json:"Generation"`
}

// wordpressSite is where a site is: a domain, and a folder below it or "".
type wordpressSite struct {
	Account string `json:"account"`
	Domain  string `json:"domain"`
	Path    string `json:"path"`
}

func (p wordpressSite) String() string { return p.Account + ":" + p.Domain + "/" + p.Path }

// wordpress asks the agent; out takes its answer.
func (s *Server) wordpress(ctx context.Context, account string, req wordpressRequest, out any) error {
	if err := s.agentReady(); err != nil {
		return errCode(http.StatusServiceUnavailable, err.Error())
	}
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
	if err != nil {
		return err
	}
	req.Action, req.Account, req.Owner, req.Generation = "wordpress-action", acct.Account, acct.Owner, acct.Gen
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, req)
	if err == nil && json.Unmarshal(resp.Details, out) != nil {
		err = errors.New("the server's answer cannot be read")
	}
	return err
}

type wordpressFound struct {
	// Available says whether the server has WP-CLI.
	Available bool `json:"available"`
	Running   bool `json:"running"`
	Sites     []struct {
		Domain  string `json:"domain"`
		Path    string `json:"path"`
		Version string `json:"version"`
		// SetUp is false for files without a wp-config.php.
		SetUp   bool   `json:"set_up"`
		Address string `json:"address"`
	} `json:"sites"`
}

// GET /api/v1/wordpress?account=: the account's WordPress sites, whether a
// task runs, and whether this server can manage them (available).
func (s *Server) handleListWordpress(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	var found wordpressFound
	if err := s.wordpress(r.Context(), acct.Account, wordpressRequest{Verb: "find"}, &found); err != nil {
		writeAgentErr(w, err)
		return
	}
	if found.Sites == nil {
		found.Sites = found.Sites[:0:0]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sites": found.Sites, "running": found.Running, "available": found.Available})
}

// GET /api/v1/wordpress/site?account=&domain=&path=: what a site says about
// itself: its version, plugins, themes, waiting updates and administrators.
// The site's own code answers, so nothing here is the server's word. A site
// that cannot answer has an error instead.
func (s *Server) handleWordpressSite(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	acct, ok := s.managedAccountFor(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	site := map[string]any{}
	if err := s.wordpress(r.Context(), acct.Account, wordpressRequest{Verb: "info", Domain: q.Get("domain"), Path: q.Get("path")}, &site); err != nil {
		writeAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "site": site})
}

type wordpressTask struct {
	Running bool   `json:"running"`
	Exit    *int   `json:"exit"`
	Log     string `json:"log"`
}

// GET /api/v1/wordpress/task?account=: whether the account's task runs, how
// the last one ended (exit; null when its time or memory ran out) and the
// end of its log.
func (s *Server) handleWordpressTaskStatus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	defer s.lists.lock("wordpress:" + acct.Account)()
	task, err := s.wordpressSettled(r, sess, acct.Account)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "running": task.Running, "exit": task.Exit, "log": task.Log})
}

func wordpressDBKey(account string) string { return "wordpress-db:" + account }

// wordpressDB is the database an install works with.
type wordpressDB struct {
	Name string    `json:"name"`
	At   time.Time `json:"at"`
}

// An install has 30 minutes. A database that is older than this may be in
// use for something else by now, so it stays.
const wordpressDBKept = time.Hour

// wordpressSettled reads how the last task went. When it was an install that
// has failed, its database goes again.
func (s *Server) wordpressSettled(r *http.Request, sess panelauth.Session, account string) (wordpressTask, error) {
	ctx := r.Context()
	var task wordpressTask
	if err := s.wordpress(ctx, account, wordpressRequest{Verb: "task-status"}, &task); err != nil || task.Running {
		return task, err
	}
	raw, err := s.cfg.Auth.GetMeta(ctx, wordpressDBKey(account))
	if err != nil || raw == "" {
		return task, nil
	}
	var db wordpressDB
	_ = json.Unmarshal([]byte(raw), &db)
	if (task.Exit == nil || *task.Exit != 0) && db.Name != "" && time.Since(db.At) < wordpressDBKept {
		s.dropWordpressDB(r, sess, account, db.Name)
	}
	_ = s.cfg.Auth.DeleteMeta(ctx, wordpressDBKey(account))
	return task, nil
}

// dropWordpressDB removes the database of an install that did not happen.
func (s *Server) dropWordpressDB(r *http.Request, sess panelauth.Session, account, name string) {
	err := s.applyAccountChange(r.Context(), account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.DropDatabaseRequest{Action: "drop-database", Account: a.Account, Owner: a.Owner,
			Engine: "mariadb", DbName: name, DbUser: name, Host: "localhost", Generation: gen}
	})
	s.auditResult(r, sess, "database-delete", name, err)
}

// keepWordpressDB: the owner gave the database a new password, so it is in
// use for something of theirs, whatever becomes of an install.
func (s *Server) keepWordpressDB(ctx context.Context, account, name string) {
	var db wordpressDB
	raw, _ := s.cfg.Auth.GetMeta(ctx, wordpressDBKey(account))
	if json.Unmarshal([]byte(raw), &db) == nil && db.Name == name {
		_ = s.cfg.Auth.DeleteMeta(ctx, wordpressDBKey(account))
	}
}

// freeWordpressDB is the first of alice_wp, alice_wp2, ... that is neither a
// database nor a database user.
func freeWordpressDB(account string, have []databaseDetails) string {
	for i := 1; ; i++ {
		name := databasePrefix(account) + "wp"
		if i > 1 {
			name += strconv.Itoa(i)
		}
		if !slices.ContainsFunc(have, func(d databaseDetails) bool { return d.DbName == name || d.DbUser == name }) {
			return name
		}
	}
}

// POST /api/v1/wordpress/install {account, domain, path, title, admin_user,
// admin_email, locale}: a new site in the empty folder of a domain or in a
// new one below it (path), with a database of its own. It goes on in the
// background; see GET /api/v1/wordpress/task. Nobody knows the password of
// its first login: POST /api/v1/wordpress/password makes one.
func (s *Server) handleWordpressInstall(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		wordpressSite
		Title      string `json:"title"`
		AdminUser  string `json:"admin_user"`
		AdminEmail string `json:"admin_email"`
		Locale     string `json:"locale"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	if body.Title == "" || body.AdminUser == "" || body.AdminEmail == "" {
		writeErr(w, http.StatusBadRequest, "a new site needs a title, and a login name (admin_user) and an email address (admin_email) for its first login")
		return
	}
	acct, d, ok := s.ownAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	defer s.lists.lock("wordpress:" + acct.Account)()
	db, err := s.installWordpress(r, sess, acct, d, body.wordpressSite, map[string]any{"Op": "install", "Title": body.Title,
		"AdminUser": body.AdminUser, "AdminEmail": body.AdminEmail, "Locale": orNil(body.Locale)})
	s.auditResult(r, sess, "wordpress-install", body.wordpressSite.String(), err)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true, "database": db})
}

func (s *Server) installWordpress(r *http.Request, sess panelauth.Session, acct panelauth.ManagedAccount, d accountDetails, at wordpressSite, task map[string]any) (string, error) {
	ctx := r.Context()
	if !d.has("databases") {
		return "", errCode(http.StatusBadRequest, "this server has no database server, which WordPress needs")
	}
	var found wordpressFound
	if err := s.wordpress(ctx, acct.Account, wordpressRequest{Verb: "find"}, &found); err != nil {
		return "", err
	}
	switch {
	case !found.Available:
		return "", errCode(http.StatusServiceUnavailable, "this server has no WP-CLI, which installs WordPress; its administrator can add it")
	case found.Running:
		return "", errCode(http.StatusConflict, "another WordPress task of this account is still running")
	}
	for _, have := range found.Sites {
		if have.Domain == normDomain(at.Domain) && have.Path == at.Path {
			return "", errCode(http.StatusConflict, "there is a WordPress here already")
		}
	}
	if _, err := s.wordpressSettled(r, sess, acct.Account); err != nil {
		return "", err
	}
	// The agent looks at the rest once the database is there.
	name, made := freeWordpressDB(acct.Account, d.Databases), map[string]any{}
	err := s.setDatabase(r, acct, databaseDetails{Engine: "mariadb", DbName: name, DbUser: name, Host: "localhost"}, "", made)
	s.auditResult(r, sess, "database-add", name, err)
	if err != nil {
		return "", err
	}
	task["DbName"], task["DbPassword"] = name, made["password"]
	raw, _ := json.Marshal(wordpressDB{Name: name, At: time.Now().UTC()})
	if err = s.cfg.Auth.SetMeta(ctx, wordpressDBKey(acct.Account), string(raw)); err == nil {
		err = s.wordpress(ctx, acct.Account, wordpressRequest{Verb: "task", Domain: at.Domain, Path: at.Path, Task: task}, &struct{}{})
	}
	var refused *agentclient.Rejected
	if errors.As(err, &refused) {
		// Without the agent's answer the install may be running.
		s.dropWordpressDB(r, sess, acct.Account, name)
		_ = s.cfg.Auth.DeleteMeta(ctx, wordpressDBKey(acct.Account))
	}
	return name, err
}

func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// POST /api/v1/wordpress/task {account, domain, path, op, ...}: starts work
// on a site in the background. op is
//
//   - update {core: minor|latest, plugins: [names], themes: [names]}, with
//     ["*"] for all plugins or themes
//   - plugins or themes {verb: install|activate|deactivate|delete, names,
//     activate}; install takes names from wordpress.org
//   - maintenance {on}
//   - auto-updates {core: off|minor|all, plugins: true|false, themes: ...};
//     what is left out stays as it is
//   - verify: compares its files with what wordpress.org published
//   - address: gives the site the address its domain has now
func (s *Server) handleWordpressTask(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		wordpressSite
		Op       string   `json:"op"`
		Core     string   `json:"core"`
		Plugins  any      `json:"plugins"`
		Themes   any      `json:"themes"`
		Verb     string   `json:"verb"`
		Names    []string `json:"names"`
		Activate bool     `json:"activate"`
		On       *bool    `json:"on"`
	}
	if err := decodeJSON(r, 32<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	task, bad := map[string]any{"Op": body.Op}, ""
	set := func(key string, v any) {
		if v != nil {
			task[key] = v
		}
	}
	switch body.Op {
	case "update":
		if !nameList(body.Plugins) || !nameList(body.Themes) {
			bad = `plugins and themes are lists of names, or ["*"] for all`
		}
		if body.Core != "" && body.Core != "minor" && body.Core != "latest" {
			bad = "core is minor or latest"
		}
		set("Core", orNil(body.Core))
		set("Plugins", body.Plugins)
		set("Themes", body.Themes)
	case "plugins", "themes":
		if !slices.Contains([]string{"install", "activate", "deactivate", "delete"}, body.Verb) {
			bad = "verb is install, activate, deactivate or delete"
		}
		task["Verb"], task["Names"], task["Activate"] = body.Verb, append([]string{}, body.Names...), body.Activate
	case "maintenance":
		if body.On == nil {
			bad = "on is true or false"
		} else {
			task["On"] = *body.On
		}
	case "auto-updates":
		_, plugins := body.Plugins.(bool)
		_, themes := body.Themes.(bool)
		if body.Plugins != nil && !plugins || body.Themes != nil && !themes {
			bad = "plugins and themes are true or false"
		}
		if body.Core != "" && !slices.Contains([]string{"off", "minor", "all"}, body.Core) {
			bad = "core is off, minor or all"
		}
		set("Core", orNil(body.Core))
		set("Plugins", body.Plugins)
		set("Themes", body.Themes)
	case "verify", "address":
	default:
		bad = "op must be update, plugins, themes, maintenance, auto-updates, verify or address"
	}
	if bad != "" {
		writeErr(w, http.StatusBadRequest, bad)
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	defer s.lists.lock("wordpress:" + acct.Account)()
	// The log of an install tells how it ended only until the next task.
	_, err := s.wordpressSettled(r, sess, acct.Account)
	if err == nil {
		err = s.wordpress(r.Context(), acct.Account, wordpressRequest{Verb: "task", Domain: body.Domain, Path: body.Path, Task: task}, &struct{}{})
	}
	s.auditResult(r, sess, "wordpress-"+body.Op, body.wordpressSite.String(), err)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true})
}

// nameList says whether a value from a request is a list of names, or
// nothing at all.
func nameList(v any) bool {
	list, ok := v.([]any)
	return v == nil || ok && !slices.ContainsFunc(list, func(x any) bool { _, text := x.(string); return !text })
}

// POST /api/v1/wordpress/password {account, domain, path, user}: gives a
// user of the site, by the id from GET /api/v1/wordpress/site, a new random
// password. It is shown once; nobody keeps it.
func (s *Server) handleWordpressPassword(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		wordpressSite
		User uint64 `json:"user"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil || body.User == 0 {
		writeErr(w, http.StatusBadRequest, "need a site and the id of one of its users")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	var out struct {
		Password string `json:"password"`
	}
	err := s.wordpress(r.Context(), acct.Account, wordpressRequest{Verb: "password", Domain: body.Domain, Path: body.Path, User: body.User}, &out)
	if err == nil && out.Password == "" {
		err = errors.New("the server's answer cannot be read")
	}
	s.auditResult(r, sess, "wordpress-password", body.wordpressSite.String()+" user "+strconv.FormatUint(body.User, 10), err)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "password": out.Password, "note": "the password is shown only now"})
}
