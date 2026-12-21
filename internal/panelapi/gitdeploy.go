package panelapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Git deployment (cPanel's Git Version Control): repositories cloned into
// an account's home over HTTPS, or over SSH with the account's deploy key;
// pulled from the panel or by a webhook (GitHub, GitLab, Gitea and others);
// and a branch's files put into a folder such as public_html, by hand or
// after each pull. New files can also build and restart one of the
// account's apps. The agent runs git as the account's user. The list is
// kept in panel_meta "git_repos:<account>".

const maxGitRepos = 20

type gitRepo struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	URL    string `json:"url"`
	Branch string `json:"branch,omitempty"` // cloned and deployed; empty: the checked-out one
	Target string `json:"target,omitempty"` // folder to deploy to
	// AutoDeploy deploys after each pull, also those started by the webhook.
	AutoDeploy bool `json:"auto_deploy"`
	// App is installed (built) and restarted when a pull or deploy brings
	// new files.
	App        string `json:"app,omitempty"`
	HookHash   string `json:"hook_hash,omitempty"` // SHA-256 of the webhook key
	Commit     string `json:"commit,omitempty"`
	Subject    string `json:"subject,omitempty"`
	Date       string `json:"date,omitempty"`
	Deployed   string `json:"deployed,omitempty"` // commit deployed last
	DeployedAt int64  `json:"deployed_at,omitempty"`
	LastRun    int64  `json:"last_run,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

// gitState keeps the lists consistent and runs one git step per repository
// at a time. A webhook during a run asks for one more run after it.
type gitState struct {
	mu      sync.Mutex
	running map[string]bool
	again   map[string]bool
}

func gitMetaKey(account string) string { return "git_repos:" + account }

// validBranch matches the agent's check of a branch name.
func validBranch(b string) bool {
	if b == "" || len(b) > 200 || b[0] == '-' || b[0] == '/' || strings.HasSuffix(b, "/") ||
		strings.HasSuffix(b, ".lock") || strings.Contains(b, "..") || strings.Contains(b, "@{") {
		return false
	}
	for _, c := range []byte(b) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._-/", c) >= 0) {
			return false
		}
	}
	return true
}

// validHomePath matches the agent's check: a relative folder in the home.
func validHomePath(p string) bool {
	if p == "" || len(p) > 500 || p[0] == '/' || p[0] == '-' {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	for _, c := range []byte(p) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._-/", c) >= 0) {
			return false
		}
	}
	return true
}

func (s *Server) loadGitRepos(ctx context.Context, account string) ([]gitRepo, error) {
	return readGitRepos(ctx, s.cfg.Auth, account)
}

func readGitRepos(ctx context.Context, store *panelauth.Store, account string) ([]gitRepo, error) {
	raw, err := store.GetMeta(ctx, gitMetaKey(account))
	if err != nil || raw == "" {
		return nil, err
	}
	var list []gitRepo
	err = json.Unmarshal([]byte(raw), &list)
	return list, err
}

// updateGitRepos changes an account's list under the lock.
func (s *Server) updateGitRepos(ctx context.Context, account string, change func([]gitRepo) ([]gitRepo, error)) error {
	s.git.mu.Lock()
	defer s.git.mu.Unlock()
	return changeGitRepos(ctx, s.cfg.Auth, account, change)
}

func changeGitRepos(ctx context.Context, store *panelauth.Store, account string, change func([]gitRepo) ([]gitRepo, error)) error {
	list, err := readGitRepos(ctx, store, account)
	if err != nil {
		return err
	}
	if list, err = change(list); err != nil {
		return err
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return store.SetMeta(ctx, gitMetaKey(account), string(raw))
}

func findGitRepo(list []gitRepo, id string) int {
	for i := range list {
		if list[i].ID == id {
			return i
		}
	}
	return -1
}

// gitBegin marks a repository busy; false when a step already runs, and
// then with queue (a webhook) one more run follows that one.
func (s *Server) gitBegin(key string, queue bool) bool {
	s.git.mu.Lock()
	defer s.git.mu.Unlock()
	if s.git.running == nil {
		s.git.running, s.git.again = map[string]bool{}, map[string]bool{}
	}
	if s.git.running[key] {
		if queue {
			s.git.again[key] = true
		}
		return false
	}
	s.git.running[key] = true
	return true
}

// gitEnd frees a repository and says whether a webhook asked for another run.
func (s *Server) gitEnd(key string) bool {
	s.git.mu.Lock()
	defer s.git.mu.Unlock()
	again := s.git.again[key]
	delete(s.git.again, key)
	if !again {
		delete(s.git.running, key)
	}
	return again
}

func (s *Server) gitAgent(ctx context.Context, acct panelauth.ManagedAccount, req agentclient.GitOpRequest) (map[string]any, error) {
	req.Action, req.Account, req.Owner, req.Generation = "git-op", acct.Account, acct.Owner, acct.Gen
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, req)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	_ = json.Unmarshal(resp.Details, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func setGitStatus(r *gitRepo, out map[string]any) {
	str := func(k string) string { v, _ := out[k].(string); return v }
	r.Commit, r.Subject, r.Date = str("commit"), str("subject"), str("date")
}

// runGit pulls or deploys a saved repository (a pull deploys too when the
// repository says so) and records the result.
func (s *Server) runGit(ctx context.Context, acct panelauth.ManagedAccount, id, op string) (gitRepo, error) {
	list, err := s.loadGitRepos(ctx, acct.Account)
	if err != nil {
		return gitRepo{}, err
	}
	i := findGitRepo(list, id)
	if i < 0 {
		return gitRepo{}, errCode(http.StatusNotFound, "unknown repository")
	}
	repo := list[i]
	before := repo.Commit
	var runErr error
	var out map[string]any
	deploy := op == "deploy" || (op == "pull" && repo.AutoDeploy && repo.Target != "")
	if op == "pull" || op == "status" {
		out, runErr = s.gitAgent(ctx, acct, agentclient.GitOpRequest{Op: op, Path: repo.Path})
		if runErr == nil {
			setGitStatus(&repo, out)
		}
	}
	if runErr == nil && deploy {
		if repo.Target == "" {
			return repo, errCode(http.StatusBadRequest, "choose a folder to deploy to first")
		}
		out, runErr = s.gitAgent(ctx, acct, agentclient.GitOpRequest{Op: "deploy", Path: repo.Path, Branch: repo.Branch, Target: repo.Target})
		if runErr == nil {
			repo.Deployed, _ = out["commit"].(string)
			repo.DeployedAt = time.Now().Unix()
		}
	}
	if runErr == nil && repo.App != "" && (op == "deploy" || (op == "pull" && repo.Commit != before)) {
		if err := s.buildApp(ctx, acct, repo.App); err != nil {
			runErr = fmt.Errorf("the files are there, but app %s was not built: %w", repo.App, err)
		}
	}
	repo.LastRun, repo.LastError = time.Now().Unix(), ""
	if runErr != nil {
		repo.LastError = runErr.Error()
	}
	saveErr := s.updateGitRepos(ctx, acct.Account, func(list []gitRepo) ([]gitRepo, error) {
		if j := findGitRepo(list, id); j >= 0 {
			// Settings changed meanwhile stay.
			cur := &list[j]
			cur.Commit, cur.Subject, cur.Date = repo.Commit, repo.Subject, repo.Date
			cur.LastRun, cur.LastError = repo.LastRun, repo.LastError
			if runErr == nil && deploy {
				cur.Deployed, cur.DeployedAt = repo.Deployed, repo.DeployedAt
			}
			repo = *cur
		}
		return list, nil
	})
	if runErr != nil {
		return repo, errCode(http.StatusBadRequest, runErr.Error())
	}
	return repo, saveErr
}

// appBuildPoll is how often a waiting build looks whether it can start.
var appBuildPoll = 5 * time.Second

// buildApp installs (builds) an app after new files came in; the agent
// restarts it when that went well. While an install runs, one more follows
// it, however many pushes came meanwhile: the files changed under it.
func (s *Server) buildApp(ctx context.Context, acct panelauth.ManagedAccount, name string) error {
	running := func(ctx context.Context) (bool, error) {
		st, err := s.appAction(ctx, acct, name, "install-status")
		busy, _ := st["running"].(bool)
		return busy, err
	}
	busy, err := running(ctx)
	if err != nil {
		return err
	}
	if !busy {
		_, err = s.appAction(ctx, acct, name, "install")
		return err
	}
	key := acct.Account + "/app:" + name
	if !s.gitBegin(key, false) {
		return nil // one is waiting already
	}
	go func() {
		defer s.gitEnd(key)
		// An install takes an hour at most.
		ctx, cancel := context.WithTimeout(context.Background(), 70*time.Minute)
		defer cancel()
		for tick := time.NewTicker(appBuildPoll); ; {
			select {
			case <-ctx.Done():
				tick.Stop()
				return
			case <-tick.C:
			}
			if busy, err := running(ctx); err != nil || busy {
				continue
			}
			tick.Stop()
			result := "ok"
			if _, err := s.appAction(ctx, acct, name, "install"); err != nil {
				result = "failed"
			}
			_ = s.cfg.Auth.AppendAudit(ctx, "git", "hook", "app-install", acct.Account+":"+name, "", result)
			return
		}
	}()
	return nil
}

// gitView is a repository as the API shows it: the webhook key never.
func gitView(r gitRepo) map[string]any {
	return map[string]any{
		"id": r.ID, "path": r.Path, "url": r.URL, "branch": r.Branch, "target": r.Target,
		"auto_deploy": r.AutoDeploy, "app": r.App, "webhook": r.HookHash != "", "commit": r.Commit,
		"subject": r.Subject, "date": r.Date, "deployed": r.Deployed, "deployed_at": r.DeployedAt,
		"last_run": r.LastRun, "last_error": r.LastError,
	}
}

// GET /api/v1/git?account=
func (s *Server) handleListGit(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	list, err := s.loadGitRepos(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the repositories")
		return
	}
	views := make([]map[string]any, 0, len(list))
	for _, repo := range list {
		views = append(views, gitView(repo))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "repos": views})
}

// POST /api/v1/git {account, op, id, path, url, branch, target, auto_deploy, app}
//
//	key       the account's deploy key (made once), for private repositories
//	clone     url and path (branch optional): adds a repository
//	pull      id: fetches and fast-forwards, then deploys if auto_deploy
//	deploy    id: puts the branch's files into the target folder
//	status    id: reads the current commit again
//	settings  id: branch, target, auto_deploy and app (built when new files
//	          come in)
//	webhook   id: a new webhook address (shown once); off: true removes it
//	remove    id: forgets the repository; its files stay
func (s *Server) handleGitAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account    string `json:"account"`
		Op         string `json:"op"`
		ID         string `json:"id"`
		Path       string `json:"path"`
		URL        string `json:"url"`
		Branch     string `json:"branch"`
		Target     string `json:"target"`
		AutoDeploy bool   `json:"auto_deploy"`
		App        string `json:"app"`
		Off        bool   `json:"off"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx := r.Context()
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ip := peerIP(r).String()
	audit := func(target, result string) {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "git-"+body.Op, acct.Account+":"+target, ip, result)
	}
	needAgent := body.Op == "key" || body.Op == "clone" || body.Op == "pull" || body.Op == "deploy" || body.Op == "status"
	if needAgent {
		if err := s.agentReady(); err != nil {
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	}
	switch body.Op {
	case "key":
		out, err := s.gitAgent(ctx, acct, agentclient.GitOpRequest{Op: "key"})
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "public_key": out["public_key"],
			"help": "Add this key to the repository as a read-only deploy key, then clone its ssh address."})
	case "clone":
		if !validHomePath(body.Path) {
			writeErr(w, http.StatusBadRequest, "path must be a folder in the home, such as repositories/site")
			return
		}
		if body.URL == "" || len(body.URL) > 500 || len(body.Branch) > 200 {
			writeErr(w, http.StatusBadRequest, "a repository address is needed")
			return
		}
		list, err := s.loadGitRepos(ctx, acct.Account)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not read the repositories")
			return
		}
		if len(list) >= maxGitRepos {
			writeErr(w, http.StatusConflict, "an account can keep at most 20 repositories")
			return
		}
		for _, repo := range list {
			if repo.Path == body.Path {
				writeErr(w, http.StatusConflict, "a repository is already in that folder")
				return
			}
		}
		key := acct.Account + "/clone:" + body.Path
		if !s.gitBegin(key, false) {
			writeErr(w, http.StatusConflict, "already cloning into that folder")
			return
		}
		out, err := s.gitAgent(ctx, acct, agentclient.GitOpRequest{Op: "clone", Path: body.Path, URL: body.URL, Branch: body.Branch})
		s.gitEnd(key)
		if err != nil {
			audit(body.Path, "failed")
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		repo := gitRepo{ID: randomHex(6), Path: body.Path, URL: body.URL, Branch: body.Branch, LastRun: time.Now().Unix()}
		setGitStatus(&repo, out)
		err = s.updateGitRepos(ctx, acct.Account, func(list []gitRepo) ([]gitRepo, error) {
			return append(list, repo), nil
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "cloned, but the list could not be saved")
			return
		}
		audit(body.Path, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "repo": gitView(repo)})
	case "pull", "deploy", "status":
		key := acct.Account + "/" + body.ID
		if !s.gitBegin(key, false) {
			writeErr(w, http.StatusConflict, "this repository is busy; try again in a minute")
			return
		}
		repo, err := s.runGit(ctx, acct, body.ID, body.Op)
		s.finishGit(key, acct, body.ID)
		if err != nil {
			if body.Op != "status" && repo.Path != "" {
				audit(repo.Path, "failed")
			}
			writeAPIError(w, err)
			return
		}
		if body.Op != "status" {
			audit(repo.Path, "ok")
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "repo": gitView(repo)})
	case "settings":
		if body.Target != "" && !validHomePath(body.Target) {
			writeErr(w, http.StatusBadRequest, "target must be a folder in the home, such as public_html")
			return
		}
		if body.Branch != "" && body.Branch != "HEAD" && !validBranch(body.Branch) {
			writeErr(w, http.StatusBadRequest, "not a branch name such as main or origin/production")
			return
		}
		if body.App != "" {
			apps, err := s.loadApps(ctx, acct.Account)
			if err != nil || !slices.ContainsFunc(apps, func(a appSettings) bool { return a.Name == body.App }) {
				writeErr(w, http.StatusBadRequest, "no such app; add it under apps first")
				return
			}
		}
		var view map[string]any
		err := s.updateGitRepos(ctx, acct.Account, func(list []gitRepo) ([]gitRepo, error) {
			i := findGitRepo(list, body.ID)
			if i < 0 {
				return nil, errCode(http.StatusNotFound, "unknown repository")
			}
			t := body.Target
			if t != "" && (t == list[i].Path || strings.HasPrefix(t, list[i].Path+"/")) {
				return nil, errCode(http.StatusBadRequest, "deploy to a folder outside the repository")
			}
			list[i].Branch, list[i].Target, list[i].AutoDeploy = body.Branch, t, body.AutoDeploy && t != ""
			list[i].App = body.App
			view = gitView(list[i])
			return list, nil
		})
		if err != nil {
			writeAPIError(w, err)
			return
		}
		audit(view["path"].(string), "ok")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "repo": view})
	case "webhook":
		secret := randomHex(24)
		var repoPath, id string
		err := s.updateGitRepos(ctx, acct.Account, func(list []gitRepo) ([]gitRepo, error) {
			i := findGitRepo(list, body.ID)
			if i < 0 {
				return nil, errCode(http.StatusNotFound, "unknown repository")
			}
			list[i].HookHash = ""
			if !body.Off {
				sum := sha256.Sum256([]byte(secret))
				list[i].HookHash = hex.EncodeToString(sum[:])
			}
			repoPath, id = list[i].Path, list[i].ID
			return list, nil
		})
		if err != nil {
			writeAPIError(w, err)
			return
		}
		audit(repoPath, "ok")
		if body.Off {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webhook": false})
			return
		}
		host := s.alerts.serverName()
		if fqdn, err := s.serverFQDN(ctx); err == nil {
			host = fqdn
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webhook": true,
			"url":  "https://" + host + ":2083/api/v1/git/hook/" + acct.Account + "/" + id + "/" + secret,
			"help": "Add this address as a push webhook (content type: any). It is shown only now; make a new one if it leaks."})
	case "remove":
		var repoPath string
		err := s.updateGitRepos(ctx, acct.Account, func(list []gitRepo) ([]gitRepo, error) {
			i := findGitRepo(list, body.ID)
			if i < 0 {
				return nil, errCode(http.StatusNotFound, "unknown repository")
			}
			repoPath = list[i].Path
			return append(list[:i], list[i+1:]...), nil
		})
		if err != nil {
			writeAPIError(w, err)
			return
		}
		audit(repoPath, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note": "The files stay in " + repoPath + "; delete them in the file manager."})
	default:
		writeErr(w, http.StatusBadRequest, "op must be key, clone, pull, deploy, status, settings, webhook or remove")
	}
}

// finishGit frees a repository; a webhook that came in during the run
// starts one more pull in the background.
func (s *Server) finishGit(key string, acct panelauth.ManagedAccount, id string) {
	if s.gitEnd(key) {
		go s.hookRun(key, acct, id, "")
	}
}

// hookRun pulls (and deploys) for a webhook, in the background: hosts give
// up waiting after about ten seconds.
func (s *Server) hookRun(key string, acct panelauth.ManagedAccount, id, ip string) {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		repo, err := s.runGit(ctx, acct, id, "pull")
		result := "ok"
		if err != nil {
			result = "failed"
		}
		_ = s.cfg.Auth.AppendAudit(ctx, "webhook", "hook", "git-hook", acct.Account+":"+repo.Path, ip, result)
		cancel()
		if !s.gitEnd(key) {
			return
		}
	}
}

// POST /api/v1/git/hook/{account}/{id}/{key}: a push webhook. It answers
// at once and pulls in the background; pushes during a pull make one more.
func (s *Server) handleGitHook(w http.ResponseWriter, r *http.Request) {
	ip := peerIP(r)
	account, id, key := r.PathValue("account"), r.PathValue("id"), r.PathValue("key")
	sum := sha256.Sum256([]byte(key))
	deny := func() {
		s.logAuthEvent(false, ip, "git-hook")
		writeErr(w, http.StatusNotFound, "unknown webhook")
	}
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), account)
	if err != nil {
		deny()
		return
	}
	list, err := s.loadGitRepos(r.Context(), acct.Account)
	i := findGitRepo(list, id)
	if err != nil || i < 0 || list[i].HookHash == "" {
		deny()
		return
	}
	want, err := hex.DecodeString(list[i].HookHash)
	if err != nil || subtle.ConstantTimeCompare(want, sum[:]) != 1 {
		deny()
		return
	}
	if r.Header.Get("X-GitHub-Event") == "ping" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ping": true})
		return
	}
	if acct.Suspended {
		writeErr(w, http.StatusForbidden, "the account is suspended")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	runKey := acct.Account + "/" + id
	if !s.gitBegin(runKey, true) {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "queued": true})
		return
	}
	go s.hookRun(runKey, acct, id, ip.String())
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}
