package panelapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Settings in account backups: what a restore of files, mail and databases
// does not bring back. The agent puts sites, folder passwords, sender lists
// and apps into a backup itself; mail filters, Git repositories, Web Disk
// logins and the file manager's preferences it gets from the panel
// (ExportSettings). Putting them back goes through the same requests and
// checks as changing them in the panel. Links that share a file are not in
// backups: they end with their account, and a restore must not revive one.

// ExportSettings is what only the panel knows about an account.
func ExportSettings(ctx context.Context, store *panelauth.Store, account string) (acctbackup.Settings, error) {
	var out acctbackup.Settings
	if _, err := store.GetManagedAccount(ctx, account); err != nil {
		return out, err
	}
	filters, err := store.ListMailFilters(ctx, account)
	if err != nil {
		return out, err
	}
	for _, f := range filters {
		m := acctbackup.MailboxFilters{Email: f.Email}
		if json.Unmarshal([]byte(f.JSON), &m.Filters) == nil {
			out.MailFilters = append(out.MailFilters, m)
		}
	}
	repos, err := readGitRepos(ctx, store, account)
	for _, r := range repos {
		out.GitRepos = append(out.GitRepos, acctbackup.GitRepo{ID: r.ID, Path: r.Path, URL: r.URL, Branch: r.Branch,
			Target: r.Target, AutoDeploy: r.AutoDeploy, App: r.App, HookHash: r.HookHash})
	}
	if err != nil {
		return out, err
	}
	// Web Disk logins with their passwords' digests, so that devices still
	// sign in after a restore.
	disks, digests, err := store.ExportWebDisks(ctx, account)
	for i, d := range disks {
		out.WebDisks = append(out.WebDisks, acctbackup.WebDisk{Name: d.Name, Folder: d.Folder, ReadOnly: d.ReadOnly, Digest: hex.EncodeToString(digests[i])})
	}
	if err != nil {
		return out, err
	}
	if raw, err := store.GetMeta(ctx, fileSettingsKey(account)); err == nil && json.Valid([]byte(raw)) {
		out.FileSettings = json.RawMessage(raw)
	}
	return out, nil
}

// SettingRestore says what became of one setting of a backup.
type SettingRestore struct {
	Part     string `json:"part"` // sites, protection, senders, filters, apps, git, webdisk or files
	Name     string `json:"name"`
	Restored bool   `json:"restored"`
	Error    string `json:"error,omitempty"`
	Note     string `json:"note,omitempty"`
}

// The parts by the page that changes them, which is also what a plan can
// leave out. They are put back in this order: repositories name apps.
var settingParts = []struct{ Name, Path string }{
	{"sites", "/api/v1/settings"},
	{"protection", "/api/v1/web/settings"},
	{"senders", "/api/v1/email/senders"},
	{"filters", "/api/v1/email/filters"},
	{"apps", "/api/v1/apps"},
	{"git", "/api/v1/git"},
	{"webdisk", "/api/v1/webdisk"},
	{"files", "/api/v1/files/settings"},
}

// SettingParts names the parts of a restore of settings, in their order.
func SettingParts() []string {
	names := make([]string, len(settingParts))
	for i, p := range settingParts {
		names[i] = p.Name
	}
	return names
}

// settingsToRestore is what a backup holds, or the chosen parts of it.
type settingsToRestore struct {
	acctbackup.Settings
	MailAllow []string `json:"mail_allow"`
	MailBlock []string `json:"mail_block"`
}

func (s *settingsToRestore) empty() bool {
	return s.Empty() && len(s.MailAllow) == 0 && len(s.MailBlock) == 0
}

// keep leaves out every part that is not wanted.
func (s *settingsToRestore) keep(want func(part string) bool) {
	var sites []acctbackup.Site
	for _, site := range s.Sites {
		if !want("sites") {
			site.Options, site.RedirectStatus = nil, 0
		}
		if !want("protection") {
			site.Protection = nil
		}
		if site.Options != nil || site.RedirectStatus != 0 || site.Protection != nil {
			sites = append(sites, site)
		}
	}
	s.Sites = sites
	if !want("senders") {
		s.MailAllow, s.MailBlock = nil, nil
	}
	if !want("filters") {
		s.MailFilters = nil
	}
	if !want("apps") {
		s.Apps = nil
	}
	if !want("git") {
		s.GitRepos = nil
	}
	if !want("webdisk") {
		s.WebDisks = nil
	}
	if !want("files") {
		s.FileSettings = nil
	}
}

// RestoreSettings puts the settings of a backup into an account. What the
// account has and the backup does not name stays as it is. An error means
// that it could not go on; what was done until then is in the results.
func RestoreSettings(ctx context.Context, store *panelauth.Store, apply ApplyFunc, account string, set acctbackup.Settings) ([]SettingRestore, error) {
	r := settingsRestore{store: store, apply: apply, account: account, git: &sync.Mutex{}}
	err := r.run(ctx, settingsToRestore{Settings: set})
	return r.done, err
}

type settingsRestore struct {
	store   *panelauth.Store
	apply   ApplyFunc
	account string
	git     sync.Locker // around the list of repositories
	done    []SettingRestore
	// images: the files are back, so apps that run in containers may get
	// the images a backup leaves out.
	images bool
}

// note writes down how one setting went. A refusal is about that setting
// only; any other error ends the restore.
func (r *settingsRestore) note(part, name string, err error) error {
	var no *agentclient.Rejected
	switch {
	case err == nil:
		r.done = append(r.done, SettingRestore{Part: part, Name: name, Restored: true})
	case errors.As(err, &no):
		r.done = append(r.done, SettingRestore{Part: part, Name: name, Error: no.Reason})
	default:
		return err
	}
	return nil
}

func (r *settingsRestore) send(ctx context.Context, build func(acct panelauth.ManagedAccount, gen int64) any) (agentclient.Response, error) {
	acct, err := r.store.GetManagedAccount(ctx, r.account)
	if err != nil {
		return agentclient.Response{}, err
	}
	gen := acct.Gen + 1
	resp, err := r.apply(ctx, build(acct, gen))
	if err != nil {
		return resp, err
	}
	return resp, r.store.UseGeneration(ctx, r.account, gen)
}

func (r *settingsRestore) run(ctx context.Context, set settingsToRestore) error {
	if r.apply == nil {
		return errors.New("the server's agent is not available")
	}
	acct, err := r.store.GetManagedAccount(ctx, r.account)
	if err != nil {
		return err
	}
	if acct.Suspended {
		return errors.New("the account is suspended")
	}
	r.apply = Numbered(r.store, r.apply)
	for _, step := range []func(context.Context, settingsToRestore) error{r.sites, r.senders, r.filters, r.apps, r.repos, r.webDisks, r.fileSettings} {
		if err := step(ctx, set); err != nil {
			return err
		}
	}
	return nil
}

func (r *settingsRestore) sites(ctx context.Context, set settingsToRestore) error {
	for _, site := range set.Sites {
		var c agentclient.SiteChanges
		if site.RedirectStatus != 0 {
			c.RedirectStatus = &site.RedirectStatus
		}
		if o := site.Options; o != nil {
			c.Www, c.Rewrite, c.DirectoryListing, c.IndexFiles = &o.Www, &o.Rewrite, &o.DirectoryListing, o.IndexFiles
			c.MaxUploadMiB, c.MaxSeconds, c.CacheDays, c.Compress = &o.MaxUploadMiB, &o.MaxSeconds, &o.CacheDays, &o.Compress
			c.Php = map[string]*string{}
			for name, value := range o.PHP {
				c.Php[name] = &value
			}
		}
		if site.Options != nil || site.RedirectStatus != 0 {
			_, err := r.send(ctx, func(a panelauth.ManagedAccount, gen int64) any {
				return agentclient.ConfigureSiteRequest{Action: "configure-site", Account: a.Account, Owner: a.Owner, Domain: site.Domain, Changes: c, Generation: gen}
			})
			if err := r.note("sites", site.Domain, err); err != nil {
				return err
			}
		}
		if site.Protection != nil {
			if err := r.note("protection", site.Domain, r.protection(ctx, site.Domain, *site.Protection)); err != nil {
				return err
			}
		}
	}
	return nil
}

// protection sends a domain's folder passwords and the rest to the agent and
// keeps the panel's copy, which has no passwords.
func (r *settingsRestore) protection(ctx context.Context, domain string, p acctbackup.SiteProtection) error {
	req := agentclient.WebSettings{DenyIps: nonNil(p.DenyIPs), ProtectedDirs: []agentclient.ProtectedDir{}, ErrorPages: []agentclient.ErrorPage{}}
	view := webSettings{DenyIPs: p.DenyIPs}
	for _, d := range p.ProtectedDirs {
		dir, shown := agentclient.ProtectedDir{Path: d.Path, Realm: d.Realm, Users: []agentclient.DirUser{}}, webProtectedDir{Path: d.Path, Realm: d.Realm, Users: []webDirUser{}}
		for _, u := range d.Users {
			dir.Users = append(dir.Users, agentclient.DirUser{Name: u.Name, PasswordHash: u.PasswordHash})
			shown.Users = append(shown.Users, webDirUser{Name: u.Name})
		}
		req.ProtectedDirs, view.ProtectedDirs = append(req.ProtectedDirs, dir), append(view.ProtectedDirs, shown)
	}
	if h := p.Hotlink; h != nil {
		req.Hotlink = &agentclient.Hotlink{Extensions: nonNil(h.Extensions), AllowedSites: nonNil(h.AllowedSites), AllowDirect: h.AllowDirect}
		view.Hotlink = &webHotlink{Extensions: h.Extensions, AllowedSites: h.AllowedSites, AllowDirect: h.AllowDirect}
	}
	for _, e := range p.ErrorPages {
		req.ErrorPages = append(req.ErrorPages, agentclient.ErrorPage(e))
		view.ErrorPages = append(view.ErrorPages, webErrorPage(e))
	}
	if _, err := r.send(ctx, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureWebProtectionRequest{Action: "configure-web-protection", Account: a.Account, Owner: a.Owner, Domain: domain, Settings: req, Generation: gen}
	}); err != nil {
		return err
	}
	view.normalize()
	raw, _ := json.Marshal(view)
	return r.store.SetMeta(ctx, webSettingsKey(domain), string(raw))
}

func (r *settingsRestore) senders(ctx context.Context, set settingsToRestore) error {
	if len(set.MailAllow) == 0 && len(set.MailBlock) == 0 {
		return nil
	}
	acct, err := r.store.GetManagedAccount(ctx, r.account)
	if err != nil {
		return err
	}
	_, err = SetSenderLists(ctx, r.store, r.apply, &acct, nonNil(set.MailAllow), nonNil(set.MailBlock))
	return r.note("senders", r.account, err)
}

func (r *settingsRestore) filters(ctx context.Context, set settingsToRestore) error {
	for _, m := range set.MailFilters {
		if m.Filters.Rules == nil {
			m.Filters.Rules = []agentclient.FilterRule{}
		}
		_, err := r.send(ctx, func(a panelauth.ManagedAccount, gen int64) any {
			return agentclient.ConfigureMailFiltersRequest{Action: "configure-mail-filters", Account: a.Account, Owner: a.Owner, Email: m.Email, Filters: m.Filters, Generation: gen}
		})
		if err == nil {
			raw, _ := json.Marshal(m.Filters)
			err = r.store.SaveMailFilters(ctx, r.account, m.Email, string(raw))
		}
		if err := r.note("filters", m.Email, err); err != nil {
			return err
		}
	}
	return nil
}

func (r *settingsRestore) apps(ctx context.Context, set settingsToRestore) error {
	if len(set.Apps) == 0 {
		return nil
	}
	results, err := RestoreApps(ctx, r.store, r.apply, r.account, set.Apps)
	first := len(r.done)
	var names []string
	for _, a := range results {
		r.done = append(r.done, SettingRestore{Part: "apps", Name: a.Name, Restored: a.Restored, Error: a.Error})
		if a.Restored {
			names = append(names, a.Name)
		}
	}
	if err != nil || !r.images || len(names) == 0 {
		return err
	}
	fetching, err := FetchImages(ctx, r.store, r.apply, r.account, names)
	for _, f := range fetching {
		for i := first; i < len(r.done); i++ {
			if r.done[i].Name == f.Name {
				r.done[i].Note = "its images are being fetched; its install log says how it goes"
				if f.Error != "" {
					r.done[i].Note = "its images were not fetched: " + f.Error
				}
			}
		}
	}
	return err
}

// repos puts repositories back into the panel's list, once the agent has
// found each one in the home.
func (r *settingsRestore) repos(ctx context.Context, set settingsToRestore) error {
	for _, b := range set.GitRepos {
		lost, err := r.repo(ctx, b)
		if err := r.note("git", b.Path, err); err != nil {
			return err
		}
		if lost != "" {
			r.done[len(r.done)-1].Note = lost
		}
	}
	return nil
}

func (r *settingsRestore) repo(ctx context.Context, b acctbackup.GitRepo) (note string, err error) {
	no := func(why string) (string, error) { return "", &agentclient.Rejected{Reason: why} }
	if !validHomePath(b.Path) || len(b.URL) > 500 || (b.Target != "" && !validHomePath(b.Target)) ||
		(b.Branch != "" && b.Branch != "HEAD" && !validBranch(b.Branch)) {
		return no("its settings are not valid")
	}
	acct, err := r.store.GetManagedAccount(ctx, r.account)
	if err != nil {
		return "", err
	}
	resp, err := r.apply(ctx, agentclient.GitOpRequest{Action: "git-op", Account: acct.Account, Owner: acct.Owner, Op: "status", Path: b.Path, Generation: acct.Gen})
	if err != nil {
		return "", err
	}
	repo := gitRepo{ID: b.ID, Path: b.Path, URL: b.URL, Branch: b.Branch, Target: b.Target, AutoDeploy: b.AutoDeploy && b.Target != "", App: b.App, HookHash: b.HookHash}
	var out map[string]any
	_ = json.Unmarshal(resp.Details, &out)
	setGitStatus(&repo, out)
	if repo.App != "" {
		apps, err := readApps(ctx, r.store, r.account)
		if err != nil {
			return "", err
		}
		if !slices.ContainsFunc(apps, func(a appSettings) bool { return a.Name == repo.App }) {
			note, repo.App = "the app "+repo.App+" is not here, so new files build nothing", ""
		}
	}
	// A webhook's address holds the repository's ID and key.
	if id, err := hex.DecodeString(b.ID); err != nil || len(id) != 6 {
		repo.ID, repo.HookHash = randomHex(6), ""
	}
	if key, err := hex.DecodeString(b.HookHash); err != nil || len(key) != 32 {
		repo.HookHash = ""
	}
	r.git.Lock()
	defer r.git.Unlock()
	err = changeGitRepos(ctx, r.store, r.account, func(list []gitRepo) ([]gitRepo, error) {
		if i := slices.IndexFunc(list, func(x gitRepo) bool { return x.Path == b.Path }); i >= 0 {
			had := list[i]
			if had.HookHash != "" || had.ID != repo.ID {
				repo.ID, repo.HookHash = had.ID, had.HookHash
			}
			repo.Deployed, repo.DeployedAt, repo.LastRun = had.Deployed, had.DeployedAt, had.LastRun
			list[i] = repo
			return list, nil
		}
		if len(list) >= maxGitRepos {
			return nil, &agentclient.Rejected{Reason: "an account can keep at most 20 repositories"}
		}
		if findGitRepo(list, repo.ID) >= 0 {
			repo.ID, repo.HookHash = randomHex(6), ""
		}
		return append(list, repo), nil
	})
	return note, err
}

// webDisks puts back Web Disk logins with the passwords they had. A login
// the account has and the backup does not name stays as it is.
func (r *settingsRestore) webDisks(ctx context.Context, set settingsToRestore) error {
	for _, d := range set.WebDisks {
		if err := r.note("webdisk", d.Name, r.webDisk(ctx, d)); err != nil {
			return err
		}
	}
	return nil
}

func (r *settingsRestore) webDisk(ctx context.Context, d acctbackup.WebDisk) error {
	digest, err := hex.DecodeString(d.Digest)
	folder, ferr := cleanLoginFolder(d.Folder)
	if !webDiskNameRe.MatchString(d.Name) || err != nil || len(digest) != 32 || ferr != nil {
		return &agentclient.Rejected{Reason: "its settings are not valid"}
	}
	login := panelauth.WebDisk{Username: r.account + "_" + d.Name, Account: r.account, Name: d.Name, Folder: folder, ReadOnly: d.ReadOnly}
	if err := r.store.RestoreWebDisk(ctx, login, digest); err != nil {
		return &agentclient.Rejected{Reason: err.Error()}
	}
	return nil
}

// fileSettings puts back the file manager's preferences.
func (r *settingsRestore) fileSettings(ctx context.Context, set settingsToRestore) error {
	if len(set.FileSettings) == 0 {
		return nil
	}
	st := defaultFileSettings()
	err := json.Unmarshal(set.FileSettings, &st)
	if err == nil {
		err = st.check()
	}
	if err != nil {
		return r.note("files", r.account, &agentclient.Rejected{Reason: "they are not valid: " + err.Error()})
	}
	raw, _ := json.Marshal(st)
	return r.note("files", r.account, r.store.SetMeta(ctx, fileSettingsKey(r.account), string(raw)))
}

// settingsRestores keeps the last restore of settings of each account. One
// with many sites takes longer than a request may, so it goes on by itself.
type settingsRestores struct {
	mu   sync.Mutex
	last map[string]*settingsRestoreJob
}

type settingsRestoreJob struct {
	BackupID string           `json:"backup_id"`
	Running  bool             `json:"running"`
	Started  int64            `json:"started"`
	Settings []SettingRestore `json:"settings"`
	Skipped  []string         `json:"skipped,omitempty"` // parts the plan leaves out
	Error    string           `json:"error,omitempty"`
}

func (s *settingsRestores) view(account string) (settingsRestoreJob, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if job := s.last[account]; job != nil {
		return *job, true
	}
	return settingsRestoreJob{}, false
}

// begin starts an account's job unless one runs.
func (s *settingsRestores) begin(account string, job settingsRestoreJob) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.last[account]; old != nil && old.Running {
		return false
	}
	if s.last == nil {
		s.last = map[string]*settingsRestoreJob{}
	}
	s.last[account] = &job
	return true
}

func (s *settingsRestores) end(account string, done []SettingRestore, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job := s.last[account]
	job.Running, job.Settings = false, done
	if err != nil {
		job.Error = "not everything was put back: " + err.Error()
	}
}

// POST /api/v1/backups/settings {account, backup_id, parts}: puts back the
// settings of an inspected backup, all of them or the named parts. It answers
// when they are done, or after 20 seconds with running: true; then GET
// /api/v1/backups/settings?account= has the result.
func (s *Server) handleRestoreSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string   `json:"account"`
		BackupID string   `json:"backup_id"`
		Parts    []string `json:"parts"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil || !backupIDRe.MatchString(body.BackupID) {
		writeErr(w, http.StatusBadRequest, "need an account and a backup ID")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	for _, p := range body.Parts {
		if !slices.ContainsFunc(settingParts, func(x struct{ Name, Path string }) bool { return x.Name == p }) {
			writeErr(w, http.StatusBadRequest, "parts are sites, protection, senders, filters, apps, git, webdisk and files")
			return
		}
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if acct.Suspended {
		writeErr(w, http.StatusConflict, "the account is suspended")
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
	// An account's own login gets back what it may change itself.
	var off []string
	if sess.Role == panelauth.RoleUser {
		off = s.disabledFeatures(r.Context(), acct.Account)
	}
	job := settingsRestoreJob{BackupID: body.BackupID, Running: true, Started: time.Now().Unix(), Settings: []SettingRestore{}}
	wanted := map[string]bool{}
	for _, p := range settingParts {
		if len(body.Parts) > 0 && !slices.Contains(body.Parts, p.Name) {
			continue
		}
		if f, gated := featureForPath(p.Path); gated && slices.Contains(off, f.Name) {
			job.Skipped = append(job.Skipped, p.Name)
			continue
		}
		wanted[p.Name] = true
	}
	set := backup.Bundle
	set.keep(func(part string) bool { return wanted[part] })
	if set.empty() {
		writeErr(w, http.StatusNotFound, "this backup has no such settings")
		return
	}
	if !s.restores.begin(acct.Account, job) {
		writeErr(w, http.StatusConflict, "settings of this account are being put back already")
		return
	}
	ip, finished := peerIP(r).String(), make(chan struct{})
	go func() {
		defer close(finished)
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Minute)
		defer cancel()
		run := settingsRestore{store: s.cfg.Auth, apply: s.agentApply(), account: acct.Account, git: &s.git.mu, images: true}
		err := run.run(ctx, set)
		for _, d := range run.done {
			result := "ok"
			if !d.Restored {
				result = "failed"
			}
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "restore-"+d.Part, acct.Account+":"+d.Name, ip, result)
		}
		s.restores.end(acct.Account, append([]SettingRestore{}, run.done...), err)
	}()
	select {
	case <-finished:
	case <-time.After(s.restoreWait()):
	}
	s.answerRestore(w, acct.Account)
}

func (s *Server) restoreWait() time.Duration {
	if s.cfg.SettingsRestoreWait > 0 {
		return s.cfg.SettingsRestoreWait
	}
	return 20 * time.Second
}

// GET /api/v1/backups/settings?account=: the last restore of settings.
func (s *Server) handleSettingsRestoreStatus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	s.answerRestore(w, acct.Account)
}

func (s *Server) answerRestore(w http.ResponseWriter, account string) {
	job, ok := s.restores.view(account)
	if !ok {
		writeErr(w, http.StatusNotFound, "no settings were put back since the panel started")
		return
	}
	code := http.StatusOK
	if job.Running {
		code = http.StatusAccepted
	}
	writeJSON(w, code, struct {
		OK bool `json:"ok"`
		settingsRestoreJob
	}{job.Error == "", job})
}
