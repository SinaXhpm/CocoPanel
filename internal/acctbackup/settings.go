package acctbackup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/coco-panel/cocopanel/internal/agentclient"
)

// Settings are what an account has besides its files, mail, databases and
// what every hosting panel knows. Only CocoPanel's own format keeps them.
// The agent checks each one again when it is put back.
type Settings struct {
	Sites       []Site           `json:"sites,omitempty"`
	MailFilters []MailboxFilters `json:"mail_filters,omitempty"`
	GitRepos    []GitRepo        `json:"git_repos,omitempty"`
	Apps        []App            `json:"apps,omitempty"`
	WebDisks    []WebDisk        `json:"web_disks,omitempty"`
	// FileSettings are the file manager's preferences, as the panel keeps
	// them (a JSON object); the panel checks them when it puts them back.
	FileSettings json.RawMessage `json:"file_settings,omitempty"`
}

// Empty reports whether there is nothing to put back.
func (s *Settings) Empty() bool {
	return len(s.Sites) == 0 && len(s.MailFilters) == 0 && len(s.GitRepos) == 0 && len(s.Apps) == 0 &&
		len(s.WebDisks) == 0 && len(s.FileSettings) == 0
}

// WebDisk is a login of the Web Disk (the files as a network drive): one
// device or person, limited to a folder and, if wanted, to reading.
type WebDisk struct {
	// Name is the part after "<account>_" in the login.
	Name     string `json:"name"`
	Folder   string `json:"folder,omitempty"` // "" is the whole home
	ReadOnly bool   `json:"read_only,omitempty"`
	// Digest is the panel's SHA-256 of the password (hex), so that devices
	// still sign in after a restore. The passwords are long and random.
	Digest string `json:"digest"`
}

// Site holds one domain's settings. A domain that has only the defaults is
// not listed.
type Site struct {
	Domain string `json:"domain"`
	// RedirectStatus is set for a redirect domain that answers with 302.
	RedirectStatus int             `json:"redirect_status,omitempty"`
	Options        *SiteOptions    `json:"options,omitempty"`
	Protection     *SiteProtection `json:"protection,omitempty"`
}

// SiteOptions are the settings of /api/v1/settings for a domain.
type SiteOptions struct {
	Www              string            `json:"www"`     // both, www or bare
	Rewrite          string            `json:"rewrite"` // auto, single-page or off
	DirectoryListing bool              `json:"directory_listing"`
	IndexFiles       []string          `json:"index_files"`
	MaxUploadMiB     int               `json:"max_upload_mib"`
	MaxSeconds       int               `json:"max_seconds"`
	CacheDays        int               `json:"cache_days"`
	Compress         bool              `json:"compress"`
	PHP              map[string]string `json:"php,omitempty"`
}

// SiteProtection is a domain's folder passwords, hotlink protection, blocked
// addresses and error pages.
type SiteProtection struct {
	ProtectedDirs []ProtectedDir `json:"protected_dirs,omitempty"`
	Hotlink       *Hotlink       `json:"hotlink,omitempty"`
	DenyIPs       []string       `json:"deny_ips,omitempty"`
	ErrorPages    []ErrorPage    `json:"error_pages,omitempty"`
}

type ProtectedDir struct {
	Path  string    `json:"path"`
	Realm string    `json:"realm"`
	Users []DirUser `json:"users"`
}

type DirUser struct {
	Name         string `json:"name"`
	PasswordHash string `json:"password_hash"`
}

type Hotlink struct {
	Extensions   []string `json:"extensions"`
	AllowedSites []string `json:"allowed_sites"`
	AllowDirect  bool     `json:"allow_direct"`
}

type ErrorPage struct {
	Code int    `json:"code"`
	Path string `json:"path"`
}

// MailboxFilters are one mailbox's rules and autoreply.
type MailboxFilters struct {
	Email   string                  `json:"email"`
	Filters agentclient.MailFilters `json:"filters"`
}

// GitRepo is a repository of the panel's Git deployment. Its files, with the
// history, are in the home.
type GitRepo struct {
	ID         string `json:"id"`
	Path       string `json:"path"`
	URL        string `json:"url"`
	Branch     string `json:"branch,omitempty"`
	Target     string `json:"target,omitempty"`
	AutoDeploy bool   `json:"auto_deploy,omitempty"`
	App        string `json:"app,omitempty"`
	HookHash   string `json:"hook_hash,omitempty"` // SHA-256 of the webhook's key
}

// App is an app of the account, in the form of the panel's /api/v1/apps.
type App struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // node, python, rust, laravel, static or container
	Root    string `json:"root"`
	Startup string `json:"startup"`
	Domain  string `json:"domain"`
	Path    string `json:"path"`
	// Env holds extra environment variables; a Laravel project has .env.
	Env     map[string]string `json:"env"`
	Enabled bool              `json:"enabled"`
	// Listen is socket or port; empty leaves it to the kind.
	Listen string `json:"listen,omitempty"`
	// Args are the startup program's arguments, options of gunicorn, or what
	// a container runs.
	Args    []string    `json:"args,omitempty"`
	Workers []AppWorker `json:"workers,omitempty"`
	// PHP, Scheduler, Websockets, Migrate and Octane are for Laravel projects.
	PHP        string `json:"php,omitempty"`
	Scheduler  bool   `json:"scheduler,omitempty"`
	Websockets bool   `json:"websockets,omitempty"`
	Migrate    bool   `json:"migrate,omitempty"`
	Octane     bool   `json:"octane,omitempty"`
	// Version is a Node.js or Python version other than the server's.
	Version string `json:"version,omitempty"`
	// Image to User are for containers; Port is where the image listens.
	Image      string   `json:"image,omitempty"`
	Port       int      `json:"port,omitempty"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	User       string   `json:"user,omitempty"`
	Workdir    string   `json:"workdir,omitempty"`
	// Volumes are folders of the account that its containers see; Services
	// are containers beside the app's own, such as its database.
	Volumes  []AppVolume  `json:"volumes,omitempty"`
	Services []AppService `json:"services,omitempty"`
	Limits   *AppLimits   `json:"limits,omitempty"`
}

// AppVolume gives a container a folder: From is in the app's folder ("data",
// or "." for all of it) or in the home ("~/uploads").
type AppVolume struct {
	From     string `json:"from"`
	To       string `json:"to"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// AppService is a container beside an app, reached by its name.
type AppService struct {
	Name       string            `json:"name"`
	Image      string            `json:"image"`
	Args       []string          `json:"args,omitempty"`
	Entrypoint []string          `json:"entrypoint,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	User       string            `json:"user,omitempty"`
	Workdir    string            `json:"workdir,omitempty"`
	Volumes    []AppVolume       `json:"volumes,omitempty"`
	Limits     *AppLimits        `json:"limits,omitempty"`
}

// AppLimits are the most an app may use inside its account's plan. Zero
// leaves one to the plan.
type AppLimits struct {
	MemoryMiB  int `json:"memory_mib,omitempty"`
	CPUPercent int `json:"cpu_percent,omitempty"`
	Processes  int `json:"processes,omitempty"`
}

// AppWorker is a background program of an app, such as a queue worker.
type AppWorker struct {
	Name      string   `json:"name"`
	Run       []string `json:"run"`
	Processes int      `json:"processes"`
}

// More of each than an account can have; a backup with more is not ours.
const (
	MaxApps        = 50
	maxSites       = 5000
	maxMailFilters = 20000
	maxGitRepos    = 100
	maxWebDisks    = 100
	// maxFileSettings is far more than the preferences take.
	maxFileSettings = 64 << 10
)

var (
	webDiskNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	webDiskDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// keepValid drops what has no valid name of its own, so that one broken
// entry does not stand in the way of the rest of the backup.
func keepValid[T any](b *Bundle, what string, list []T, limit int, name func(*T) (string, bool)) []T {
	seen := map[string]bool{}
	var kept []T
	for i := range list {
		n, ok := name(&list[i])
		if !ok || seen[n] || len(kept) == limit {
			b.warn("%s of this backup was left out: its name is not valid or not its own", what)
			continue
		}
		seen[n] = true
		kept = append(kept, list[i])
	}
	return kept
}

func (b *Bundle) cleanSettings() {
	b.Apps = keepValid(b, "an app", b.Apps, MaxApps, func(a *App) (string, bool) {
		return a.Name, appNameRe.MatchString(a.Name)
	})
	b.Sites = keepValid(b, "a site's settings", b.Sites, maxSites, func(s *Site) (ok string, valid bool) {
		s.Domain, valid = normDomain(s.Domain)
		return s.Domain, valid
	})
	b.MailFilters = keepValid(b, "a mailbox's filters", b.MailFilters, maxMailFilters, func(m *MailboxFilters) (ok string, valid bool) {
		m.Email, valid = normAddress(m.Email)
		return m.Email, valid
	})
	b.GitRepos = keepValid(b, "a Git repository", b.GitRepos, maxGitRepos, func(r *GitRepo) (string, bool) {
		return r.Path, r.Path != "" && safeRel(r.Path)
	})
	b.WebDisks = keepValid(b, "a Web Disk login", b.WebDisks, maxWebDisks, func(d *WebDisk) (string, bool) {
		d.Digest = strings.ToLower(d.Digest)
		return d.Name, webDiskNameRe.MatchString(d.Name) && webDiskDigestRe.MatchString(d.Digest) &&
			(d.Folder == "" || safeRel(d.Folder))
	})
	if raw := bytes.TrimSpace(b.FileSettings); len(raw) > 0 {
		var obj map[string]json.RawMessage
		var flat bytes.Buffer
		if len(raw) > maxFileSettings || json.Unmarshal(raw, &obj) != nil || obj == nil || json.Compact(&flat, raw) != nil {
			if string(raw) != "null" {
				b.warn("the file manager's preferences of this backup were left out: they are not valid")
			}
			flat.Reset()
		}
		b.FileSettings = nil
		if flat.Len() > 0 {
			b.FileSettings = flat.Bytes()
		}
	}
}

// Containers are the apps whose files may belong to users of their own (see
// owner.go). They have to be there before the files are restored.
func (s *Settings) Containers() []App {
	var out []App
	if s != nil {
		for _, a := range s.Apps {
			if a.Kind == "container" {
				out = append(out, a)
			}
		}
	}
	return out
}

// SiteNames, FilterAddresses and RepoPaths name what there is, for reports.
func (s *Settings) SiteNames() []string {
	var out []string
	for _, x := range s.Sites {
		out = append(out, x.Domain)
	}
	return out
}

func (s *Settings) FilterAddresses() []string {
	var out []string
	for _, x := range s.MailFilters {
		out = append(out, x.Email)
	}
	return out
}

func (s *Settings) RepoPaths() []string {
	var out []string
	for _, x := range s.GitRepos {
		out = append(out, x.Path)
	}
	return out
}

func (s *Settings) webDiskNames() []string {
	var out []string
	for _, x := range s.WebDisks {
		out = append(out, x.Name)
	}
	return out
}

func (s *Settings) appNames() []string {
	var out []string
	for _, x := range s.Apps {
		out = append(out, x.Name)
	}
	return out
}

// noPlaceIn lists what another panel's format cannot carry. The files that
// belong to it are in the home folder and stay in the backup.
func (s *Settings) noPlaceIn(format string) []string {
	var out []string
	for _, x := range []struct {
		what  string
		names []string
	}{
		{"apps", s.appNames()},
		{"the settings and folder passwords of sites", s.SiteNames()},
		{"the filters and autoreplies of mailboxes", s.FilterAddresses()},
		{"Git deployment", s.RepoPaths()},
		{"Web Disk logins", s.webDiskNames()},
	} {
		if len(x.names) == 0 {
			continue
		}
		list := strings.Join(x.names[:min(len(x.names), 20)], ", ")
		if more := len(x.names) - 20; more > 0 {
			list += fmt.Sprintf(" and %d more", more)
		}
		out = append(out, fmt.Sprintf("the %s format has no place for %s: set these up again after a restore: %s", format, x.what, list))
	}
	if len(s.FileSettings) > 0 {
		out = append(out, fmt.Sprintf("the %s format has no place for the file manager's preferences: set them again after a restore", format))
	}
	return out
}
