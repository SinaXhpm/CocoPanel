package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/filemgr"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The settings an account's owner may change (cPanel's Domains, MultiPHP
// Manager and INI Editor, Indexes, Optimize Website and preferences), each
// with a title, a sentence of help, the values it may have, its default and
// its value now. A program can show them without knowing any of them.
// Everything has a default that suits most sites, so none has to be set.

type settingChoice struct {
	Value string `json:"value"`
	Title string `json:"title"`
}

type setting struct {
	Name    string          `json:"name"`
	Title   string          `json:"title"`
	Help    string          `json:"help"`
	Type    string          `json:"type"` // switch, number, choice, text, folder or list
	Unit    string          `json:"unit,omitempty"`
	Choices []settingChoice `json:"choices,omitempty"`
	Min     *int            `json:"min,omitempty"`
	Max     *int            `json:"max,omitempty"`
	Value   any             `json:"value"`
	// Default is what a reset returns to; null when there is no such value.
	Default any `json:"default"`

	// set puts a new value into a change; nil returns it to the default.
	set func(c *settingsChange, value any) error
}

type settingGroup struct {
	Name     string    `json:"name"`
	Title    string    `json:"title"`
	Scope    string    `json:"scope"` // domain or account
	Settings []setting `json:"settings"`
}

// settingsChange collects what one request changes.
type settingsChange struct {
	site  agentclient.SiteChanges
	sited bool
	files *fileSettings
	shell *string
	keys  *bool
}

func numbers(lo, hi int) (*int, *int) { return &lo, &hi }

// check turns a JSON value into the type the setting has.
func (s *setting) check(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%s: the value is not valid JSON", s.Name)
	}
	bad := func(what string) (any, error) { return nil, fmt.Errorf("%s must be %s", s.Name, what) }
	text, isText := v.(string)
	text = strings.TrimSpace(text)
	switch s.Type {
	case "switch":
		if b, ok := v.(bool); ok {
			return b, nil
		}
		switch strings.ToLower(text) {
		case "on", "true", "yes", "1":
			return true, nil
		case "off", "false", "no", "0":
			return false, nil
		}
		return bad("true or false")
	case "number":
		if n, ok := v.(json.Number); ok {
			text = n.String()
		}
		n, err := strconv.Atoi(text)
		if err != nil || s.Min != nil && n < *s.Min || s.Max != nil && n > *s.Max {
			if s.Min != nil && s.Max != nil {
				return bad(strings.TrimSpace(fmt.Sprintf("a number from %d to %d %s", *s.Min, *s.Max, s.Unit)))
			}
			return bad("a whole number")
		}
		return n, nil
	case "choice":
		if n, ok := v.(json.Number); ok {
			text, isText = n.String(), true // PHP 8.4, redirect status 301
		}
		var names []string
		for _, c := range s.Choices {
			if isText && c.Value == text {
				return text, nil
			}
			names = append(names, c.Value)
		}
		return bad("one of " + strings.Join(names, ", "))
	case "list":
		if isText {
			return strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }), nil
		}
		items, ok := v.([]any)
		out := []string{}
		for _, it := range items {
			name, isName := it.(string)
			ok = ok && isName
			out = append(out, strings.TrimSpace(name))
		}
		if !ok {
			return bad("a list of names")
		}
		return out, nil
	default: // text, folder
		if !isText || strings.ContainsAny(text, "\x00\r\n") {
			return bad("a text")
		}
		if s.Type == "folder" {
			p, err := filemgr.Clean(text)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", s.Name, err)
			}
			if p == "." {
				p = ""
			}
			return p, nil
		}
		return text, nil
	}
}

// site makes the set function of a setting the agent keeps per domain.
// into returns where the change takes the value.
func site(into func(c *agentclient.SiteChanges) any) func(*settingsChange, any) error {
	return func(c *settingsChange, value any) error {
		if value == nil {
			return errors.New("it has no default")
		}
		c.sited = true
		raw, _ := json.Marshal(value)
		return json.Unmarshal(raw, into(&c.site))
	}
}

// siteSettingGroups describes one domain's settings.
func siteSettingGroups(d *accountDetails, dom *siteDetails) []settingGroup {
	st := &dom.Settings
	address := settingGroup{Name: "address", Title: "Address", Scope: "domain"}
	if dom.Www != nil {
		address.Settings = append(address.Settings, setting{
			Name: "www", Title: "With or without www", Type: "choice",
			Help:  "Which address visitors end up on.",
			Value: st.Www, Default: "both",
			Choices: []settingChoice{{"both", "Both addresses show the site"}, {"www", "Send visitors to www." + dom.Domain}, {"bare", "Send visitors to " + dom.Domain}},
			set:     site(func(c *agentclient.SiteChanges) any { return &c.Www }),
		})
	}
	address.Settings = append(address.Settings, setting{
		Name: "force_https", Title: "Always use HTTPS", Type: "switch",
		Help:  "Send visitors who come without encryption to the encrypted address. Works once the domain has a certificate.",
		Value: dom.ForceHTTPS, Default: false,
		set: site(func(c *agentclient.SiteChanges) any { return &c.ForceHTTPS }),
	})
	if dom.Kind == "redirect" {
		target := ""
		if dom.RedirectTarget != nil {
			target = *dom.RedirectTarget
		}
		address.Settings = append(address.Settings, setting{
			Name: "redirect_target", Title: "Send visitors to", Type: "text",
			Help:  "The full address, such as https://example.com.",
			Value: target,
			set:   site(func(c *agentclient.SiteChanges) any { return &c.RedirectTarget }),
		}, setting{
			Name: "redirect_status", Title: "Kind of redirect", Type: "choice",
			Help:  "Browsers and search engines remember a permanent redirect.",
			Value: strconv.Itoa(dom.RedirectStatus), Default: "301",
			Choices: []settingChoice{{"301", "Permanent"}, {"302", "For now"}},
			set: func(c *settingsChange, value any) error {
				n, _ := strconv.Atoi(fmt.Sprint(value))
				c.sited, c.site.RedirectStatus = true, &n
				return nil
			},
		})
		return []settingGroup{address}
	}

	uploadMin, uploadMax := numbers(1, 2048)
	secondsMin, secondsMax := numbers(10, 3600)
	daysMin, daysMax := numbers(0, 365)
	web := settingGroup{Name: "site", Title: "Website", Scope: "domain", Settings: []setting{
		{
			Name: "docroot", Title: "Folder of the site", Type: "folder",
			Help:  "The folder in the home whose files visitors see. It is made if it does not exist.",
			Value: dom.Docroot,
			set:   site(func(c *agentclient.SiteChanges) any { return &c.DocrootRel }),
		},
		{
			Name: "rewrite", Title: "Addresses without a file", Type: "choice",
			Help:  "What answers an address such as /about that is no file of the site. An error page of your own for 404 is shown with Not found, or when the site has no index.php.",
			Value: st.Rewrite, Default: "auto",
			Choices: []settingChoice{{"auto", "The site's index.php, as WordPress, Laravel and most PHP programs need"},
				{"single-page", "The site's index.html, as React, Vue and Angular apps need"}, {"off", "Not found"}},
			set: site(func(c *agentclient.SiteChanges) any { return &c.Rewrite }),
		},
		{
			Name: "index_files", Title: "Start pages", Type: "list",
			Help:  "The file shown for a folder; the first one that exists.",
			Value: st.IndexFiles, Default: []string{"index.php", "index.html", "index.htm"},
			set: site(func(c *agentclient.SiteChanges) any { return &c.IndexFiles }),
		},
		{
			Name: "directory_listing", Title: "List files", Type: "switch",
			Help:  "Show visitors the files of a folder that has no start page.",
			Value: st.DirectoryListing, Default: false,
			set: site(func(c *agentclient.SiteChanges) any { return &c.DirectoryListing }),
		},
		{
			Name: "max_upload_mib", Title: "Largest upload", Type: "number", Unit: "MiB", Min: uploadMin, Max: uploadMax,
			Help:  "The largest file a visitor or the site's own admin pages can upload.",
			Value: st.MaxUploadMiB, Default: 64,
			set: site(func(c *agentclient.SiteChanges) any { return &c.MaxUploadMiB }),
		},
		{
			Name: "max_seconds", Title: "Longest run time", Type: "number", Unit: "seconds", Min: secondsMin, Max: secondsMax,
			Help:  "How long one request may take, such as an import or a backup in WordPress.",
			Value: st.MaxSeconds, Default: 60,
			set: site(func(c *agentclient.SiteChanges) any { return &c.MaxSeconds }),
		},
		{
			Name: "cache_days", Title: "Browser cache", Type: "number", Unit: "days", Min: daysMin, Max: daysMax,
			Help:  "How long browsers keep images, styles and scripts. 0 leaves it to them.",
			Value: st.CacheDays, Default: 0,
			set: site(func(c *agentclient.SiteChanges) any { return &c.CacheDays }),
		},
		{
			Name: "compress", Title: "Compress pages", Type: "switch",
			Help:  "Send text, styles and scripts compressed, which loads faster.",
			Value: st.Compress, Default: true,
			set: site(func(c *agentclient.SiteChanges) any { return &c.Compress }),
		},
	}}
	return []settingGroup{address, web, phpSettingGroup(d, dom)}
}

// phpTexts are the names and explanations of the agent's PHP settings.
var phpTexts = map[string][2]string{
	"memory_limit":           {"Memory per request", "How much memory one PHP request may use."},
	"max_input_vars":         {"Form fields", "How many fields one form may have. Large menus and theme options need more."},
	"max_file_uploads":       {"Files per upload", "How many files one form may upload at once."},
	"display_errors":         {"Show errors", "Show PHP's errors on the page. Good while building a site, never on a live one; they are in the logs either way."},
	"error_reporting":        {"Errors to report", "Which of PHP's messages count as errors."},
	"date.timezone":          {"Time zone", "The time zone of PHP's clock, such as Europe/Berlin."},
	"session.gc_maxlifetime": {"Session length", "How long visitors stay signed in without doing anything."},
	"allow_url_fopen":        {"Open addresses as files", "Let PHP read web addresses like files. Some plugins need it."},
	"short_open_tag":         {"Short tags", "Accept <? for <?php, as very old programs use it."},
}

var phpChoiceTexts = map[string]string{"standard": "Everything but deprecations", "all": "Everything", "errors": "Only errors"}

func phpSettingGroup(d *accountDetails, dom *siteDetails) settingGroup {
	version := "none"
	if dom.PHPVersion != nil {
		version = *dom.PHPVersion
	}
	versions := []settingChoice{}
	newest := ""
	for _, v := range d.PHPVersions {
		versions = append(versions, settingChoice{v, "PHP " + v})
	}
	if len(d.PHPVersions) > 0 {
		newest = (&accountDetails{PHPVersions: d.PHPVersions}).phpVersion()
	}
	versions = append(versions, settingChoice{"none", "No PHP, only files"})
	g := settingGroup{Name: "php", Title: "PHP", Scope: "domain", Settings: []setting{{
		Name: "php_version", Title: "PHP version", Type: "choice", Choices: versions,
		Help:  "The PHP that runs the site.",
		Value: version, Default: newest,
		set: site(func(c *agentclient.SiteChanges) any { return &c.PhpVersion }),
	}}}
	for _, p := range d.PHPSettings {
		text, known := phpTexts[p.Name]
		if !known {
			text = [2]string{p.Name, ""}
		}
		st := setting{Name: "php." + p.Name, Title: text[0], Help: text[1], Type: "text"}
		current, changed := dom.Settings.Php[p.Name]
		if !changed {
			current = p.Default
		}
		lo, hi := numbers(p.Min, p.Max)
		value := func(v string) any { return v } // from the agent's form
		form := func(v any) string { return fmt.Sprint(v) }
		switch p.Type {
		case "mebibytes":
			if p.Name == "memory_limit" && d.Limits.MemoryMaxMiB > 0 {
				*hi = min(*hi, d.Limits.MemoryMaxMiB)
			}
			st.Type, st.Unit, st.Min, st.Max = "number", "MiB", lo, hi
			value = func(v string) any { n, _ := strconv.Atoi(strings.TrimSuffix(v, "M")); return n }
			form = func(v any) string { return fmt.Sprint(v) + "M" }
		case "number":
			st.Type, st.Min, st.Max = "number", lo, hi
			if p.Name == "session.gc_maxlifetime" {
				st.Unit = "seconds"
			}
			value = func(v string) any { n, _ := strconv.Atoi(v); return n }
		case "switch":
			st.Type = "switch"
			value = func(v string) any { return v == "on" }
			form = func(v any) string {
				if v == true {
					return "on"
				}
				return "off"
			}
		case "choice":
			st.Type = "choice"
			for _, c := range p.Choices {
				title := phpChoiceTexts[c]
				if title == "" {
					title = c
				}
				st.Choices = append(st.Choices, settingChoice{c, title})
			}
		}
		st.Value, st.Default = value(current), value(p.Default)
		name, kind := p.Name, p.Type
		st.set = func(c *settingsChange, v any) error {
			c.sited = true
			if c.site.Php == nil {
				c.site.Php = map[string]*string{}
			}
			c.site.Php[name] = nil
			if v == nil {
				return nil
			}
			text := form(v)
			if kind == "time-zone" && !knownTimeZone(text) {
				return errors.New("there is no such time zone; an example is Europe/Berlin")
			}
			c.site.Php[name] = &text
			return nil
		}
		g.Settings = append(g.Settings, st)
	}
	return g
}

// knownTimeZone is true as well when this server has no list of zones.
func knownTimeZone(name string) bool {
	if _, err := time.LoadLocation(name); err == nil && name != "" && name != "Local" {
		return true
	}
	_, err := time.LoadLocation("Europe/Berlin")
	return err != nil
}

// fileSettingGroup describes the file manager's preferences.
func fileSettingGroup(st, def fileSettings) settingGroup {
	daysMin, daysMax := numbers(0, 365)
	modes := "Octal, such as 0644 for a file and 0755 for a folder."
	g := settingGroup{Name: "files", Title: "File manager", Scope: "account", Settings: []setting{
		{Name: "files.start_folder", Title: "Folder to open", Type: "folder", Help: "Where the file manager starts. Empty is the home.", Value: st.StartFolder, Default: def.StartFolder},
		{Name: "files.show_hidden", Title: "Show hidden files", Type: "switch", Help: "List files whose name starts with a dot, such as .htaccess.", Value: st.ShowHidden, Default: def.ShowHidden},
		{Name: "files.sort", Title: "Order", Type: "choice", Help: "How files are listed.", Value: st.Sort, Default: def.Sort,
			Choices: []settingChoice{{"name", "Name"}, {"size", "Size"}, {"mtime", "Last change"}, {"type", "Type"}}},
		{Name: "files.sort_desc", Title: "Reverse order", Type: "switch", Help: "The largest, newest or last first.", Value: st.SortDesc, Default: def.SortDesc},
		{Name: "files.use_trash", Title: "Use the trash", Type: "switch", Help: "Deleted files go to the trash, where they can be taken back.", Value: st.UseTrash, Default: def.UseTrash},
		{Name: "files.trash_days", Title: "Empty the trash after", Type: "number", Unit: "days", Min: daysMin, Max: daysMax, Help: "The trash counts as used space. 0 never empties it.", Value: st.TrashDays, Default: def.TrashDays},
		{Name: "files.on_conflict", Title: "When a file is in the way", Type: "choice", Help: "For copies, moves and uploads that do not say themselves.", Value: st.OnConflict, Default: def.OnConflict,
			Choices: []settingChoice{{"ask", "Stop and ask"}, {"overwrite", "Replace it"}, {"skip", "Keep it and skip the new one"}, {"rename", "Keep both"}}},
		{Name: "files.file_mode", Title: "Permissions of new files", Type: "text", Help: modes, Value: st.FileMode, Default: def.FileMode},
		{Name: "files.folder_mode", Title: "Permissions of new folders", Type: "text", Help: modes, Value: st.FolderMode, Default: def.FolderMode},
		{Name: "files.skip_in_search", Title: "Folders to leave out of searches", Type: "list", Help: "Names of folders, such as node_modules.", Value: st.SkipInSearch, Default: def.SkipInSearch},
	}}
	for i := range g.Settings {
		s := &g.Settings[i]
		field, reset := strings.TrimPrefix(s.Name, "files."), s.Default
		s.set = func(c *settingsChange, value any) error {
			if value == nil {
				value = reset
			}
			if c.files == nil {
				next := st
				c.files = &next
			}
			raw, _ := json.Marshal(map[string]any{field: value})
			return json.Unmarshal(raw, c.files)
		}
	}
	return g
}

// shellTitles are in the order of what they allow.
var shellTitles = []settingChoice{{"none", "No access"}, {"sftp", "Files only (SFTP)"}, {"jailed", "Files and a terminal (SSH), inside the account"}}

// accessSettingGroup describes who gets in over SSH and SFTP.
func accessSettingGroup(d *accountDetails) settingGroup {
	var shells []settingChoice
	for _, c := range shellTitles {
		shells = append(shells, c)
		if c.Value == d.Limits.MaxShell {
			break
		}
	}
	return settingGroup{Name: "access", Title: "SSH and SFTP", Scope: "account", Settings: []setting{
		{
			Name: "access.shell", Title: "Access", Type: "choice", Choices: shells,
			Help:  "What the account's own login may do over SSH. The plan sets the most it may be.",
			Value: d.Shell, Default: "sftp",
			set: func(c *settingsChange, v any) error {
				if v == nil {
					v = "sftp"
				}
				if !slices.ContainsFunc(shells, func(s settingChoice) bool { return s.Value == v }) {
					return errors.New("the plan does not include it")
				}
				shell := fmt.Sprint(v)
				c.shell = &shell
				return nil
			},
		},
		{
			Name: "access.ssh_keys_only", Title: "Keys only", Type: "switch",
			Help:  "Refuse the password over SSH and SFTP, which stops everybody who guesses passwords. Add a key first.",
			Value: d.SSHKeysOnly, Default: false,
			set: func(c *settingsChange, v any) error {
				on := v == true
				c.keys = &on
				return nil
			},
		},
	}}
}

type furtherSettings struct {
	Title string `json:"title"`
	Path  string `json:"path"`
	// Needs is a parameter it takes besides account.
	Needs string `json:"needs,omitempty"`
}

// moreSettings are the parts of the panel with settings of their own.
var moreSettings = []furtherSettings{
	{"Protected folders, hotlink protection, IP blocker and error pages", "/api/v1/web/settings", "domain"},
	{"Certificates (SSL)", "/api/v1/ssl", ""},
	{"Cron jobs", "/api/v1/cron", ""},
	{"Databases", "/api/v1/databases", ""},
	{"FTP logins", "/api/v1/ftp", ""},
	{"SSH keys", "/api/v1/ssh-keys", ""},
	{"Web Disk logins", "/api/v1/webdisk", ""},
	{"DNS records", "/api/v1/dns/records", "domain"},
	{"DNS signatures (DNSSEC)", "/api/v1/dns/dnssec", "domain"},
	{"Mailboxes and forwarders", "/api/v1/email/overview", ""},
	{"Where mail goes", "/api/v1/email/routing", ""},
	{"Blocked and allowed senders", "/api/v1/email/senders", ""},
	{"Mail filters and autoreply", "/api/v1/email/filters", "email"},
	{"Calendars and address books", "/api/v1/email/calendars", "email"},
	{"Backups", "/api/v1/backups", ""},
	{"Git repositories", "/api/v1/git", ""},
	{"Apps", "/api/v1/apps", ""},
	{"WordPress", "/api/v1/wordpress", ""},
	{"API tokens", "/api/v1/tokens", ""},
}

// settingGroups describes everything: the domain's settings, then the
// account's.
func (s *Server) settingGroups(ctx context.Context, acct panelauth.ManagedAccount, d *accountDetails, dom *siteDetails) []settingGroup {
	groups := siteSettingGroups(d, dom)
	groups = append(groups, fileSettingGroup(s.fileSettings(ctx, acct.Account), defaultFileSettings()))
	return append(groups, accessSettingGroup(d))
}

// domainOf finds one of the account's domains; "" is the main one.
func (d *accountDetails) domainOf(name string) *siteDetails {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	for i := range d.Domains {
		if dom := &d.Domains[i]; dom.Domain == name || name == "" {
			return dom
		}
	}
	return nil
}

func (s *Server) writeSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, acct panelauth.ManagedAccount, d *accountDetails, dom *siteDetails, extra map[string]any) {
	type domainName struct {
		Domain string `json:"domain"`
		Kind   string `json:"kind"`
	}
	names := []domainName{}
	for _, x := range d.Domains {
		names = append(names, domainName{x.Domain, x.Kind})
	}
	var off []string
	if sess.Role == panelauth.RoleUser {
		off = s.disabledFeatures(r.Context(), acct.Account)
	}
	more := slices.DeleteFunc(slices.Clone(moreSettings), func(m furtherSettings) bool {
		f, gated := featureForPath(m.Path)
		return gated && slices.Contains(off, f.Name)
	})
	groups := s.settingGroups(r.Context(), acct, d, dom)
	if slices.Contains(off, "files") {
		groups = slices.DeleteFunc(groups, func(g settingGroup) bool { return g.Name == "files" })
	}
	out := map[string]any{"ok": true, "account": acct.Account, "domain": dom.Domain, "domains": names, "groups": groups, "more": more}
	maps.Copy(out, extra)
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/settings?account=&domain=: every setting with its value.
// Without a domain, the main one.
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	acct, d, ok := s.ownAccount(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	dom := d.domainOf(q.Get("domain"))
	if dom == nil {
		writeErr(w, http.StatusNotFound, "the domain does not belong to this account")
		return
	}
	s.writeSettings(w, r, sess, acct, &d, dom, nil)
}

// change reads a request's values into one domain's change. Settings the
// domain does not have are an error, or are left out with every set.
func (c *settingsChange) read(groups []settingGroup, values map[string]json.RawMessage, reset []string, every bool) error {
	known := map[string]*setting{}
	for i := range groups {
		for j := range groups[i].Settings {
			known[groups[i].Settings[j].Name] = &groups[i].Settings[j]
		}
	}
	one := func(name string, raw json.RawMessage) error {
		st := known[name]
		if st == nil {
			if every {
				return nil
			}
			return fmt.Errorf("this domain has no setting %q; GET /api/v1/settings lists them", name)
		}
		value := st.Default
		if raw != nil {
			v, err := st.check(raw)
			if err != nil {
				return err
			}
			value = v
		} else if strings.HasPrefix(name, "php.") {
			value = nil // the agent knows PHP's defaults
		}
		if err := st.set(c, value); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		if err := one(name, values[name]); err != nil {
			return err
		}
	}
	for _, name := range reset {
		if err := one(name, nil); err != nil {
			return err
		}
	}
	return nil
}

// POST /api/v1/settings {account, domain, set: {name: value}, reset:
// [names]}: changes the named settings and answers with all of them.
// Without a domain the main one is meant; "*" is every domain that has the
// setting.
func (s *Server) handleSetSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string                     `json:"account"`
		Domain  string                     `json:"domain"`
		Set     map[string]json.RawMessage `json:"set"`
		Reset   []string                   `json:"reset"`
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	names := slices.Concat(slices.Sorted(maps.Keys(body.Set)), body.Reset)
	if len(names) == 0 {
		writeErr(w, http.StatusBadRequest, "name at least one setting in set or reset")
		return
	}
	acct, d, ok := s.ownAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	every := strings.TrimSpace(body.Domain) == "*"
	show := d.domainOf(body.Domain)
	if every {
		show = d.domainOf("")
	}
	if show == nil {
		writeErr(w, http.StatusNotFound, "the domain does not belong to this account")
		return
	}
	if sess.Role == panelauth.RoleUser && slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "files.") }) &&
		slices.Contains(s.disabledFeatures(r.Context(), acct.Account), "files") {
		writeErr(w, http.StatusForbidden, "your hosting plan does not include the file manager")
		return
	}

	// Everything is checked before anything is changed.
	targets := []*siteDetails{show}
	if every {
		targets = nil
		for i := range d.Domains {
			targets = append(targets, &d.Domains[i])
		}
		for _, n := range names {
			if !slices.ContainsFunc(targets, func(t *siteDetails) bool { return hasSetting(s.settingGroups(r.Context(), acct, &d, t), n) }) {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("there is no setting %q; GET /api/v1/settings lists them", n))
				return
			}
		}
	}
	changes := make([]settingsChange, len(targets))
	for i, t := range targets {
		err := changes[i].read(s.settingGroups(r.Context(), acct, &d, t), body.Set, body.Reset, every)
		if err == nil && changes[i].files != nil {
			err = changes[i].files.check()
		}
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	failed := map[string]string{}
	changed := []string{}
	var first error
	for i, t := range targets {
		if !changes[i].sited {
			continue
		}
		err := s.changeSite(r.Context(), acct, t, changes[i].site)
		s.auditResult(r, sess, "site-settings", t.Domain+": "+strings.Join(names, ", "), err)
		if err != nil {
			failed[t.Domain] = err.Error()
			if first == nil {
				first = err
			}
			continue
		}
		changed = append(changed, t.Domain)
	}
	if first != nil && len(changed) == 0 {
		writeAgentErr(w, first)
		return
	}
	// The account's own settings are the same in every change.
	if err := s.changeAccountSettings(r, sess, acct, &d, &changes[0]); err != nil {
		writeAgentErr(w, err)
		return
	}
	if fresh, err := s.accountDetails(r.Context(), acct); err == nil {
		d = fresh
		if show = d.domainOf(show.Domain); show == nil {
			show = d.domainOf("")
		}
	}
	extra := map[string]any{"changed": changed}
	if len(failed) > 0 {
		extra["failed"] = failed
	}
	s.writeSettings(w, r, sess, acct, &d, show, extra)
}

func hasSetting(groups []settingGroup, name string) bool {
	return slices.ContainsFunc(groups, func(g settingGroup) bool {
		return slices.ContainsFunc(g.Settings, func(s setting) bool { return s.Name == name })
	})
}

// changeSite has the agent change one domain. A new folder is made first,
// so the site does not point to nothing.
func (s *Server) changeSite(ctx context.Context, acct panelauth.ManagedAccount, dom *siteDetails, c agentclient.SiteChanges) error {
	if c.DocrootRel != nil && *c.DocrootRel != dom.Docroot && *c.DocrootRel != "" {
		_, err := s.fileDo(ctx, acct, filemgr.Request{Op: "mkdir", Path: *c.DocrootRel, Conflict: filemgr.ConflictSkip})
		if err != nil {
			return errCode(http.StatusBadRequest, "the folder cannot be used: "+err.Error())
		}
	}
	return s.applyAccountChange(ctx, acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureSiteRequest{Action: "configure-site", Account: a.Account, Owner: a.Owner, Domain: dom.Domain, Changes: c, Generation: gen}
	})
}

// changeAccountSettings saves the file manager's preferences and has the
// agent change the SSH access.
func (s *Server) changeAccountSettings(r *http.Request, sess panelauth.Session, acct panelauth.ManagedAccount, d *accountDetails, c *settingsChange) error {
	ctx := r.Context()
	if c.shell != nil || c.keys != nil {
		shell, keysOnly := d.Shell, d.SSHKeysOnly
		if c.shell != nil {
			shell = *c.shell
		}
		if c.keys != nil {
			keysOnly = *c.keys
		}
		err := s.applyAccountChange(ctx, acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
			return agentclient.ConfigureSSHRequest{Action: "configure-ssh", Account: a.Account, Owner: a.Owner, Shell: shell, KeysOnly: keysOnly, KeepKeys: true, Generation: gen}
		})
		s.auditResult(r, sess, "ssh-access", acct.Account+": "+shell, err)
		if err != nil {
			return err
		}
		if a, err := s.cfg.Auth.GetManagedAccount(ctx, acct.Account); err == nil {
			a.Shell = shell
			_ = s.cfg.Auth.UpsertManagedAccount(ctx, a)
		}
	}
	if c.files != nil {
		return s.saveFileSettings(ctx, acct.Account, *c.files)
	}
	return nil
}
