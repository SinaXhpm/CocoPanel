package acctbackup

import (
	"archive/tar"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// ---------- Plesk ----------
//
// Read from a backup of one Plesk for Linux subscription (Plesk Onyx 17 and
// later), as Backup Manager downloads it and pleskbackup writes it with
// -output-file: a tar of compressed archives and one description.
//
//	backup_info_<ts>.xml            the description (migration-dump)
//	backup_user-data_<ts>.tzst      the web space, /var/www/vhosts/<domain>/
//	backup_apache-files_<ts>.tzst   the same place, files owned by Apache
//	backup_domainmail_<ts>.tzst     /var/qmail/mailnames/<domain>/
//	sites/<site>/backup_domainmail_<ts>.tzst      another domain's mail
//	databases/<db>[_<n>]/backup_sqldump_<ts>.tzst  one SQL file
//
// <ts> is YYMMDDhhmm. Archives are .tgz before Plesk 18.0.40 and .tar when
// not compressed. A customer, reseller or server backup keeps each
// subscription in [resellers/<r>/][clients/<c>/]domains/<domain>/. The
// description comes after the content. Element names are those of Plesk's
// published schemas (plesk.xsd and pmm-common.xsd, 17.8.11); the sources are
// listed in cmd/coco-backup/README.md. Signatures are not checked.

const pleskKinds = `info|user-data|apache-files|domainmail|domainmaillist|sqldump|dbdump|smb-sqldump|` +
	`conf|conf_ssl|vhost|error_docs_cfg|logs|action-log|statistics|webstat|webstat_ssl|ftp_stat|anon_ftpstat|` +
	`pd|privatekey|security|system|skeleton|fail2ban|modsecurity|aps-cache|sb_site|sb-domain|sb-dump|sb5-site|` +
	`docroot|docroot_ssl|cgi|error_docs|private|admin_private|webuser_home|webuser_private|ftp_pub|ftp_incoming|` +
	`mailbox|mailbox_inbox|mailbox_whole|mailmsg|mailnative|attaches|vdirs|web-app|extension`

var (
	pleskNameRe    = regexp.MustCompile(`^(.+)_(` + pleskKinds + `)_(\d{10})(?:_(\d{10}))?\.(xml|tgz|tzst|tar)$`)
	pleskVersionRe = regexp.MustCompile(`^[0-9][0-9A-Za-z._-]{0,31}$`)
	dnsTypeRe      = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,9}$`)
)

// pleskSkipped are the content archives CocoPanel has no use for.
var pleskSkipped = map[string]string{
	"conf": "web server settings", "conf_ssl": "web server settings", "vhost": "web server settings",
	"error_docs_cfg": "web server settings", "logs": "logs", "action-log": "logs",
	"statistics": "statistics", "webstat": "statistics", "webstat_ssl": "statistics",
	"ftp_stat": "statistics", "anon_ftpstat": "statistics",
	"pd": "passwords of protected directories", "privatekey": "the privatekey archive (not documented)",
	"security": "Plesk's own files", "system": "Plesk's own files", "skeleton": "Plesk's own files",
	"fail2ban": "Plesk's own files", "modsecurity": "Plesk's own files", "aps-cache": "Plesk's own files",
}

// pleskParse reads a Plesk backup file name: its content kind, and whether
// it belongs to an incremental backup (a second timestamp).
func pleskParse(name string) (kind string, incremental, ok bool) {
	m := pleskNameRe.FindStringSubmatch(name)
	if m == nil || (m[2] == "info") != (m[5] == "xml") {
		return "", false, false
	}
	return m[2], m[4] != "", true
}

func pleskName(name string) bool {
	_, _, ok := pleskParse(name)
	return ok
}

// pleskSplit splits a path into the folder of the subscription or customer
// it is in ("" at the top of the backup) and the path inside it.
func pleskSplit(parts []string) (string, []string) {
	i := 0
	for _, level := range []string{"resellers", "clients", "domains"} {
		if len(parts) > i+2 && parts[i] == level {
			i += 2
		}
	}
	return strings.Join(parts[:i], "/"), parts[i:]
}

// pleskPath reports a Plesk backup file where Plesk keeps one.
func pleskPath(parts []string) bool {
	_, rest := pleskSplit(parts)
	switch {
	case len(rest) == 1:
	case len(rest) == 3 && (rest[0] == "databases" || rest[0] == "sites"):
	default:
		return false
	}
	return pleskName(rest[len(rest)-1])
}

// pleskState is what the Plesk reader notes while the archive streams by.
type pleskState struct {
	folder   map[string]string // dump path -> the databases/ folder it came from
	dumpOf   map[string]string // archive member -> dump path
	mails    []pleskMail
	skipped  map[string]bool   // content left out
	standIns map[string]string // stand-in mail domain -> the real one
}

// pleskMail is a mail archive waiting for the description to name its
// domain.
type pleskMail struct {
	member  string // path in the backup
	site    string // folder below sites/; "" for the subscription's own mail
	file    string // where it waits in the dump directory
	standIn string // domain its mail was counted under, when inspecting
}

func (rd *reader) pleskRoute(parts []string, isFile bool) route {
	if !isFile {
		return route{}
	}
	sub, rest := pleskSplit(parts)
	member := strings.Join(parts, "/")
	unit := sub
	if unit == "" {
		unit = "."
	}
	folder := ""
	switch {
	case len(rest) == 1:
	case len(rest) == 3 && (rest[0] == "databases" || rest[0] == "sites"):
		folder = rest[1]
	default:
		if rest[0] != ".discovered" {
			rd.leftOut(fmt.Sprintf("%q in the Plesk backup was not read", clip(member)))
		}
		return route{}
	}
	kind, incremental, ok := pleskParse(rest[len(rest)-1])
	if !ok {
		switch rest[0] {
		case "dump-header", "dump-index", "archive-index":
			// signatures and indexes of the backup
		default:
			rd.leftOut(fmt.Sprintf("%q in the Plesk backup was not read", clip(member)))
		}
		return route{}
	}
	if incremental {
		return route{refuse: "this is an incremental Plesk backup, which needs the backups before it; make a full backup"}
	}
	switch {
	case kind == "info":
		return route{kind: rMeta, rel: member}
	case kind == "sqldump" && rest[0] == "databases":
		if rd.plesk.folder == nil {
			rd.plesk.folder, rd.plesk.dumpOf = map[string]string{}, map[string]string{}
		}
		n := len(rd.plesk.folder)
		rel := fmt.Sprintf("plesk/%d.sql", n)
		rd.plesk.folder[rel] = folder
		rd.plesk.dumpOf[member] = rel
		return route{kind: rDumpArchive, rel: rel, eng: "mysql", db: fmt.Sprintf("plesk_dump_%d", n), unit: unit}
	case kind == "domainmail" && rest[0] != "databases":
		return route{kind: rMailLater, rel: folder, unit: unit}
	case (kind == "user-data" || kind == "apache-files") && len(rest) == 1:
		return route{kind: rNested, unit: unit}
	}
	if what, ok := pleskSkipped[kind]; ok {
		if rd.plesk.skipped == nil {
			rd.plesk.skipped = map[string]bool{}
		}
		rd.plesk.skipped[what] = true
		return route{}
	}
	rd.holdf("%q holds Plesk content of the kind %s, which this reader does not read; it was left out", clip(member), kind)
	return route{}
}

// standInSuffix ends the stand-in domains of Plesk mail counted before the
// description names its domain. .invalid is never a real domain (RFC 2606).
const standInSuffix = ".plesk.invalid"

// mailLater keeps a mail archive until the description names its domain.
// An inspection counts the mail at once, under a stand-in domain.
func (rd *reader) mailLater(rt route, hdr *tar.Header, p string, r io.Reader, depth int) error {
	if depth >= maxNesting {
		return fmt.Errorf("%s: archives nested too deeply", p)
	}
	rd.content[p] = true
	m := pleskMail{member: p, site: rt.rel}
	s := rd.opt.Sink
	if s == nil || s.home == nil {
		m.standIn = fmt.Sprintf("mail%d%s", len(rd.plesk.mails), standInSuffix)
		rd.plesk.mails = append(rd.plesk.mails, m)
		return rd.nested(route{mail: m.standIn}, io.LimitReader(r, hdr.Size), depth+1)
	}
	if s.dumps == nil {
		return errors.New("restoring the mail of a Plesk backup needs a dump directory")
	}
	m.file = fmt.Sprintf("plesk-mail/%d", len(rd.plesk.mails))
	if _, err := s.writeStream(true, m.file, io.LimitReader(r, hdr.Size), &rd.c); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	rd.plesk.mails = append(rd.plesk.mails, m)
	return nil
}

// placeMail unpacks a waiting mail archive into mail/<domain>/.
func (rd *reader) placeMail(m pleskMail, dom string) error {
	if m.file == "" {
		if rd.plesk.standIns == nil {
			rd.plesk.standIns = map[string]string{}
		}
		rd.plesk.standIns[m.standIn] = dom
		return nil
	}
	f, err := rd.opt.Sink.dumps.Open(m.file)
	if err != nil {
		return err
	}
	err = rd.nested(route{mail: dom}, f, 1)
	f.Close()
	_ = rd.opt.Sink.dumps.Remove(m.file)
	if err != nil {
		return fmt.Errorf("%s: %w", m.member, err)
	}
	return nil
}

// pleskMailPath maps a path in a Plesk mail archive, <mailbox>/Maildir/...,
// to the home's mail folder.
func pleskMailPath(dom, p string) (string, bool) {
	parts := strings.Split(p, "/")
	if len(parts) < 2 || parts[1] != "Maildir" {
		return "", false
	}
	addr, ok := normAddress(parts[0] + "@" + dom)
	if !ok {
		return "", false
	}
	local, _, _ := strings.Cut(addr, "@")
	return path.Join(append([]string{"mail", dom, local}, parts[2:]...)...), true
}

// ---------- the description ----------

type pleskDoc struct {
	XMLName         xml.Name `xml:"migration-dump"`
	DumpVersion     string   `xml:"dump-version,attr"`
	ContentIncluded string   `xml:"content-included,attr"`
	OS              []struct {
		Type string `xml:"type,attr"`
	} `xml:"dump-info>os-description"`
	Related []string      `xml:"dump-info>related-dumps>related-dump"`
	Domains []pleskDomain `xml:"domain"`
}

type pleskPassword struct {
	Type     string `xml:"type,attr"`
	Encoding string `xml:"encoding,attr"`
	Text     string `xml:",chardata"`
}

type pleskStatus struct {
	Enabled    *struct{} `xml:"enabled"`
	DisabledBy []struct {
		Name string `xml:"name,attr"`
	} `xml:"disabled-by"`
}

// off reports an object turned off for its own sake, not only because its
// parent is.
func (s pleskStatus) off() bool {
	for _, d := range s.DisabledBy {
		if d.Name != "parent" {
			return true
		}
	}
	return false
}

type pleskCID struct {
	Type  string `xml:"type,attr"`
	Path  string `xml:"path,attr"`
	Files []struct {
		Name string `xml:",chardata"`
	} `xml:"content-file"`
}

type pleskZone struct {
	Type   string      `xml:"type,attr"`
	Status pleskStatus `xml:"status"`
	Params []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:"value,attr"`
	} `xml:"dns-zone-param"`
	Records []struct {
		Type string `xml:"type,attr"`
		Src  string `xml:"src,attr"`
		Dst  string `xml:"dst,attr"`
		Opt  string `xml:"opt,attr"`
	} `xml:"dnsrec"`
}

type pleskCert struct {
	Data string `xml:"certificate-data"`
	CA   string `xml:"ca-certificate"`
	Key  string `xml:"private-key"`
}

type pleskMailSystem struct {
	Content []pleskCID  `xml:"content>cid"`
	Status  pleskStatus `xml:"properties>status"`
	Users   []struct {
		Name              string         `xml:"name,attr"`
		Quota             string         `xml:"mailbox-quota,attr"`
		ForwardingEnabled string         `xml:"forwarding-enabled,attr"`
		Password          *pleskPassword `xml:"properties>password"`
		Mailbox           *struct {
			Enabled string `xml:"enabled,attr"`
			Type    string `xml:"type,attr"`
		} `xml:"preferences>mailbox"`
		Aliases        []string   `xml:"preferences>alias"`
		Forwarding     []string   `xml:"preferences>forwarding"`
		Autoresponders []struct{} `xml:"preferences>autoresponders>autoresponder"`
	} `xml:"mailusers>mailuser"`
	CatchAll string `xml:"preferences>catch-all"`
}

type pleskDB struct {
	Name    string     `xml:"name,attr"`
	Type    string     `xml:"type,attr"`
	Content []pleskCID `xml:"content>cid"`
	Users   []struct {
		Name     string         `xml:"name,attr"`
		Password *pleskPassword `xml:"password"`
		Hosts    []string       `xml:"accesshost"`
	} `xml:"dbuser"`
}

type pleskSysUser struct {
	Name     string         `xml:"name,attr"`
	Home     string         `xml:"home,attr"`
	Shell    string         `xml:"shell,attr"`
	Password *pleskPassword `xml:"password"`
	Cron     *struct {
		Encoding string `xml:"encoding,attr"`
		Text     string `xml:",chardata"`
	} `xml:"cron"`
	Tasks []struct {
		Type       string `xml:"type,attr"`
		Active     string `xml:"is-active,attr"`
		Command    string `xml:"command,attr"`
		Arguments  string `xml:"arguments,attr"`
		Minute     string `xml:"minute,attr"`
		Hour       string `xml:"hour,attr"`
		DayOfMonth string `xml:"day-of-month,attr"`
		Month      string `xml:"month,attr"`
		DayOfWeek  string `xml:"day-of-week,attr"`
	} `xml:"scheduled-tasks>scheduled-task"`
}

type pleskHosting struct {
	WWWRoot string        `xml:"www-root,attr"`
	Content []pleskCID    `xml:"content>cid"`
	SysUser *pleskSysUser `xml:"preferences>sysuser"`
	PDirs   []struct {
		Name string `xml:"name,attr"`
	} `xml:"preferences>pdir"`
	Scripting struct {
		Handler string `xml:"php_handler_id,attr"`
	} `xml:"limits-and-permissions>scripting"`
	PHPSettings *struct{} `xml:"php-settings"`
	WebUsers    []struct {
		Name string `xml:"name,attr"`
	} `xml:"webusers>webuser"`
	FTPUsers []struct {
		Name    string       `xml:"name,attr"`
		SysUser pleskSysUser `xml:"sysuser"`
	} `xml:"ftpusers>ftpuser"`
	Subdomains []struct {
		Name    string `xml:"name,attr"`
		WWWRoot string `xml:"www-root,attr"`
	} `xml:"subdomains>subdomain"`
	Sites []pleskDomain `xml:"sites>site"`
}

// pleskDomain is a subscription (domain) or one of its sites (site).
type pleskDomain struct {
	Name    string     `xml:"name,attr"`
	Parent  string     `xml:"parent-domain-name,attr"`
	Content []pleskCID `xml:"content>cid"`
	Aliases []struct {
		Name   string      `xml:"name,attr"`
		Web    string      `xml:"web,attr"`
		Mail   string      `xml:"mail,attr"`
		Status pleskStatus `xml:"status"`
		Zone   *pleskZone  `xml:"dns-zone"`
	} `xml:"preferences>domain-alias"`
	WebspaceStatus pleskStatus      `xml:"properties>webspace-status"`
	Status         pleskStatus      `xml:"properties>status"`
	Zone           *pleskZone       `xml:"properties>dns-zone"`
	Mail           *pleskMailSystem `xml:"mailsystem"`
	DBs            []pleskDB        `xml:"databases>database"`
	DBUsers        []struct {
		Name string `xml:"name,attr"`
	} `xml:"databases>dbusers>dbuser"`
	Maillists   *struct{}     `xml:"maillists"`
	Certs       []pleskCert   `xml:"certificates>certificate"`
	PHPSettings *struct{}     `xml:"php-settings"`
	Hosting     *pleskHosting `xml:"phosting"`
	Forward     *struct {
		URL string `xml:"url"`
	} `xml:"shosting"`
	Frame *struct {
		URL string `xml:"url"`
	} `xml:"fhosting"`
}

// pleskDomainName turns a name from the description, which may be an
// international one, into the ASCII form.
func pleskDomainName(raw string) (string, bool) {
	a, err := idna.Lookup.ToASCII(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return normDomain(a)
}

// vhostRel turns a path in the subscription's web space, absolute
// (/var/www/vhosts/<domain>/x) or relative to it (x), into a home path; "."
// is the web space itself. Other absolute paths are refused.
func vhostRel(p, home string) (string, bool) {
	p = strings.TrimRight(strings.TrimSpace(p), "/")
	h := strings.TrimRight(home, "/")
	switch {
	case p == "":
		return "", false
	case h != "" && p == h:
		return ".", true
	case h != "" && strings.HasPrefix(p, h+"/"):
		p = p[len(h)+1:]
	case strings.HasPrefix(p, "/"):
		return "", false
	}
	return p, safeRel(p)
}

// clip shortens text from a backup for a message.
func clip(s string) string {
	if len(s) > 80 {
		return strings.ToValidUTF8(s[:80], "") + "..."
	}
	return s
}

// ---------- passwords ----------

// pleskCreds turns Plesk passwords into hashes CocoPanel can use. A plain
// password is hashed at once and never kept; a stored hash is kept.
type pleskCreds struct {
	hasher
	sealed   []string // encrypted, or a hash CocoPanel cannot use
	unusable []string // empty or missing
	copies   []string // mailboxes that forward and keep a copy
}

// clear returns a plain password's text.
func (p *pleskPassword) clear() (string, bool) {
	if p == nil || p.Type != "plain" {
		return "", false
	}
	s := p.Text
	if p.Encoding == "base64" {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil {
			return "", false
		}
		s = string(b)
	}
	return s, s != ""
}

func (c *pleskCreds) miss(p *pleskPassword, what string) {
	if p != nil && (p.Type == "sym" || p.Type == "encrypted") {
		c.sealed = append(c.sealed, what)
	} else {
		c.unusable = append(c.unusable, what)
	}
}

// crypt returns a crypt(3) hash for a login.
func (c *pleskCreds) crypt(p *pleskPassword, what string) string {
	if pw, ok := p.clear(); ok {
		if h := c.sha512(pw); h != "" {
			return h
		}
	} else if p != nil && p.Type == "encrypted" {
		if h := strings.TrimSpace(p.Text); cryptHashLike(h) {
			return h
		}
	}
	c.miss(p, what)
	return ""
}

var mysqlNativeRe = regexp.MustCompile(`^\*[0-9A-Fa-f]{40}$`)

// mysql returns a MySQL native password hash for a database user.
func (c *pleskCreds) mysql(p *pleskPassword, what string) string {
	if pw, ok := p.clear(); ok {
		return mysqlNative(pw)
	}
	if p != nil && p.Type == "encrypted" {
		if h := strings.TrimSpace(p.Text); mysqlNativeRe.MatchString(h) {
			return strings.ToUpper(h)
		}
	}
	c.miss(p, what)
	return ""
}

// postgres returns a PostgreSQL password hash for a database user: a plain
// password becomes a SCRAM-SHA-256 secret, and a stored SCRAM-SHA-256 or
// MD5 hash is kept for the planner to judge. Without one it returns "", and
// the planner leaves the user out with a warning. Such users are not listed
// with the sealed passwords, which hold the restore: a PostgreSQL user does
// not.
func (c *pleskCreds) postgres(p *pleskPassword) string {
	if pw, ok := p.clear(); ok {
		return c.scram(pw)
	}
	if p != nil && p.Type == "encrypted" {
		h := strings.TrimSpace(p.Text)
		if len(h) <= 256 && (strings.HasPrefix(h, "SCRAM-SHA-256$") || strings.HasPrefix(h, "md5")) {
			return h
		}
	}
	return ""
}

// mysqlNative is MySQL's mysql_native_password hash: *UPPER(HEX(SHA1(SHA1(pw)))).
func mysqlNative(pw string) string {
	a := sha1.Sum([]byte(pw))
	b := sha1.Sum(a[:])
	return "*" + strings.ToUpper(hex.EncodeToString(b[:]))
}

// ---------- building the bundle ----------

func (rd *reader) buildPlesk() (*Bundle, error) {
	var doc pleskDoc
	var dom *pleskDomain
	dir := ""
	var subs []string
	for _, k := range sortedKeys(rd.meta) {
		if kind, _, ok := pleskParse(path.Base(k)); !ok || kind != "info" {
			continue
		}
		var d pleskDoc
		if err := xml.Unmarshal([]byte(rd.meta[k]), &d); err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		for _, o := range d.OS {
			if o.Type == "windows" {
				return nil, errInvalid("this is a backup of Plesk for Windows; CocoPanel reads backups of Plesk for Linux")
			}
		}
		if len(d.Related) > 0 {
			return nil, errInvalid("this is an incremental Plesk backup, which needs the backups before it; make a full backup")
		}
		for i := range d.Domains {
			subs = append(subs, strconv.Quote(clip(d.Domains[i].Name)))
			if dom == nil {
				doc, dom, dir = d, &d.Domains[i], path.Dir(k)
			}
		}
	}
	switch {
	case dom == nil:
		return nil, errInvalid("the Plesk backup describes no subscription (no domain in a backup_info XML)")
	case len(subs) > 1:
		return nil, fmt.Errorf("the Plesk backup holds %d subscriptions (%s); back up each subscription on its own", len(subs), listSome(subs))
	case rd.unit != "" && rd.unit != dir:
		return nil, fmt.Errorf("the Plesk backup's content (%q) and its description (%q) are in different folders", rd.unit, dir)
	}
	if major, _, _ := strings.Cut(doc.DumpVersion, "."); major != "" {
		if n, err := strconv.Atoi(major); err == nil && n < 17 {
			return nil, fmt.Errorf("the backup was made by Plesk %q; CocoPanel reads backups of Plesk 17 (Onyx) and later", clip(doc.DumpVersion))
		}
	}

	b := &Bundle{SourceProduct: string(ProductPlesk)}
	if v := strings.TrimSpace(doc.DumpVersion); pleskVersionRe.MatchString(v) {
		b.SourceVersion = v
	}
	primary, ok := pleskDomainName(dom.Name)
	if !ok {
		return nil, fmt.Errorf("the subscription's domain %q is not a valid domain name", clip(dom.Name))
	}
	b.PrimaryDomain = primary
	if doc.ContentIncluded == "false" {
		b.hold("the backup was made without its content (files, mail and databases); make a backup that includes it")
	}
	if dom.Status.off() || dom.WebspaceStatus.off() {
		b.Suspended = true
	}
	creds := &pleskCreds{}
	host := dom.Hosting
	var sys *pleskSysUser
	if host != nil {
		sys = host.SysUser
	}
	home := "/var/www/vhosts/" + primary
	if sys != nil && strings.TrimSpace(sys.Home) != "" {
		home = strings.TrimSpace(sys.Home)
	}

	switch {
	case sys != nil && agentAccount(sys.Name):
		b.Account = sys.Name
	case sys != nil && sys.Name != "":
		b.Account = deriveAccount(sys.Name)
		rd.acctNote = fmt.Sprintf("the Plesk system user %q cannot be an CocoPanel account name; the account is called %s", clip(sys.Name), b.Account)
	default:
		b.Account = accountFromDomain(primary)
		rd.acctNote = fmt.Sprintf("the backup names no system user; the account is called %s after %s", b.Account, primary)
	}
	b.Shell = "none"
	if sys != nil {
		b.PasswordHash = creds.crypt(sys.Password, "the account")
		b.Shell = shellMode(sys.Shell)
	}

	// Domains: the subscription's own, its aliases, subdomains and sites.
	docroot := "httpdocs"
	if host == nil {
		b.warn("%s has no web hosting on the old server; on CocoPanel its website folder is httpdocs", primary)
	} else {
		b.PHPVersion = cpanelPHP(host.Scripting.Handler)
		if host.WWWRoot != "" {
			if rel, ok := vhostRel(host.WWWRoot, home); ok && rel != "." {
				docroot = rel
			} else {
				b.warn("the document root %q of %s is outside its web space; httpdocs is used", clip(host.WWWRoot), primary)
			}
		}
	}
	b.addDomain(Domain{Name: primary, Kind: KindMain, DocrootRel: docroot, PHPVersion: b.PHPVersion})
	rd.pleskAliases(b, dom, primary, docroot, true)
	if host != nil {
		for _, s := range host.Subdomains {
			name, ok := normDomain(s.Name + "." + primary)
			if !ok {
				b.warn("skipped subdomain %q: not a valid name", clip(s.Name))
				continue
			}
			rel, ok := vhostRel(s.WWWRoot, home)
			if s.WWWRoot == "" || !ok || rel == "." {
				rel = "subdomains/" + strings.TrimSuffix(name, "."+primary) + "/httpdocs"
				b.warn("the backup names no usable document root for %s; %s is used", name, rel)
			}
			b.addDomain(Domain{Name: name, Kind: KindSubdomain, DocrootRel: rel, PHPVersion: b.PHPVersion})
		}
	}
	// sites are carried over; named also holds those turned off, whose
	// mail archives are then left out.
	var sites, named []*pleskDomain
	siteName := map[*pleskDomain]string{}
	if host != nil {
		for i := range host.Sites {
			s := &host.Sites[i]
			name, ok := pleskDomainName(s.Name)
			if !ok {
				b.hold("site %q has no valid domain name; it was not carried over", clip(s.Name))
				continue
			}
			siteName[s] = name
			named = append(named, s)
			if s.Status.off() {
				b.hold("the site %s is turned off on the old server, so it was not carried over: turn it on or delete it there, then back up again", name)
				continue
			}
			sites = append(sites, s)
			rd.pleskSite(b, s, name, home)
		}
	}

	// Mail, DNS and certificates of each domain.
	pleskMailOf(b, primary, dom.Mail, creds)
	if z, ok := pleskZoneText(b, primary, dom.Zone); ok {
		b.DNSZones = append(b.DNSZones, DNSZone{Domain: primary, Zone: z})
	}
	certs := dom.Certs
	for _, s := range sites {
		pleskMailOf(b, siteName[s], s.Mail, creds)
		if z, ok := pleskZoneText(b, siteName[s], s.Zone); ok {
			b.DNSZones = append(b.DNSZones, DNSZone{Domain: siteName[s], Zone: z})
		}
		certs = append(certs, s.Certs...)
	}
	var pems []string
	withData := 0
	for _, c := range certs {
		if strings.TrimSpace(c.Data) != "" {
			withData++
			pems = append(pems, c.Data+"\n"+c.CA+"\n"+c.Key)
		}
	}
	collectTLS(b, pems)
	if n := withData - len(b.TLS); n > 0 {
		b.warn("%d certificate(s) were not carried over: their private key is not in the description, or they cover none of the account's domains", n)
	}

	// Databases, with the dump each one's description names.
	dbs := append([]pleskDB(nil), dom.DBs...)
	for _, s := range sites {
		dbs = append(dbs, s.DBs...)
	}
	if err := rd.pleskDatabases(b, dbs, dir, creds); err != nil {
		return nil, err
	}
	if len(dom.DBUsers) > 0 {
		b.warn("database users with access to all of the subscription's databases were not carried over")
	}

	if host != nil {
		for _, f := range host.FTPUsers {
			rel, ok := vhostRel(f.SysUser.Home, home)
			if !ok {
				b.warn("FTP account %q has a folder outside the web space; skipped", clip(f.Name))
				continue
			}
			b.FTP = append(b.FTP, FTPAccount{Login: f.Name, PasswordHash: creds.crypt(f.SysUser.Password, "FTP account "+clip(f.Name)), DirRel: rel})
		}
		if len(host.WebUsers) > 0 {
			b.warn("Plesk web users were not carried over; their files are in the web space")
		}
	}
	if sys != nil {
		pleskCron(b, sys)
	}

	// What does not carry over.
	var pdirs []string
	if host != nil {
		for _, p := range host.PDirs {
			pdirs = append(pdirs, strconv.Quote(clip(p.Name)))
		}
	}
	for _, s := range sites {
		if s.Hosting != nil {
			for _, p := range s.Hosting.PDirs {
				pdirs = append(pdirs, strconv.Quote(clip(siteName[s]+": "+p.Name)))
			}
		}
	}
	if len(pdirs) > 0 {
		b.hold("password-protected directories (%s) are not carried over and would become public: protect them again on CocoPanel right after the move, or remove the protection on the old server first", listSome(pdirs))
	}
	if dom.PHPSettings != nil || host != nil && host.PHPSettings != nil {
		b.warn("custom PHP settings of the subscription were not carried over")
	}
	if dom.Maillists != nil {
		b.warn("mailing lists were not carried over")
	}
	if len(creds.sealed) > 0 {
		b.hold("Plesk keeps the passwords of %s encrypted with the old server's key or the backup's password (or as a hash CocoPanel cannot use), so they cannot be carried over: they need new passwords after the move", listSome(creds.sealed))
	}
	if len(creds.unusable) > 0 {
		b.warn("no usable password in the backup for %s; set new passwords after the move", listSome(creds.unusable))
	}
	if len(creds.copies) > 0 {
		b.warn("%s forward mail and keep a copy in their mailbox, Plesk's default; whether one was set not to keep copies (Plesk 18.0.37 and later) is not in the backup's documented form, so check them after the move", listSome(creds.copies))
	}
	b.tidyForwarders()
	if len(rd.plesk.skipped) > 0 {
		var what []string
		for w := range rd.plesk.skipped {
			what = append(what, w)
		}
		sort.Strings(what)
		b.warn("not carried over from the Plesk backup: %s", strings.Join(what, ", "))
	}

	// The content the description names must be in the archive, and each
	// mail archive must belong to one of the domains.
	all := []*pleskDomain{dom}
	all = append(all, sites...)
	for _, d := range all {
		cids := append([]pleskCID(nil), d.Content...)
		if d.Hosting != nil {
			cids = append(cids, d.Hosting.Content...)
		}
		if d.Mail != nil {
			cids = append(cids, d.Mail.Content...)
		}
		for _, c := range cids {
			if c.Type != "user-data" && c.Type != "apache-files" && c.Type != "domainmail" {
				continue
			}
			for _, f := range c.Files {
				if rd.pleskMember(dir, c.Path, f.Name) == "" {
					b.hold("the backup's description lists %q, but the archive does not hold it", clip(path.Join(c.Path, f.Name)))
				}
			}
		}
	}
	for _, m := range rd.plesk.mails {
		target := primary
		if m.site != "" {
			target = ""
			if s := rd.pleskMailSite(m, named, siteName, dir); s != nil && slices.Contains(sites, s) {
				target = siteName[s]
			} else if s == nil {
				b.hold("the mail in %q matches none of the backup's domains; it was not restored", clip(m.member))
			}
		}
		if target == "" {
			if m.file != "" {
				_ = rd.opt.Sink.dumps.Remove(m.file)
			}
			continue
		}
		if err := rd.placeMail(m, target); err != nil {
			return nil, err
		}
	}
	if len(rd.plesk.mails) > 0 && rd.opt.Sink != nil && rd.opt.Sink.dumps != nil {
		_ = rd.opt.Sink.dumps.Remove("plesk-mail")
	}
	rd.mail.renameDomains(rd.plesk.standIns, standInSuffix)
	if boxes := rd.unclaimedMail(b); len(boxes) > 0 {
		b.warn("the mail of %s has no mail account in the backup; it is in the home folder, but no mailbox is created", listSome(boxes))
	}
	return b, nil
}

// pleskAliases adds a domain's web aliases.
func (rd *reader) pleskAliases(b *Bundle, d *pleskDomain, name, docroot string, main bool) {
	for _, a := range d.Aliases {
		alias, ok := pleskDomainName(a.Name)
		if !ok {
			b.warn("skipped domain alias %q: not a valid domain name", clip(a.Name))
			continue
		}
		if a.Mail == "true" {
			b.warn("mail for the domain alias %s is not carried over", alias)
		}
		if a.Web == "false" {
			continue
		}
		if !main {
			b.warn("the domain alias %s of %s was not carried over: CocoPanel aliases show the main domain's site", alias, name)
			continue
		}
		if a.Status.off() {
			b.warn("the domain alias %s is turned off on the old server; it was not carried over", alias)
			continue
		}
		b.addDomain(Domain{Name: alias, Kind: KindAlias, DocrootRel: docroot})
		if z, ok := pleskZoneText(b, alias, a.Zone); ok {
			b.DNSZones = append(b.DNSZones, DNSZone{Domain: alias, Zone: z})
		}
	}
}

// pleskSite adds one of the subscription's other domains.
func (rd *reader) pleskSite(b *Bundle, s *pleskDomain, name, home string) {
	d := Domain{Name: name, Kind: KindAddon, PHPVersion: b.PHPVersion}
	if parent, ok := pleskDomainName(s.Parent); ok && strings.HasSuffix(name, "."+parent) {
		d.Kind = KindSubdomain
	}
	switch {
	case s.Hosting != nil:
		if php := cpanelPHP(s.Hosting.Scripting.Handler); php != "" {
			d.PHPVersion = php
		}
		rel, ok := vhostRel(s.Hosting.WWWRoot, home)
		if s.Hosting.WWWRoot == "" || !ok || rel == "." {
			rel = name
			b.warn("the backup names no usable document root for %s; %s is used, Plesk's default", name, rel)
		}
		d.DocrootRel = rel
	case s.Forward != nil || s.Frame != nil:
		raw := ""
		if s.Forward != nil {
			raw = s.Forward.URL
		} else {
			raw = s.Frame.URL
			b.warn("%s shows another site in a frame on the old server; on CocoPanel it redirects there", name)
		}
		target, ok := redirectURL(raw)
		if !ok {
			b.warn("the site %s forwards to %q, which is not an http or https address; it was not carried over", name, clip(raw))
			return
		}
		d.Kind, d.RedirectTarget, d.PHPVersion = KindRedirect, target, ""
	default:
		d.DocrootRel = name
		b.warn("the site %s has no web hosting on the old server; it gets the folder %s", name, name)
	}
	b.addDomain(d)
	rd.pleskAliases(b, s, name, d.DocrootRel, false)
}

func redirectURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(raw, " \t\r\n\"'<>\\") {
		return "", false
	}
	return u.String(), true
}

// pleskMailOf adds a domain's mailboxes and forwarders.
func pleskMailOf(b *Bundle, dom string, ms *pleskMailSystem, creds *pleskCreds) {
	if ms == nil {
		return
	}
	if ms.Status.off() {
		if len(ms.Users) > 0 || ms.CatchAll != "" {
			b.hold("mail of %s is turned off on the old server, so its mail accounts were not carried over: turn mail on there or delete them, then back up again", dom)
		}
		return
	}
	for _, u := range ms.Users {
		addr, ok := normAddress(u.Name + "@" + dom)
		if !ok {
			b.warn("skipped the mail account %q of %s: not a valid address", clip(u.Name), dom)
			continue
		}
		mailbox := false
		switch {
		case u.Mailbox == nil || u.Mailbox.Enabled == "false":
			// forwarding only
		case u.Mailbox.Type == "mbox":
			b.hold("the mailbox %s is stored as mbox, which this reader does not read; it was not carried over", addr)
		default:
			var quota uint32
			if n, err := strconv.ParseInt(strings.TrimSpace(u.Quota), 10, 64); err == nil && n > 0 {
				quota = uint32(min(max(n>>20, 1), 1<<32-1))
			}
			b.Mailboxes = append(b.Mailboxes, Mailbox{Address: addr, PasswordHash: creds.crypt(u.Password, "mailbox "+addr), QuotaMiB: quota})
			mailbox = true
		}
		for _, a := range u.Aliases {
			src := strings.TrimSpace(a)
			if !strings.Contains(src, "@") {
				src += "@" + dom
			}
			if s, ok := normAddress(src); ok {
				b.Forwarders = append(b.Forwarders, Forwarder{Source: s, Destinations: []string{addr}})
			} else {
				b.warn("skipped the mail alias %q of %s: not a valid address", clip(a), addr)
			}
		}
		if u.ForwardingEnabled == "true" {
			// Plesk keeps a copy in the mailbox; a Postfix forwarder
			// delivers only to the addresses it names.
			var dests []string
			for _, f := range u.Forwarding {
				if d, ok := normAddress(f); ok && !slices.Contains(dests, d) {
					dests = append(dests, d)
				} else if !ok {
					b.warn("%s: forwarding to %q is not carried over", addr, clip(f))
				}
			}
			if len(dests) > 0 && mailbox && !slices.Contains(dests, addr) {
				dests = append([]string{addr}, dests...)
				creds.copies = append(creds.copies, addr)
			}
			if len(dests) > 0 {
				b.Forwarders = append(b.Forwarders, Forwarder{Source: addr, Destinations: dests})
			}
		}
		if len(u.Autoresponders) > 0 {
			b.warn("the autoresponder of %s was not carried over", addr)
		}
	}
	if c := strings.TrimSpace(ms.CatchAll); c != "" {
		if d, ok := normAddress(c); ok {
			b.Forwarders = append(b.Forwarders, Forwarder{Source: "@" + dom, Destinations: []string{d}})
		} else {
			b.warn("the catch-all rule %q of %s was not carried over", clip(c), dom)
		}
	}
}

var (
	zoneNameRe   = regexp.MustCompile(`^(?:\*|(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)$`)
	zoneTargetRe = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.?$`)
)

// pleskZoneText renders a Plesk DNS zone as BIND master-file text.
func pleskZoneText(b *Bundle, dom string, z *pleskZone) (string, bool) {
	if z == nil {
		return "", false
	}
	if z.Type == "slave" {
		b.warn("the DNS zone of %s is a secondary zone on the old server; it was not carried over", dom)
		return "", false
	}
	if z.Status.off() {
		b.warn("the DNS zone of %s is turned off on the old server; it was not carried over", dom)
		return "", false
	}
	ttl := 86400 // Plesk's default
	for _, p := range z.Params {
		if n, err := strconv.Atoi(strings.TrimSpace(p.Value)); p.Name == "ttl" && err == nil && n > 0 && n < 1<<31 {
			ttl = n
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "$ORIGIN %s.\n$TTL %d\n", dom, ttl)
	left := map[string]bool{}
	for _, r := range z.Records {
		typ := strings.ToUpper(strings.TrimSpace(r.Type))
		name, ok := zoneOwner(r.Src, dom)
		if !ok {
			left["records for names outside the zone or not valid"] = true
			continue
		}
		dst := strings.TrimSpace(r.Dst)
		val := ""
		switch typ {
		case "A", "AAAA":
			ip, err := netip.ParseAddr(dst)
			if err == nil && ip.Is4() == (typ == "A") && ip.Zone() == "" {
				val = ip.String()
			}
		case "CNAME", "NS":
			val = zoneTarget(dst)
		case "MX":
			prio, err := strconv.ParseUint(strings.TrimSpace(r.Opt), 10, 16)
			if t := zoneTarget(dst); err == nil && t != "" {
				val = strconv.FormatUint(prio, 10) + " " + t
			}
		case "TXT":
			val = txtValue(dst)
		default:
			if !dnsTypeRe.MatchString(typ) {
				typ = "unknown"
			}
			left[typ+" records"] = true
			continue
		}
		if val == "" {
			left["unreadable "+typ+" records"] = true
			continue
		}
		fmt.Fprintf(&sb, "%s\tIN\t%s\t%s\n", name, typ, val)
	}
	if len(left) > 0 {
		var what []string
		for w := range left {
			what = append(what, w)
		}
		sort.Strings(what)
		b.warn("DNS zone of %s: %s were not carried over", dom, strings.Join(what, ", "))
	}
	return sb.String(), true
}

// zoneOwner turns a record's name into one relative to the zone.
func zoneOwner(src, dom string) (string, bool) {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(src)), ".")
	switch {
	case s == dom || s == "@" || s == "":
		return "@", true
	case strings.HasSuffix(s, "."+dom):
		s = strings.TrimSuffix(s, "."+dom)
	case strings.Contains(s, "."):
		return "", false
	}
	return s, zoneNameRe.MatchString(s)
}

// zoneTarget returns a host name as a zone file needs it: absolute names
// end in a dot.
func zoneTarget(dst string) string {
	t := strings.ToLower(strings.TrimSpace(dst))
	if t == "" || !zoneTargetRe.MatchString(t) {
		return ""
	}
	if strings.Contains(strings.TrimSuffix(t, "."), ".") && !strings.HasSuffix(t, ".") {
		t += "."
	}
	return t
}

// txtValue quotes TXT record text for a zone file, in strings of at most
// 255 bytes.
func txtValue(s string) string {
	if s == "" {
		return ""
	}
	var parts []string
	for len(s) > 0 {
		n := min(len(s), 255)
		var sb strings.Builder
		sb.WriteByte('"')
		for i := 0; i < n; i++ {
			switch c := s[i]; {
			case c == '"' || c == '\\':
				sb.WriteByte('\\')
				sb.WriteByte(c)
			case c < 0x20 || c >= 0x7f:
				fmt.Fprintf(&sb, "\\%03d", c)
			default:
				sb.WriteByte(c)
			}
		}
		sb.WriteByte('"')
		parts = append(parts, sb.String())
		s = s[n:]
	}
	return strings.Join(parts, " ")
}

// pleskMember finds the archive member a content-file names: the exact path
// below the description's folder, else the only member ending in it.
func (rd *reader) pleskMember(dir, cidPath, file string) string {
	rel := path.Join(cidPath, strings.TrimSpace(file))
	if exact := path.Join(dir, rel); rd.content[exact] {
		return exact
	}
	found := ""
	for m := range rd.content {
		if m == rel || strings.HasSuffix(m, "/"+rel) {
			if found != "" {
				return ""
			}
			found = m
		}
	}
	return found
}

// pleskDatabases adds the databases and gives each dump its database.
func (rd *reader) pleskDatabases(b *Bundle, dbs []pleskDB, dir string, creds *pleskCreds) error {
	claimed := map[string]string{} // dump path -> database
	for _, db := range dbs {
		engine := map[string]string{"mysql": "mysql", "postgresql": "postgresql"}[db.Type]
		if engine == "" {
			b.warn("the database %q is a %q database; only MySQL and PostgreSQL databases are carried over", clip(db.Name), clip(db.Type))
			continue
		}
		if !dbNameRe.MatchString(db.Name) {
			b.hold("the database %q was not carried over: CocoPanel database names have only letters, digits and underscores", clip(db.Name))
			continue
		}
		if b.hasDatabase(db.Name) {
			return fmt.Errorf("the backup describes database %s twice", db.Name)
		}
		rel := ""
		named := false
		for _, c := range db.Content {
			if c.Type != "sqldump" {
				continue
			}
			for _, f := range c.Files {
				named = true
				if r, ok := rd.plesk.dumpOf[rd.pleskMember(dir, c.Path, f.Name)]; ok && rel == "" {
					rel = r
				}
			}
		}
		if !named {
			// No content reference: the folder is the database's name,
			// maybe with _<n> added.
			var match []string
			for r, folder := range rd.plesk.folder {
				if n, ok := strings.CutPrefix(folder, db.Name); ok && (n == "" || n[0] == '_' && allDigits(n[1:])) {
					match = append(match, r)
				}
			}
			if len(match) == 1 {
				rel = match[0]
			} else if len(match) > 1 {
				b.hold("several dumps in the backup could belong to database %s; it was not carried over", db.Name)
			}
		}
		if rel != "" {
			if other, ok := claimed[rel]; ok {
				return fmt.Errorf("databases %s and %s name the same dump", other, db.Name)
			}
			claimed[rel] = db.Name
			for i := range rd.res.Dumps {
				if rd.res.Dumps[i].Path == rel {
					rd.res.Dumps[i].Name, rd.res.Dumps[i].Engine = db.Name, engine
				}
			}
		}
		out := Database{Engine: engine, Name: db.Name}
		for _, u := range db.Users {
			hash, hosts := "", u.Hosts
			if engine == "mysql" {
				hash = creds.mysql(u.Password, "database user "+clip(u.Name))
			} else {
				// PostgreSQL roles have no client host.
				hash, hosts = creds.postgres(u.Password), nil
			}
			if len(hosts) == 0 {
				hosts = []string{"localhost"}
			}
			for _, h := range hosts {
				out.Users = append(out.Users, DBUser{Name: u.Name, Host: strings.TrimSpace(h), PasswordHash: hash})
			}
		}
		b.Databases = append(b.Databases, out)
	}
	// A dump no database claims could be imported into the wrong one.
	kept := rd.res.Dumps[:0]
	for _, d := range rd.res.Dumps {
		folder, plesk := rd.plesk.folder[d.Path]
		if !plesk || claimed[d.Path] != "" {
			kept = append(kept, d)
			continue
		}
		b.hold("the database dump in databases/%q belongs to no database in the backup's description; it was left out", clip(folder))
		if rd.opt.Sink != nil && rd.opt.Sink.dumps != nil {
			_ = rd.opt.Sink.dumps.Remove(d.Path)
		}
	}
	rd.res.Dumps = kept
	return nil
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// pleskMailSite finds the site a sites/<folder>/ mail archive belongs to:
// the one whose description names it, else the one the folder is named
// after (a long name is cut and followed by a space and a number).
func (rd *reader) pleskMailSite(m pleskMail, sites []*pleskDomain, names map[*pleskDomain]string, dir string) *pleskDomain {
	for _, s := range sites {
		cids := append([]pleskCID(nil), s.Content...)
		if s.Mail != nil {
			cids = append(cids, s.Mail.Content...)
		}
		for _, c := range cids {
			for _, f := range c.Files {
				if c.Type == "domainmail" && rd.pleskMember(dir, c.Path, f.Name) == m.member {
					return s
				}
			}
		}
	}
	folder := m.site
	cut := ""
	if i := strings.LastIndexByte(folder, ' '); i > 0 && allDigits(folder[i+1:]) {
		cut = folder[:i]
	}
	var found *pleskDomain
	for _, s := range sites {
		raw := strings.TrimSpace(s.Name)
		if folder == raw || folder == names[s] || cut != "" && (strings.HasPrefix(raw, cut) || strings.HasPrefix(names[s], cut)) {
			if found != nil {
				return nil
			}
			found = s
		}
	}
	return found
}

// pleskCron adds the system user's crontab and scheduled tasks.
func pleskCron(b *Bundle, sys *pleskSysUser) {
	if sys.Cron != nil {
		text := sys.Cron.Text
		if sys.Cron.Encoding == "base64" {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
			if err != nil {
				b.warn("the crontab in the backup could not be read")
				raw = nil
			}
			text = string(raw)
		}
		b.Cron = append(b.Cron, cronLines(text)...)
	}
	inactive, other := 0, 0
	for _, t := range sys.Tasks {
		if t.Active != "true" {
			inactive++
			continue
		}
		if t.Type != "exec" {
			other++
			continue
		}
		fields := []string{t.Minute, t.Hour, t.DayOfMonth, t.Month, t.DayOfWeek}
		line := strings.TrimSpace(t.Command + " " + t.Arguments)
		ok := line != "" && !strings.ContainsAny(line, "\r\n")
		for _, f := range fields {
			ok = ok && f != "" && !strings.ContainsAny(f, " \t\r\n")
		}
		if !ok {
			b.warn("a scheduled task with an unreadable schedule or command was not carried over")
			continue
		}
		line = strings.Join(fields, " ") + " " + line
		if !slices.Contains(b.Cron, line) {
			b.Cron = append(b.Cron, line)
		}
	}
	if other > 0 {
		b.warn("%d scheduled task(s) that fetch a URL or run a PHP script were not carried over; add them again as cron jobs", other)
	}
	if inactive > 0 {
		b.warn("%d scheduled task(s) turned off on the old server were not carried over", inactive)
	}
	for _, l := range b.Cron {
		if strings.Contains(l, "/var/www/vhosts/") {
			b.warn("cron jobs name paths in /var/www/vhosts; on CocoPanel the files are in /home/%s, so check them after the move", b.Account)
			break
		}
	}
}
