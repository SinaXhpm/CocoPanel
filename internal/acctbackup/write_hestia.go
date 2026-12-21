package acctbackup

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// writeHestia writes the backup HestiaCP's v-restore-user restores: a plain
// tar, /backup/<user>.<date>.tar. The user's settings are in hestia/, pam/,
// web/, dns/, mail/, db/ and cron/; websites, mailboxes and the rest of the
// home are tarballs inside it, which the restore unpacks as the user. The
// layout follows bin/v-backup-user, bin/v-restore-user, func/main.sh and
// func/rebuild.sh of HestiaCP 1.8.12, 1.9.4, 1.9.9 and 1.10.11 (see
// cmd/coco-backup/README.md).
func writeHestia(out *tarOut, opt WriteOptions, home, dumps *os.Root) error {
	b := opt.Bundle
	if err := normalNames(b); err != nil {
		return err
	}
	if !hestiaUserRe.MatchString(b.Account) {
		return fmt.Errorf("Hestia user names have at most 30 letters, digits, dots, hyphens and underscores and end in a letter or digit, so %q cannot be restored on Hestia; rename the account", b.Account)
	}
	h := &hestiaWriter{out: out, opt: opt, b: b, home: home, dumps: dumps, byName: map[string]*hestiaWeb{}}
	return h.write()
}

// normalNames checks that the account and domain names are in the form
// CocoPanel keeps them (lower case, no spaces, no final dot): the Hestia
// and CyberPanel writers make folders, settings and commands of them.
func normalNames(b *Bundle) error {
	if a, _ := normAccount(b.Account); a != b.Account {
		return fmt.Errorf("the account name %q is not in normal form", b.Account)
	}
	for _, d := range b.Domains {
		if n, _ := normDomain(d.Name); n != d.Name {
			return fmt.Errorf("the domain name %q is not in normal form", d.Name)
		}
	}
	return nil
}

// hestiaUID is the user id pam/passwd names. The restore gives files still
// owned by it to the new user.
const hestiaUID = 1000

var (
	hestiaUserRe    = regexp.MustCompile(`^[a-z0-9]([-._a-z0-9]{0,28}[a-z0-9])?$`)
	hestiaPackageRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,64}[A-Za-z0-9]$`)
	hestiaEmailRe   = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$`)
	hestiaLocalRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	hestiaHashRe    = regexp.MustCompile(`^[A-Za-z0-9./$=,+-]+$`)
	hestiaURLRe     = regexp.MustCompile(`^[][A-Za-z0-9._~:/@!&()*+,=%-]+$`)
	hestiaRecNameRe = regexp.MustCompile(`^(@|[a-z0-9_*.-]+)$`)
	hestiaCronRe    = regexp.MustCompile(`^[A-Za-z0-9*/,-]+$`)
	hestiaUdirRe    = regexp.MustCompile(`^[A-Za-z0-9._+,@%=][A-Za-z0-9._+,@%=-]*$`)
	hestiaTarGzRe   = regexp.MustCompile(`.tar.gz`)
	mysqlHashRe     = regexp.MustCompile(`^\*[0-9A-Fa-f]{40}$`)
	txtWordRe       = regexp.MustCompile(`^[A-Za-z0-9._=+/:@,-]+$`)
	hostTargetRe    = regexp.MustCompile(`^(\.|([a-z0-9_-]+\.)+)$`)
)

// hestiaPathBad holds what Hestia 1.10's path check (is_dir_path_format_valid)
// and its custom document roots refuse.
const hestiaPathBad = "\\:;#%&$`\"'<>|*?!(){}[]~^= \t\r\n"

// hestiaProxyExt is the PROXY_EXT of a new web domain on Hestia 1.10.11.
const hestiaProxyExt = "css,htm,html,js,mjs,json,xml,apng,avif,bmp,cur,gif,ico,jfif,jpg,jpeg,pjp,pjpeg,png,svg,tif,tiff,webp,aac,caf,flac,m4a,midi,mp3,ogg,opus,wav,3gp,av1,avi,m4v,mkv,mov,mpg,mpeg,mp4,mp4v,webm,otf,ttf,woff,woff2,doc,docx,odf,odp,ods,odt,pdf,ppt,pptx,rtf,xls,xlsx,7z,bz2,gz,rar,tar,tgz,zip,apk,appx,bin,dmg,exe,img,iso,jar,msi,webmanifest"

// panelDNSTypes are the record types the Hestia and CyberPanel writers
// keep: those Hestia's DNS records hold, which PowerDNS serves too.
var panelDNSTypes = map[string]bool{
	"A": true, "AAAA": true, "NS": true, "CNAME": true, "MX": true, "TXT": true, "SRV": true, "DNSKEY": true,
	"KEY": true, "IPSECKEY": true, "PTR": true, "SPF": true, "TLSA": true, "CAA": true, "DS": true,
}

type hestiaWriter struct {
	out         *tarOut
	opt         WriteOptions
	b           *Bundle
	home, dumps *os.Root
	now         time.Time
	excl        []string
	md5         string
	zones       []zoneFile
	webs        []*hestiaWeb
	primary     *hestiaWeb
	byName      map[string]*hestiaWeb
	roots       []*hestiaRoot
	mailDomains []string
	ftpTaken    map[string]bool
}

// hestiaWeb is one Hestia web domain.
type hestiaWeb struct {
	Domain
	root     *hestiaRoot // the home folder its domain_data holds; nil for an empty site
	docroot  string      // CUSTOM_DOCROOT, for a site kept in another domain's folder
	aliases  []string
	redirect string // REDIRECT; the nginx files get redirectConf
	request  bool   // the redirect keeps the request's path
	tls      *TLSCert
	ftp      []hestiaFTP
}

type hestiaFTP struct{ user, hash, path string }

// hestiaRoot is a home folder that becomes one web domain's files.
type hestiaRoot struct {
	rel   string // the document root in the home
	data  string // the folder domain_data holds: rel, or web/<domain> in Hestia's own layout
	mount string // where data lands in web/<domain>/: "public_html", or "" for the whole folder
	web   *hestiaWeb
}

func (h *hestiaWriter) warn(format string, args ...any) { h.out.stats.warn(format, args...) }

func (h *hestiaWriter) write() error {
	h.now = h.opt.Now.UTC()
	h.excl = append(append([]string(nil), DefaultExcludes...), h.opt.Exclude...)
	seen := map[string]bool{}
	for _, z := range h.b.DNSZones {
		// The zone's name becomes a folder and a value of the backup.
		if d, ok := normDomain(z.Domain); !ok || d != z.Domain || seen[d] {
			h.warn("the DNS zone %q was left out: it is no domain name, or the backup has it twice", z.Domain)
			continue
		}
		seen[z.Domain] = true
		h.zones = append(h.zones, parseZone(z.Domain, z.Zone))
	}
	h.planWeb()
	h.planTLS()
	h.planFTP()
	h.planMail()
	// The archive is root's, like Hestia's own; the tarballs inside it are
	// the user's.
	h.out.uname, h.out.gname = "root", "root"
	if err := h.out.dirMode("./", h.now, 0o755); err != nil {
		return err
	}
	for _, step := range []func() error{h.writeUser, h.writePAM, h.writeWeb, h.writeDNS, h.writeMail, h.writeDatabases, h.writeCron, h.writeUserDirs} {
		if err := step(); err != nil {
			return err
		}
	}
	h.out.linksDropped("%d symbolic links were left out because they lead out of the folder Hestia unpacks them into: %s")
	if b := h.b; len(b.MailAllow)+len(b.MailBlock) > 0 {
		h.warn("the spam filter's allowed and blocked senders (%d entries) are not carried: Hestia keeps no such lists per user", len(b.MailAllow)+len(b.MailBlock))
	}
	return nil
}

// hestiaLine renders one Hestia record: KEY='value' pairs.
func hestiaLine(kv ...string) string {
	var sb strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteString(kv[i] + "='" + kv[i+1] + "'")
	}
	return sb.String()
}

// hestiaValueOK accepts a value a Hestia record can hold safely. Up to
// 1.9.4, Hestia reads records with a parse_object_kv_list that escapes only
// " and $, runs the record through eval in bash and then evals what that
// printed as root: a backquote, or a backslash before " or $, would run
// commands as root on the server that restores the backup. A quote or a
// line break would end the value, and other control characters make the
// restore stop.
func hestiaValueOK(v string) bool {
	if !utf8.ValidString(v) || strings.ContainsAny(v, "'`\\") {
		return false
	}
	return strings.IndexFunc(v, func(r rune) bool { return r != '\t' && unicode.IsControl(r) }) < 0
}

var hestiaKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// hestiaConfError checks a Hestia configuration file before it is written:
// lines of KEY='value' pairs, each value one hestiaValueOK accepts. The
// writer checks every value it takes from the account where it takes it;
// this is the last line of defence, and the backup fails if it trips.
func hestiaConfError(name, body string) error {
	if body == "" {
		return nil
	}
	bad := func(detail string) error {
		return fmt.Errorf("refusing to write %s for Hestia: %s, which Hestia's restore could run as a command", name, detail)
	}
	if !strings.HasSuffix(body, "\n") {
		return bad("the file does not end with a line break")
	}
	for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		if line == "" {
			return bad("an empty line")
		}
		for rest := line; rest != ""; {
			key, after, ok := strings.Cut(rest, "='")
			if !ok || !hestiaKeyRe.MatchString(key) {
				return bad("a line that is not KEY='value' pairs")
			}
			value, tail, ok := strings.Cut(after, "'")
			if !ok || !hestiaValueOK(value) {
				return bad("the value of " + key)
			}
			if tail != "" {
				if rest = strings.TrimPrefix(tail, " "); rest == tail || rest == "" {
					return bad("the value of " + key)
				}
			} else {
				rest = ""
			}
		}
	}
	return nil
}

// conf writes a Hestia configuration file after hestiaConfError found
// nothing wrong with it.
func (h *hestiaWriter) conf(name, body string) error {
	if err := hestiaConfError(name, body); err != nil {
		return err
	}
	return h.out.data(name, body, 0o640)
}

func (h *hestiaWriter) stamp(t time.Time) (string, string) {
	return t.Format("15:04:05"), t.Format("2006-01-02")
}

// ---------- user ----------

func (h *hestiaWriter) writeUser() error {
	b := h.b
	pkg := "default"
	switch {
	case b.Plan == "":
	case hestiaPackageRe.MatchString(b.Plan) && !strings.Contains(b.Plan, ".."):
		pkg = b.Plan
		h.warn("the plan %s is kept as the Hestia package name, but its limits are not in the backup: the user has no limits besides the disk quota until a package is assigned", pkg)
	default:
		h.warn("the plan %q is not a Hestia package name; the user gets the package default", b.Plan)
	}
	quota := "unlimited"
	if b.QuotaMiB > 0 {
		quota = strconv.FormatInt(b.QuotaMiB, 10)
	}
	if b.Shell == "jailed" {
		h.warn("SSH access is not carried: Hestia users get SFTP only until SSH is allowed for them in Hestia")
	}
	contact := ""
	if b.ContactEmail != "" {
		if hestiaEmailRe.MatchString(b.ContactEmail) {
			contact = b.ContactEmail
		} else {
			h.warn("the contact address %q is not one Hestia accepts; set the user's email in Hestia", b.ContactEmail)
		}
	}
	if b.Suspended {
		h.warn("the account is suspended, but Hestia restores users active; suspend it again on Hestia if it should stay off")
	}
	if b.Owner != "" && b.Owner != "admin" && b.Owner != "root" {
		h.warn("the account's owner %s is not carried: Hestia has no resellers", b.Owner)
	}
	if b.Account == "admin" {
		h.warn("the account is called admin, the name of Hestia's administrator: restoring it merges it into that user")
	}
	h.md5 = h.accountHash()
	clock, date := h.stamp(h.now)
	kv := []string{
		"NAME", "", "PACKAGE", pkg,
		"WEB_TEMPLATE", "default", "PROXY_TEMPLATE", "default", "BACKEND_TEMPLATE", "default", "DNS_TEMPLATE", "default",
		"WEB_DOMAINS", "unlimited", "WEB_ALIASES", "unlimited", "DNS_DOMAINS", "unlimited", "DNS_RECORDS", "unlimited",
		"MAIL_DOMAINS", "unlimited", "MAIL_ACCOUNTS", "unlimited", "RATE_LIMIT", "200", "DATABASES", "unlimited",
		"CRON_JOBS", "unlimited", "DISK_QUOTA", quota, "CPU_QUOTA", "unlimited", "CPU_QUOTA_PERIOD", "unlimited",
		"MEMORY_LIMIT", "unlimited", "SWAP_LIMIT", "unlimited", "BANDWIDTH", "unlimited", "NS", h.nameServers(),
		// rebuild_user_conf looks SHELL up in /etc/shells; nologin is what
		// Hestia's packages use.
		"SHELL", "nologin", "BACKUPS", "1", "BACKUPS_INCREMENTAL", "no",
		"CONTACT", contact, "CRON_REPORTS", "yes", "MD5", h.md5, "RKEY", rand.Text()[:10],
		"TWOFA", "", "QRCODE", "", "PHPCLI", "", "ROLE", "user", "SUSPENDED", "no",
	}
	for _, k := range []string{"SUSPENDED_USERS", "SUSPENDED_WEB", "SUSPENDED_DNS", "SUSPENDED_MAIL", "SUSPENDED_DB", "SUSPENDED_CRON",
		"IP_AVAIL", "IP_OWNED", "U_USERS", "U_DISK", "U_DISK_DIRS", "U_DISK_WEB", "U_DISK_MAIL", "U_DISK_DB", "U_BANDWIDTH",
		"U_WEB_DOMAINS", "U_WEB_SSL", "U_WEB_ALIASES", "U_DNS_DOMAINS", "U_DNS_RECORDS", "U_MAIL_DOMAINS", "U_MAIL_DKIM",
		"U_MAIL_ACCOUNTS", "U_MAIL_SSL", "U_DATABASES", "U_CRON_JOBS", "U_BACKUPS", "U_BACKUPS_INCREMENTAL"} {
		kv = append(kv, k, "0")
	}
	kv = append(kv, "LANGUAGE", "", "THEME", "", "NOTIFICATIONS", "no", "PREF_UI_SORT", "name", "LOGIN_DISABLED", "no",
		"LOGIN_USE_IPLIST", "no", "LOGIN_ALLOW_IPS", "", "TIME", clock, "DATE", date)
	// One key a line, as v-add-user writes it: the restore reads the file
	// with source_conf.
	var sb strings.Builder
	for i := 0; i < len(kv); i += 2 {
		sb.WriteString(hestiaLine(kv[i], kv[i+1]) + "\n")
	}
	if err := h.out.dir("./hestia"); err != nil {
		return err
	}
	return h.conf("./hestia/user.conf", sb.String())
}

// accountHash is the account's password hash for /etc/shadow, or "!" for a
// locked login.
func (h *hestiaWriter) accountHash() string {
	hash := h.b.PasswordHash
	switch {
	case hash == "":
		h.warn("the backup has no password hash for %s: the Hestia login stays locked until a password is set", h.b.Account)
		return "!"
	case !cryptHashLike(hash) || !hestiaHashRe.MatchString(hash):
		h.warn("the password hash of %s is not one Hestia can store: the login stays locked until a password is set", h.b.Account)
		return "!"
	case strings.HasPrefix(hash, "$argon2"):
		h.warn("the password of %s is an Argon2 hash, which Linux logins do not read: set a new password on Hestia", h.b.Account)
	}
	return hash
}

// nameServers is the user's NS list: the main zone's name servers.
func (h *hestiaWriter) nameServers() string {
	var ns []string
	for _, z := range h.zones {
		if z.Origin != h.b.PrimaryDomain {
			continue
		}
		for _, r := range z.apex("NS") {
			if n, ok := normDomain(r.target(r.Data[0])); ok && len(ns) < 8 {
				ns = append(ns, n)
			}
		}
	}
	if len(ns) == 0 {
		ns = []string{"ns1." + h.b.PrimaryDomain, "ns2." + h.b.PrimaryDomain}
	}
	return strings.Join(ns, ",")
}

func (h *hestiaWriter) writePAM() error {
	acct := h.b.Account
	// The restore reads the old user name and id from the one line of
	// pam/passwd.
	if err := h.out.dir("./pam"); err != nil {
		return err
	}
	if err := h.out.data("./pam/passwd", fmt.Sprintf("%s:x:%d:%d::/home/%s:/usr/sbin/nologin\n", acct, hestiaUID, hestiaUID, acct), 0o644); err != nil {
		return err
	}
	if err := h.out.data("./pam/shadow", fmt.Sprintf("%s:%s:%d:0:99999:7:::\n", acct, h.md5, h.now.Unix()/86400), 0o640); err != nil {
		return err
	}
	return h.out.data("./pam/group", fmt.Sprintf("%s:x:%d:\n", acct, hestiaUID), 0o644)
}

// ---------- web domains ----------

// planWeb turns the domains into Hestia web domains. Hestia keeps each
// site in web/<domain>/public_html. A document root becomes the folder of
// the first domain using it; a domain whose root is inside another's
// folder, or shares it, points there with CUSTOM_DOCROOT. Aliases join the
// web domain serving the same folder.
func (h *hestiaWriter) planWeb() {
	b := h.b
	add := func(d Domain) *hestiaWeb {
		w := &hestiaWeb{Domain: d}
		h.webs = append(h.webs, w)
		h.byName[d.Name] = w
		return w
	}
	site := func(d Domain) bool { return d.Kind == KindMain || d.Kind == KindAddon || d.Kind == KindSubdomain }
	for _, d := range b.Domains {
		if site(d) || d.Kind == KindRedirect {
			add(d)
		}
	}
	h.primary = h.webs[0] // Validate puts the main domain first
	// Document roots, shortest first: a root inside one already taken is
	// served from there.
	var docs []string
	seen := map[string]bool{}
	for _, d := range b.Domains {
		if site(d) && d.DocrootRel != "" && !seen[d.DocrootRel] {
			seen[d.DocrootRel] = true
			docs = append(docs, d.DocrootRel)
		}
	}
	sort.SliceStable(docs, func(i, j int) bool {
		if len(docs[i]) != len(docs[j]) {
			return len(docs[i]) < len(docs[j])
		}
		return docs[i] < docs[j]
	})
	for _, r := range docs {
		if h.rootOf(r) != nil {
			continue
		}
		var owner *hestiaWeb
		for _, w := range h.webs {
			if site(w.Domain) && w.DocrootRel == r {
				owner = w
				break
			}
		}
		root := &hestiaRoot{rel: r, data: r, mount: "public_html", web: owner}
		if r == "web/"+owner.Name+"/public_html" {
			// Already in Hestia's layout: the domain's whole folder moves.
			root.data, root.mount = "web/"+owner.Name, ""
		}
		owner.root = root
		h.roots = append(h.roots, root)
	}
	// A whole web/<domain> folder cannot also hold another site's root.
	for _, r := range h.roots {
		if r.mount != "" {
			continue
		}
		for _, o := range h.roots {
			if o != r && within(o.data, r.data) {
				r.data, r.mount = r.rel, "public_html"
				break
			}
		}
	}
	for _, w := range h.webs {
		switch {
		case w.Kind == KindRedirect:
			h.planRedirect(w)
		case w.root != nil:
		case w.DocrootRel == "":
			h.warn("%s has no document root; on Hestia it gets an empty one", w.Name)
		default:
			p, ok := h.hestiaPath(w.DocrootRel)
			doc := "/home/" + b.Account + "/web/" + p
			if !ok || strings.ContainsAny(doc, hestiaPathBad) {
				h.warn("the document root %s of %s cannot be named in Hestia; the site gets an empty folder of its own", w.DocrootRel, w.Name)
				continue
			}
			w.docroot = doc
		}
	}
	for _, d := range b.Domains {
		if d.Kind != KindAlias {
			continue
		}
		var to *hestiaWeb
		if r := h.rootOf(d.DocrootRel); r != nil && r.rel == d.DocrootRel {
			to = r.web
		}
		for _, w := range h.webs {
			if to == nil && w.Kind != KindRedirect && w.DocrootRel == d.DocrootRel {
				to = w
			}
		}
		if to == nil {
			to = h.primary
			if d.DocrootRel != to.DocrootRel && d.DocrootRel != "" {
				h.warn("the alias %s serves %s, which no web domain serves on Hestia; it becomes an alias of %s", d.Name, d.DocrootRel, to.Name)
			}
		}
		to.aliases = append(to.aliases, d.Name)
	}
	for _, w := range h.webs {
		if www := "www." + w.Name; (w.Kind == KindMain || w.Kind == KindAddon) && !b.hasDomain(www) {
			w.aliases = append([]string{www}, w.aliases...)
		}
	}
	// Sites first, so the folders other domains point into exist.
	sort.SliceStable(h.webs, func(i, j int) bool { return h.webs[i].root != nil && h.webs[j].root == nil })
}

func (h *hestiaWriter) planRedirect(w *hestiaWeb) {
	u := strings.TrimSpace(w.RedirectTarget)
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok || (scheme != "http" && scheme != "https") || rest == "" || !hestiaURLRe.MatchString(u) {
		h.warn("%s redirects to %q, which Hestia cannot redirect to; it becomes an empty site", w.Name, u)
		return
	}
	// As v-add-web-domain-redirect does: a target without a path, or one
	// ending in "/", keeps the request's path.
	host, p, _ := strings.Cut(rest, "/")
	switch {
	case host == "":
		h.warn("%s redirects to %q, which names no host; it becomes an empty site", w.Name, u)
		return
	case p == "":
		w.redirect, w.request = scheme+"://"+host, true
	case strings.HasSuffix(p, "/"):
		w.redirect, w.request = strings.TrimSuffix(u, "/"), true
	default:
		w.redirect = u
	}
}

// within reports whether p is dir or below it.
func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, dir+"/")
}

// rootOf returns the site folder a home path is in.
func (h *hestiaWriter) rootOf(p string) *hestiaRoot {
	var best *hestiaRoot
	for _, r := range h.roots {
		if within(p, r.data) && (best == nil || len(r.data) > len(best.data)) {
			best = r
		}
	}
	return best
}

// hestiaPath turns a home path inside a site folder into its path below
// web/: <domain>/public_html/...
func (h *hestiaWriter) hestiaPath(p string) (string, bool) {
	r := h.rootOf(p)
	if r == nil {
		return "", false
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(p, r.data), "/")
	return strings.TrimSuffix(strings.Join([]string{r.web.Name, r.mount, rest}, "/"), "/"), true
}

func (h *hestiaWriter) planTLS() {
	var later []TLSCert
	for _, t := range h.b.TLS {
		if t.CertPEM == "" || t.KeyPEM == "" {
			h.warn("the certificate of %s has no certificate or key; it was left out", t.Domain)
			continue
		}
		if w := h.byName[t.Domain]; w != nil {
			if w.tls != nil {
				h.warn("the backup has two certificates for %s; the second was left out", t.Domain)
				continue
			}
			w.tls = &t
			continue
		}
		later = append(later, t)
	}
	for _, t := range later {
		var to *hestiaWeb
		for _, w := range h.webs {
			for _, a := range w.aliases {
				if a == t.Domain {
					to = w
				}
			}
		}
		switch {
		case to == nil:
			h.warn("the certificate of %s was left out: %s is not a web domain or alias of the account", t.Domain, t.Domain)
		case to.tls != nil:
			h.warn("the certificate of %s was left out: Hestia keeps one certificate for %s and its aliases", t.Domain, to.Name)
		default:
			to.tls = &t
		}
	}
	n := 0
	for _, w := range h.webs {
		if w.tls != nil {
			n++
		}
		if w.ForceHTTPS && w.tls == nil {
			h.warn("%s redirects to HTTPS on the old server, but has no certificate in the backup; Hestia serves it over HTTP too until it gets one", w.Name)
		}
	}
	if n > 0 {
		h.warn("certificates are restored as fixed certificates, which Hestia does not renew: turn on Let's Encrypt for each domain before they expire")
	}
}

func (h *hestiaWriter) writeWeb() error {
	if err := h.out.dir("./web"); err != nil {
		return err
	}
	for _, w := range h.webs {
		top := "./web/" + w.Name + "/"
		for _, d := range []string{top, top + "hestia"} {
			if err := h.out.dir(d); err != nil {
				return err
			}
		}
		if err := h.conf(top+"hestia/web.conf", h.webConf(w)+"\n"); err != nil {
			return err
		}
		if t := w.tls; t != nil {
			chain := strings.TrimSpace(t.ChainPEM)
			pem := strings.TrimRight(t.CertPEM, "\n") + "\n"
			if chain != "" {
				pem += "\n" + chain + "\n"
			}
			files := []struct{ ext, body string }{{".crt", t.CertPEM}, {".key", t.KeyPEM}, {".ca", t.ChainPEM}, {".pem", pem}}
			for _, f := range files {
				if f.body == "" {
					continue
				}
				if err := h.out.data(top+"hestia/"+w.Name+f.ext, f.body, 0o640); err != nil {
					return err
				}
			}
		}
		if w.redirect != "" {
			// The restore copies conf/ into the domain's nginx configuration.
			line := "   return 301 " + w.redirect
			if w.request {
				line += "$request_uri"
			}
			line += ";\n"
			if err := h.out.dir(top + "conf"); err != nil {
				return err
			}
			for _, f := range []string{"nginx.conf_redirect", "nginx.ssl.conf_redirect"} {
				if err := h.out.data(top+"conf/"+f, line, 0o640); err != nil {
					return err
				}
			}
		}
		if err := h.userTar(top+"domain_data.tar.gz", func(t *tarOut) error { return h.siteFiles(t, w) }); err != nil {
			return err
		}
	}
	return nil
}

func (h *hestiaWriter) webConf(w *hestiaWeb) string {
	t := h.now
	if w.Kind == KindMain {
		// The earliest domain is the main one when a backup is read back.
		t = t.Add(-time.Minute)
	}
	clock, date := h.stamp(t)
	backend := "default"
	php := w.PHPVersion
	if php == "" && w.Kind != KindRedirect {
		php = h.b.PHPVersion
	}
	if major, minor, ok := strings.Cut(php, "."); ok && isDigits(major) && isDigits(minor) {
		backend = "PHP-" + major + "_" + minor
	}
	ssl, force := "no", "no"
	if w.tls != nil {
		ssl = "yes"
		if w.ForceHTTPS {
			force = "yes"
		}
	}
	var users, hashes, paths []string
	for _, f := range w.ftp {
		users, hashes, paths = append(users, f.user), append(hashes, f.hash), append(paths, f.path)
	}
	kv := []string{
		"DOMAIN", w.Name, "IP", h.addressOf(w.Name), "IP6", "", "CUSTOM_DOCROOT", w.docroot, "CUSTOM_PHPROOT", w.docroot,
		"ALIAS", strings.Join(w.aliases, ","), "TPL", "default", "SSL", ssl, "SSL_FORCE", force, "SSL_HOME", "same",
		"SSL_HSTS", "no", "LETSENCRYPT", "no", "FTP_USER", strings.Join(users, ":"), "FTP_MD5", strings.Join(hashes, ":"),
		"FTP_PATH", strings.Join(paths, ":"), "BACKEND", backend, "PROXY", "default", "PROXY_EXT", hestiaProxyExt,
		"STATS", "", "STATS_USER", "", "STATS_CRYPT", "",
	}
	if w.redirect != "" {
		kv = append(kv, "REDIRECT", w.redirect, "REDIRECT_CODE", "301")
	}
	kv = append(kv, "U_DISK", "0", "U_BANDWIDTH", "0", "SUSPENDED", "no", "TIME", clock, "DATE", date)
	return hestiaLine(kv...)
}

func isDigits(s string) bool {
	if s == "" || len(s) > 2 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// addressOf finds the IPv4 address a domain's zone gives it, or the main
// domain's. Hestia replaces one it does not have with the user's own.
func (h *hestiaWriter) addressOf(name string) string {
	for _, n := range []string{name, h.b.PrimaryDomain} {
		for _, z := range h.zones {
			for _, r := range z.Records {
				if r.Name == n && r.Type == "A" && len(r.Data) == 1 {
					if a, err := netip.ParseAddr(r.Data[0]); err == nil && a.Is4() {
						return a.String()
					}
				}
			}
		}
	}
	return ""
}

// siteFiles fills a domain_data tarball: the site's folder as Hestia's
// web/<domain>/, or an empty public_html.
func (h *hestiaWriter) siteFiles(t *tarOut, w *hestiaWeb) error {
	t.linkRoot = func(name string) string { return strings.TrimPrefix(name, "./") }
	r := w.root
	if r == nil || h.home == nil {
		return t.dirMode("./public_html", time.Time{}, 0o755)
	}
	if fi, err := h.home.Stat(r.data); err != nil || !fi.IsDir() {
		if err == nil {
			h.warn("the document root %s of %s is not a folder; the site gets an empty one", r.rel, w.Name)
		}
		return t.dirMode("./public_html", time.Time{}, 0o755)
	}
	return t.walkHome(h.home, r.data, func(rel string, _ bool) (string, bool) {
		if excluded(rel, h.excl) {
			return "", false
		}
		rest := strings.TrimPrefix(strings.TrimPrefix(rel, r.data), "/")
		if r.mount == "" {
			// Hestia makes logs/ again; it links to the server's logs.
			if rest == "logs" {
				return "", false
			}
			if rest == "" {
				return "", true
			}
			return "./" + rest, true
		}
		if rest == "" {
			return "./" + r.mount, true
		}
		return "./" + r.mount + "/" + rest, true
	})
}

// userTar adds a tarball that the restore unpacks as the user, who owns
// its files; permissions are kept, without write access for others.
func (h *hestiaWriter) userTar(name string, fill func(t *tarOut) error) error {
	return h.out.nest(name, 0o644, func(t *tarOut) error {
		t.uid, t.gid, t.uname, t.gname = hestiaUID, hestiaUID, h.b.Account, h.b.Account
		t.keepModes = true
		return fill(t)
	})
}

// ---------- FTP ----------

// planFTP gives each FTP account to the web domain whose folder holds its
// directory. Hestia names FTP users <user>_<name> and keeps them below
// web/<domain>/.
func (h *hestiaWriter) planFTP() {
	b := h.b
	h.ftpTaken = map[string]bool{}
	var renamed []string
	for _, a := range b.FTP {
		name, ok := h.ftpName(a.Login)
		if !ok {
			h.warn("FTP account %s was left out: the user name %s leaves no room for Hestia's FTP names (<user>_<name>, at most 30 characters)", a.Login, b.Account)
			continue
		}
		if name != a.Login {
			renamed = append(renamed, a.Login+" → "+name)
		}
		hash := a.PasswordHash
		if !cryptHashLike(hash) || !hestiaHashRe.MatchString(hash) || strings.HasPrefix(hash, "$argon2") {
			// An empty hash would leave an empty password in /etc/shadow.
			h.warn("FTP account %s has no password hash Hestia can use; it is locked until a password is set", a.Login)
			hash = "!"
		}
		dir := a.DirRel
		w, p := h.primary, ""
		if dir == "" || dir == "." {
			h.warn("FTP account %s reaches the whole home, which Hestia's FTP accounts cannot; it gets web/%s/ instead", a.Login, w.Name)
		} else if hp, ok := h.hestiaPath(dir); ok {
			dom, rest, _ := strings.Cut(hp, "/")
			w, p = h.byName[dom], rest
			if p != "" {
				p = "/" + p
			}
		} else {
			h.warn("FTP account %s reaches %s, which is in no website; it gets web/%s/ instead", a.Login, dir, w.Name)
		}
		if !hestiaFTPPathOK(p) {
			h.warn("FTP account %s was left out: Hestia cannot name its folder %s", a.Login, dir)
			continue
		}
		w.ftp = append(w.ftp, hestiaFTP{user: name, hash: hash, path: p})
	}
	if len(renamed) > 0 {
		h.warn("FTP accounts are renamed, as Hestia names them <user>_<name>: %s", listSome(renamed))
	}
	if len(b.FTP) > 0 && strings.Contains(b.Account, "_") {
		h.warn("Hestia 1.8 renames the FTP accounts of a user whose name has an underscore when it restores them; restore on 1.9 or later")
	}
}

// ftpName makes a Hestia FTP user name for an CocoPanel login.
func (h *hestiaWriter) ftpName(login string) (string, bool) {
	acct := h.b.Account
	room := 30 - len(acct) - 1
	if room < 1 {
		return "", false
	}
	var sb strings.Builder
	for _, r := range strings.ToLower(strings.TrimPrefix(login, acct+"_")) {
		// Hestia's rebuild keeps what follows the last underscore.
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			sb.WriteRune(r)
		}
	}
	base := sb.String()
	if base == "" {
		base = "ftp"
	}
	for n := 1; n < 1000; n++ {
		digits := ""
		if n > 1 {
			digits = strconv.Itoa(n)
		}
		if len(digits) > room {
			break
		}
		s := base[:min(len(base), room-len(digits))] + digits
		if s != "" && !h.ftpTaken[s] {
			h.ftpTaken[s] = true
			return acct + "_" + s, true
		}
	}
	return "", false
}

func hestiaFTPPathOK(p string) bool {
	if p == "" {
		return true
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, hestiaPathBad) || !utf8.ValidString(seg) {
			return false
		}
	}
	return true
}

// ---------- DNS ----------

func (h *hestiaWriter) writeDNS() error {
	if len(h.zones) == 0 {
		return nil
	}
	if err := h.out.dir("./dns"); err != nil {
		return err
	}
	for _, z := range h.zones {
		if err := h.writeZone(z); err != nil {
			return err
		}
	}
	return nil
}

func (h *hestiaWriter) writeZone(z zoneFile) error {
	dom := z.Origin
	if len(z.Skipped) > 0 {
		h.warn("lines of the zone %s that could not be read were left out: %s", dom, listSome(z.Skipped))
	}
	clock, date := h.stamp(h.now)
	var lines, skipped []string
	soa, serial, haveSOA := "", "3000000000", false
	ip := ""
	for _, r := range z.apex("A") {
		if a, err := netip.ParseAddr(r.Data[0]); err == nil && a.Is4() && ip == "" {
			ip = a.String()
		}
	}
	for _, r := range z.Records {
		if r.Type == "SOA" {
			if r.Name == dom && len(r.Data) >= 3 && !haveSOA {
				haveSOA = true
				if n, ok := normDomain(r.target(r.Data[0])); ok {
					soa = n
				}
				if _, err := strconv.ParseUint(r.Data[2], 10, 32); err == nil {
					serial = r.Data[2]
				}
			}
			continue
		}
		name, typ, prio, value, why := hestiaRecord(z, r)
		if why != "" {
			skipped = append(skipped, why)
			continue
		}
		lines = append(lines, hestiaLine("ID", strconv.Itoa(len(lines)+1), "RECORD", name, "TYPE", typ, "PRIORITY", prio,
			"VALUE", value, "SUSPENDED", "no", "TIME", clock, "DATE", date, "TTL", strconv.FormatUint(uint64(r.TTL), 10)))
	}
	if len(skipped) > 0 {
		h.warn("DNS records of %s that Hestia cannot hold were left out: %s", dom, listSome(skipped))
	}
	for _, r := range z.apex("NS") {
		if n, ok := normDomain(r.target(r.Data[0])); ok && soa == "" {
			soa = n
		}
	}
	if soa == "" {
		soa = "ns1." + dom
		h.warn("the zone %s names no primary name server Hestia can hold; Hestia names ns1.%s", dom, dom)
	}
	if ip != "" {
		// The restore replaces the zone's address in every record when the
		// new server does not have it, with sed, so its dots match any
		// character.
		pat := regexp.MustCompile(ip)
		var hit []string
		for _, r := range z.Records {
			if v := strings.Join(r.Data, " "); r.Type != "SOA" && pat.MatchString(v) && !(r.Type == "A" && v == ip) {
				hit = append(hit, r.Name+" "+r.Type)
			}
		}
		if len(hit) > 0 {
			h.warn("the restore replaces %s in DNS records of %s with the new server's address if the server does not have it, also inside %s", ip, dom, listSome(hit))
		}
	}
	ttl := z.TTL
	if ttl == 0 {
		ttl = 14400
	}
	conf := hestiaLine("DOMAIN", dom, "IP", ip, "TPL", "default", "TTL", strconv.FormatUint(uint64(ttl), 10),
		"EXP", h.now.AddDate(1, 0, 0).Format("2006-01-02"), "SOA", soa, "SERIAL", serial, "SRC", "",
		"RECORDS", strconv.Itoa(len(lines)), "DNSSEC", "no", "KEY", "", "SLAVE", "", "MASTER", "", "SUSPENDED", "no",
		"TIME", clock, "DATE", date)
	top := "./dns/" + dom + "/"
	for _, d := range []string{top, top + "hestia"} {
		if err := h.out.dir(d); err != nil {
			return err
		}
	}
	if err := h.conf(top+"hestia/dns.conf", conf+"\n"); err != nil {
		return err
	}
	body := ""
	if len(lines) > 0 {
		// Hestia 1.10 refuses a records file with an empty line.
		body = strings.Join(lines, "\n") + "\n"
	}
	return h.conf(top+"hestia/"+dom+".conf", body)
}

// hestiaRecord renders a zone record as Hestia keeps it, or says why it
// cannot.
func hestiaRecord(z zoneFile, r zoneRecord) (name, typ, prio, value, why string) {
	name, prio, value, why = recordData(z, r)
	if why != "" {
		return "", "", "", "", why
	}
	if r.Type == "TXT" || r.Type == "SPF" {
		// v-add-dns-record keeps a single word as it is.
		if parts := txtStrings(r.Data); len(parts) == 1 && txtWordRe.MatchString(parts[0]) {
			value = parts[0]
		}
	}
	// Hestia keeps ' as %quote% and puts it back in the zone.
	value = strings.ReplaceAll(value, "'", "%quote%")
	if !hestiaValueOK(value) {
		// recordData refused control characters already.
		return "", "", "", "", r.Name + " " + r.Type + " (a backslash or backquote)"
	}
	return name, r.Type, prio, value, ""
}

// recordData checks a zone record for the panels that keep DNS records one
// by one. It returns the name relative to the zone ("@" for its top), the
// priority of MX and SRV records and the rest of the data, with absolute
// host names ending in a dot and TXT strings quoted; why says why the
// record cannot be kept.
func recordData(z zoneFile, r zoneRecord) (name, prio, value, why string) {
	typ := r.Type
	label := r.Name + " " + typ
	if !panelDNSTypes[typ] {
		return "", "", "", label + " (type " + typ + ")"
	}
	name, ok := relName(r.Name, z.Origin)
	if !ok {
		return "", "", "", label + " (outside the zone)"
	}
	if !hestiaRecNameRe.MatchString(name) {
		return "", "", "", label + " (name)"
	}
	if typ == "CNAME" && name == "@" {
		return "", "", "", label + " (CNAME at the zone's top)"
	}
	d := r.Data
	need := map[string]int{"MX": 2, "SRV": 4, "CAA": 3, "TLSA": 4, "DS": 4, "DNSKEY": 4}[typ]
	if len(d) < max(need, 1) {
		return "", "", "", label + " (incomplete)"
	}
	host := func(s string) (string, bool) {
		t := r.target(s)
		return t, hostTargetRe.MatchString(t)
	}
	switch typ {
	case "A", "AAAA":
		a, err := netip.ParseAddr(d[0])
		if err != nil || a.Is4() != (typ == "A") || len(d) != 1 {
			return "", "", "", label + " (address)"
		}
		value = a.String()
	case "NS", "CNAME", "PTR":
		if value, ok = host(d[0]); !ok || len(d) != 1 {
			return "", "", "", label + " (target)"
		}
	case "MX":
		prio = d[0]
		if value, ok = host(d[1]); !ok || len(d) != 2 {
			return "", "", "", label + " (target)"
		}
	case "SRV":
		prio = d[0]
		target, ok := host(d[3])
		if !ok || len(d) != 4 || !isUint16(d[1]) || !isUint16(d[2]) {
			return "", "", "", label + " (target)"
		}
		value = d[1] + " " + d[2] + " " + target
	case "TXT", "SPF":
		value = quoteTXT(txtStrings(d))
	default:
		value = strings.Join(d, " ")
	}
	if prio != "" && !isUint16(prio) {
		return "", "", "", label + " (priority)"
	}
	if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 || len(value) > 64000 {
		return "", "", "", label + " (value)"
	}
	return name, prio, value, ""
}

func isUint16(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n <= 65535
}

// ---------- mail ----------

// planMail lists the mail domains: those with mailboxes or forwarders.
func (h *hestiaWriter) planMail() {
	seen := map[string]bool{}
	var bad []string
	addDom := func(addr string) {
		// The domain becomes a folder and a value of the backup.
		_, dom, ok := strings.Cut(addr, "@")
		if d, valid := normDomain(dom); !ok || !valid || d != dom {
			bad = append(bad, clip(addr))
			return
		}
		if !seen[dom] {
			seen[dom] = true
			h.mailDomains = append(h.mailDomains, dom)
		}
	}
	for _, m := range h.b.Mailboxes {
		addDom(m.Address)
	}
	for _, f := range h.b.Forwarders {
		addDom(f.Source)
	}
	if len(bad) > 0 {
		h.warn("mail addresses whose domain is not a domain name in lower case were left out: %s", listSome(bad))
	}
	sort.Strings(h.mailDomains)
}

// hestiaMailHash adds the scheme Dovecot needs to a crypt(3) hash. A hash
// that has a scheme already, as the agent's own records keep them
// ("{SHA512-CRYPT}$6$..."), loses it first.
func hestiaMailHash(hash string) (string, bool) {
	hash = cleanCrypt(hash)
	if !cryptHashLike(hash) || !hestiaHashRe.MatchString(hash) {
		return "{CRYPT}!", false
	}
	for _, p := range []struct{ crypt, scheme string }{
		{"$1$", "{MD5-CRYPT}"}, {"$5$", "{SHA256-CRYPT}"}, {"$6$", "{SHA512-CRYPT}"}, {"$2a$", "{BLF-CRYPT}"},
		{"$2b$", "{BLF-CRYPT}"}, {"$2y$", "{BLF-CRYPT}"}, {"$argon2id$", "{ARGON2ID}"},
	} {
		if strings.HasPrefix(hash, p.crypt) {
			return p.scheme + hash, true
		}
	}
	return "{CRYPT}" + hash, true
}

// hestiaForwardOK accepts a forwarding target Hestia can hold: a plain
// address. Exim, which Hestia runs, reads a target starting with | as a
// command to pipe the mail to and one starting with / as a file, and
// Hestia's forwarding lists are separated by commas.
func hestiaForwardOK(to string) bool {
	a, ok := normAddress(to)
	return ok && a == to && hestiaValueOK(to) && !strings.ContainsAny(to, ", ") && to[0] != '|' && to[0] != '/'
}

func (h *hestiaWriter) writeMail() error {
	b := h.b
	if len(h.mailDomains) == 0 {
		h.strayMail(nil)
		return nil
	}
	if err := h.out.dir("./mail"); err != nil {
		return err
	}
	clock, date := h.stamp(h.now)
	var badLocal, badDest, noHash []string
	for _, dom := range h.mailDomains {
		type account struct {
			name, hash, quota, fwdOnly string
			fwd, alias                 []string
		}
		var accts []*account
		byLocal := map[string]*account{}
		for _, m := range b.Mailboxes {
			local, d, _ := strings.Cut(m.Address, "@")
			if d != dom {
				continue
			}
			if !hestiaLocalRe.MatchString(local) {
				badLocal = append(badLocal, m.Address)
				continue
			}
			hash, ok := hestiaMailHash(m.PasswordHash)
			if !ok {
				noHash = append(noHash, m.Address)
			}
			quota := "unlimited"
			if m.QuotaMiB > 0 {
				quota = strconv.FormatUint(uint64(m.QuotaMiB), 10)
			}
			a := &account{name: local, hash: hash, quota: quota}
			accts = append(accts, a)
			byLocal[local] = a
		}
		catchAll := ""
		var forwards []Forwarder
		for _, f := range b.Forwarders {
			local, d, _ := strings.Cut(f.Source, "@")
			if d != dom {
				continue
			}
			var dests []string
			for _, to := range f.Destinations {
				if hestiaForwardOK(to) {
					dests = append(dests, to)
				} else {
					badDest = append(badDest, f.Source+" → "+to)
				}
			}
			if len(dests) == 0 {
				continue
			}
			if local == "" {
				catchAll = strings.Join(dests, ",")
				continue
			}
			if !hestiaLocalRe.MatchString(local) {
				badLocal = append(badLocal, f.Source)
				continue
			}
			forwards = append(forwards, Forwarder{Source: local, Destinations: dests})
		}
		for _, f := range forwards {
			if a := byLocal[f.Source]; a != nil {
				// Postfix delivers only to the addresses a forwarder names, so
				// the mailbox keeps a copy only when it is one of them.
				keep, self := false, f.Source+"@"+dom
				for _, to := range f.Destinations {
					if to == self {
						keep = true
					} else {
						a.fwd = append(a.fwd, to)
					}
				}
				if len(a.fwd) > 0 {
					a.fwdOnly = "yes"
					if keep {
						a.fwdOnly = "no"
					}
				}
				continue
			}
			// An address forwarding to one mailbox of the domain becomes
			// that mailbox's alias.
			if len(f.Destinations) == 1 {
				if to, d, _ := strings.Cut(f.Destinations[0], "@"); d == dom && byLocal[to] != nil {
					byLocal[to].alias = append(byLocal[to].alias, f.Source)
					continue
				}
			}
			var fwd []string
			for _, to := range f.Destinations {
				if to != f.Source+"@"+dom {
					fwd = append(fwd, to)
				}
			}
			if len(fwd) == 0 {
				continue
			}
			a := &account{name: f.Source, hash: "{CRYPT}!", quota: "unlimited", fwd: fwd, fwdOnly: "yes"}
			accts = append(accts, a)
			byLocal[f.Source] = a
		}
		var lines []string
		for _, a := range accts {
			lines = append(lines, hestiaLine("ACCOUNT", a.name, "ALIAS", strings.Join(a.alias, ","), "AUTOREPLY", "no",
				"FWD", strings.Join(a.fwd, ","), "FWD_ONLY", a.fwdOnly, "MD5", a.hash, "QUOTA", a.quota, "U_DISK", "0",
				"SUSPENDED", "no", "TIME", clock, "DATE", date))
		}
		conf := hestiaLine("DOMAIN", dom, "ANTIVIRUS", "yes", "ANTISPAM", "yes", "REJECT", "no", "DKIM", "no",
			"DKIM_SELECTOR", "mail", "WEBMAIL", "", "SSL", "no", "LETSENCRYPT", "no", "CATCHALL", catchAll,
			"ACCOUNTS", strconv.Itoa(len(accts)), "RATE_LIMIT", "200", "U_DISK", "0", "SUSPENDED", "no", "TIME", clock, "DATE", date)
		top := "./mail/" + dom + "/"
		for _, d := range []string{top, top + "hestia"} {
			if err := h.out.dir(d); err != nil {
				return err
			}
		}
		if err := h.conf(top+"hestia/mail.conf", conf+"\n"); err != nil {
			return err
		}
		body := ""
		if len(lines) > 0 {
			body = strings.Join(lines, "\n") + "\n"
		}
		if err := h.conf(top+"hestia/"+dom+".conf", body); err != nil {
			return err
		}
		if h.home == nil {
			continue
		}
		if fi, err := h.home.Lstat("mail/" + dom); err != nil || !fi.IsDir() {
			continue
		}
		var orphans []string
		if err := h.userTar(top+"accounts.tar.gz", func(t *tarOut) error {
			t.linkRoot = func(name string) string { return name }
			return t.walkHome(h.home, "mail/"+dom, func(rel string, dir bool) (string, bool) {
				if excluded(rel, h.excl) {
					return "", false
				}
				name := strings.TrimPrefix(strings.TrimPrefix(rel, "mail/"+dom), "/")
				if box, _, _ := strings.Cut(name, "/"); box != "" && byLocal[box] == nil && name == box {
					orphans = append(orphans, box+"@"+dom)
				}
				return name, true
			})
		}); err != nil {
			return err
		}
		if len(orphans) > 0 {
			h.warn("the mail folders of %s are restored, but they have no mail account", listSome(orphans))
		}
	}
	if len(badLocal) > 0 {
		h.warn("mail addresses Hestia cannot name were left out: %s", listSome(badLocal))
	}
	if len(badDest) > 0 {
		h.warn("forwarding targets Hestia cannot hold were left out: %s", listSome(badDest))
	}
	if len(noHash) > 0 {
		h.warn("mailboxes without a password hash Hestia can use are locked until a password is set: %s", listSome(noHash))
	}
	h.strayMail(h.mailDomains)
	return nil
}

// strayMail warns about mail in the home that no mail domain restores.
func (h *hestiaWriter) strayMail(domains []string) {
	if h.home == nil {
		return
	}
	names, err := listNames(h.home, "mail")
	if err != nil {
		return
	}
	var left []string
	for _, n := range names {
		if !containsString(domains, n) && !excluded("mail/"+n, h.excl) {
			left = append(left, "mail/"+n)
		}
	}
	if len(left) > 0 {
		h.warn("mail in the home that belongs to no mail domain of the account was left out: %s", listSome(left))
	}
}

// listNames lists a folder's entries, sorted.
func listNames(root *os.Root, dir string) ([]string, error) {
	f, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ents, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

// ---------- databases ----------

func (h *hestiaWriter) writeDatabases() error {
	b := h.b
	acct := b.Account
	type dbOut struct {
		db         Database
		user, hash string
	}
	var dbs []dbOut
	for _, db := range b.Databases {
		switch {
		case db.Engine != "mysql":
			// The restore stops when it cannot rebuild a PostgreSQL database.
			h.warn("PostgreSQL database %s is not included in the Hestia format: Hestia's restore stops at PostgreSQL databases, so move it by hand", db.Name)
			continue
		case db.Dump == "" || h.dumps == nil:
			h.warn("database %s was left out: its dump is not in the backup, and Hestia restores a database only with one", db.Name)
			continue
		}
		o := dbOut{db: db}
		if len(db.Users) == 0 {
			o.user, o.hash = db.Name, randomMySQLHash()
			h.warn("database %s has no user in the backup; Hestia creates the user %s with a random password, so set one", db.Name, hestiaName(acct, db.Name))
		} else {
			u := db.Users[0]
			o.user, o.hash = u.Name, u.PasswordHash
			if len(db.Users) > 1 {
				var rest []string
				for _, x := range db.Users[1:] {
					rest = append(rest, x.Name)
				}
				h.warn("Hestia gives database %s one user, %s; its other users were left out: %s", db.Name, u.Name, listSome(rest))
			}
			if u.Host != "" && u.Host != "localhost" {
				h.warn("database user %s connects from %s, but Hestia's database users connect from localhost", u.Name, u.Host)
			}
			if !mysqlHashRe.MatchString(o.hash) {
				o.hash = randomMySQLHash()
				h.warn("the password of database user %s is not a MySQL native password hash, which is what Hestia restores; the user gets a random password, so set one", u.Name)
			}
			if !dbNameRe.MatchString(o.user) {
				o.user = db.Name
				h.warn("database user %q cannot be named in Hestia; the user of %s is called %s", u.Name, db.Name, hestiaName(acct, db.Name))
			}
		}
		for _, n := range []struct{ what, name string }{{"database", db.Name}, {"database user", o.user}} {
			if got := hestiaName(acct, n.name); got != n.name {
				h.warn("Hestia restores %s %s as %s: its names start with the user's name", n.what, n.name, got)
			}
		}
		if len(hestiaName(acct, db.Name)) > 64 || len(hestiaName(acct, o.user)) > 32 {
			h.warn("database %s or its user gets a name longer than MySQL allows on Hestia; the restore of it fails", db.Name)
		}
		dbs = append(dbs, o)
	}
	if len(dbs) == 0 {
		return nil
	}
	if err := h.out.dir("./db"); err != nil {
		return err
	}
	clock, date := h.stamp(h.now)
	for _, o := range dbs {
		top := "./db/" + o.db.Name + "/"
		for _, d := range []string{top, top + "hestia"} {
			if err := h.out.dir(d); err != nil {
				return err
			}
		}
		conf := hestiaLine("DB", o.db.Name, "DBUSER", o.user, "MD5", o.hash, "HOST", "localhost", "TYPE", "mysql",
			"CHARSET", "UTF8MB4", "U_DISK", "0", "SUSPENDED", "no", "TIME", clock, "DATE", date)
		if err := h.conf(top+"hestia/db.conf", conf+"\n"); err != nil {
			return err
		}
		if err := h.out.gzipDump(h.dumps, o.db.Dump, top+o.db.Name+".mysql.sql.gz", 0o640); err != nil {
			return err
		}
	}
	return nil
}

// hestiaName is the name Hestia's restore gives a database or database
// user: <user>_<name> without the old user's prefix.
func hestiaName(user, name string) string {
	return user + "_" + strings.Replace(name, user+"_", "", 1)
}

// randomMySQLHash is a mysql_native_password hash no password matches.
func randomMySQLHash() string {
	var raw [20]byte
	_, _ = rand.Read(raw[:])
	return "*" + strings.ToUpper(hex.EncodeToString(raw[:]))
}

// ---------- cron ----------

var cronMacros = map[string][]string{
	"@hourly": {"0", "*", "*", "*", "*"}, "@daily": {"0", "0", "*", "*", "*"}, "@midnight": {"0", "0", "*", "*", "*"},
	"@weekly": {"0", "0", "*", "*", "0"}, "@monthly": {"0", "0", "1", "*", "*"}, "@yearly": {"0", "0", "1", "1", "*"},
	"@annually": {"0", "0", "1", "1", "*"},
}

// cronFields splits a crontab line into its five times and its command.
func cronFields(line string) ([]string, string, bool) {
	f := strings.Fields(line)
	if len(f) == 0 {
		return nil, "", false
	}
	if m, ok := cronMacros[strings.ToLower(f[0])]; ok {
		cmd := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), f[0]))
		return m, cmd, cmd != ""
	}
	if len(f) < 6 {
		return nil, "", false
	}
	// The line has six fields at least, so each of the first five ends in
	// white space.
	rest := strings.TrimSpace(line)
	for range 5 {
		i := strings.IndexFunc(rest, unicode.IsSpace)
		rest = strings.TrimLeftFunc(rest[i:], unicode.IsSpace)
	}
	return f[:5], rest, true
}

func (h *hestiaWriter) writeCron() error {
	clock, date := h.stamp(h.now)
	var lines, unscheduled, unsafe []string
	for _, c := range h.b.Cron {
		times, cmd, ok := cronFields(c)
		for _, t := range times {
			ok = ok && hestiaCronRe.MatchString(t)
		}
		if !ok {
			unscheduled = append(unscheduled, cronLabel(c))
			continue
		}
		// Hestia keeps ' as %quote% and puts it back in the crontab.
		cmd = strings.ReplaceAll(cmd, "'", "%quote%")
		if !hestiaValueOK(cmd) {
			unsafe = append(unsafe, cronLabel(c))
			continue
		}
		lines = append(lines, hestiaLine("JOB", strconv.Itoa(len(lines)+1), "MIN", times[0], "HOUR", times[1], "DAY", times[2],
			"MONTH", times[3], "WDAY", times[4], "CMD", cmd, "SUSPENDED", "no", "TIME", clock, "DATE", date))
	}
	if len(unscheduled) > 0 {
		h.warn("cron jobs Hestia cannot schedule (such as @reboot) were left out: %s", listSome(unscheduled))
	}
	if len(unsafe) > 0 {
		h.warn("cron jobs whose command has a backslash, a backquote or a control character were left out, because Hestia's restore could run them as root: %s", listSome(unsafe))
	}
	// The restore stops if the backup has no cron/ folder.
	if err := h.out.dir("./cron"); err != nil {
		return err
	}
	body := ""
	if len(lines) > 0 {
		body = strings.Join(lines, "\n") + "\n"
	}
	return h.conf("./cron/cron.conf", body)
}

var cronProgramRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

// cronLabel names a crontab line in a warning by its schedule and program
// only, as the migration report does: the rest of the command may hold
// passwords or tokens.
func cronLabel(line string) string {
	f := strings.Fields(line)
	var when string
	switch {
	case len(f) > 0 && strings.HasPrefix(f[0], "@"):
		when, f = f[0], f[1:]
	case len(f) >= 6:
		when, f = strings.Join(f[:5], " "), f[5:]
	default:
		return "a line that is no cron job"
	}
	prog := "a command"
	if len(f) > 0 {
		if base := path.Base(f[0]); cronProgramRe.MatchString(base) {
			prog = strconv.Quote(base)
		}
	}
	return strconv.Quote(clip(when)) + " running " + prog
}

// ---------- the rest of the home ----------

// writeUserDirs puts every other top-level file and folder of the home in
// user_dir/<name>.tar.gz, which the restore unpacks into the home.
func (h *hestiaWriter) writeUserDirs() error {
	b := h.b
	var tops []string
	if h.home != nil {
		names, err := listNames(h.home, ".")
		if err != nil {
			return err
		}
		tops = names
	}
	// The account's SSH keys are in ~/.ssh/authorized_keys; one the home
	// lacks is made from the backup's list.
	keys := len(b.SSHKeys) > 0
	if keys && h.home != nil {
		if fi, err := h.home.Lstat(".ssh/authorized_keys"); err == nil && fi.Mode().IsRegular() && !excluded(".ssh/authorized_keys", h.excl) {
			keys = false
		} else if fi, err := h.home.Lstat(".ssh"); err == nil && !fi.IsDir() {
			h.warn("the account's SSH keys were left out: ~/.ssh in the home is not a folder")
			keys = false
		}
	}
	if keys && !containsString(tops, ".ssh") {
		tops = append(tops, ".ssh")
		sort.Strings(tops)
	}
	var unnamed, stray []string
	wrote := false
	for _, n := range tops {
		if excluded(n, h.excl) {
			continue
		}
		if n == "mail" && h.home != nil {
			if fi, err := h.home.Lstat(n); err == nil && fi.IsDir() {
				continue // the mail domains hold it
			}
		}
		if r := h.rootOf(n); r != nil && r.data == n {
			continue
		}
		switch n {
		case "conf", "dns", "web", "tmp":
			// Root owns these on Hestia; the user cannot unpack into them.
			stray = append(stray, h.strays(n)...)
			continue
		}
		if !hestiaUdirOK(n) {
			unnamed = append(unnamed, n)
			continue
		}
		if !wrote {
			if err := h.out.dir("./user_dir"); err != nil {
				return err
			}
			wrote = true
		}
		inject := keys && n == ".ssh"
		if err := h.userTar("./user_dir/"+n+".tar.gz", func(t *tarOut) error { return h.homeTop(t, n, inject) }); err != nil {
			return err
		}
	}
	if len(unnamed) > 0 {
		h.warn("files and folders in the home whose names Hestia's restore cannot handle were left out: %s", listSome(unnamed))
	}
	if len(stray) > 0 {
		h.warn("files outside the websites in folders Hestia keeps for itself (conf, dns, web, tmp) were left out: %s", listSome(stray))
	}
	if h.home != nil {
		if _, err := h.home.Lstat(".sieve"); err == nil && !excluded(".sieve", h.excl) {
			h.warn("mail filters are carried as the files in ~/.sieve only: Hestia does not run them")
		}
	}
	return nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// hestiaUdirOK accepts a top-level name the restore finds again: it takes
// the name from the tarball's by removing the first match of the pattern
// ".tar.gz", and splits names on white space before 1.10.
func hestiaUdirOK(n string) bool {
	loc := hestiaTarGzRe.FindStringIndex(n + ".tar.gz")
	return hestiaUdirRe.MatchString(n) && loc != nil && loc[0] == len(n)
}

// homeTop fills the tarball of one top-level entry of the home, without the
// site folders inside it.
func (h *hestiaWriter) homeTop(t *tarOut, n string, inject bool) error {
	t.linkRoot = func(name string) string { return name }
	present := false
	if h.home != nil {
		if fi, err := h.home.Lstat(n); err == nil {
			present = true
			switch {
			case fi.Mode()&fs.ModeSymlink != 0:
				// A walk would follow the link.
				if err := t.symlink(h.home, n, n); err != nil {
					return err
				}
			case fi.Mode().IsRegular() || fi.IsDir():
				if err := t.walkHome(h.home, n, func(rel string, _ bool) (string, bool) {
					if excluded(rel, h.excl) || h.rootOf(rel) != nil {
						return "", false
					}
					return rel, true
				}); err != nil {
					return err
				}
			}
		}
	}
	if !inject {
		return nil
	}
	if !present {
		if err := t.dirMode(".ssh", time.Time{}, 0o700); err != nil {
			return err
		}
	}
	return t.data(".ssh/authorized_keys", strings.Join(h.b.SSHKeys, "\n")+"\n", 0o600)
}

// strays lists the files below a top-level folder that are in no site.
func (h *hestiaWriter) strays(top string) []string {
	var out []string
	if h.home == nil {
		return nil
	}
	_ = fs.WalkDir(h.home.FS(), top, func(rel string, d fs.DirEntry, err error) error {
		if err != nil || len(out) >= 100 {
			return fs.SkipDir
		}
		if excluded(rel, h.excl) || h.rootOf(rel) != nil {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			out = append(out, rel)
		}
		return nil
	})
	return out
}
