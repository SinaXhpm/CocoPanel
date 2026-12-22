package acctbackup

import (
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// writeCyberPanel writes the backup CyberPanel restores from /home/backup:
// a gzip tar called backup-<domain>-<date>.tar.gz. meta.xml describes the
// website; public_html/ is its whole home, /home/<domain>/, with the main
// site in public_html/public_html/; vmail/ holds the main domain's
// mailboxes, <db>.sql the database dumps and <domain>.fullchain.pem and
// <domain>.privkey.pem the certificates. The layout follows
// plogical/backupUtilities.py of CyberPanel 2.3.9, 2.4.9 and 3.0.22 (see
// cmd/coco-backup/README.md).
func writeCyberPanel(out *tarOut, opt WriteOptions, home, dumps *os.Root) error {
	if err := normalNames(opt.Bundle); err != nil {
		return err
	}
	c := &cyberWriter{out: out, opt: opt, b: opt.Bundle, home: home, dumps: dumps,
		childNames: map[string]bool{}, checked: map[string]bool{".": true, "public_html": true}, seen: map[string]bool{}}
	return c.write()
}

var (
	cyberPathRe   = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
	cyberDBUserRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	cyberHostRe   = regexp.MustCompile(`^[A-Za-z0-9_.:%/-]{1,255}$`)
	cyberPHPRe    = regexp.MustCompile(`^[0-9]\.([0-9]|[1-9][0-9])$`)
)

// cyberReserved are the database account names CyberPanel never creates for
// a website (plogical/databaseAccounts.py), and the name of its
// administrator, which a database user may not have either.
var cyberReserved = map[string]bool{
	"root": true, "mysql": true, "mariadb.sys": true, "mysql.sys": true, "mysql.session": true,
	"mysql.infoschema": true, "debian-sys-maint": true, "public": true, "cyberpanel": true, "rdsadmin": true,
	"admin": true,
}

// cyberPHPDefault is the PHP version a website gets when the backup names
// none CyberPanel takes.
const cyberPHPDefault = "PHP 8.2"

type cyberWriter struct {
	out         *tarOut
	opt         WriteOptions
	b           *Bundle
	home, dumps *os.Root
	excl        []string
	master      string
	php         string
	mainDoc     string // the main site's folder in the home
	origDir     string // where the home's own public_html goes when another folder is the main site
	children    []cyberChild
	childNames  map[string]bool
	aliases     []string
	mailboxes   map[string]bool // local parts of the main domain's mailboxes
	dbs         []Database      // the databases meta.xml lists
	// checked are the folders (below /home/<domain>) whose listing
	// CyberPanel's permission repair refuses when it shows a symlink.
	checked map[string]bool
	links   someNames
	seen    map[string]bool // folders written below public_html/
}

// someNames collects names for a message: the first few, and how many
// there were.
type someNames struct {
	list []string
	n    int
}

func (s *someNames) add(name string) {
	s.n++
	if len(s.list) < 5 {
		s.list = append(s.list, name)
	}
}

func (s someNames) String() string {
	if s.n > len(s.list) {
		return strings.Join(s.list, ", ") + fmt.Sprintf(" and %d more", s.n-len(s.list))
	}
	return strings.Join(s.list, ", ")
}

type cyberChild struct {
	Domain
	rel string // its folder below /home/<domain>/
	php string
}

func (c *cyberWriter) warn(format string, args ...any) { c.out.stats.warn(format, args...) }

func (c *cyberWriter) write() error {
	b := c.b
	c.master = b.PrimaryDomain
	c.excl = append(append([]string(nil), DefaultExcludes...), c.opt.Exclude...)
	// The archive is root's; the restore gives the files to the website's
	// user.
	c.out.uname, c.out.gname = "root", "root"
	c.planSites()
	meta := c.meta()
	if err := c.out.data("./meta.xml", meta, 0o600); err != nil {
		return err
	}
	for _, step := range []func() error{c.writeTLS, c.writeDumps, c.writeHome, c.writeMail} {
		if err := step(); err != nil {
			return err
		}
	}
	c.out.linksDropped("%d symbolic links were left out because they lead out of the folder CyberPanel restores them into: %s")
	if c.links.n > 0 {
		c.warn("symbolic links right inside the home, public_html or a child domain's folder were left out, because CyberPanel's permission repair stops when it finds one: %s", c.links)
	}
	c.notCarried()
	return nil
}

// exists reports a home path that is there.
func (c *cyberWriter) exists(p string) bool {
	if c.home == nil {
		return false
	}
	_, err := c.home.Lstat(p)
	return err == nil
}

// homePath maps a home path to its place below /home/<domain>/: the main
// site's folder becomes public_html, and a public_html that is not the main
// site moves aside.
func (c *cyberWriter) homePath(rel string) string {
	if c.mainDoc == "" || c.mainDoc == "public_html" {
		return rel
	}
	if within(rel, c.mainDoc) {
		return "public_html" + strings.TrimPrefix(rel, c.mainDoc)
	}
	if within(rel, "public_html") {
		return c.origDir + strings.TrimPrefix(rel, "public_html")
	}
	return rel
}

// planSites places the main site in public_html and turns addon domains and
// subdomains into child domains, aliases of the main site into aliases.
func (c *cyberWriter) planSites() {
	b := c.b
	main := b.Domains[0]
	c.mainDoc = main.DocrootRel
	c.php = c.phpSelection(main.PHPVersion, b.PHPVersion, main.Name)
	switch {
	case c.mainDoc == "":
		c.warn("the main domain %s has no document root; CyberPanel serves it from public_html", main.Name)
	case c.mainDoc != "public_html":
		c.origDir = "public_html.orig"
		for n := 2; c.exists(c.origDir); n++ {
			c.origDir = "public_html.orig" + strconv.Itoa(n)
		}
		if c.exists("public_html") && !within("public_html", c.mainDoc) {
			c.warn("CyberPanel serves the main domain from public_html: %s becomes public_html, and the home's own public_html is restored as %s", c.mainDoc, c.origDir)
		} else {
			c.warn("CyberPanel serves the main domain from public_html: %s becomes public_html", c.mainDoc)
		}
	}
	if fi, err := c.lstat(c.mainDoc); c.mainDoc != "" && err == nil && !fi.IsDir() {
		c.warn("the document root %s of %s is not a folder, so it was left out; the site is empty on CyberPanel", c.mainDoc, main.Name)
	}
	var later []Domain
	for _, d := range b.Domains[1:] {
		switch d.Kind {
		case KindAddon, KindSubdomain:
			c.addChild(d, "")
		default:
			later = append(later, d)
		}
	}
	for _, d := range later {
		switch d.Kind {
		case KindAlias:
			c.addAlias(d)
		case KindRedirect:
			c.warn("%s redirects to %s on the old server; CyberPanel has no redirecting domains, so it becomes an alias of %s: set up the redirect in CyberPanel", d.Name, d.RedirectTarget, c.master)
			c.aliases = append(c.aliases, d.Name)
		}
	}
}

func (c *cyberWriter) lstat(p string) (fs.FileInfo, error) {
	if c.home == nil || p == "" {
		return nil, fs.ErrNotExist
	}
	return c.home.Lstat(p)
}

// phpSelection names a PHP version as CyberPanel does: "PHP 8.3".
func (c *cyberWriter) phpSelection(v, fallback, name string) string {
	if v == "" {
		v = fallback
	}
	if cyberPHPRe.MatchString(v) {
		return "PHP " + v
	}
	def := c.php
	if def == "" {
		def = cyberPHPDefault
	}
	if v != "" {
		c.warn("%s uses PHP %q, which CyberPanel cannot name; it gets %s", name, v, def)
	}
	return def
}

// addChild adds a child domain. as names the domain an alias of another
// site is made a child domain beside.
func (c *cyberWriter) addChild(d Domain, as string) {
	switch strip := strings.TrimLeft(d.Name, "w."); {
	case d.Name == "mail."+c.master:
		c.warn("%s is left out as a domain: CyberPanel makes mail.%s itself for its webmail; the files of %s are kept in the home", d.Name, c.master, d.Name)
		return
	case strip != d.Name && (strip == c.master || c.childNames[strip]):
		// createDomain looks the name up with the "www." characters
		// stripped from its start, and stops the restore if that exists.
		c.warn("%s is left out as a domain: CyberPanel's restore stops at a child domain named %s beside the site %s; its files are kept in the home", d.Name, d.Name, strip)
		return
	}
	if d.DocrootRel == c.mainDoc && c.mainDoc != "" {
		c.warn("%s serves the main domain's folder; CyberPanel makes it an alias of %s, without a PHP version of its own", d.Name, c.master)
		c.aliases = append(c.aliases, d.Name)
		return
	}
	rel := d.Name
	if d.DocrootRel == "" {
		c.warn("%s has no document root; on CyberPanel it gets the empty folder %s", d.Name, d.Name)
	} else {
		rel = c.homePath(d.DocrootRel)
	}
	if fi, err := c.lstat(d.DocrootRel); err == nil && !fi.IsDir() {
		c.warn("%s is left out as a domain: its document root %s is not a folder", d.Name, d.DocrootRel)
		return
	}
	if !cyberPathRe.MatchString(rel) || !safeRel(rel) {
		c.warn("%s is left out as a domain: CyberPanel's commands cannot take the name of its folder %s", d.Name, d.DocrootRel)
		return
	}
	if as != "" {
		c.warn("CyberPanel's aliases serve the main site only, so the alias %s of %s becomes a child domain serving %s", d.Name, as, rel)
	}
	c.children = append(c.children, cyberChild{Domain: d, rel: rel, php: c.phpSelection(d.PHPVersion, "", d.Name)})
	c.childNames[d.Name] = true
	c.checked[rel] = true
}

func (c *cyberWriter) addAlias(d Domain) {
	if www, ok := strings.CutPrefix(d.Name, "www."); ok && (www == c.master || c.childNames[www]) {
		return // CyberPanel answers for www. of each site itself
	}
	if d.DocrootRel == c.mainDoc || d.DocrootRel == "" {
		c.aliases = append(c.aliases, d.Name)
		return
	}
	of := ""
	for _, x := range c.children {
		if x.DocrootRel == d.DocrootRel {
			of, d.PHPVersion = x.Name, x.PHPVersion
			break
		}
	}
	if of == "" {
		of = d.DocrootRel
	}
	c.addChild(d, of)
}

// ---------- meta.xml ----------

type cyberMetaXML struct {
	XMLName        xml.Name        `xml:"metaFile"`
	Version        string          `xml:"VERSION"`
	Build          int             `xml:"BUILD"`
	BackupWholeDir int             `xml:"BackupWholeDir"`
	MasterDomain   string          `xml:"masterDomain"`
	PHPSelection   string          `xml:"phpSelection"`
	ExternalApp    string          `xml:"externalApp"`
	ChildDomains   []cyberChildXML `xml:"ChildDomains>domain"`
	Databases      []cyberDBXML    `xml:"Databases>database"`
	Aliases        []string        `xml:"Aliases>alias"`
	DNSRecords     []cyberDNSXML   `xml:"dnsrecords>dnsrecord"`
	Emails         []cyberEmailXML `xml:"emails>emailAccount"`
}

type cyberChildXML struct {
	Domain string `xml:"domain"`
	PHP    string `xml:"phpSelection"`
	Path   string `xml:"path"`
	State  int    `xml:"state"`
}

type cyberDBXML struct {
	Name  string           `xml:"dbName"`
	Users []cyberDBUserXML `xml:"databaseUsers"`
}

type cyberDBUserXML struct {
	User     string `xml:"dbUser"`
	Host     string `xml:"dbHost"`
	Password string `xml:"password"`
}

type cyberDNSXML struct {
	Type     string `xml:"type"`
	Name     string `xml:"name"`
	Content  string `xml:"content"`
	Priority int    `xml:"priority"`
}

type cyberEmailXML struct {
	Email    string `xml:"email"`
	Password string `xml:"password"`
}

// meta renders meta.xml. VERSION 2.3 with a BUILD from 1 on is the oldest
// layout that 2.3, 2.4 and 3.0 all restore with database users and the
// whole home (BackupWholeDir); without userName the website goes to the
// administrator.
func (c *cyberWriter) meta() string {
	m := cyberMetaXML{Version: "2.3", Build: 8, BackupWholeDir: 1, MasterDomain: c.master, PHPSelection: c.php, ExternalApp: c.b.Account}
	for _, x := range c.children {
		// state 1: the child domain is not suspended on its own.
		m.ChildDomains = append(m.ChildDomains, cyberChildXML{Domain: x.Name, PHP: x.php, Path: "/home/" + c.master + "/" + x.rel, State: 1})
	}
	m.Aliases = c.aliases
	m.Databases = c.databases()
	m.DNSRecords = c.dnsRecords()
	m.Emails = c.emails()
	raw, err := xml.MarshalIndent(m, "", "  ")
	if err != nil {
		// Every field is a string or a number.
		panic(err)
	}
	return xml.Header + string(raw) + "\n"
}

// databases lists the MySQL databases. CyberPanel registers each database
// with the first user listed, which no other database of the website may
// have, and stops the restore at a database without a user or a dump.
func (c *cyberWriter) databases() []cyberDBXML {
	var out []cyberDBXML
	registered := map[string]bool{}
	usedBy := map[string][]string{}
	for _, db := range c.b.Databases {
		switch {
		case db.Engine != "mysql":
			c.warn("PostgreSQL database %s is not included in the CyberPanel format: CyberPanel restores MySQL databases only, so move it by hand", db.Name)
			continue
		case db.Dump == "" || c.dumps == nil:
			c.warn("database %s was left out: its dump is not in the backup, and CyberPanel's restore stops at a database without one", db.Name)
			continue
		}
		x := cyberDBXML{Name: db.Name}
		var refused []string
		for _, u := range db.Users {
			if !cyberDBUserRe.MatchString(u.Name) || cyberReserved[strings.ToLower(u.Name)] {
				refused = append(refused, u.Name)
				continue
			}
			host := u.Host
			if host == "" {
				host = "localhost"
			}
			if !cyberHostRe.MatchString(host) {
				c.warn("database user %s connects from %q, which CyberPanel cannot restore; it connects from localhost", u.Name, host)
				host = "localhost"
			}
			hash := u.PasswordHash
			if !mysqlHashRe.MatchString(hash) {
				hash = randomMySQLHash()
				c.warn("the password of database user %s is not a MySQL native password hash, which is what CyberPanel restores; the user gets a random password, so set one", u.Name)
			}
			if len(u.Name) > 32 {
				c.warn("database user %s has a name longer than MySQL 8 allows (32 characters); restoring it fails there", u.Name)
			}
			x.Users = append(x.Users, cyberDBUserXML{User: u.Name, Host: host, Password: hash})
			usedBy[strings.ToLower(u.Name)] = appendNew(usedBy[strings.ToLower(u.Name)], db.Name)
		}
		if len(refused) > 0 {
			c.warn("users of database %s that CyberPanel does not restore were left out: %s", db.Name, listSome(refused))
		}
		// The registered user comes first.
		first := -1
		for i, u := range x.Users {
			if !registered[strings.ToLower(u.User)] {
				first = i
				break
			}
		}
		if first < 0 {
			name := db.Name
			if registered[strings.ToLower(name)] || cyberReserved[strings.ToLower(name)] || len(name) > 32 {
				c.warn("database %s was left out: it has no user of its own that CyberPanel can register it with", db.Name)
				continue
			}
			if len(x.Users) == 0 {
				c.warn("database %s has no user in the backup that CyberPanel restores; it gets the user %s with a random password, so set one", db.Name, name)
			} else {
				c.warn("database %s has no user of its own; CyberPanel registers it with a new user %s with a random password, so set one", db.Name, name)
			}
			x.Users = append([]cyberDBUserXML{{User: name, Host: "localhost", Password: randomMySQLHash()}}, x.Users...)
			usedBy[strings.ToLower(name)] = appendNew(usedBy[strings.ToLower(name)], db.Name)
			first = 0
		}
		x.Users[0], x.Users[first] = x.Users[first], x.Users[0]
		registered[strings.ToLower(x.Users[0].User)] = true
		c.dbs = append(c.dbs, db)
		out = append(out, x)
	}
	var shared []string
	for u, dbs := range usedBy {
		if len(dbs) > 1 {
			shared = append(shared, u+" ("+strings.Join(dbs, ", ")+")")
		}
	}
	sort.Strings(shared)
	if len(shared) > 0 {
		c.warn("CyberPanel 3 gives a database user rights on one database only; grant these users the others by hand: %s", listSome(shared))
	}
	return out
}

func appendNew(list []string, s string) []string {
	if containsString(list, s) {
		return list
	}
	return append(list, s)
}

// dnsRecords lists the main domain's zone as PowerDNS keeps it: full names,
// host names without the final dot, the priority apart.
func (c *cyberWriter) dnsRecords() []cyberDNSXML {
	var out []cyberDNSXML
	var other, skipped []string
	ttls, spf := false, false
	for _, zt := range c.b.DNSZones {
		if zt.Domain != c.master {
			other = append(other, zt.Domain)
			continue
		}
		z := parseZone(zt.Domain, zt.Zone)
		if len(z.Skipped) > 0 {
			c.warn("lines of the zone %s that could not be read were left out: %s", z.Origin, listSome(z.Skipped))
		}
		for _, r := range z.Records {
			if r.Type == "SOA" {
				continue // CyberPanel makes the zone's SOA record itself
			}
			rec, why := cyberRecord(z, r)
			if why != "" {
				skipped = append(skipped, why)
				continue
			}
			ttls = ttls || r.TTL != 3600
			spf = spf || r.Name == z.Origin && r.Type == "TXT" && strings.HasPrefix(strings.ToLower(strings.TrimLeft(rec.Content, `"`)), "v=spf1")
			out = append(out, rec)
		}
	}
	if len(other) > 0 {
		c.warn("the DNS zones of %s are not carried: CyberPanel restores the main domain's zone only", listSome(other))
	}
	if len(skipped) > 0 {
		c.warn("DNS records of %s that CyberPanel cannot hold were left out: %s", c.master, listSome(skipped))
	}
	if len(out) > 0 {
		msg := "CyberPanel fills the zone of %s from its template first: restored A, AAAA, CNAME and other records whose name and type the template already has are dropped, while NS, MX and TXT records are added beside the template's"
		if spf {
			msg += "; the zone then has two SPF records, so remove one"
		}
		c.warn(msg, c.master)
	}
	if ttls {
		c.warn("CyberPanel restores every DNS record with a TTL of 3600 seconds")
	}
	return out
}

// cyberRecord renders a zone record for meta.xml, or says why it cannot.
func cyberRecord(z zoneFile, r zoneRecord) (cyberDNSXML, string) {
	_, prio, value, why := recordData(z, r)
	if why != "" {
		return cyberDNSXML{}, why
	}
	switch r.Type {
	case "NS", "CNAME", "PTR", "MX":
		value = undot(value)
	case "SRV":
		i := strings.LastIndexByte(value, ' ')
		value = value[:i+1] + undot(value[i+1:])
	case "TXT", "SPF":
		// As CyberPanel's own records: one string without quotes.
		if parts := txtStrings(r.Data); len(parts) == 1 && !strings.ContainsAny(parts[0], `"\`) {
			value = parts[0]
		}
	}
	n := 0
	if prio != "" {
		n, _ = strconv.Atoi(prio)
	}
	return cyberDNSXML{Type: r.Type, Name: r.Name, Content: value, Priority: n}, ""
}

// undot drops a host name's final dot; the root stays ".".
func undot(s string) string {
	if s == "." {
		return s
	}
	return strings.TrimSuffix(s, ".")
}

// cyberMailHash gives a crypt(3) hash the scheme CyberPanel's Dovecot reads.
// A hash that has a scheme already, as the agent's own records keep them
// ("{SHA512-CRYPT}$6$..."), loses it first.
func cyberMailHash(hash string) (string, bool) {
	hash = cleanCrypt(hash)
	if !cryptHashLike(hash) || !hestiaHashRe.MatchString(hash) {
		return "{CRYPT}!", false
	}
	if strings.HasPrefix(hash, "$argon2id$") {
		return "{ARGON2ID}" + hash, true
	}
	return "{CRYPT}" + hash, true
}

// emails lists the main domain's mailboxes: CyberPanel's restore creates
// every listed address in the main domain.
func (c *cyberWriter) emails() []cyberEmailXML {
	var out []cyberEmailXML
	var other, bad, locked []string
	quotas := 0
	c.mailboxes = map[string]bool{}
	for _, m := range c.b.Mailboxes {
		local, dom, _ := strings.Cut(m.Address, "@")
		switch {
		case dom != c.master:
			other = append(other, m.Address)
			continue
		case !hestiaLocalRe.MatchString(local):
			bad = append(bad, m.Address)
			continue
		}
		hash, ok := cyberMailHash(m.PasswordHash)
		if !ok {
			locked = append(locked, m.Address)
		}
		if m.QuotaMiB > 0 {
			quotas++
		}
		c.mailboxes[local] = true
		out = append(out, cyberEmailXML{Email: m.Address, Password: hash})
	}
	if len(other) > 0 {
		c.warn("mailboxes of other domains are not carried: CyberPanel restores the main domain's mailboxes only; their mail is kept in the home under mail/: %s", listSome(other))
	}
	if len(bad) > 0 {
		c.warn("mail addresses CyberPanel cannot name were left out: %s", listSome(bad))
	}
	if len(locked) > 0 {
		c.warn("mailboxes without a password hash CyberPanel can use are locked until a password is set: %s", listSome(locked))
	}
	if quotas > 0 {
		c.warn("mailbox quotas are not carried (%d mailboxes have one): CyberPanel's backups have none", quotas)
	}
	return out
}

// ---------- files ----------

func (c *cyberWriter) writeTLS() error {
	served := map[string]bool{c.master: true}
	for _, x := range c.children {
		served[x.Name] = true
	}
	n := 0
	var other []string
	done := map[string]bool{}
	for _, t := range c.b.TLS {
		switch {
		case t.CertPEM == "" || t.KeyPEM == "":
			c.warn("the certificate of %s has no certificate or key; it was left out", t.Domain)
			continue
		case !served[t.Domain]:
			other = append(other, t.Domain)
			continue
		case done[t.Domain]:
			c.warn("the backup has two certificates for %s; the second was left out", t.Domain)
			continue
		}
		done[t.Domain] = true
		cert := strings.TrimRight(t.CertPEM, "\n") + "\n"
		full := cert
		if chain := strings.TrimSpace(t.ChainPEM); chain != "" {
			full += chain + "\n"
		}
		for _, f := range []struct {
			ext, body string
			mode      int64
		}{{"fullchain.pem", full, 0o644}, {"privkey.pem", t.KeyPEM, 0o600}, {"cert.pem", cert, 0o644}} {
			if err := c.out.data("./"+t.Domain+"."+f.ext, f.body, f.mode); err != nil {
				return err
			}
		}
		n++
	}
	if len(other) > 0 {
		c.warn("certificates of domains CyberPanel restores none for (aliases and domains that are no website) were left out: %s", listSome(other))
	}
	if n > 0 {
		c.warn("certificates are restored as they are, and CyberPanel does not renew them: issue new ones in CyberPanel before they expire")
	}
	for _, d := range c.b.Domains {
		if d.ForceHTTPS {
			c.warn("redirecting to HTTPS is not carried: turn it on again in CyberPanel")
			break
		}
	}
	return nil
}

func (c *cyberWriter) writeDumps() error {
	for _, db := range c.dbs {
		if err := addDumpAs(c.out, c.dumps, db.Dump, "./"+db.Name+".sql", 0o600); err != nil {
			return err
		}
	}
	return nil
}

// addDumpAs copies one dump file into the archive with the given mode.
func addDumpAs(out *tarOut, dumps *os.Root, src, name string, mode int64) error {
	f, err := dumps.Open(src)
	if err != nil {
		return fmt.Errorf("database dump %s: %w", src, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("database dump %s is not a regular file", src)
	}
	return out.copyAs(name, f, fi, mode)
}

// linkRoot maps an archive name to its path in the tree it is restored
// into: /home/<domain> for public_html/, /home/vmail/<domain> for vmail/.
func cyberLinkRoot(name string) string {
	if rest, ok := strings.CutPrefix(name, "./vmail/"); ok {
		return rest
	}
	return strings.TrimPrefix(name, "./public_html/")
}

// writeHome writes the home as public_html/, which the restore copies onto
// /home/<domain>/, mail aside.
func (c *cyberWriter) writeHome() error {
	o := c.out
	o.keepModes, o.linkRoot = true, cyberLinkRoot
	defer func() { o.keepModes, o.linkRoot = false, nil }()
	// CyberPanel's own modes: the web server passes through the home and
	// reads the sites through their group.
	if err := o.dirMode("./public_html/", c.modTime("."), 0o711); err != nil {
		return err
	}
	sites := map[string]bool{"public_html": true}
	for _, rel := range c.childRels() {
		sites[rel] = true
	}
	var arrows, outside someNames
	if c.home != nil {
		var werr error
		err := o.walkHome(c.home, ".", func(rel string, dir bool) (string, bool) {
			if werr != nil || excluded(rel, c.excl) || rel == "mail" && dir || strings.HasPrefix(rel, "mail/") {
				return "", false // writeMail sorts the mail out
			}
			if rel == "logs" {
				// CyberPanel keeps the website's own logs there, and its
				// backups leave the folder out.
				c.warn("the web server logs in ~/logs were left out: CyberPanel keeps its own logs there")
				return "", false
			}
			to := c.homePath(rel)
			fi, err := c.home.Lstat(rel)
			if err != nil {
				return "", false
			}
			if c.checked[path.Dir(to)] {
				switch {
				case fi.Mode()&fs.ModeSymlink != 0:
					c.links.add(rel)
					return "", false
				case strings.Contains(path.Base(to), "->"):
					arrows.add(rel)
				}
			}
			if sites[to] {
				if !dir {
					return "", false // planSites warned: the site is empty
				}
				// CyberPanel's modes for a document root: the web server
				// reads it through its group.
				c.seen[to] = true
				werr = o.dirMode("./public_html/"+to, fi.ModTime(), 0o750)
				return "", true
			}
			if path.Dir(to) == "." && !c.inSite(to) {
				outside.add(rel)
			}
			if dir {
				c.seen[to] = true
			}
			return "./public_html/" + to, true
		})
		if werr != nil {
			return werr
		}
		if err != nil {
			return err
		}
	}
	if arrows.n > 0 {
		c.warn("CyberPanel's permission repair stops at names with \"->\" right inside the home or a website's folder; rename these before the restore: %s", arrows)
	}
	if outside.n > 0 {
		c.warn("CyberPanel 2.x leaves what is outside the websites' folders owned by root after the restore; give it to the website's user there: %s", outside)
	}
	// The restore empties public_html and each child domain's folder;
	// they must be in the backup even when they hold nothing.
	for _, rel := range append([]string{"public_html"}, c.childRels()...) {
		if err := c.siteDir(rel); err != nil {
			return err
		}
	}
	return c.sshKeys()
}

// inSite reports whether a path below /home/<domain>/ is in a website's
// folder.
func (c *cyberWriter) inSite(to string) bool {
	if within(to, "public_html") {
		return true
	}
	for _, rel := range c.childRels() {
		if within(to, rel) {
			return true
		}
	}
	return false
}

// siteDir writes an empty document root, and the folders above it, when the
// home did not have it.
func (c *cyberWriter) siteDir(rel string) error {
	parts := strings.Split(rel, "/")
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		if c.seen[p] {
			continue
		}
		c.seen[p] = true
		mode := int64(0o755)
		if p == rel {
			mode = 0o750
		}
		if err := c.out.dirMode("./public_html/"+p, time.Time{}, mode); err != nil {
			return err
		}
	}
	return nil
}

func (c *cyberWriter) childRels() []string {
	out := make([]string, 0, len(c.children))
	for _, x := range c.children {
		out = append(out, x.rel)
	}
	return out
}

func (c *cyberWriter) modTime(rel string) time.Time {
	if fi, err := c.lstat(rel); err == nil {
		return fi.ModTime()
	}
	return time.Time{}
}

// sshKeys adds ~/.ssh/authorized_keys from the backup's list when the home
// has none.
func (c *cyberWriter) sshKeys() error {
	keys := c.b.SSHKeys
	if len(keys) == 0 {
		return nil
	}
	c.warn("the account's SSH keys are kept in ~/.ssh/authorized_keys of the website's user, who can log in with them only if the CyberPanel server allows it")
	if fi, err := c.lstat(".ssh/authorized_keys"); err == nil && fi.Mode().IsRegular() && !excluded(".ssh/authorized_keys", c.excl) {
		return nil
	}
	if fi, err := c.lstat(".ssh"); err == nil && !fi.IsDir() {
		c.warn("the account's SSH keys were left out: ~/.ssh in the home is not a folder")
		return nil
	}
	if !c.seen[".ssh"] {
		if err := c.out.dirMode("./public_html/.ssh", time.Time{}, 0o700); err != nil {
			return err
		}
	}
	return c.out.data("./public_html/.ssh/authorized_keys", strings.Join(keys, "\n")+"\n", 0o600)
}

// writeMail writes the main domain's mail as vmail/<user>/Maildir/, which
// the restore copies to /home/vmail/<domain>/. Mail of other domains stays
// in the home.
func (c *cyberWriter) writeMail() error {
	if fi, err := c.lstat("mail"); err != nil || !fi.IsDir() {
		return nil
	}
	o := c.out
	o.keepModes, o.linkRoot = true, cyberLinkRoot
	defer func() { o.keepModes, o.linkRoot = false, nil }()
	names, err := listNames(c.home, "mail")
	if err != nil {
		return err
	}
	fi, err := c.lstat("mail/" + c.master)
	boxes := err == nil && fi.IsDir()
	var kept, orphans []string
	for _, n := range names {
		if (n != c.master || !boxes) && !excluded("mail/"+n, c.excl) {
			kept = append(kept, "mail/"+n)
		}
	}
	if len(kept) > 0 {
		if err := o.dirMode("./public_html/mail", c.modTime("mail"), int64(0o700)); err != nil {
			return err
		}
	}
	var werr error
	err = o.walkHome(c.home, "mail", func(rel string, dir bool) (string, bool) {
		if werr != nil || excluded(rel, c.excl) {
			return "", false
		}
		parts := strings.Split(rel, "/")
		switch {
		case len(parts) == 1:
			return "", true
		case parts[1] != c.master || !boxes:
			return "./public_html/" + rel, true
		case len(parts) == 2:
			return "./vmail", true
		case len(parts) == 3 && dir:
			if !c.mailboxes[parts[2]] {
				orphans = append(orphans, parts[2]+"@"+c.master)
			}
			if werr = o.dirMode("./vmail/"+parts[2], c.modTime(rel), 0o700); werr != nil {
				return "", false
			}
			return "./vmail/" + parts[2] + "/Maildir", true
		case len(parts) == 3:
			return "./vmail/" + parts[2], true
		}
		return "./vmail/" + parts[2] + "/Maildir/" + strings.Join(parts[3:], "/"), true
	})
	if werr != nil {
		return werr
	}
	if err != nil {
		return err
	}
	if len(kept) > 0 {
		c.warn("mail in the home that is not the main domain's is kept as files in mail/, as CyberPanel restores the main domain's mail only: %s", listSome(kept))
	}
	if len(orphans) > 0 {
		c.warn("the mail folders of %s are restored, but they have no mail account", listSome(orphans))
	}
	return nil
}

// notCarried warns about what a CyberPanel backup has no place for.
func (c *cyberWriter) notCarried() {
	b := c.b
	if b.PasswordHash != "" {
		c.warn("the account's password is not carried: CyberPanel websites have no login of their own, and the website goes to CyberPanel's admin")
	}
	if b.Owner != "" && b.Owner != "admin" && b.Owner != "root" {
		c.warn("the account's owner %s is not carried: the website goes to CyberPanel's admin", b.Owner)
	}
	if b.Plan != "" {
		c.warn("the plan %s is not carried: the website gets CyberPanel's Default package", b.Plan)
	}
	if b.QuotaMiB > 0 {
		c.warn("the disk quota (%d MiB) is not carried: the limits of CyberPanel's Default package apply", b.QuotaMiB)
	}
	if b.ContactEmail != "" {
		c.warn("the contact address %s is not carried: the website gets the email address of CyberPanel's admin", b.ContactEmail)
	}
	if b.Suspended {
		c.warn("the account is suspended, but CyberPanel restores websites active; suspend it again if it should stay off")
	}
	if b.Shell == "jailed" {
		c.warn("SSH access is not carried: CyberPanel's backups do not say whether the website's user may log in")
	}
	if n := len(b.Cron); n > 0 {
		c.warn("%d cron jobs are not carried: CyberPanel's backups have none, so add them again in CyberPanel", n)
	}
	if len(b.FTP) > 0 {
		var logins []string
		for _, f := range b.FTP {
			logins = append(logins, f.Login)
		}
		c.warn("FTP accounts are not carried: CyberPanel's backups have none, so make them again: %s", listSome(logins))
	}
	if len(b.Forwarders) > 0 {
		var srcs []string
		for _, f := range b.Forwarders {
			srcs = append(srcs, f.Source)
		}
		c.warn("mail forwarders and catch-all addresses are not carried: CyberPanel's backups have none, so make them again: %s", listSome(srcs))
	}
	if len(b.MailAllow)+len(b.MailBlock) > 0 {
		c.warn("the spam filter's allowed and blocked senders (%d entries) are not carried: CyberPanel's backups have none", len(b.MailAllow)+len(b.MailBlock))
	}
	if _, err := c.lstat(".sieve"); err == nil && !excluded(".sieve", c.excl) {
		c.warn("mail filters are carried as the files in ~/.sieve only: CyberPanel does not run them")
	}
}
