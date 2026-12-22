package acctbackup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"
)

// ReadOptions controls Read.
type ReadOptions struct {
	Product Product // ProductAuto detects the format
	Account string  // rename the account on import (optional)
	Sink    *Sink   // nil reads metadata only and skips data
	Limits  Limits
}

// Dump is a database dump placed in the dump directory.
type Dump struct {
	Engine string `json:"engine"`
	Name   string `json:"name"`
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
}

// ReadResult describes one read archive.
type ReadResult struct {
	Product Product `json:"product"`
	Bundle  Bundle  `json:"bundle"`
	Dumps   []Dump  `json:"dumps"`
	Entries int     `json:"entries"`
	Files   int     `json:"files"`
	Bytes   int64   `json:"bytes"`
	Skipped int     `json:"skipped"`
	// HomePaths lists home-relative file paths (bounded), for the planner.
	HomePaths []string `json:"-"`
	// Mail describes the mailboxes, folders and messages found.
	Mail MailSummary `json:"mail"`
}

// saPrefsKey holds a SpamAssassin user_prefs file; it cannot be an archive path.
const saPrefsKey = "\x00spamassassin"

const maxHomePaths = 200_000

type routeKind int

const (
	rSkip routeKind = iota
	rMeta
	rHome
	rHomeAndMeta
	rDump
	rDumpCompressed
	rDumpArchive // a compressed tar holding one dump file (Plesk)
	rNested
	rMailLater // a Plesk mail archive, unpacked once its domain is known
)

type route struct {
	kind  routeKind
	rel   string // home path, dump path or metadata key
	key   string // metadata key for rHomeAndMeta
	eng   string // dump engine
	db    string // dump database name
	base  string // nested: home directory the inner tree lands in
	strip string // nested: prefix removed from inner paths
	// nested: inner files metaF picks are kept as metadata too, under metaP.
	metaP string
	metaF func(p string, size int64) bool
	// stripTop drops the inner archive's one top folder (aaPanel sites).
	stripTop bool
	// mail is the domain of a Plesk mail archive, whose paths are
	// <mailbox>/Maildir/...
	mail string
	// unit names the part of the backup the member belongs to: a Plesk
	// subscription or an aaPanel site. A backup may hold only one.
	unit string
	// refuse stops the read: the member shows a kind of backup this reader
	// does not read.
	refuse string
}

var topMarkers = map[string]Product{
	"account.json": ProductNative, "databases": ProductNative,
	"cp": ProductCPanel, "homedir": ProductCPanel, "homedir.tar": ProductCPanel, "userdata": ProductCPanel,
	"dnszones": ProductCPanel, "va": ProductCPanel, "vf": ProductCPanel,
	"version": ProductCPanel, "pds": ProductCPanel, "sds": ProductCPanel, "addons": ProductCPanel,
	"proftpdpasswd": ProductCPanel, "mysql.sql": ProductCPanel, "sslkeys": ProductCPanel, "sslcerts": ProductCPanel,
	"backup": ProductDirectAdmin, "domains": ProductDirectAdmin, "imap": ProductDirectAdmin,
	"hestia": ProductHestia, "vesta": ProductHestia, "pam": ProductHestia, "web": ProductHestia,
	"dns": ProductHestia, "db": ProductHestia, "user_dir": ProductHestia,
	"meta.xml": ProductCyberPanel, "public_html": ProductCyberPanel,
	"conf.json": ProductCWP, "domains.json": ProductCWP, "subdomains.json": ProductCWP,
	"contentBackup.json": ProductCWP, "postfix": ProductCWP,
}

// sharedTops are top-level folders that several formats fill the same way.
// Until another path names the format, their members are read alike for
// all of them (sharedMember), so their place in the archive does not matter.
var sharedTops = map[string][]Product{
	"mysql": {ProductCPanel, ProductCWP},
	"vmail": {ProductCyberPanel, ProductCWP},
	"home":  {ProductNative, ProductCWP},
}

// pleskFolders are the folders Plesk keeps inside a subscription's folder.
var pleskFolders = map[string]bool{"databases": true, "sites": true, ".discovered": true}

// detect returns the product and wrapper directory implied by one path, or
// ok=false when the path does not decide it.
func detect(parts []string, isFile bool, want Product) (Product, string, bool) {
	if len(parts) == 0 {
		return "", "", false
	}
	wants := func(p Product) bool { return want == ProductAuto || want == p }
	// An CocoPanel backup starts with <account>/account.json, whatever the
	// account is called.
	if len(parts) == 2 && parts[1] == "account.json" && isFile && wants(ProductNative) {
		return ProductNative, parts[0], true
	}
	// CyberPanel keeps the main domain's mailboxes as vmail/<user>/Maildir/;
	// CWP's vmail/<domain>/<user>/ has no Maildir folder at that depth.
	if wants(ProductCyberPanel) {
		if cyberMailbox(parts) {
			return ProductCyberPanel, "", true
		}
		if len(parts) >= 2 && sharedTops[parts[0]] == nil && cyberMailbox(parts[1:]) {
			return ProductCyberPanel, parts[0], true
		}
	}
	switch parts[0] {
	case "domains", "databases", "clients", "resellers":
		// Plesk keeps subscriptions in domains/<name>/, below clients/ and
		// resellers/ when someone owns them, with databases/<db>/ inside.
		if isFile && wants(ProductPlesk) && pleskPath(parts) {
			return ProductPlesk, "", true
		}
	}
	switch parts[0] {
	case "clients", "resellers":
		return "", "", false
	case "domains":
		// DirectAdmin's domains/<domain>/public_html and the like.
		if len(parts) < 3 || pleskFolders[parts[2]] || pleskName(parts[2]) {
			return "", "", false
		}
	case "databases":
		// CocoPanel's own databases/<name>.sql.
		if len(parts) != 2 || !isFile {
			return "", "", false
		}
	}
	if p, ok := topMarkers[parts[0]]; ok && wants(p) {
		return p, "", true
	}
	// A shared folder is no wrapper: CWP's home/public_html is not a
	// CyberPanel backup in a folder called home.
	if len(parts) >= 2 && sharedTops[parts[0]] == nil {
		if p, ok := topMarkers[parts[1]]; ok && wants(p) {
			return p, parts[0], true
		}
	}
	// aaPanel and Plesk name their files. Unless the format was named, a
	// name decides only outside the folders other formats use.
	if !isFile || want == ProductAuto && (sharedTops[parts[0]] != nil || len(parts) >= 2 && sharedTops[parts[1]] != nil) {
		return "", "", false
	}
	if kind, _ := aaPanelMember(parts[len(parts)-1]); kind != aaNone && wants(ProductAAPanel) {
		return ProductAAPanel, "", true
	}
	if wants(ProductPlesk) && pleskPath(parts) {
		return ProductPlesk, "", true
	}
	return "", "", false
}

// sharedMember routes a member of a sharedTops folder the way every format
// that uses the folder does. parts is the path below the wrapper.
func sharedMember(parts []string, hdr *tar.Header) (route, bool) {
	isFile := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
	switch parts[0] {
	case "mysql":
		if len(parts) == 1 {
			return route{}, true
		}
		if len(parts) != 2 || !isFile {
			break
		}
		// CWP keeps its grants in mysql/user_grants.sql; cPanel has no
		// database of that name. CWP gzips its dumps.
		if name, ok := strings.CutSuffix(parts[1], ".sql.gz"); ok {
			return route{kind: rDumpCompressed, rel: "mysql/" + name + ".sql", eng: "mysql", db: name}, true
		}
		if name, ok := strings.CutSuffix(parts[1], ".sql"); ok && name != "user_grants" {
			return route{kind: rDump, rel: "mysql/" + parts[1], eng: "mysql", db: name}, true
		}
	case "vmail":
		// vmail/<domain>/<user>/[Maildir/]... (CWP). CyberPanel's
		// vmail/<user>/Maildir/ names its format at once (detect), and a
		// folder without a dot is no CWP domain.
		if len(parts) < 4 || !strings.Contains(parts[1], ".") {
			return route{}, true
		}
		rest := parts[3:]
		if rest[0] == "Maildir" {
			rest = rest[1:]
		}
		return route{kind: rHome, rel: path.Join(append([]string{"mail", parts[1], parts[2]}, rest...)...)}, true
	case "home":
		if len(parts) == 1 {
			return route{}, true
		}
		rel := strings.Join(parts[1:], "/")
		if isFile && cwpSiteConf(rel) && hdr.Size <= 64<<10 {
			return route{kind: rHomeAndMeta, rel: rel, key: strings.Join(parts, "/")}, true
		}
		return route{kind: rHome, rel: rel}, true
	}
	return route{}, false
}

var errMixed = errors.New("the backup mixes the layouts of different panels")

// sharedRoute routes a member of a sharedTops folder while the format is
// still unknown. It returns the route and the member's path below the
// wrapper, and narrows the formats the backup can be.
func (rd *reader) sharedRoute(parts []string, hdr *tar.Header) (route, string, bool, error) {
	wrapper, rest := "", parts
	cands := sharedTops[parts[0]]
	if cands == nil && len(parts) >= 2 {
		if cands = sharedTops[parts[1]]; cands != nil {
			wrapper, rest = parts[0], parts[1:]
		}
	}
	if want := rd.opt.Product; want != ProductAuto {
		if !slices.Contains(cands, want) {
			return route{}, "", false, nil
		}
		cands = []Product{want}
	}
	if cands == nil {
		return route{}, "", false, nil
	}
	rt, ok := sharedMember(rest, hdr)
	if !ok {
		return route{}, "", false, nil
	}
	if rt.kind != rSkip {
		if rd.shared == nil {
			rd.shared, rd.sharedWrapper = cands, wrapper
		} else {
			var both []Product
			for _, p := range rd.shared {
				if slices.Contains(cands, p) {
					both = append(both, p)
				}
			}
			if wrapper != rd.sharedWrapper || len(both) == 0 {
				return route{}, "", false, errMixed
			}
			rd.shared = both
		}
	}
	return rt, strings.Join(rest, "/"), true, nil
}

type reader struct {
	opt     ReadOptions
	c       counter
	product Product
	wrapper string
	meta    map[string]string
	// content holds the nested archives and dumps read (paths below the
	// wrapper), for formats whose metadata names its content files.
	content map[string]bool
	res     *ReadResult
	mail    mailTracker

	// Members of sharedTops folders read before the format was known: the
	// formats they fit and the wrapper they were under.
	shared        []Product
	sharedWrapper string
	unit          string
	// Warnings and holds found while reading, added to the bundle once it
	// is built.
	notes, holds []string
	// unread lists what was left out, each reported once.
	unread map[string]bool
	// acctNote explains a derived account name, unless one was given.
	acctNote string
	// siteFiles counts the home's files outside mail/.
	siteFiles int
	plesk     pleskState
	// cpanelKeys names the zones whose DNSSEC keys a cPanel backup has.
	cpanelKeys map[string]bool
	// cyberStaged names the folders of the home where CyberPanel data waits
	// for meta.xml (placeCyberPanel).
	cyberStaged map[string]bool
}

type pendingEntry struct {
	hdr  *tar.Header
	path string
	data []byte
}

// Read parses a backup archive (optionally compressed) from r.
func Read(r io.Reader, opt ReadOptions) (_ *ReadResult, err error) {
	opt.Limits = opt.Limits.withDefaults()
	rd := &reader{
		opt:     opt,
		c:       counter{lim: opt.Limits},
		meta:    map[string]string{},
		content: map[string]bool{},
		res:     &ReadResult{},
	}
	defer func() {
		if err != nil {
			rd.dropCyberStaging()
		}
	}()
	plain, done, err := decompress(r)
	if err != nil {
		return nil, err
	}
	defer done()
	tr := tar.NewReader(plain)

	// Entries are held until a path reveals the format. Only directories
	// and small files are held; members of folders several formats share
	// are read at once.
	var pending []pendingEntry
	var pendingBytes int64
	decided := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading archive: %w", err)
		}
		if err := rd.c.entry(); err != nil {
			return nil, err
		}
		p, err := cleanArchivePath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if p == "" {
			continue
		}
		if !decided {
			parts := strings.Split(p, "/")
			isFile := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
			if prod, wrapper, ok := detect(parts, isFile, opt.Product); ok {
				if rd.shared != nil && (wrapper != rd.sharedWrapper || !slices.Contains(rd.shared, prod)) {
					return nil, errMixed
				}
				rd.product, rd.wrapper, decided = prod, wrapper, true
				for _, pe := range pending {
					if err := rd.handle(pe.hdr, pe.path, bytes.NewReader(pe.data), 0); err != nil {
						return nil, err
					}
				}
				pending = nil
			} else {
				rt, rel, ok, err := rd.sharedRoute(parts, hdr)
				if err != nil {
					return nil, err
				}
				if ok {
					if err := rd.apply(rt, hdr, rel, tr, 0); err != nil {
						return nil, err
					}
					continue
				}
				if hdr.Typeflag == tar.TypeReg && hdr.Size > 1<<20 || pendingBytes > 16<<20 || len(pending) > 1000 {
					return nil, errors.New("cannot recognize the backup format; name it explicitly")
				}
				data, err := io.ReadAll(io.LimitReader(tr, 1<<20))
				if err != nil {
					return nil, err
				}
				pendingBytes += int64(len(data))
				pending = append(pending, pendingEntry{hdr: hdr, path: p, data: data})
				continue
			}
		}
		if err := rd.handle(hdr, p, tr, 0); err != nil {
			return nil, err
		}
	}
	if !decided {
		return nil, errors.New("unrecognized backup format")
	}
	rd.res.Product = rd.product
	// Building may still unpack data (Plesk mail), so the counts come after.
	b, err := rd.build()
	if err != nil {
		return nil, err
	}
	rd.res.Bundle = *b
	rd.res.Entries = rd.c.entries
	rd.res.Bytes = rd.c.bytes
	return rd.res, nil
}

func (rd *reader) build() (*Bundle, error) {
	var b *Bundle
	var err error
	switch rd.product {
	case ProductNative:
		b, err = buildNative(rd.meta)
	case ProductCPanel:
		b, err = buildCPanel(rd.meta, rd.wrapper)
	case ProductDirectAdmin:
		b, err = buildDirectAdmin(rd.meta)
	case ProductHestia:
		b, err = buildHestia(rd.meta, rd.wrapper)
	case ProductCyberPanel:
		if b, err = buildCyberPanel(rd.meta, rd.wrapper); err == nil {
			err = rd.placeCyberPanel(b)
		}
	case ProductPlesk:
		b, err = rd.buildPlesk()
	case ProductAAPanel:
		b, err = rd.buildAAPanel()
	case ProductCWP:
		b, err = rd.buildCWP()
	default:
		err = fmt.Errorf("no reader for %s", rd.product)
	}
	if err != nil {
		return nil, err
	}
	// A native backup carries the notes of the reader that made it: text
	// from the archive like any other.
	warnings, holds := b.Warnings, b.Holds
	b.Warnings, b.Holds = nil, nil
	for _, w := range warnings {
		b.warn("%s", w)
	}
	for _, h := range holds {
		b.hold("%s", h)
	}
	b.SourceVersion = clip(note("%s", strings.TrimSpace(b.SourceVersion)))
	if b.SourceProduct == "" {
		b.SourceProduct = string(rd.product)
	}
	b.FormatVersion = FormatVersion
	if rd.opt.Account != "" {
		acct, ok := normAccount(rd.opt.Account)
		if !ok {
			return nil, fmt.Errorf("invalid account name %q", rd.opt.Account)
		}
		b.Account = acct
	} else if rd.acctNote != "" {
		b.warn("%s", rd.acctNote)
	}
	rd.attachDumps(b)
	var unsigned []string
	for _, z := range b.DNSZones {
		if rd.cpanelKeys[z.Domain] {
			unsigned = append(unsigned, z.Domain)
		}
	}
	if len(unsigned) > 0 {
		b.warn("the backup has cPanel's DNSSEC keys for %s, which are not read (their format is not documented): the zones are restored unsigned, so remove their DS records at the registrar, or turn DNSSEC on again and give the registrar the new ones", listSome(unsigned))
	}
	if prefs, ok := rd.meta[saPrefsKey]; ok {
		parseSpamAssassinPrefs(prefs, b)
	}
	rd.res.Mail = rd.mail.summary()
	if n := rd.res.Mail.DefaultMailbox; n > 0 {
		b.warn("the cPanel account's own mailbox (~/mail) holds %d messages but has no address on CocoPanel; they are kept in mail/cur and mail/new of the home", n)
	}
	for _, box := range rd.res.Mail.Mdbox {
		b.warn("mailbox %s uses Dovecot's mdbox format; convert it to Maildir on the old server first (WHM: Mailbox Conversion)", box)
	}
	if boxes := rd.res.Mail.CourierUIDs; len(boxes) > 0 {
		b.warn("mailboxes %s keep their message numbers in Courier IMAP's courierimapuiddb, which Dovecot does not read: mail apps may download their messages again", listSome(boxes))
	}
	for _, n := range rd.notes {
		b.warn("%s", n)
	}
	unread := make([]string, 0, len(rd.unread))
	for n := range rd.unread {
		unread = append(unread, n)
	}
	sort.Strings(unread)
	for _, n := range unread {
		b.warn("%s", n)
	}
	for _, h := range rd.holds {
		b.hold("%s", h)
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

// listSome joins up to five names for a message.
func listSome(names []string) string {
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + fmt.Sprintf(" and %d more", len(names)-5)
	}
	return strings.Join(names, ", ")
}

func (rd *reader) warnf(format string, args ...any) {
	if len(rd.notes) < 200 {
		rd.notes = append(rd.notes, fmt.Sprintf(format, args...))
	}
}

func (rd *reader) holdf(format string, args ...any) {
	if len(rd.holds) < 100 {
		rd.holds = append(rd.holds, fmt.Sprintf(format, args...))
	}
}

// leftOut notes once that something in the backup was not carried over.
func (rd *reader) leftOut(msg string) {
	if rd.unread == nil {
		rd.unread = map[string]bool{}
	}
	if len(rd.unread) < 50 {
		rd.unread[msg] = true
	}
}

// attachDumps links dumps found in the archive to the bundle's databases.
func (rd *reader) attachDumps(b *Bundle) {
	sort.Slice(rd.res.Dumps, func(i, j int) bool { return rd.res.Dumps[i].Path < rd.res.Dumps[j].Path })
	for _, d := range rd.res.Dumps {
		found := false
		for i := range b.Databases {
			if b.Databases[i].Name == d.Name && b.Databases[i].Engine == d.Engine {
				b.Databases[i].Dump = d.Path
				found = true
			}
		}
		if !found {
			b.Databases = append(b.Databases, Database{Engine: d.Engine, Name: d.Name, Dump: d.Path})
			b.warn("database %s has a dump but no database user in the backup", d.Name)
		}
	}
}

func hasSuffixAny(s string, suffixes ...string) (string, bool) {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return suf, true
		}
	}
	return "", false
}

// route decides what to do with one member (path without the wrapper).
func (rd *reader) route(p string, hdr *tar.Header) route {
	parts := strings.Split(p, "/")
	top := parts[0]
	isFile := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
	switch rd.product {
	case ProductNative:
		switch {
		case p == "account.json" || p == "cron.txt":
			return route{kind: rMeta, rel: p}
		case top == "home" && len(parts) > 1:
			return route{kind: rHome, rel: strings.Join(parts[1:], "/")}
		case (top == "dns" || top == "ssl") && len(parts) == 2 && isFile:
			return route{kind: rMeta, rel: p}
		case top == "databases" && len(parts) == 2 && isFile:
			if name, ok := strings.CutSuffix(parts[1], ".pg.sql"); ok {
				return route{kind: rDump, rel: "postgresql/" + name + ".sql", eng: "postgresql", db: name}
			}
			if name, ok := strings.CutSuffix(parts[1], ".sql"); ok {
				return route{kind: rDump, rel: "mysql/" + name + ".sql", eng: "mysql", db: name}
			}
		}
	case ProductCPanel:
		if top == "homedir" && len(parts) > 1 {
			rel := strings.Join(parts[1:], "/")
			if isFile && cpanelHomeMeta(rel) {
				return route{kind: rHomeAndMeta, rel: rel, key: p}
			}
			return route{kind: rHome, rel: rel}
		}
		if p == "homedir.tar" && isFile {
			return route{kind: rNested, base: "", strip: "homedir", metaP: "homedir/", metaF: func(p string, _ int64) bool { return cpanelHomeMeta(p) }}
		}
		if top == "mysql" && len(parts) == 2 && isFile {
			if rt, ok := sharedMember(parts, hdr); ok {
				return rt
			}
			return route{kind: rMeta, rel: p}
		}
		if top == "psql" && len(parts) == 2 && isFile {
			if name, ok := strings.CutSuffix(parts[1], ".tar"); ok {
				return route{kind: rDump, rel: "postgresql/" + parts[1], eng: "postgresql", db: name}
			}
			// cPanel's documentation puts the users and grants here, its
			// archives at the top.
			if parts[1] == "psql_users.sql" || parts[1] == "psql_grants.sql" {
				return route{kind: rMeta, rel: parts[1]}
			}
		}
		// dnssec_keys/<domain>/<keytag>_<type>.key: cPanel documents
		// neither the keys' format nor their state, so they are not read.
		if top == "dnssec_keys" && len(parts) == 3 && isFile {
			if dom, ok := normDomain(parts[1]); ok && len(rd.cpanelKeys) < 100 {
				if rd.cpanelKeys == nil {
					rd.cpanelKeys = map[string]bool{}
				}
				rd.cpanelKeys[dom] = true
			}
			return route{}
		}
		switch top {
		case "cp", "userdata", "dnszones", "va", "vf", "vad", "sslkeys", "sslcerts", "ssl", "apache_tls", "cron":
			if isFile {
				return route{kind: rMeta, rel: p}
			}
		case "version", "shadow", "shell", "quota", "addons", "pds", "sds", "sds2", "mysql.sql", "psql_users.sql", "psql_grants.sql", "proftpdpasswd":
			if isFile && len(parts) == 1 {
				return route{kind: rMeta, rel: p}
			}
		}
	case ProductDirectAdmin:
		switch top {
		case "backup":
			if !isFile {
				return route{}
			}
			if len(parts) == 2 {
				if _, ok := hasSuffixAny(parts[1], "home.tar.gz", "home.tar.zst", "home.tar"); ok && strings.HasPrefix(parts[1], "home.") {
					return route{kind: rNested, base: ""}
				}
				if name, ok := strings.CutSuffix(parts[1], ".sql"); ok {
					return route{kind: rDump, rel: "mysql/" + parts[1], eng: "mysql", db: name}
				}
			}
			return route{kind: rMeta, rel: p}
		case "domains":
			if len(parts) > 1 {
				return route{kind: rHome, rel: p}
			}
		case "imap":
			// imap/<domain>/<user>/Maildir/<rest> -> mail/<domain>/<user>/<rest>
			if len(parts) >= 4 && parts[3] == "Maildir" {
				rel := path.Join(append([]string{"mail", parts[1], parts[2]}, parts[4:]...)...)
				return route{kind: rHome, rel: rel}
			}
		}
	case ProductHestia:
		switch top {
		case "web":
			if len(parts) == 3 && isFile && strings.HasPrefix(parts[2], "domain_data.tar") {
				return route{kind: rNested, base: "web/" + parts[1]}
			}
		case "mail":
			if len(parts) == 3 && isFile && strings.HasPrefix(parts[2], "accounts.tar") {
				return route{kind: rNested, base: "mail/" + parts[1]}
			}
		case "db":
			if len(parts) == 3 && isFile {
				for _, eng := range []struct{ tag, name string }{{".mysql.sql", "mysql"}, {".pgsql.sql", "postgresql"}} {
					if i := strings.Index(parts[2], eng.tag); i > 0 {
						return route{kind: rDumpCompressed, rel: eng.name + "/" + parts[2][:i] + ".sql", eng: eng.name, db: parts[2][:i]}
					}
				}
			}
		case "user_dir":
			if len(parts) == 2 && isFile && strings.Contains(parts[1], ".tar") {
				return route{kind: rNested, base: ""}
			}
		}
		if isFile && hdr.Size <= rd.c.lim.MaxMetaBytes && !strings.Contains(path.Base(p), ".tar") {
			return route{kind: rMeta, rel: p}
		}
	case ProductCyberPanel:
		switch {
		case p == "meta.xml":
			return route{kind: rMeta, rel: p}
		case top == "public_html":
			// The whole home, or the main site in older backups: meta.xml
			// says which, and it may come later (placeCyberPanel).
			if len(parts) == 1 {
				return route{}
			}
			if refuse := rd.cyberStage(cyberHomeStaging); refuse != "" {
				return route{refuse: refuse}
			}
			return route{kind: rHome, rel: cyberHomeStaging + "/" + strings.Join(parts[1:], "/")}
		case top == "vmail":
			return rd.cyberMailRoute(parts, isFile)
		case len(parts) > 1 && strings.HasSuffix(top, "-docroot"):
			// Before 2.3, a child domain's folder outside public_html/ came
			// as <domain>-docroot/.
			rd.leftOut(fmt.Sprintf("the folder %q of an older CyberPanel backup was not read; copy its files to the domain's folder by hand", clip(top)))
		case len(parts) == 1 && isFile && strings.HasSuffix(p, ".sql"):
			name := strings.TrimSuffix(p, ".sql")
			return route{kind: rDump, rel: "mysql/" + p, eng: "mysql", db: name}
		case len(parts) == 1 && isFile && strings.HasSuffix(p, ".pem") && hdr.Size <= rd.c.lim.MaxMetaBytes:
			// <domain>.cert.pem, .fullchain.pem and .privkey.pem
			return route{kind: rMeta, rel: p}
		}
	case ProductPlesk:
		return rd.pleskRoute(parts, isFile)
	case ProductAAPanel:
		return rd.aaPanelRoute(parts, isFile)
	case ProductCWP:
		return rd.cwpRoute(parts, hdr)
	}
	return route{}
}

// cpanelHomeMeta reports home files cPanel uses as account metadata.
func cpanelHomeMeta(rel string) bool {
	if rel == ".ssh/authorized_keys" {
		return true
	}
	if rest, ok := strings.CutPrefix(rel, "etc/"); ok {
		parts := strings.Split(rest, "/")
		return len(parts) == 2 && (parts[1] == "shadow" || parts[1] == "passwd" || parts[1] == "quota")
	}
	return false
}

func (rd *reader) recordHome(rel string, hdr *tar.Header) {
	if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
		rd.res.Files++
		if !strings.HasPrefix(rel, "mail/") {
			rd.siteFiles++
		}
		if len(rd.res.HomePaths) < maxHomePaths && len(rel) <= 512 {
			rd.res.HomePaths = append(rd.res.HomePaths, rel)
		}
	}
}

// unclaimedMail lists the mailboxes whose mail was unpacked but that have
// no mail account in b.
func (rd *reader) unclaimedMail(b *Bundle) []string {
	have := map[string]bool{}
	for _, m := range b.Mailboxes {
		have[m.Address] = true
	}
	var out []string
	for box := range rd.mail.boxes {
		if addr := boxAddress(box); !have[strings.ToLower(addr)] {
			out = append(out, addr)
		}
	}
	sort.Strings(out)
	return out
}

// handle routes one member (path with the wrapper) and stores it.
func (rd *reader) handle(hdr *tar.Header, p string, r io.Reader, depth int) error {
	if rd.wrapper != "" {
		rest, ok := strings.CutPrefix(p, rd.wrapper)
		if !ok || (rest != "" && rest[0] != '/') {
			rd.res.Skipped++
			return nil // members outside the account wrapper are ignored
		}
		p = strings.TrimPrefix(rest, "/")
		if p == "" {
			return nil
		}
	}
	return rd.apply(rd.route(p, hdr), hdr, p, r, depth)
}

// apply stores one member (path below the wrapper) as its route says.
func (rd *reader) apply(rt route, hdr *tar.Header, p string, r io.Reader, depth int) error {
	if rt.refuse != "" {
		return errors.New(rt.refuse)
	}
	if rt.unit != "" {
		if err := rd.enterUnit(rt.unit); err != nil {
			return err
		}
	}
	regular := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
	if !regular && rt.kind != rHome {
		rt.kind = rSkip // only files hold metadata, dumps and archives
	}
	switch rt.kind {
	case rSkip:
		if hdr.Typeflag != tar.TypeDir {
			rd.res.Skipped++
		}
	case rMeta:
		v, err := readMeta(r, &rd.c)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		rd.meta[rt.rel] = v
	case rHome:
		return rd.toHome(rt.rel, hdr, r)
	case rHomeAndMeta:
		v, err := readMeta(r, &rd.c)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		rd.meta[rt.key] = v
		h := *hdr
		h.Size = int64(len(v))
		return rd.toHome(rt.rel, &h, strings.NewReader(v))
	case rDump, rDumpCompressed, rDumpArchive:
		return rd.dump(rt, hdr, p, r, depth)
	case rNested:
		if depth >= maxNesting {
			return fmt.Errorf("%s: archives nested too deeply", p)
		}
		rd.content[p] = true
		return rd.nested(rt, io.LimitReader(r, hdr.Size), depth+1)
	case rMailLater:
		return rd.mailLater(rt, hdr, p, r, depth)
	}
	return nil
}

// enterUnit refuses a second Plesk subscription or aaPanel site.
func (rd *reader) enterUnit(u string) error {
	if rd.unit == "" || rd.unit == u {
		rd.unit = u
		return nil
	}
	if rd.product == ProductAAPanel {
		return fmt.Errorf("the backup holds more than one aaPanel site backup (%q and %q); put each site in a tar of its own", rd.unit, u)
	}
	return fmt.Errorf("the backup holds more than one subscription (%q and %q); back up each subscription on its own", rd.unit, u)
}

// dump stores one database dump in the dump directory.
func (rd *reader) dump(rt route, hdr *tar.Header, p string, r io.Reader, depth int) error {
	if !dbNameRe.MatchString(rt.db) {
		rd.res.Skipped++
		if strings.Contains(rt.db, "%") {
			// Older CWP releases saved the account's wildcard grant
			// (<user>_%) as an empty dump.
			rd.leftOut(fmt.Sprintf("%q is named after a database name pattern, not a database; it was left out", p))
			return nil
		}
		rd.holdf("the database dump %q was left out: CocoPanel database names have only letters, digits and underscores", p)
		return nil
	}
	if err := rd.newDump(rt); err != nil {
		return err
	}
	rd.content[p] = true
	src := io.LimitReader(r, hdr.Size)
	if rt.kind != rDump {
		if rt.kind == rDumpArchive && depth >= maxNesting {
			return fmt.Errorf("%s: archives nested too deeply", p)
		}
		plain, done, err := rd.c.expand(src)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		defer done()
		src = plain
	}
	if rt.kind == rDumpArchive {
		return rd.dumpFromArchive(rt, p, src)
	}
	if rt.eng == "mysql" {
		// A dump is taken for MySQL by its name; pg_dump names itself in
		// its first lines.
		br := bufio.NewReader(src)
		if head, _ := br.Peek(256); bytes.Contains(head, []byte("-- PostgreSQL database dump")) {
			rd.res.Skipped++
			rd.holdf("%q is a PostgreSQL dump, not a MySQL one; it was left out, so import it by hand", p)
			return nil
		}
		src = br
	}
	n, err := rd.opt.Sink.writeStream(true, rt.rel, src, &rd.c)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	rd.res.Dumps = append(rd.res.Dumps, Dump{Engine: rt.eng, Name: rt.db, Path: rt.rel, Bytes: n})
	return nil
}

// dumpFromArchive stores the one file of an archive that holds a dump.
func (rd *reader) dumpFromArchive(rt route, p string, r io.Reader) error {
	tr := tar.NewReader(r)
	found := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if err := rd.c.entry(); err != nil {
			return err
		}
		if _, err := cleanArchivePath(hdr.Name); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg, tar.TypeRegA:
		default:
			return fmt.Errorf("%s: a database dump archive may hold only the dump", p)
		}
		if found {
			return fmt.Errorf("%s holds more than one file; a database dump archive holds one", p)
		}
		found = true
		if hdr.Size > rd.c.lim.MaxFileBytes {
			return fmt.Errorf("%s: the dump is larger than the per-file limit", p)
		}
		n, err := rd.opt.Sink.writeStream(true, rt.rel, tr, &rd.c)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		rd.res.Dumps = append(rd.res.Dumps, Dump{Engine: rt.eng, Name: rt.db, Path: rt.rel, Bytes: n})
	}
	if !found {
		return fmt.Errorf("%s holds no database dump", p)
	}
	return nil
}

// newDump refuses a second dump for the same database, which would
// silently replace the first.
func (rd *reader) newDump(rt route) error {
	for _, d := range rd.res.Dumps {
		if d.Path == rt.rel {
			return fmt.Errorf("the backup holds more than one dump of database %s; keep one", rt.db)
		}
	}
	return nil
}

func (rd *reader) toHome(rel string, hdr *tar.Header, r io.Reader) error {
	regular := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
	if regular && hdr.Size > rd.c.lim.MaxFileBytes {
		return fmt.Errorf("%s is larger than the per-file limit", rel)
	}
	if !rd.mail.see(rel, regular) {
		return nil // a Dovecot cache file, rebuilt on the new server
	}
	if rd.product != ProductNative && (hdr.Uid != 0 || hdr.Gid != 0) {
		h := *hdr
		h.Uid, h.Gid = 0, 0 // users of the other server
		hdr = &h
	}
	if regular && rel == ".spamassassin/user_prefs" && hdr.Size <= rd.c.lim.MaxMetaBytes {
		v, err := readMeta(r, &rd.c)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		rd.meta[saPrefsKey] = v
		h := *hdr
		h.Size = int64(len(v))
		hdr, r = &h, strings.NewReader(v)
	}
	rd.recordHome(rel, hdr)
	if rd.opt.Sink == nil || rd.opt.Sink.home == nil {
		return nil
	}
	ok, err := rd.opt.Sink.writeEntry(false, rel, hdr, r, &rd.c)
	if err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	if !ok && hdr.Typeflag != tar.TypeDir {
		rd.res.Skipped++
	}
	return nil
}

// nested unpacks an archive stored inside the backup into the home.
func (rd *reader) nested(rt route, r io.Reader, depth int) error {
	plain, done, err := rd.c.expand(r)
	if err != nil {
		return err
	}
	defer done()
	tr := tar.NewReader(plain)
	top, first := "", true
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading nested archive: %w", err)
		}
		if err := rd.c.entry(); err != nil {
			return err
		}
		p, err := cleanArchivePath(hdr.Name)
		if err != nil {
			return err
		}
		regular := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA
		if rt.stripTop && first && (regular || hdr.Typeflag == tar.TypeDir || hdr.Typeflag == tar.TypeSymlink) {
			// A site packed as "<folder>/..." loses the folder; one packed
			// as "./..." or as loose files keeps its paths.
			first = false
			if !strings.HasPrefix(hdr.Name, "./") {
				if seg, _, more := strings.Cut(p, "/"); more || hdr.Typeflag == tar.TypeDir {
					top = seg
				}
			}
		}
		if top != "" {
			rest, ok := strings.CutPrefix(p, top)
			if !ok || rest != "" && rest[0] != '/' {
				return fmt.Errorf("the site backup holds %q outside its folder %q", p, top)
			}
			p = strings.TrimPrefix(rest, "/")
		}
		if rt.strip != "" {
			if rest, ok := strings.CutPrefix(p, rt.strip); ok && (rest == "" || rest[0] == '/') {
				p = strings.TrimPrefix(rest, "/")
			}
		}
		if p == "" {
			continue
		}
		if rt.mail != "" {
			rel, ok := pleskMailPath(rt.mail, p)
			if !ok || hdr.Typeflag == tar.TypeSymlink {
				if regular || hdr.Typeflag == tar.TypeSymlink {
					rd.res.Skipped++
					rd.leftOut("files beside the Maildir folders of Plesk mailboxes (such as .qmail and @attachments) were not carried over")
				}
				continue
			}
			if err := rd.toHome(rel, hdr, tr); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink && !linkStaysInside(p, hdr.Linkname) {
			rd.res.Skipped++
			continue
		}
		rel := p
		if rt.base != "" {
			rel = rt.base + "/" + p
		}
		if rt.metaF != nil && regular && rt.metaF(p, hdr.Size) {
			v, err := readMeta(tr, &rd.c)
			if err != nil {
				return err
			}
			rd.meta[rt.metaP+p] = v
			h := *hdr
			h.Size = int64(len(v))
			if err := rd.toHome(rel, &h, strings.NewReader(v)); err != nil {
				return err
			}
			continue
		}
		if err := rd.toHome(rel, hdr, tr); err != nil {
			return err
		}
	}
}
