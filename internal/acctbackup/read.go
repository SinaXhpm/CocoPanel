package acctbackup

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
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
	rNested
)

type route struct {
	kind  routeKind
	rel   string // home path, dump path or metadata key
	key   string // metadata key for rHomeAndMeta
	eng   string // dump engine
	db    string // dump database name
	base  string // nested: home directory the inner tree lands in
	strip string // nested: prefix removed from inner paths
	metaP string // nested: metadata key prefix for inner cPanel mail files
}

var topMarkers = map[string]Product{
	"account.json": ProductNative, "databases": ProductNative,
	"cp": ProductCPanel, "homedir": ProductCPanel, "homedir.tar": ProductCPanel, "userdata": ProductCPanel,
	"dnszones": ProductCPanel, "va": ProductCPanel, "vf": ProductCPanel, "mysql": ProductCPanel,
	"version": ProductCPanel, "pds": ProductCPanel, "sds": ProductCPanel, "addons": ProductCPanel,
	"proftpdpasswd": ProductCPanel, "mysql.sql": ProductCPanel, "sslkeys": ProductCPanel, "sslcerts": ProductCPanel,
	"backup": ProductDirectAdmin, "domains": ProductDirectAdmin, "imap": ProductDirectAdmin,
	"hestia": ProductHestia, "vesta": ProductHestia, "pam": ProductHestia, "web": ProductHestia,
	"dns": ProductHestia, "db": ProductHestia, "user_dir": ProductHestia,
	"meta.xml": ProductCyberPanel, "vmail": ProductCyberPanel, "public_html": ProductCyberPanel,
}

// detect returns the product and wrapper directory implied by one path, or
// ok=false when the path does not decide it.
func detect(parts []string, want Product) (Product, string, bool) {
	if len(parts) == 0 {
		return "", "", false
	}
	if p, ok := topMarkers[parts[0]]; ok && (want == ProductAuto || want == p) {
		return p, "", true
	}
	if len(parts) >= 2 {
		if p, ok := topMarkers[parts[1]]; ok && (want == ProductAuto || want == p) {
			return p, parts[0], true
		}
	}
	return "", "", false
}

type reader struct {
	opt     ReadOptions
	c       counter
	product Product
	wrapper string
	meta    map[string]string
	res     *ReadResult
	mail    mailTracker
}

type pendingEntry struct {
	hdr  *tar.Header
	path string
	data []byte
}

// Read parses a backup archive (optionally compressed) from r.
func Read(r io.Reader, opt ReadOptions) (*ReadResult, error) {
	opt.Limits = opt.Limits.withDefaults()
	rd := &reader{
		opt:  opt,
		c:    counter{lim: opt.Limits},
		meta: map[string]string{},
		res:  &ReadResult{},
	}
	plain, done, err := decompress(r)
	if err != nil {
		return nil, err
	}
	defer done()
	tr := tar.NewReader(plain)

	// Entries are held until a path reveals the format. Only directories
	// and small files are held.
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
			if prod, wrapper, ok := detect(parts, opt.Product); ok {
				rd.product, rd.wrapper, decided = prod, wrapper, true
				for _, pe := range pending {
					if err := rd.handle(pe.hdr, pe.path, bytes.NewReader(pe.data), 0); err != nil {
						return nil, err
					}
				}
				pending = nil
			} else {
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
	rd.res.Entries = rd.c.entries
	rd.res.Bytes = rd.c.bytes

	b, err := rd.build()
	if err != nil {
		return nil, err
	}
	rd.res.Bundle = *b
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
		b, err = buildCyberPanel(rd.meta, rd.wrapper)
	default:
		err = fmt.Errorf("no reader for %s", rd.product)
	}
	if err != nil {
		return nil, err
	}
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
	}
	rd.attachDumps(b)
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
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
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
			b.warn("database %s has a dump but no user or grant records; it is restored without users", d.Name)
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
			return route{kind: rNested, base: "", strip: "homedir", metaP: "homedir/"}
		}
		if top == "mysql" && len(parts) == 2 && isFile {
			if name, ok := strings.CutSuffix(parts[1], ".sql"); ok {
				return route{kind: rDump, rel: "mysql/" + parts[1], eng: "mysql", db: name}
			}
			return route{kind: rMeta, rel: p}
		}
		if top == "psql" && len(parts) == 2 && isFile {
			if name, ok := strings.CutSuffix(parts[1], ".tar"); ok {
				return route{kind: rDump, rel: "postgresql/" + parts[1], eng: "postgresql", db: name}
			}
		}
		switch top {
		case "cp", "userdata", "dnszones", "va", "vf", "vad", "sslkeys", "sslcerts", "ssl", "apache_tls", "cron":
			if isFile {
				return route{kind: rMeta, rel: p}
			}
		case "version", "shadow", "shell", "quota", "addons", "pds", "sds", "sds2", "mysql.sql", "proftpdpasswd":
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
			return route{kind: rHome, rel: p}
		case top == "vmail" && len(parts) >= 4:
			rest := parts[3:]
			if rest[0] == "Maildir" {
				rest = rest[1:]
			}
			return route{kind: rHome, rel: path.Join(append([]string{"mail", parts[1], parts[2]}, rest...)...)}
		case len(parts) == 1 && isFile && strings.HasSuffix(p, ".sql"):
			name := strings.TrimSuffix(p, ".sql")
			return route{kind: rDump, rel: "mysql/" + p, eng: "mysql", db: name}
		}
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
		if len(rd.res.HomePaths) < maxHomePaths && len(rel) <= 512 {
			rd.res.HomePaths = append(rd.res.HomePaths, rel)
		}
	}
}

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
	rt := rd.route(p, hdr)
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
	case rDump:
		if !dbNameRe.MatchString(rt.db) {
			rd.res.Bundle.warn("skipped dump with an unsafe database name: %s", p)
			return nil
		}
		n, err := rd.opt.Sink.writeStream(true, rt.rel, io.LimitReader(r, hdr.Size), &rd.c)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		rd.res.Dumps = append(rd.res.Dumps, Dump{Engine: rt.eng, Name: rt.db, Path: rt.rel, Bytes: n})
	case rDumpCompressed:
		if !dbNameRe.MatchString(rt.db) {
			rd.res.Bundle.warn("skipped dump with an unsafe database name: %s", p)
			return nil
		}
		plain, done, err := decompress(io.LimitReader(r, hdr.Size))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		n, err := rd.opt.Sink.writeStream(true, rt.rel, plain, &rd.c)
		done()
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		rd.res.Dumps = append(rd.res.Dumps, Dump{Engine: rt.eng, Name: rt.db, Path: rt.rel, Bytes: n})
	case rNested:
		if depth >= maxNesting {
			return fmt.Errorf("%s: archives nested too deeply", p)
		}
		return rd.nested(rt, io.LimitReader(r, hdr.Size), depth+1)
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
	plain, done, err := decompress(r)
	if err != nil {
		return err
	}
	defer done()
	tr := tar.NewReader(plain)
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
		if rt.strip != "" {
			if rest, ok := strings.CutPrefix(p, rt.strip); ok && (rest == "" || rest[0] == '/') {
				p = strings.TrimPrefix(rest, "/")
			}
		}
		if p == "" {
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
		if rt.metaP != "" && (hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA) && cpanelHomeMeta(p) {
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
