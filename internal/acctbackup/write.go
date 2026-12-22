package acctbackup

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"

	"github.com/coco-panel/cocopanel/internal/migration"
)

// WriteOptions controls Write.
type WriteOptions struct {
	Product Product
	Bundle  *Bundle
	HomeDir string // account home to include; empty for none
	DumpDir string // directory holding the Database.Dump files
	// Exclude lists home-relative paths left out (a directory excludes its tree).
	Exclude []string
	Now     time.Time
	// Uncompressed writes a plain tar. Nightly off-server backups use it:
	// restic deduplicates a plain tar from night to night, but not a
	// compressed one, and compresses it itself.
	Uncompressed bool
	// TempDir holds the archives that go inside the backup (a DirectAdmin
	// home, Hestia's and CyberPanel's parts) while they are written: a tar
	// needs an entry's size first. Empty means the system's temporary
	// folder, which can be in memory; the agent's jobs name one on disk.
	TempDir string
	// owner says whose a file is (see owner.go); tests set it.
	owner func(fs.FileInfo) (uid, gid int)
}

// WriteStats reports what Write stored.
type WriteStats struct {
	Files    int      `json:"files"`
	Bytes    int64    `json:"bytes"`
	Skipped  int      `json:"skipped"`
	Warnings []string `json:"warnings,omitempty"`
}

// warn notes what the format could not carry. Names in it come from the
// account, so they are cleaned like the readers' notes.
func (s *WriteStats) warn(format string, args ...any) {
	if len(s.Warnings) < 200 {
		s.Warnings = append(s.Warnings, note(format, args...))
	}
}

// ArchiveName is the file name each panel's restore tool expects. The agent
// names its archives the same way (BackupFormat::file_name in
// crates/coco-agent-core/src/account_backup.rs).
func ArchiveName(p Product, b *Bundle, now time.Time) string {
	owner := b.Owner
	if owner == "" {
		owner = "admin"
	}
	switch p {
	case ProductCPanel:
		return "cpmove-" + b.Account + ".tar.gz"
	case ProductDirectAdmin:
		return "user." + owner + "." + b.Account + ".tar.gz"
	case ProductHestia:
		// v-restore-user takes /backup/<user>.<date>.tar only.
		return b.Account + "." + now.UTC().Format("2006-01-02_15-04-05") + ".tar"
	case ProductCyberPanel:
		// CyberPanel lists /home/backup/*.tar.gz, named like its own backups.
		return "backup-" + b.PrimaryDomain + "-" + now.UTC().Format("01.02.2006_15-04-05") + ".tar.gz"
	}
	return b.Account + "-backup-" + now.UTC().Format("2006-01-02-150405") + ".tar.zst"
}

// DefaultExcludes are home paths never worth backing up. Podman's hold the
// images of container apps, which "images" gets or builds again.
var DefaultExcludes = []string{".coco-quarantine", ".cache", ".local/share/containers", ".trash", "tmp"}

type tarOut struct {
	t     *tar.Writer
	stats *WriteStats
	now   time.Time
	owner func(fs.FileInfo) (uid, gid int) // see owner.go; nil to leave owners out
	// Owner of every entry when owner is nil. The zero values store root's
	// numbers and no names.
	uid, gid     int
	uname, gname string
	// keepModes stores each folder's own permissions instead of 0755, and
	// drops write access for others from folders and files.
	keepModes bool
	// linkRoot, when set, keeps a symlink only if its target stays inside
	// the tree the entry is unpacked into; it returns the entry's path in
	// that tree. droppedN counts the symlinks left out, dropped names a few.
	linkRoot func(name string) string
	dropped  []string
	droppedN int
	// tmpDir is WriteOptions.TempDir.
	tmpDir string
}

func (o *tarOut) header(name string, typ byte, size int64, mode int64, mtime time.Time) *tar.Header {
	if mtime.IsZero() {
		mtime = o.now
	}
	return &tar.Header{Name: name, Typeflag: typ, Size: size, Mode: mode, ModTime: mtime, Format: tar.FormatPAX,
		Uid: o.uid, Gid: o.gid, Uname: o.uname, Gname: o.gname}
}

// owned adds whose file fi is, when it is not the account's own.
func (o *tarOut) owned(h *tar.Header, fi fs.FileInfo) *tar.Header {
	if o.owner != nil && fi != nil {
		if h.Uid, h.Gid = o.owner(fi); h.Uid != 0 || h.Gid != 0 {
			h.Mode = int64(fi.Mode().Perm()) // some databases insist on a closed folder
		}
	}
	return h
}

func (o *tarOut) dir(name string) error {
	return o.dirAs(name, nil)
}

// dirAs writes a folder with the modification time of fi. Headers of
// unchanged folders then stay byte for byte the same from one backup to the
// next, which is what lets restic deduplicate the stream.
func (o *tarOut) dirAs(name string, fi fs.FileInfo) error {
	var mtime time.Time
	mode := int64(0o755)
	if fi != nil {
		mtime = fi.ModTime()
		if o.keepModes {
			mode = int64(fi.Mode().Perm() &^ 0o002)
		}
	}
	return o.t.WriteHeader(o.owned(o.header(strings.TrimSuffix(name, "/")+"/", tar.TypeDir, 0, mode, mtime), fi))
}

func (o *tarOut) dirAt(name string, mtime time.Time) error {
	return o.dirMode(name, mtime, 0o755)
}

func (o *tarOut) dirMode(name string, mtime time.Time, mode int64) error {
	return o.t.WriteHeader(o.header(strings.TrimSuffix(name, "/")+"/", tar.TypeDir, 0, mode, mtime))
}

// fileMode is the permission stored for a file from the home: never
// setuid, setgid or sticky.
func (o *tarOut) fileMode(fi fs.FileInfo) int64 {
	m := fi.Mode().Perm()
	if o.keepModes {
		m &^= 0o002
	}
	return int64(m)
}

func (o *tarOut) data(name string, body string, mode int64) error {
	if err := o.t.WriteHeader(o.header(name, tar.TypeReg, int64(len(body)), mode, time.Time{})); err != nil {
		return err
	}
	_, err := io.WriteString(o.t, body)
	o.stats.Files++
	o.stats.Bytes += int64(len(body))
	return err
}

// copyFile writes exactly fi.Size() bytes. A file that shrinks while being
// read is padded and reported, so the archive stays valid.
func (o *tarOut) copyFile(name string, f fs.File, fi fs.FileInfo) error {
	return o.copyAs(name, f, fi, o.fileMode(fi))
}

// copyAs copies a file with the given permissions.
func (o *tarOut) copyAs(name string, f fs.File, fi fs.FileInfo, mode int64) error {
	size := fi.Size()
	if err := o.t.WriteHeader(o.owned(o.header(name, tar.TypeReg, size, mode, fi.ModTime()), fi)); err != nil {
		return err
	}
	n, err := io.Copy(o.t, io.LimitReader(f, size))
	if err != nil {
		return err
	}
	if n < size {
		o.stats.warn("%s changed while it was backed up", name)
		if _, err := io.CopyN(o.t, zeroReader{}, size-n); err != nil {
			return err
		}
	}
	o.stats.Files++
	o.stats.Bytes += size
	return nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// walkHome adds the home tree. mapPath returns the archive name for a
// home-relative path, or false to leave it out (and, for a directory, its
// whole tree). An empty name with true leaves out only the entry itself.
func (o *tarOut) walkHome(root *os.Root, start string, mapPath func(rel string, dir bool) (string, bool)) error {
	fsys := root.FS()
	return fs.WalkDir(fsys, start, func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			if rel == start {
				if errors.Is(err, fs.ErrNotExist) {
					return fs.SkipDir
				}
				return err
			}
			o.stats.Skipped++
			o.stats.warn("%s: %v", rel, err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if rel == "." {
			return nil
		}
		name, ok := mapPath(rel, d.IsDir())
		if !ok {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if name == "" {
			return nil
		}
		switch {
		case d.IsDir():
			// Lstat, not the listing's copy: NTFS updates that one lazily.
			fi, err := root.Lstat(rel)
			if err != nil {
				fi = nil
			}
			return o.dirAs(name, fi)
		case d.Type()&fs.ModeSymlink != 0:
			return o.symlink(root, rel, name)
		case d.Type().IsRegular():
			f, err := root.Open(rel)
			if err != nil {
				o.stats.Skipped++
				o.stats.warn("%s: %v", rel, err)
				return nil
			}
			defer f.Close()
			fi, err := f.Stat()
			if err != nil || !fi.Mode().IsRegular() {
				o.stats.Skipped++
				return nil
			}
			return o.copyFile(name, f, fi)
		default:
			o.stats.Skipped++ // sockets, FIFOs, devices
			return nil
		}
	})
}

// symlink adds the link at the home path rel as name. With linkRoot set, a
// link leading out of the tree it is unpacked into is left out and noted.
func (o *tarOut) symlink(root *os.Root, rel, name string) error {
	target, err := root.Readlink(rel)
	if err != nil {
		o.stats.Skipped++
		return nil
	}
	if o.linkRoot != nil && !linkStaysInside(o.linkRoot(name), target) {
		o.stats.Skipped++
		o.droppedN++
		if len(o.dropped) < 5 {
			o.dropped = append(o.dropped, rel)
		}
		return nil
	}
	mtime := o.now
	fi, err := root.Lstat(rel)
	if err != nil {
		fi = nil
	} else {
		mtime = fi.ModTime()
	}
	h := o.header(name, tar.TypeSymlink, 0, 0o777, mtime)
	h.Linkname = target
	return o.t.WriteHeader(o.owned(h, fi))
}

func excluded(rel string, list []string) bool {
	for _, e := range list {
		if rel == e || strings.HasPrefix(rel, e+"/") {
			return true
		}
	}
	return false
}

// spool writes what fill produces to a temporary file, then adds the file
// as name: a tar header needs the size first.
func (o *tarOut) spool(name string, mode int64, fill func(w io.Writer) error) error {
	tmp, err := os.CreateTemp(o.tmpDir, "coco-pack-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := fill(tmp); err != nil {
		return err
	}
	fi, err := tmp.Stat()
	if err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return o.copyAs(name, tmp, timedInfo{fi, o.now}, mode)
}

// timedInfo gives a spooled file the backup's time instead of the
// temporary file's.
type timedInfo struct {
	fs.FileInfo
	t time.Time
}

func (t timedInfo) ModTime() time.Time { return t.t }

// nest adds a gzip-compressed tar as name, filled by fill through inner,
// which writes as o's owner unless fill sets another.
func (o *tarOut) nest(name string, mode int64, fill func(inner *tarOut) error) error {
	inner := &tarOut{stats: &WriteStats{}, now: o.now, uid: o.uid, gid: o.gid, uname: o.uname, gname: o.gname, keepModes: o.keepModes, tmpDir: o.tmpDir}
	err := o.spool(name, mode, func(w io.Writer) error {
		gz, err := gzip.NewWriterLevel(w, gzip.DefaultCompression)
		if err != nil {
			return err
		}
		inner.t = tar.NewWriter(gz)
		if err := fill(inner); err != nil {
			return err
		}
		if err := inner.t.Close(); err != nil {
			return err
		}
		return gz.Close()
	})
	o.stats.Files += inner.stats.Files
	o.stats.Skipped += inner.stats.Skipped
	for _, w := range inner.stats.Warnings {
		o.stats.warn("%s", w)
	}
	o.droppedN += inner.droppedN
	for _, n := range inner.dropped {
		if len(o.dropped) < 5 {
			o.dropped = append(o.dropped, n)
		}
	}
	return err
}

// gzipDump adds a database dump compressed with gzip.
func (o *tarOut) gzipDump(dumps *os.Root, src, name string, mode int64) error {
	f, err := dumps.Open(src)
	if err != nil {
		return fmt.Errorf("database dump %s: %w", src, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("database dump %s is not a regular file", src)
	}
	return o.spool(name, mode, func(w io.Writer) error {
		gz, err := gzip.NewWriterLevel(w, gzip.DefaultCompression)
		if err != nil {
			return err
		}
		if _, err := io.Copy(gz, f); err != nil {
			return err
		}
		return gz.Close()
	})
}

// linksDropped says which symlinks were left out because they lead out of
// the folder they would be unpacked into.
func (o *tarOut) linksDropped(format string) {
	if o.droppedN > 0 {
		names := strings.Join(o.dropped, ", ")
		if o.droppedN > len(o.dropped) {
			names += ", ..."
		}
		o.stats.warn(format, o.droppedN, names)
	}
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func compressor(w io.Writer, p Product, plain bool) (io.WriteCloser, error) {
	// v-restore-user reads a plain tar only.
	if plain || p == ProductHestia {
		return nopCloser{w}, nil
	}
	if p == ProductNative {
		return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(runtime.GOMAXPROCS(0)))
	}
	return gzip.NewWriterLevel(w, gzip.DefaultCompression)
}

// Write produces a backup archive of opt.Bundle in opt.Product's format.
func Write(w io.Writer, opt WriteOptions) (*WriteStats, error) {
	b := opt.Bundle
	if b == nil {
		return nil, errors.New("no account to back up")
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	stats := &WriteStats{}
	if opt.Product != ProductNative {
		for _, z := range b.DNSSEC {
			stats.warn("the DNSSEC keys of %s are kept only in CocoPanel backups: restored from this one, the zone needs new keys and their DS record at the registrar", z.Domain)
		}
	}
	var home *os.Root
	if opt.HomeDir != "" {
		r, err := os.OpenRoot(opt.HomeDir)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		home = r
	}
	var dumps *os.Root
	if opt.DumpDir != "" {
		r, err := os.OpenRoot(opt.DumpDir)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		dumps = r
	}
	cw, err := compressor(w, opt.Product, opt.Uncompressed)
	if err != nil {
		return nil, err
	}
	out := &tarOut{t: tar.NewWriter(cw), stats: stats, now: opt.Now, owner: opt.owner, tmpDir: opt.TempDir}
	if out.owner == nil && inNamespace() {
		out.owner = fileOwner
	}
	if opt.Product != ProductNative {
		out.owner = nil
	}
	switch opt.Product {
	case ProductNative:
		err = writeNative(out, opt, home, dumps)
	case ProductCPanel:
		err = writeCPanel(out, opt, home, dumps)
	case ProductDirectAdmin:
		err = writeDirectAdmin(out, opt, home, dumps)
	case ProductHestia:
		err = writeHestia(out, opt, home, dumps)
	case ProductCyberPanel:
		err = writeCyberPanel(out, opt, home, dumps)
	default:
		err = fmt.Errorf("writing %q backups is not supported", opt.Product)
	}
	if err != nil {
		return stats, err
	}
	if err := out.t.Close(); err != nil {
		return stats, err
	}
	return stats, cw.Close()
}

// addDump copies one dump file into the archive.
func addDump(out *tarOut, dumps *os.Root, src, name string) error {
	if dumps == nil || src == "" {
		return nil
	}
	f, err := dumps.Open(src)
	if err != nil {
		return fmt.Errorf("database dump %s: %w", src, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("database dump %s is not a regular file", src)
	}
	return out.copyFile(name, f, fi)
}

// NativeDBFile is a database dump's file name in the native layout.
func NativeDBFile(db Database) string {
	if db.Engine == "postgresql" {
		return db.Name + ".pg.sql"
	}
	return db.Name + ".sql"
}

const nativeReadme = `CocoPanel account backup: %[1]s
Created: %[2]s

account.json   Account settings: domains, mailboxes, forwarders, databases and
               their users, FTP accounts, SSH keys, the spam filter's allow and
               block lists, the settings and folder passwords of sites, mail
               filters and autoreplies, Git deployment, and the Node.js,
               Python, Rust and Laravel apps. Passwords are stored only as
               hashes; the environment variables of apps are stored as they
               were set.
home/          An exact copy of /home/%[1]s, the account's home folder.
               Websites are in their document roots (home/public_html) and
               mailboxes in home/mail/<domain>/<user>/, where they live on
               the server too.
databases/     One SQL dump per database: databases/<name>.sql
dns/           DNS zones in BIND format: dns/<domain>.zone, and the DNSSEC
               keys of signed zones: dns/<domain>.dnssec.json
ssl/           Certificates and keys: ssl/<domain>.crt and ssl/<domain>.key
cron.txt       Scheduled jobs in crontab format.

Restore it in CocoPanel (Backups > Restore). CocoPanel can also turn this
backup into a cPanel or DirectAdmin backup.

Keep this backup private: it contains private keys, password hashes and the
settings of your websites and apps.
`

func writeNative(out *tarOut, opt WriteOptions, home, dumps *os.Root) error {
	src := opt.Bundle
	top := src.Account + "/"
	if err := out.dir(top); err != nil {
		return err
	}
	// account.json holds settings only; zones, certificates and cron jobs
	// are plain files beside it.
	b := *src
	b.FormatVersion = FormatVersion
	b.SourceProduct = string(ProductNative)
	b.CreatedAt = opt.Now.Unix()
	b.DNSZones, b.DNSSEC, b.TLS, b.Cron, b.Warnings = nil, nil, nil, nil, nil
	b.Databases = append([]Database(nil), src.Databases...)
	for i := range b.Databases {
		b.Databases[i].Dump = ""
		if src.Databases[i].Dump != "" {
			b.Databases[i].Dump = "databases/" + NativeDBFile(b.Databases[i])
		}
	}
	manifest, err := json.MarshalIndent(&b, "", "  ")
	if err != nil {
		return err
	}
	// account.json comes first so a reader recognizes the format at once.
	if err := out.data(top+"account.json", string(manifest)+"\n", 0o600); err != nil {
		return err
	}
	readme := fmt.Sprintf(nativeReadme, src.Account, opt.Now.UTC().Format("2006-01-02 15:04 MST"))
	if err := out.data(top+"README.txt", readme, 0o644); err != nil {
		return err
	}
	for _, z := range src.DNSZones {
		if err := out.data(top+"dns/"+z.Domain+".zone", z.Zone, 0o644); err != nil {
			return err
		}
	}
	// Private keys, like ssl/<domain>.key: whoever reads them can sign
	// answers for the zone.
	for _, z := range src.DNSSEC {
		if err := migration.CheckDNSSECKeys(z.Keys); err != nil {
			out.stats.warn("the DNSSEC keys of %s are left out: %v", z.Domain, err)
			continue
		}
		raw, err := json.MarshalIndent(migration.DNSSECKeyFile{Keys: z.Keys}, "", "  ")
		if err != nil {
			return err
		}
		if err := out.data(top+"dns/"+z.Domain+".dnssec.json", string(raw)+"\n", 0o600); err != nil {
			return err
		}
	}
	for _, t := range src.TLS {
		if err := out.data(top+"ssl/"+t.Domain+".crt", t.CertPEM, 0o644); err != nil {
			return err
		}
		if err := out.data(top+"ssl/"+t.Domain+".key", t.KeyPEM, 0o600); err != nil {
			return err
		}
		if t.ChainPEM != "" {
			if err := out.data(top+"ssl/"+t.Domain+".chain.crt", t.ChainPEM, 0o644); err != nil {
				return err
			}
		}
	}
	if len(src.Cron) > 0 {
		if err := out.data(top+"cron.txt", strings.Join(src.Cron, "\n")+"\n", 0o644); err != nil {
			return err
		}
	}
	for _, db := range src.Databases {
		if err := addDump(out, dumps, db.Dump, top+"databases/"+NativeDBFile(db)); err != nil {
			return err
		}
	}
	if home != nil {
		excl := append(append([]string(nil), DefaultExcludes...), opt.Exclude...)
		// home/ mirrors /home/<account> one to one, mail included.
		fi, err := home.Stat(".")
		if err != nil {
			fi = nil
		}
		if err := out.dirAs(top+"home", fi); err != nil {
			return err
		}
		if err := out.walkHome(home, ".", func(rel string, _ bool) (string, bool) {
			return top + "home/" + rel, !excluded(rel, excl)
		}); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeCPanel(out *tarOut, opt WriteOptions, home, dumps *os.Root) error {
	b := opt.Bundle
	for _, w := range b.noPlaceIn("cPanel") {
		out.stats.warn("%s", w)
	}
	top := "cpmove-" + b.Account + "/"
	if err := out.dir(top); err != nil {
		return err
	}
	meta := renderCPanelMeta(b, cpanelReal)
	for _, k := range sortedKeys(meta) {
		if err := out.data(top+k, meta[k], 0o600); err != nil {
			return err
		}
	}
	for _, db := range b.Databases {
		if db.Engine != "mysql" {
			out.stats.warn("PostgreSQL database %s is not included in the cPanel format", db.Name)
			continue
		}
		if err := addDump(out, dumps, db.Dump, top+"mysql/"+db.Name+".sql"); err != nil {
			return err
		}
	}
	if home != nil {
		excl := append(append([]string(nil), DefaultExcludes...), opt.Exclude...)
		if err := out.walkHome(home, ".", func(rel string, _ bool) (string, bool) {
			if excluded(rel, excl) {
				return "", false
			}
			// Mailbox metadata was rendered from the account above.
			if _, ok := meta["homedir/"+rel]; ok {
				return "", false
			}
			return top + "homedir/" + rel, true
		}); err != nil {
			return err
		}
	}
	return nil
}

func writeDirectAdmin(out *tarOut, opt WriteOptions, home, dumps *os.Root) error {
	b := opt.Bundle
	for _, w := range b.noPlaceIn("DirectAdmin") {
		out.stats.warn("%s", w)
	}
	owner := b.Owner
	if owner == "" {
		owner = "admin"
	}
	files := map[string]string{}
	var uc strings.Builder
	fmt.Fprintf(&uc, "username=%s\ndomain=%s\ncreator=%s\npackage=%s\nemail=%s\nsuspended=%s\nssh=%s\n",
		b.Account, b.PrimaryDomain, owner, b.Plan, b.ContactEmail, yesNo(b.Suspended), onOff(b.Shell == "jailed"))
	if b.QuotaMiB > 0 {
		fmt.Fprintf(&uc, "quota=%d\n", b.QuotaMiB)
	}
	if b.PHPVersion != "" {
		fmt.Fprintf(&uc, "php1_release=%s\n", b.PHPVersion)
	}
	files["backup/user.conf"] = uc.String()
	if b.PasswordHash != "" {
		files["backup/user.passwd"] = b.Account + ":" + b.PasswordHash + "\n"
	}

	// Main and addon domains become DirectAdmin domains; aliases and
	// redirects become pointers; subdomains stay under their parent.
	docroots := map[string]string{} // home docroot -> archive public_html
	var list []string
	parentOf := func(name string) string {
		best := ""
		for _, d := range b.Domains {
			if (d.Kind == KindMain || d.Kind == KindAddon) && strings.HasSuffix(name, "."+d.Name) && len(d.Name) > len(best) {
				best = d.Name
			}
		}
		return best
	}
	for _, d := range b.Domains {
		switch d.Kind {
		case KindMain, KindAddon:
			if d.Kind == KindAddon {
				list = append(list, d.Name)
			}
			files["backup/"+d.Name+"/domain.conf"] = fmt.Sprintf("domain=%s\nforce_ssl=%s\nphp1_release=%s\n", d.Name, yesNo(d.ForceHTTPS), d.PHPVersion)
			if _, taken := docroots[d.DocrootRel]; !taken {
				docroots[d.DocrootRel] = "domains/" + d.Name + "/public_html"
			}
		case KindSubdomain:
			if parent := parentOf(d.Name); parent != "" {
				label := strings.TrimSuffix(d.Name, "."+parent)
				files["backup/"+parent+"/subdomain.list"] += label + "\n"
			}
		case KindAlias, KindRedirect:
			parent := b.PrimaryDomain
			for _, p := range b.Domains {
				if (p.Kind == KindMain || p.Kind == KindAddon) && p.DocrootRel == d.DocrootRel {
					parent = p.Name
					break
				}
			}
			typ := "alias"
			if d.Kind == KindRedirect {
				typ = "pointer"
			}
			files["backup/"+parent+"/domain.pointers"] += d.Name + "=type=" + typ + "\n"
		}
	}
	files["backup/domains.list"] = strings.Join(append([]string{b.PrimaryDomain}, list...), "\n") + "\n"
	for _, z := range b.DNSZones {
		files["backup/"+z.Domain+"/"+z.Domain+".db"] = z.Zone
	}
	for _, t := range b.TLS {
		files["backup/"+t.Domain+"/domain.cert"] = t.CertPEM
		files["backup/"+t.Domain+"/domain.key"] = t.KeyPEM
		if t.ChainPEM != "" {
			files["backup/"+t.Domain+"/domain.cacert"] = t.ChainPEM
		}
	}
	for _, m := range b.Mailboxes {
		local, dom, _ := strings.Cut(m.Address, "@")
		files["backup/"+dom+"/email/passwd"] += local + ":" + m.PasswordHash + "\n"
		if m.QuotaMiB > 0 {
			files["backup/"+dom+"/email/quota"] += fmt.Sprintf("%s=%d\n", local, m.QuotaMiB)
		}
	}
	for _, fw := range b.Forwarders {
		local, dom, _ := strings.Cut(fw.Source, "@")
		if local == "" {
			local = "*"
		}
		files["backup/"+dom+"/email/aliases"] += local + ":" + strings.Join(fw.Destinations, ",") + "\n"
	}
	for _, a := range b.FTP {
		p := "/home/" + b.Account
		if a.DirRel != "." && a.DirRel != "" {
			p += "/" + a.DirRel
		}
		files["backup/"+b.PrimaryDomain+"/ftp.passwd"] += a.Login + "=passwd=" + a.PasswordHash + "&path=" + p + "\n"
	}
	for _, db := range b.Databases {
		if db.Engine != "mysql" {
			out.stats.warn("PostgreSQL database %s is not included in the DirectAdmin format", db.Name)
			continue
		}
		var sb strings.Builder
		sb.WriteString("accesshosts=0=localhost\n")
		for _, u := range db.Users {
			fmt.Fprintf(&sb, "%s=alter_priv=Y&create_priv=Y&delete_priv=Y&drop_priv=Y&index_priv=Y&insert_priv=Y&lock_tables_priv=Y&select_priv=Y&update_priv=Y&passwd=%s\n", u.Name, u.PasswordHash)
		}
		files["backup/"+db.Name+".conf"] = sb.String()
	}
	if len(b.Cron) > 0 {
		var sb strings.Builder
		for i, c := range b.Cron {
			fmt.Fprintf(&sb, "%d=%s\n", i+1, c)
		}
		files["backup/crontab.conf"] = sb.String()
	}
	if len(b.SSHKeys) > 0 {
		files["backup/ssh_keys"] = strings.Join(b.SSHKeys, "\n") + "\n"
	}
	for _, k := range sortedKeys(files) {
		if err := out.data(k, files[k], 0o600); err != nil {
			return err
		}
	}
	for _, db := range b.Databases {
		if db.Engine == "mysql" {
			if err := addDump(out, dumps, db.Dump, "backup/"+db.Name+".sql"); err != nil {
				return err
			}
		}
	}
	if home == nil {
		return nil
	}

	excl := append(append([]string(nil), DefaultExcludes...), opt.Exclude...)
	// Document roots go to domains/<domain>/public_html.
	roots := make([]string, 0, len(docroots))
	for r := range docroots {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	for _, r := range roots {
		dest := docroots[r]
		if err := out.walkHome(home, r, func(rel string, _ bool) (string, bool) {
			if excluded(rel, excl) {
				return "", false
			}
			// A document root inside this one belongs to its own domain.
			for _, other := range roots {
				if other != r && (rel == other || strings.HasPrefix(rel, other+"/")) {
					return "", false
				}
			}
			return dest + strings.TrimPrefix(rel, r), true
		}); err != nil {
			return err
		}
	}
	// Mail: mail/<domain>/<user>/... -> imap/<domain>/<user>/Maildir/...
	if err := out.walkHome(home, "mail", func(rel string, _ bool) (string, bool) {
		parts := strings.Split(rel, "/")
		switch len(parts) {
		case 1:
			return "imap", true
		case 2:
			return "imap/" + parts[1], true
		}
		return path.Join(append([]string{"imap", parts[1], parts[2], "Maildir"}, parts[3:]...)...), true
	}); err != nil {
		return err
	}

	// Everything else goes into backup/home.tar.gz, which DirectAdmin
	// restores into the home directory.
	tmp, err := os.CreateTemp(out.tmpDir, "coco-da-home-*.tar.gz")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	gz, err := gzip.NewWriterLevel(tmp, gzip.DefaultCompression)
	if err != nil {
		return err
	}
	inner := &tarOut{t: tar.NewWriter(gz), stats: &WriteStats{}, now: out.now, tmpDir: out.tmpDir}
	if err := inner.walkHome(home, ".", func(rel string, dir bool) (string, bool) {
		if excluded(rel, excl) || rel == "mail" || strings.HasPrefix(rel, "mail/") {
			return "", false
		}
		for _, r := range roots {
			if rel == r || strings.HasPrefix(rel, r+"/") {
				return "", false
			}
		}
		return rel, true
	}); err != nil {
		return err
	}
	if err := inner.t.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	out.stats.Files += inner.stats.Files
	out.stats.Skipped += inner.stats.Skipped
	out.stats.Warnings = append(out.stats.Warnings, inner.stats.Warnings...)
	fi, err := tmp.Stat()
	if err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return out.copyFile("backup/home.tar.gz", tmp, fi)
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func onOff(v bool) string {
	if v {
		return "ON"
	}
	return "OFF"
}
