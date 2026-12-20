package filemgr

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/flate"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

const (
	// What an archive may unpack to. The account's quota is usually far
	// smaller; this stops archive bombs on plans without one.
	maxUnpackedFiles = 1_000_000
	maxUnpackedBytes = 100 << 30
	// maxUndo is how many new files are remembered to remove them again
	// when unpacking fails.
	maxUndo = 200_000
	// maxArchiveList is how many members ListArchive returns.
	maxArchiveList = 10_000
)

// Archive formats, as their usual name ending.
var archiveEndings = []struct{ ending, format string }{
	{".tar.gz", "tar.gz"}, {".tgz", "tar.gz"}, {".tar.zst", "tar.zst"}, {".tzst", "tar.zst"}, {".tar", "tar"}, {".zip", "zip"},
}

func formatByName(name string) string {
	lower := strings.ToLower(name)
	for _, e := range archiveEndings {
		if strings.HasSuffix(lower, e.ending) {
			return e.format
		}
	}
	return ""
}

// packed are file types that do not get smaller; zip stores them as they
// are, which saves the account's CPU time.
func packed(name string) bool {
	t := TypeByName(name)
	return strings.HasPrefix(t, "video/") || strings.HasPrefix(t, "audio/") || strings.HasPrefix(t, "font/woff") ||
		slices.Contains([]string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "application/zip",
			"application/gzip", "application/zstd", "application/x-bzip2", "application/x-xz", "application/x-7z-compressed",
			"application/vnd.rar", "application/pdf"}, t)
}

// packer writes one member after another into an archive.
type packer interface {
	// add writes a member. body is nil for folders and links.
	add(name string, info fs.FileInfo, link string, body io.Reader) error
	close() error
}

type zipPacker struct{ w *zip.Writer }

func newZipPacker(out io.Writer) *zipPacker {
	w := zip.NewWriter(out)
	w.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) { return flate.NewWriter(out, 5) })
	return &zipPacker{w}
}

func (z *zipPacker) add(name string, info fs.FileInfo, link string, body io.Reader) error {
	h, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	h.Name, h.Method = name, zip.Deflate
	if info.IsDir() {
		h.Name, h.Method = name+"/", zip.Store
	} else if packed(name) || link != "" {
		h.Method = zip.Store
	}
	w, err := z.w.CreateHeader(h)
	if err != nil || info.IsDir() {
		return err
	}
	if link != "" {
		// As Info-ZIP does: the link's text is the member's content.
		_, err = io.WriteString(w, link)
		return err
	}
	_, err = io.Copy(w, body)
	return err
}

func (z *zipPacker) close() error { return z.w.Close() }

type tarPacker struct {
	w   *tar.Writer
	end func() error
}

func (t *tarPacker) add(name string, info fs.FileInfo, link string, body io.Reader) error {
	h, err := tar.FileInfoHeader(info, link)
	if err != nil {
		return err
	}
	h.Name = name
	if info.IsDir() {
		h.Name += "/"
	}
	// The account's number and name mean nothing elsewhere.
	h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
	h.Format = tar.FormatPAX
	h.AccessTime, h.ChangeTime = time.Time{}, time.Time{}
	h.ModTime = h.ModTime.Truncate(time.Second)
	if err := t.w.WriteHeader(h); err != nil || body == nil {
		return err
	}
	// A file that grows while it is read must not break the archive.
	n, err := io.Copy(t.w, io.LimitReader(body, h.Size))
	if err == nil && n < h.Size {
		_, err = io.CopyN(t.w, zeros{}, h.Size-n)
	}
	return err
}

func (t *tarPacker) close() error {
	err := t.w.Close()
	if t.end != nil {
		if cerr := t.end(); err == nil {
			err = cerr
		}
	}
	return err
}

// zeros fills what is missing of a file that shrank while it was read.
type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

func newPacker(format string, out io.Writer) (packer, error) {
	switch format {
	case "zip":
		return newZipPacker(out), nil
	case "tar":
		return &tarPacker{w: tar.NewWriter(out)}, nil
	case "tar.gz":
		gz, err := gzip.NewWriterLevel(out, 5)
		if err != nil {
			return nil, err
		}
		return &tarPacker{w: tar.NewWriter(gz), end: gz.Close}, nil
	case "tar.zst":
		z, err := zstd.NewWriter(out, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1<<20))
		if err != nil {
			return nil, err
		}
		return &tarPacker{w: tar.NewWriter(z), end: z.Close}, nil
	}
	return nil, fail(CodeUnsupported, "archives can be .zip, .tar, .tar.gz or .tar.zst")
}

// PackOptions say what goes into an archive.
type PackOptions struct {
	Sources []string
	// To is the archive to make; its ending decides the format unless
	// Format does (zip, tar, tar.gz or tar.zst).
	To       string
	Format   string
	Conflict string // "" refuses when To is taken
	// Exclude leaves out files and folders with these names; * and ? are
	// wildcards.
	Exclude []string
}

// Packed is a finished archive.
type Packed struct {
	Archive string `json:"archive"`
	Files   int64  `json:"files"`
	Size    int64  `json:"size"`
	Skipped int64  `json:"skipped"`
}

func checkPatterns(patterns []string) error {
	if len(patterns) > 100 {
		return fail(CodeInvalid, "leave out at most 100 names")
	}
	for _, p := range patterns {
		if _, err := path.Match(p, "x"); err != nil || p == "" {
			return fail(CodeInvalid, "%q is not a usable name pattern", p)
		}
	}
	return nil
}

func matchesAny(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		ok, _ := path.Match(p, name)
		return ok
	})
}

// pack writes the sources into an archive, each under its own name at the
// top. It leaves out what cannot be in an archive, and the archive itself.
func (m *Manager) pack(ctx context.Context, sources, exclude []string, self string, w packer, prog *Progress) (files, skipped int64, err error) {
	taken := map[string]bool{}
	for _, src := range sources {
		top := path.Base(src)
		if src == "." {
			top = "home"
		}
		stem, ext := splitExt(top)
		for i := 1; taken[top]; i++ {
			top = numbered(stem, ext, i)
		}
		taken[top] = true
		err = m.walk(ctx, src, func(p string, info fs.FileInfo) error {
			if p == self || strings.HasPrefix(path.Base(p), tmpPrefix) {
				return nil
			}
			if p != src && (matchesAny(exclude, path.Base(p)) || p == trashDir || p == uploadDir) {
				if info.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			name := path.Join(top, strings.TrimPrefix(p, src))
			if src == "." && p != "." {
				name = path.Join(top, p)
			}
			switch {
			case info.IsDir():
				err = w.add(name, info, "", nil)
			case info.Mode()&fs.ModeSymlink != 0:
				target, lerr := m.root.Readlink(p)
				if lerr != nil {
					return explain(lerr, p)
				}
				err = w.add(name, info, target, nil)
			case info.Mode().IsRegular():
				f, ferr := m.openFile(p)
				if ferr != nil {
					if ErrorCode(ferr) == CodeNotFound {
						return nil // deleted meanwhile
					}
					return ferr
				}
				if now, serr := f.Stat(); serr == nil {
					info = now
				}
				err = w.add(name, info, "", &counted{ctx: ctx, r: f, prog: prog})
				f.Close()
				files++
			default:
				skipped++
				return nil
			}
			prog.add(1, 0)
			return explain(err, p)
		})
		if err != nil {
			return files, skipped, err
		}
	}
	return files, skipped, nil
}

// counted reads for a job: it counts, and stops when the job does.
type counted struct {
	ctx  context.Context
	r    io.Reader
	prog *Progress
}

func (c *counted) Read(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(b)
	c.prog.add(0, int64(n))
	return n, err
}

// Compress makes an archive of files and folders.
func (m *Manager) Compress(ctx context.Context, o PackOptions, prog *Progress) (*Packed, error) {
	sources, err := cleanAll(o.Sources)
	if err != nil {
		return nil, err
	}
	for _, p := range sources {
		if _, err := m.root.Lstat(p); err != nil {
			return nil, explain(err, p)
		}
	}
	if err := checkPatterns(o.Exclude); err != nil {
		return nil, err
	}
	to, err := Clean(o.To)
	if err != nil {
		return nil, err
	}
	if err := newName(to); err != nil {
		return nil, err
	}
	format := o.Format
	if format == "" {
		if format = formatByName(to); format == "" {
			return nil, fail(CodeInvalid, "the archive's name must end in .zip, .tar, .tar.gz or .tar.zst")
		}
	}
	conflict, err := checkConflict(o.Conflict, ConflictFail)
	if err != nil {
		return nil, err
	}
	t, err := m.settle(to, conflict)
	if err != nil {
		return nil, err
	}
	if t.skip {
		return &Packed{Archive: t.path}, nil
	}
	if files, bytes, err := m.measure(ctx, sources); err == nil {
		prog.expect(files, bytes)
	} else if ctx.Err() != nil {
		return nil, err
	}
	tmp, f, err := m.tempFile(path.Dir(t.path))
	if err != nil {
		return nil, err
	}
	out := &Packed{Archive: t.path}
	w, err := newPacker(format, f)
	if err == nil {
		out.Files, out.Skipped, err = m.pack(ctx, sources, o.Exclude, t.path, w, prog)
		if cerr := w.close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = f.Chmod(0o644)
	}
	if info, serr := f.Stat(); serr == nil {
		out.Size = info.Size()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = m.root.Rename(tmp, t.path)
	}
	if err != nil {
		_ = m.root.Remove(tmp)
		return nil, explain(err, t.path)
	}
	return out, nil
}

// SendZip writes files and folders as one zip, to download them.
func (m *Manager) SendZip(ctx context.Context, paths []string, out io.Writer) error {
	w := newZipPacker(out)
	if _, _, err := m.pack(ctx, paths, nil, "", w, nil); err != nil {
		return err
	}
	return w.close()
}

// CheckSources cleans paths and makes sure each exists, before a download
// starts and an error could no longer be sent.
func (m *Manager) CheckSources(paths []string) ([]string, error) {
	all, err := cleanAll(paths)
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		if _, err := m.root.Lstat(p); err != nil {
			return nil, explain(err, p)
		}
	}
	return all, nil
}

// member is one file, folder or link in an archive.
type member struct {
	name  string
	mode  fs.FileMode
	size  int64 // as the archive says
	mtime time.Time
	link  string // the target of a symbolic link
	hard  string // the member a hard link repeats
	body  io.Reader
}

// members calls f for every member of an archive. The format is told by
// the content, not the name. total, when not nil, is called first for
// archives that say up front what they hold.
func (m *Manager) members(ctx context.Context, p string, prog *Progress, total func(files, bytes int64) error, f func(*member) error) error {
	af, err := m.openFile(p)
	if err != nil {
		return err
	}
	defer af.Close()
	info, err := af.Stat()
	if err != nil {
		return explain(err, p)
	}
	head := make([]byte, 6)
	n, _ := io.ReadFull(af, head)
	head = head[:n]
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return explain(err, p)
	}
	prog.expect(0, info.Size())
	damaged := func(err error) error {
		var e *Error
		if err == nil || errors.As(err, &e) || ctx.Err() != nil || ErrorCode(explain(err, p)) != CodeFailed {
			return explain(err, p)
		}
		return fail(CodeInvalid, "%s is damaged or not complete (%v)", shown(p), err)
	}
	if bytes.HasPrefix(head, []byte("PK")) {
		zr, err := zip.NewReader(af, info.Size())
		if err != nil {
			return damaged(err)
		}
		zr.RegisterDecompressor(zip.Deflate, func(r io.Reader) io.ReadCloser { return flate.NewReader(r) })
		if total != nil {
			var files, bytes int64
			for _, zf := range zr.File {
				files++
				bytes += int64(min(zf.UncompressedSize64, 1<<50))
			}
			if err := total(files, bytes); err != nil {
				return err
			}
		}
		for _, zf := range zr.File {
			if err := ctx.Err(); err != nil {
				return explain(err, p)
			}
			if zf.Flags&1 != 0 {
				return fail(CodeUnsupported, "archives with a password cannot be opened here; unpack them on your computer")
			}
			if err := zipMember(zf, f); err != nil {
				return damaged(err)
			}
			prog.add(0, int64(zf.CompressedSize64))
		}
		return nil
	}
	body, done, err := unpacked(head, &counted{ctx: ctx, r: af, prog: prog})
	if err != nil {
		return damaged(err)
	}
	defer done()
	in := bufio.NewReaderSize(body, 64<<10)
	start, err := in.Peek(512)
	if err != nil && len(start) == 0 {
		return damaged(err)
	}
	if !isTar(start) {
		ending := path.Ext(p)
		if !slices.Contains([]string{".gz", ".bz2", ".zst"}, strings.ToLower(ending)) {
			return fail(CodeUnsupported, "only .zip, .tar, .tar.gz, .tar.bz2 and .tar.zst archives can be opened")
		}
		// One packed file: backup.sql.gz holds backup.sql.
		return damaged(f(&member{name: strings.TrimSuffix(path.Base(p), ending), mode: 0o644, size: -1, mtime: info.ModTime(), body: in}))
	}
	tr := tar.NewReader(in)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return damaged(err)
		}
		t := &member{name: h.Name, mode: fs.FileMode(h.Mode).Perm(), size: h.Size, mtime: h.ModTime}
		switch h.Typeflag {
		case tar.TypeReg:
			t.body = tr
		case tar.TypeDir:
			t.mode |= fs.ModeDir
		case tar.TypeSymlink:
			t.mode, t.link = fs.ModeSymlink, h.Linkname
		case tar.TypeLink:
			t.hard = h.Linkname
		case tar.TypeXGlobalHeader:
			continue
		default:
			t.mode |= fs.ModeDevice
		}
		if err := f(t); err != nil {
			return damaged(err)
		}
	}
}

func zipMember(zf *zip.File, f func(*member) error) error {
	// Old Windows programs write folders with backslashes.
	t := &member{name: strings.ReplaceAll(zf.Name, `\`, "/"), mode: zf.Mode(), size: int64(zf.UncompressedSize64), mtime: zf.Modified}
	if t.mode.IsDir() || strings.HasSuffix(t.name, "/") {
		t.mode |= fs.ModeDir
		return f(t)
	}
	r, err := zf.Open()
	if err != nil {
		if errors.Is(err, zip.ErrAlgorithm) {
			return fail(CodeUnsupported, "%q is packed in a way that cannot be opened here", zf.Name)
		}
		return err
	}
	defer r.Close()
	if t.mode&fs.ModeSymlink != 0 {
		raw, err := io.ReadAll(io.LimitReader(r, 4096))
		if err != nil {
			return err
		}
		t.link = string(raw)
		return f(t)
	}
	if t.mode.Perm() == 0 {
		t.mode |= 0o644
	}
	t.body = r
	return f(t)
}

// unpacked undoes the compression around an archive.
func unpacked(head []byte, r io.Reader) (io.Reader, func(), error) {
	is := func(magic string) bool { return bytes.HasPrefix(head, []byte(magic)) }
	switch {
	case is("\x1f\x8b"):
		gz, err := gzip.NewReader(r)
		return gz, func() {}, err
	case is("BZh"):
		return bzip2.NewReader(r), func() {}, nil
	case is("\x28\xb5\x2f\xfd"):
		z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(128<<20))
		if err != nil {
			return nil, nil, err
		}
		return z, z.Close, nil
	case is("\xfd7zXZ"), is("7z\xbc\xaf"), is("Rar!"):
		return nil, nil, fail(CodeUnsupported, "RAR, 7z and xz archives cannot be opened here; use .zip or .tar.gz, or unpack it over SSH")
	}
	return r, func() {}, nil
}

// isTar checks a tar header's checksum.
func isTar(b []byte) bool {
	if len(b) < 512 {
		return false
	}
	var want, sum int64
	for _, c := range bytes.Trim(b[148:156], " \x00") {
		if c < '0' || c > '7' {
			return false
		}
		want = want*8 + int64(c-'0')
	}
	for i, c := range b[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
	}
	return sum == want && want > 8*32
}

// ArchiveEntry is one line of an archive's contents.
type ArchiveEntry struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
}

// ArchiveListing is what an archive holds.
type ArchiveListing struct {
	Entries   []ArchiveEntry `json:"entries"`
	Files     int64          `json:"files"`
	Bytes     int64          `json:"bytes"`
	Truncated bool           `json:"truncated"`
}

// ListArchive looks into an archive without unpacking it.
func (m *Manager) ListArchive(ctx context.Context, p string, prog *Progress) (*ArchiveListing, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, err
	}
	out := &ArchiveListing{Entries: []ArchiveEntry{}}
	err = m.members(ctx, p, prog, nil, func(t *member) error {
		e := ArchiveEntry{Name: strings.ToValidUTF8(t.name, "\uFFFD"), Type: kind(t.mode), Size: max(t.size, 0)}
		if !t.mtime.IsZero() {
			e.MTime = t.mtime.Unix()
		}
		if e.Type == "file" {
			out.Files++
			out.Bytes += e.Size
		} else {
			e.Size = 0
		}
		if len(out.Entries) < maxArchiveList {
			out.Entries = append(out.Entries, e)
		} else {
			out.Truncated = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Unpacked is what Extract did.
type Unpacked struct {
	To      string `json:"to"`
	Files   int64  `json:"files"`
	Bytes   int64  `json:"bytes"`
	Skipped int64  `json:"skipped"`
}

// unpacking is one Extract at work.
type unpacking struct {
	m        *Manager
	ctx      context.Context
	dir      string
	conflict string
	res      *Unpacked
	count    int64             // members so far
	made     []string          // new files and folders, to remove them after a failure
	dirs     map[string]bool   // folders known to be there
	links    map[string]string // links to make at the end
	times    map[string]time.Time
}

// Extract unpacks an archive into the folder dir. Every member lands
// inside dir, whatever its name says. Symbolic links are made last, and
// only those that stay inside dir, so nothing is written through them.
// Conflict overwrite (the default) replaces files, skip keeps them, rename
// unpacks into a new folder, and fail refuses before writing anything.
func (m *Manager) Extract(ctx context.Context, p, dir, conflict string, prog *Progress) (*Unpacked, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, err
	}
	if dir, err = Clean(dir); err != nil {
		return nil, err
	}
	if conflict, err = checkConflict(conflict, ConflictOverwrite); err != nil {
		return nil, err
	}
	u := &unpacking{m: m, ctx: ctx, conflict: conflict, res: &Unpacked{}, dirs: map[string]bool{".": true},
		links: map[string]string{}, times: map[string]time.Time{}}
	switch conflict {
	case ConflictRename:
		if dir == "." {
			stem, _ := splitExt(path.Base(p))
			dir = stem
		}
		if dir, err = m.freeName(dir); err != nil {
			return nil, err
		}
	case ConflictFail:
		err = m.members(ctx, p, nil, nil, func(t *member) error {
			target, err := u.target(dir, t.name)
			if err != nil || target == dir || t.mode.IsDir() {
				return err
			}
			if _, err := m.root.Lstat(target); err == nil {
				return fail(CodeExists, "%s already exists", shown(target))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	u.dir, u.res.To = dir, dir
	if err = u.folder(dir); err == nil {
		err = m.members(ctx, p, prog, m.roomFor, u.add)
	}
	if err == nil {
		err = u.finish()
	}
	if err != nil {
		u.undo()
		return nil, err
	}
	return u.res, nil
}

func (m *Manager) roomFor(files, bytes int64) error {
	if files > maxUnpackedFiles || bytes > maxUnpackedBytes {
		return fail(CodeTooLarge, "this archive unpacks to more than %d files or %s", maxUnpackedFiles, human(maxUnpackedBytes))
	}
	return m.needRoom(bytes, files)
}

// target is where a member goes: its name is cleaned against dir, so
// "../../x" lands at dir/x.
func (u *unpacking) target(dir, name string) (string, error) {
	r, err := Clean(strings.ReplaceAll(name, "\x00", ""))
	if err != nil {
		return "", err
	}
	if r == "." {
		return dir, nil
	}
	return path.Join(dir, r), nil
}

// folder makes a folder and those above it, remembering the new ones.
func (u *unpacking) folder(dir string) error {
	if u.dirs[dir] {
		return nil
	}
	info, err := u.m.root.Stat(dir)
	switch {
	case err == nil && info.IsDir():
	case err == nil:
		return fail(CodeExists, "%s is a file, where the archive has a folder", shown(dir))
	case errors.Is(err, fs.ErrNotExist):
		if err := u.folder(path.Dir(dir)); err != nil {
			return err
		}
		if err := u.m.root.Mkdir(dir, 0o755); err != nil {
			return explain(err, dir)
		}
		u.note(dir)
	default:
		return explain(err, dir)
	}
	u.dirs[dir] = true
	return nil
}

func (u *unpacking) note(p string) {
	if len(u.made) < maxUndo {
		u.made = append(u.made, p)
	}
}

func (u *unpacking) add(t *member) error {
	if err := u.ctx.Err(); err != nil {
		return explain(err, t.name)
	}
	if u.count++; u.count > maxUnpackedFiles {
		return fail(CodeTooLarge, "this archive unpacks to more than %d files", maxUnpackedFiles)
	}
	target, err := u.target(u.dir, t.name)
	if err != nil || target == u.dir {
		return err
	}
	if t.mode.IsDir() {
		if err := u.folder(target); err != nil {
			return err
		}
		u.times[target] = t.mtime
		return nil
	}
	if err := u.folder(path.Dir(target)); err != nil {
		return err
	}
	if t.link != "" {
		u.links[target] = t.link
		return nil
	}
	body := t.body
	if t.hard != "" {
		// The same content as an earlier member.
		first, err := u.target(u.dir, t.hard)
		if err != nil {
			return err
		}
		f, err := u.m.openFile(first)
		if err != nil {
			u.res.Skipped++
			return nil
		}
		defer f.Close()
		body = f
	}
	if body == nil || !t.mode.IsRegular() {
		u.res.Skipped++ // devices and the like are never made
		return nil
	}
	there, err := u.m.root.Lstat(target)
	if err == nil && u.conflict == ConflictSkip {
		u.res.Skipped++
		return nil
	}
	if err == nil && there.IsDir() {
		return fail(CodeExists, "%s is a folder, where the archive has a file", shown(target))
	}
	mode := t.mode.Perm()&0o755 | 0o600
	tmp := target
	var f *os.File
	if err == nil {
		// The old file stays until the new one is complete. A link there
		// is replaced, not followed.
		if tmp, f, err = u.m.tempFile(path.Dir(target)); err == nil {
			err = f.Chmod(mode)
		}
	} else if f, err = u.m.root.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode); err == nil {
		u.note(target)
	}
	if err != nil {
		return explain(err, target)
	}
	n, err := copyCtx(u.ctx, f, io.LimitReader(body, maxUnpackedBytes-u.res.Bytes+1), nil)
	u.res.Bytes += n
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && u.res.Bytes > maxUnpackedBytes {
		err = fail(CodeTooLarge, "this archive unpacks to more than %s", human(maxUnpackedBytes))
	}
	if err == nil && saneTime(t.mtime) {
		_ = u.m.root.Chtimes(tmp, t.mtime, t.mtime)
	}
	if err == nil && tmp != target {
		err = u.m.root.Rename(tmp, target)
	}
	if err != nil {
		if tmp != target {
			_ = u.m.root.Remove(tmp)
		}
		var pe *fs.PathError
		if errors.As(err, &pe) || u.ctx.Err() != nil {
			return explain(err, target)
		}
		return err // of the archive: members says it is damaged
	}
	u.res.Files++
	return nil
}

// staysInside tells whether a link at p to target stays in dir. ".." may
// only come first: after the name of a folder that is itself a link, it
// would lead somewhere else than it seems.
func staysInside(p, target, dir string) bool {
	if target == "" || path.IsAbs(target) || strings.ContainsRune(target, 0) {
		return false
	}
	down := false
	for _, seg := range strings.Split(target, "/") {
		if seg == ".." && down {
			return false
		}
		down = down || (seg != ".." && seg != "." && seg != "")
	}
	end := path.Join(path.Dir(p), target)
	return end != ".." && !strings.HasPrefix(end, "../") && inside(end, dir)
}

// finish makes the links and sets the folders' times.
func (u *unpacking) finish() error {
	for at, to := range u.links {
		// A link out of the folder could show private files on a site.
		if _, err := u.m.root.Lstat(at); err == nil || !staysInside(at, to, u.dir) {
			u.res.Skipped++
			continue
		}
		if err := u.m.root.Symlink(to, at); err != nil {
			return explain(err, at)
		}
		u.note(at)
		u.res.Files++
	}
	for dir, t := range u.times {
		if saneTime(t) {
			_ = u.m.root.Chtimes(dir, t, t)
		}
	}
	return nil
}

// undo removes what a failed Extract made, the newest first.
func (u *unpacking) undo() {
	for _, p := range slices.Backward(u.made) {
		_ = u.m.root.Remove(p)
	}
}
