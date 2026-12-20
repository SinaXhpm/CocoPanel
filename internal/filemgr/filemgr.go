// Package filemgr is the engine of the file manager: every operation on one
// hosting account's files. It runs as the account's own user, in the
// account's slice, and opens every path through os.Root at the account's
// home, so neither ".." nor a symbolic link can lead outside.
//
// Paths are relative to the home; a leading slash means the home itself.
// Failures are *Error values: a code for programs and a sentence for people.
package filemgr

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	readChunk = 512 << 10
	// maxListed is the most entries one List call returns; ask for the rest
	// with Offset.
	maxListed = 5_000
	// tmpPrefix starts the name of files being written. They are never
	// listed, and are renamed over their target once they are complete.
	tmpPrefix = ".adios-upload-"
)

// systemFolders are folders in the home the server itself needs: web server
// logs, temporary files and mailboxes. Deleting or renaming one would stop
// the account's sites or lose its mail, so only their contents can be.
var systemFolders = []string{"logs", "tmp", "mail"}

// Codes of *Error.
const (
	CodeNotFound    = "not-found"
	CodeExists      = "exists"
	CodeDenied      = "denied"
	CodeInvalid     = "invalid"
	CodeTooLarge    = "too-large"
	CodeNoSpace     = "no-space"
	CodeChanged     = "changed"
	CodeBusy        = "busy"
	CodeCancelled   = "cancelled"
	CodeUnsupported = "unsupported"
	CodeFailed      = "failed"
)

// Error is a failure with a code a program can act on and a message an
// account owner understands.
type Error struct {
	Code string `json:"code"`
	Msg  string `json:"error"`
}

func (e *Error) Error() string { return e.Msg }

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// ErrorCode returns an error's code, or "failed" for any other error.
func ErrorCode(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeFailed
}

// shown is a path as messages name it.
func shown(p string) string {
	if p == "." {
		return "the home folder"
	}
	return "/" + strings.ToValidUTF8(p, "\uFFFD")
}

// explain turns an error from the file system into an *Error about p.
func explain(err error, p string) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	name := shown(p)
	is := func(targets ...error) bool {
		return slices.ContainsFunc(targets, func(t error) bool { return errors.Is(err, t) })
	}
	switch {
	case is(context.Canceled):
		return fail(CodeCancelled, "stopped before it was finished")
	case is(context.DeadlineExceeded):
		return fail(CodeCancelled, "this took too long and was stopped")
	case is(syscall.ENOSPC, syscall.EDQUOT):
		return fail(CodeNoSpace, "your disk space or number of files is used up; delete something (also from the trash) and try again")
	case is(fs.ErrNotExist):
		return fail(CodeNotFound, "there is nothing at %s", name)
	case is(syscall.ENOTEMPTY):
		return fail(CodeExists, "%s is not empty", name)
	case is(fs.ErrExist):
		return fail(CodeExists, "%s already exists", name)
	case is(fs.ErrPermission):
		return fail(CodeDenied, "%s cannot be read or changed; check its permissions", name)
	case is(syscall.ENOTDIR):
		return fail(CodeInvalid, "part of %s is a file, not a folder", name)
	case is(syscall.EISDIR):
		return fail(CodeInvalid, "%s is a folder", name)
	case is(syscall.ENAMETOOLONG):
		return fail(CodeInvalid, "the name is too long")
	case is(syscall.ELOOP):
		return fail(CodeInvalid, "%s is a link that leads back to itself", name)
	case is(syscall.EROFS):
		return fail(CodeDenied, "%s is read-only", name)
	case strings.Contains(err.Error(), "path escapes from parent"):
		return fail(CodeDenied, "%s is a link out of your home folder, which the file manager does not follow", name)
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fail(CodeFailed, "%s: %v", name, err)
}

// Manager works on one account's home.
type Manager struct {
	root *os.Root
	// home is the absolute path of the home, for the trash's records.
	home string
	// limited: this is a folder of the home, for a Web Disk login that may
	// see nothing else.
	limited bool
}

// Open opens a home, given as an absolute path.
func Open(home string) (*Manager, error) {
	if !filepath.IsAbs(home) {
		return nil, errors.New("the home must be an absolute path")
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	return &Manager{root: root, home: path.Clean(filepath.ToSlash(home))}, nil
}

// Close releases the home.
func (m *Manager) Close() error { return m.root.Close() }

// Clean turns a path from a request into one under the home: leading
// slashes and "." are dropped, ".." cannot climb out, and "" is the home.
func Clean(p string) (string, error) {
	if strings.ContainsRune(p, 0) || len(p) > 4096 {
		return "", fail(CodeInvalid, "this is not a usable path")
	}
	r := strings.TrimPrefix(path.Clean("/"+p), "/")
	if r == "" {
		return ".", nil
	}
	return r, nil
}

// newName checks the last part of a path that is about to be created.
func newName(p string) error {
	if p == "." {
		return fail(CodeInvalid, "give a name")
	}
	name := path.Base(p)
	if len(name) > 255 {
		return fail(CodeInvalid, "the name is too long (at most 255 bytes)")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fail(CodeInvalid, "a name cannot hold line breaks or other control characters")
		}
	}
	return nil
}

// keepInPlace refuses to delete, rename or replace the home itself and the
// folders the server needs.
func (m *Manager) keepInPlace(p string) error {
	if p == "." {
		return fail(CodeInvalid, "the home folder itself cannot be deleted, moved or replaced")
	}
	if !m.limited && slices.Contains(systemFolders, p) {
		return fail(CodeDenied, "the server needs the folder /%s (mail, logs and temporary files); you can delete what is inside it", p)
	}
	return nil
}

// inside tells whether p is dir or lies below it.
func inside(p, dir string) bool {
	return dir == "." || p == dir || strings.HasPrefix(p, dir+"/")
}

// Entry is one file, folder or link.
type Entry struct {
	Name string `json:"name"`
	// RawB64 holds the name's bytes when they are not valid UTF-8 (files
	// from old systems); send them back as path_b64 to reach the file.
	RawB64 string `json:"raw_b64,omitempty"`
	Type   string `json:"type"` // file, dir, link or other
	Size   int64  `json:"size"`
	Mode   string `json:"mode"`
	MTime  int64  `json:"mtime"`
	MIME   string `json:"mime,omitempty"`
	// Target is where a link points; TargetType is what is there: file,
	// dir, other, or "" when it is missing or outside the home.
	Target     string `json:"target,omitempty"`
	TargetType string `json:"target_type,omitempty"`
}

func kind(m fs.FileMode) string {
	switch {
	case m.IsDir():
		return "dir"
	case m&fs.ModeSymlink != 0:
		return "link"
	case m.IsRegular():
		return "file"
	}
	return "other"
}

func modeString(m fs.FileMode) string { return fmt.Sprintf("%04o", m.Perm()) }

// webTypes are the types of files found in hosting accounts. The server's
// own list may be missing in the sandbox, and some of its answers are no
// use to an editor.
var webTypes = map[string]string{
	".php": "text/x-php", ".phtml": "text/x-php", ".html": "text/html", ".htm": "text/html",
	".css": "text/css", ".scss": "text/x-scss", ".js": "text/javascript", ".mjs": "text/javascript",
	".ts": "text/x-typescript", ".jsx": "text/javascript", ".tsx": "text/x-typescript", ".vue": "text/x-vue",
	".json": "application/json", ".xml": "application/xml", ".yml": "text/yaml", ".yaml": "text/yaml",
	".md": "text/markdown", ".txt": "text/plain", ".log": "text/plain", ".csv": "text/csv",
	".ini": "text/plain", ".conf": "text/plain", ".env": "text/plain", ".htaccess": "text/plain",
	".sql": "application/sql", ".sh": "text/x-shellscript", ".py": "text/x-python", ".rb": "text/x-ruby",
	".go": "text/x-go", ".rs": "text/x-rust", ".java": "text/x-java", ".c": "text/x-c", ".pl": "text/x-perl",
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
	".webp": "image/webp", ".avif": "image/avif", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".bmp": "image/bmp",
	".mp4": "video/mp4", ".webm": "video/webm", ".mov": "video/quicktime", ".mkv": "video/x-matroska",
	".mp3": "audio/mpeg", ".wav": "audio/wav", ".ogg": "audio/ogg", ".flac": "audio/flac",
	".pdf": "application/pdf", ".doc": "application/msword", ".xls": "application/vnd.ms-excel",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".zip":  "application/zip", ".gz": "application/gzip", ".tgz": "application/gzip", ".tar": "application/x-tar",
	".bz2": "application/x-bzip2", ".tbz2": "application/x-bzip2", ".zst": "application/zstd", ".xz": "application/x-xz",
	".7z": "application/x-7z-compressed", ".rar": "application/vnd.rar",
	".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
}

// TypeByName guesses a file's type from its name.
func TypeByName(name string) string {
	lower := strings.ToLower(name)
	if t, ok := webTypes[lower]; ok { // .env, .htaccess
		return t
	}
	ext := path.Ext(lower)
	if t, ok := webTypes[ext]; ok {
		return t
	}
	if t := mime.TypeByExtension(ext); t != "" {
		t, _, _ = strings.Cut(t, ";")
		return t
	}
	return "application/octet-stream"
}

func (m *Manager) entry(dir, name string, info fs.FileInfo) Entry {
	e := Entry{Name: name, Type: kind(info.Mode()), Size: info.Size(), Mode: modeString(info.Mode()), MTime: info.ModTime().Unix()}
	if !utf8.ValidString(name) {
		e.RawB64 = base64.StdEncoding.EncodeToString([]byte(name))
		e.Name = strings.ToValidUTF8(name, "\uFFFD")
	}
	switch e.Type {
	case "file":
		e.MIME = TypeByName(name)
	case "dir":
		e.Size = 0
	case "link":
		full := path.Join(dir, name)
		e.Target, _ = m.root.Readlink(full)
		if t, err := m.root.Stat(full); err == nil {
			e.TargetType = kind(t.Mode())
		}
	}
	return e
}

// ListOptions say which entries List returns, and in what order.
type ListOptions struct {
	Hidden  bool   // also names that start with a dot
	OnlyDir bool   // folders (and links to them) only, for a folder tree
	Sort    string // name (default), size, mtime or type
	Desc    bool
	Offset  int
	Limit   int // at most 5000, which is also the default
}

// Listing is one page of a folder.
type Listing struct {
	Path    string  `json:"path"`
	Entries []Entry `json:"entries"`
	// Total counts the folder's entries, HiddenCount those left out because
	// their name starts with a dot. Truncated: more follow at the offset
	// after this page.
	Total       int  `json:"total"`
	HiddenCount int  `json:"hidden"`
	Offset      int  `json:"offset"`
	Truncated   bool `json:"truncated"`
}

// List reads a folder: folders first, then files, in natural order ("img2"
// before "img10") unless asked otherwise.
func (m *Manager) List(p string, o ListOptions) (*Listing, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, err
	}
	switch o.Sort {
	case "":
		o.Sort = "name"
	case "name", "size", "mtime", "type":
	default:
		return nil, fail(CodeInvalid, "sort by name, size, mtime or type")
	}
	if o.Limit <= 0 || o.Limit > maxListed {
		o.Limit = maxListed
	}
	f, err := m.openDir(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	all, err := f.ReadDir(-1)
	if err != nil {
		return nil, explain(err, p)
	}
	out := &Listing{Path: p, Entries: []Entry{}, Offset: max(o.Offset, 0)}
	items := all[:0]
	for _, de := range all {
		name := de.Name()
		if strings.HasPrefix(name, tmpPrefix) || (o.OnlyDir && !de.IsDir() && !m.linkToDir(p, de)) {
			continue
		}
		if !o.Hidden && strings.HasPrefix(name, ".") {
			out.HiddenCount++
			continue
		}
		items = append(items, de)
	}
	out.Total = len(items)
	if o.Sort == "name" || o.Sort == "type" {
		// Nothing but the names is needed to order them, so only the page
		// asked for is looked at more closely: cache folders can hold
		// hundreds of thousands of files.
		slices.SortStableFunc(items, func(a, b fs.DirEntry) int {
			if c := dirsFirst(a.IsDir(), b.IsDir()); c != 0 {
				return c
			}
			c := 0
			if o.Sort == "type" {
				c = strings.Compare(strings.ToLower(path.Ext(a.Name())), strings.ToLower(path.Ext(b.Name())))
			}
			if c == 0 {
				c = NaturalCompare(a.Name(), b.Name())
			}
			if o.Desc {
				return -c
			}
			return c
		})
		for _, de := range page(items, out.Offset, o.Limit) {
			if info, err := de.Info(); err == nil { // else deleted meanwhile
				out.Entries = append(out.Entries, m.entry(p, de.Name(), info))
			}
		}
	} else {
		infos := make([]fs.FileInfo, 0, len(items))
		for _, de := range items {
			if info, err := de.Info(); err == nil {
				infos = append(infos, info)
			}
		}
		slices.SortStableFunc(infos, func(a, b fs.FileInfo) int {
			if c := dirsFirst(a.IsDir(), b.IsDir()); c != 0 {
				return c
			}
			c := 0
			if o.Sort == "size" && !a.IsDir() {
				c = cmpInt(a.Size(), b.Size())
			} else if o.Sort == "mtime" {
				c = a.ModTime().Compare(b.ModTime())
			}
			if c == 0 {
				return NaturalCompare(a.Name(), b.Name())
			}
			if o.Desc {
				return -c
			}
			return c
		})
		for _, info := range page(infos, out.Offset, o.Limit) {
			out.Entries = append(out.Entries, m.entry(p, info.Name(), info))
		}
	}
	out.Truncated = out.Offset+o.Limit < len(items)
	return out, nil
}

// openDir opens a folder, and refuses anything else before opening it.
func (m *Manager) openDir(p string) (*os.File, error) {
	info, err := m.root.Stat(p)
	if err != nil {
		return nil, explain(err, p)
	}
	if !info.IsDir() {
		return nil, fail(CodeInvalid, "%s is not a folder", shown(p))
	}
	f, err := m.root.Open(p)
	if err != nil {
		return nil, explain(err, p)
	}
	return f, nil
}

func (m *Manager) linkToDir(dir string, de fs.DirEntry) bool {
	if de.Type()&fs.ModeSymlink == 0 {
		return false
	}
	info, err := m.root.Stat(path.Join(dir, de.Name()))
	return err == nil && info.IsDir()
}

func page[T any](all []T, offset, limit int) []T {
	if offset >= len(all) {
		return nil
	}
	return all[offset:min(offset+limit, len(all))]
}

func dirsFirst(a, b bool) int {
	switch {
	case a && !b:
		return -1
	case b && !a:
		return 1
	}
	return 0
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// NaturalCompare orders names the way people do: without regard to case,
// and numbers by their value.
func NaturalCompare(a, b string) int {
	x, y := strings.ToLower(a), strings.ToLower(b)
	for x != "" && y != "" {
		if isDigit(x[0]) && isDigit(y[0]) {
			i, j := digits(x), digits(y)
			m, n := strings.TrimLeft(x[:i], "0"), strings.TrimLeft(y[:j], "0")
			if len(m) != len(n) {
				return cmpInt(int64(len(m)), int64(len(n)))
			}
			if c := strings.Compare(m, n); c != 0 {
				return c
			}
			x, y = x[i:], y[j:]
			continue
		}
		if x[0] != y[0] {
			return cmpInt(int64(x[0]), int64(y[0]))
		}
		x, y = x[1:], y[1:]
	}
	if c := cmpInt(int64(len(x)), int64(len(y))); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func digits(s string) int {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}

// Info describes one entry in more detail.
type Info struct {
	Path string `json:"path"`
	Entry
	// ETag changes with every change of a file; send it back when saving to
	// make sure nobody else changed the file meanwhile.
	ETag string `json:"etag,omitempty"`
	// Text says whether a file looks like text an editor can show.
	Text bool `json:"text,omitempty"`
	// Items counts what is directly inside a folder.
	Items int `json:"items,omitempty"`
}

// Info looks at one entry; a link is described itself, not its target.
func (m *Manager) Info(p string) (*Info, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, err
	}
	st, err := m.root.Lstat(p)
	if err != nil {
		return nil, explain(err, p)
	}
	out := &Info{Path: p, Entry: m.entry(path.Dir(p), path.Base(p), st)}
	switch out.Type {
	case "dir":
		if p == "." {
			out.Name = ""
		}
		if f, err := m.root.Open(p); err == nil {
			names, _ := f.Readdirnames(-1)
			out.Items = len(names)
			f.Close()
		}
	case "file":
		out.ETag = etag(st)
		if f, err := m.openFile(p); err == nil {
			out.Text = looksLikeText(f)
			f.Close()
		}
	}
	return out, nil
}

// etag identifies a version of a file by its size and modification time.
func etag(info fs.FileInfo) string {
	return `"` + strconv.FormatInt(info.ModTime().UnixNano(), 36) + "-" + strconv.FormatInt(info.Size(), 36) + `"`
}

// looksLikeText reads the start of a file and leaves it at the beginning.
func looksLikeText(f io.ReadSeeker) bool {
	buf := make([]byte, 8<<10)
	n, err := io.ReadFull(f, buf)
	_, _ = f.Seek(0, io.SeekStart)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	return !slices.Contains(buf[:n], 0)
}

// openFile opens a regular file for reading. Anything else is refused
// before it is opened: opening a named pipe would wait for its other end.
func (m *Manager) openFile(p string) (*os.File, error) {
	info, err := m.root.Stat(p)
	if err != nil {
		return nil, explain(err, p)
	}
	if info.IsDir() {
		return nil, fail(CodeInvalid, "%s is a folder", shown(p))
	}
	if !info.Mode().IsRegular() {
		return nil, fail(CodeInvalid, "%s is not an ordinary file", shown(p))
	}
	f, err := m.root.OpenFile(p, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil, explain(err, p)
	}
	// What was opened may no longer be what was looked at.
	if info, err = f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fail(CodeInvalid, "%s is not an ordinary file", shown(p))
	}
	return f, nil
}

// OpenContent opens a file to send it somewhere. The caller closes it.
func (m *Manager) OpenContent(p string) (*os.File, fs.FileInfo, string, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, nil, "", err
	}
	f, err := m.openFile(p)
	if err != nil {
		return nil, nil, "", err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, "", explain(err, p)
	}
	return f, info, etag(info), nil
}

// ReadPart is one piece of a file.
type ReadPart struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	Offset     int64  `json:"offset"`
	ContentB64 string `json:"content_b64"`
	EOF        bool   `json:"eof"`
	ETag       string `json:"etag"`
}

// Read returns up to 512 KiB of a file from an offset.
func (m *Manager) Read(p string, offset int64) (*ReadPart, error) {
	f, info, tag, err := m.OpenContent(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, _ = Clean(p)
	if offset < 0 || offset > info.Size() {
		return nil, fail(CodeInvalid, "offset past the end of the file")
	}
	buf := make([]byte, min(int64(readChunk), info.Size()-offset))
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, explain(err, p)
	}
	return &ReadPart{Path: p, Size: info.Size(), Offset: offset, ETag: tag,
		ContentB64: base64.StdEncoding.EncodeToString(buf[:n]), EOF: offset+int64(n) >= info.Size()}, nil
}

// ParseMode reads octal permissions such as 0644; "" gives def. Special
// bits (setuid, setgid, sticky) are refused.
func ParseMode(s string, def fs.FileMode) (fs.FileMode, error) {
	if s == "" {
		return def, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o777 {
		return 0, fail(CodeInvalid, "permissions are octal, such as 0644 or 0755")
	}
	return fs.FileMode(v), nil
}

// Mkdir makes a folder and the folders above it. With exclusive, anything
// already there is an error.
func (m *Manager) Mkdir(p string, mode fs.FileMode, exclusive bool) (string, error) {
	p, err := Clean(p)
	if err != nil {
		return "", err
	}
	if p == "." {
		return p, nil
	}
	if err := newName(p); err != nil {
		return "", err
	}
	if exclusive {
		if _, err := m.root.Lstat(p); err == nil {
			return "", fail(CodeExists, "%s already exists", shown(p))
		}
	}
	return p, explain(m.root.MkdirAll(p, mode), p)
}

// Link makes a symbolic link at p to something in the home. The link is
// relative, so it keeps working when the home is restored somewhere else.
func (m *Manager) Link(p, target string) (string, error) {
	p, err := Clean(p)
	if err != nil {
		return "", err
	}
	if target, err = Clean(target); err != nil {
		return "", err
	}
	if err := newName(p); err != nil {
		return "", err
	}
	if _, err := m.root.Lstat(target); err != nil {
		return "", explain(err, target)
	}
	to := relativeTo(p, target)
	return to, explain(m.root.Symlink(to, p), p)
}

// relativeTo is the way from the folder of p to target.
func relativeTo(p, target string) string {
	var from []string
	if d := path.Dir(p); d != "." {
		from = strings.Split(d, "/")
	}
	to := strings.Split(target, "/")
	if target == "." {
		to = nil
	}
	same := 0
	for same < len(from) && same < len(to) && from[same] == to[same] {
		same++
	}
	parts := append(slices.Repeat([]string{".."}, len(from)-same), to[same:]...)
	if len(parts) == 0 {
		return "."
	}
	return strings.Join(parts, "/")
}

// What to do when something with the same name is already there.
const (
	ConflictFail      = "fail"      // refuse (the default)
	ConflictOverwrite = "overwrite" // replace files; folders are merged
	ConflictSkip      = "skip"      // keep what is there
	ConflictRename    = "rename"    // store under a free name: "photo (1).jpg"
)

func checkConflict(c, def string) (string, error) {
	switch c {
	case "":
		return def, nil
	case ConflictFail, ConflictOverwrite, ConflictSkip, ConflictRename:
		return c, nil
	}
	return "", fail(CodeInvalid, "conflict must be fail, overwrite, skip or rename")
}

// splitExt splits a name before its extension, keeping .tar.gz together.
func splitExt(name string) (string, string) {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" { // .env
		return name, ""
	}
	if s := path.Ext(stem); strings.EqualFold(s, ".tar") && s != stem {
		return strings.TrimSuffix(stem, s), s + ext
	}
	return stem, ext
}

// freeName returns p, or p with a number before the extension when taken.
func (m *Manager) freeName(p string) (string, error) {
	if _, err := m.root.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return p, nil
	} else if err != nil {
		return "", explain(err, p)
	}
	stem, ext := splitExt(path.Base(p))
	for i := 1; i < 10_000; i++ {
		c := path.Join(path.Dir(p), numbered(stem, ext, i))
		if _, err := m.root.Lstat(c); errors.Is(err, fs.ErrNotExist) {
			return c, nil
		}
	}
	return "", fail(CodeExists, "%s already exists", shown(p))
}

func numbered(stem, ext string, i int) string { return fmt.Sprintf("%s (%d)%s", stem, i, ext) }

// Space is the room the account has, from its disk quota.
type Space struct {
	TotalBytes int64 `json:"total_bytes"`
	FreeBytes  int64 `json:"free_bytes"`
	TotalFiles int64 `json:"total_files"`
	FreeFiles  int64 `json:"free_files"`
}

// needRoom refuses work that cannot fit before it fills the account's
// space: a full account cannot take mail or keep its sites' sessions.
func (m *Manager) needRoom(bytes, files int64) error {
	s, ok := m.Space()
	if !ok {
		return nil
	}
	if bytes > s.FreeBytes {
		return fail(CodeNoSpace, "this needs %s, but only %s of your disk space is left", human(bytes), human(s.FreeBytes))
	}
	if files > s.FreeFiles {
		return fail(CodeNoSpace, "this needs %d files, but your plan has room for only %d more", files, s.FreeFiles)
	}
	return nil
}

// human writes a size for people.
func human(n int64) string {
	f, unit := float64(max(n, 0)), "B"
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if f < 1024 {
			break
		}
		f, unit = f/1024, u
	}
	if unit == "B" || f >= 100 {
		return fmt.Sprintf("%.0f %s", f, unit)
	}
	return fmt.Sprintf("%.1f %s", f, unit)
}

// saneTime keeps modification times from archives and clients within reason.
func saneTime(t time.Time) bool {
	return t.Unix() > 0 && t.Before(time.Now().Add(48*time.Hour))
}
