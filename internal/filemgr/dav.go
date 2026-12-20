package filemgr

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/webdav"
)

// WebDAV (cPanel's Web Disk): the home, or one folder of it, as a network
// drive in Windows, macOS, Linux and phones. The protocol is the Go
// project's golang.org/x/net/webdav; this file gives it the account's
// files. The panel has checked the login and passes the request on with
// its original address, so the addresses in answers are right.

const (
	// DavHeader marks a WebDAV request from the panel.
	DavHeader = "X-Adios-Dav"
	// DavFolderHeader is the folder of the home the login is limited to.
	DavFolderHeader = "X-Adios-Folder"
	// davLockTime is the longest a lock lasts without being refreshed. The
	// service stays up while a lock is held.
	davLockTime = time.Hour
)

type davServer struct {
	m     *Manager
	locks *davLocks
}

func (d *davServer) init(m *Manager) {
	d.m, d.locks = m, &davLocks{LockSystem: webdav.NewMemLS(), until: map[string]time.Time{}}
}

func (d *davServer) locked() bool { return d.locks != nil && d.locks.held() }

func (d *davServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	folder, err := Clean(r.Header.Get(DavFolderHeader))
	if err != nil {
		http.Error(w, "no such folder", http.StatusNotFound)
		return
	}
	m := d.m
	if folder != "." {
		// A root of its own: links cannot lead out of the folder either.
		sub, err := d.m.root.OpenRoot(folder)
		if err != nil {
			http.Error(w, "the folder of this Web Disk login no longer exists", http.StatusNotFound)
			return
		}
		defer sub.Close()
		m = &Manager{root: sub, home: d.m.home + "/" + folder, limited: true}
	}
	if r.Method == "PROPFIND" && r.Header.Get("Depth") != "0" && r.Header.Get("Depth") != "1" {
		// Listing a whole home in one answer helps nobody (RFC 4918, 9.1).
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>`)
		return
	}
	if r.Method == "LOCK" {
		// Clients that ask for a lock without an end get an hour, and
		// refresh it.
		if t := r.Header.Get("Timeout"); !strings.HasPrefix(t, "Second-") || len(t) > len("Second-3600") || (len(t) == len("Second-3600") && t > "Second-3600") {
			r.Header.Set("Timeout", "Second-3600")
		}
	}
	if r.Method == http.MethodPut && r.ContentLength > 0 {
		// Better now than after most of the file has been sent.
		if err := d.m.needRoom(r.ContentLength, 1); err != nil {
			http.Error(w, err.Error(), StatusOf(ErrorCode(err)))
			return
		}
	}
	st := &davState{}
	h := webdav.Handler{FileSystem: &davFS{m: m, st: st}, LockSystem: &folderLocks{d.locks, folder}}
	h.ServeHTTP(&davReply{ResponseWriter: w, st: st}, r.WithContext(r.Context()))
}

// davState remembers why an operation failed. The library answers most
// failures with 404 or 405, which tells people nothing about a full disk.
type davState struct {
	mu     sync.Mutex
	status int
}

func (s *davState) note(err error) {
	code := 0
	switch {
	case err == nil:
		return
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT), errIs(err, CodeNoSpace):
		code = http.StatusInsufficientStorage
	case errors.Is(err, fs.ErrPermission), errIs(err, CodeDenied), errIs(err, CodeInvalid):
		code = http.StatusForbidden
	case errIs(err, CodeExists):
		code = http.StatusConflict
	default:
		return
	}
	s.mu.Lock()
	s.status = code
	s.mu.Unlock()
}

func errIs(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// davReply puts the real reason into a failed request's answer.
type davReply struct {
	http.ResponseWriter
	st   *davState
	said bool
}

func (w *davReply) WriteHeader(status int) {
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusInternalServerError {
		w.st.mu.Lock()
		if w.st.status != 0 {
			status = w.st.status
			w.said = true
		}
		w.st.mu.Unlock()
	}
	w.ResponseWriter.WriteHeader(status)
	if w.said {
		_, _ = io.WriteString(w.ResponseWriter, davReasons[status])
	}
}

// Write drops the library's own words when a better reason was given.
func (w *davReply) Write(b []byte) (int, error) {
	if w.said {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

var davReasons = map[int]string{
	http.StatusInsufficientStorage: "there is no disk space left in this account",
	http.StatusForbidden:           "this is not allowed here",
	http.StatusConflict:            "something with this name is in the way",
}

func (w *davReply) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// davFS is the account's files for the library. It wants errors of the os
// package, not *Error.
type davFS struct {
	m  *Manager
	st *davState
}

func (d *davFS) osError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	d.st.note(err)
	var e *Error
	if errors.As(err, &e) {
		switch e.Code {
		case CodeNotFound:
			err = fs.ErrNotExist
		case CodeExists:
			err = fs.ErrExist
		case CodeDenied, CodeInvalid:
			err = fs.ErrPermission
		case CodeNoSpace:
			err = syscall.ENOSPC
		}
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

func (d *davFS) clean(name string) (string, error) {
	p, err := Clean(name)
	if err == nil && strings.HasPrefix(path.Base(p), tmpPrefix) {
		err = fail(CodeNotFound, "no such file")
	}
	return p, err
}

func (d *davFS) Mkdir(_ context.Context, name string, _ os.FileMode) error {
	p, err := d.clean(name)
	if err == nil {
		err = newName(p)
	}
	if err == nil {
		err = d.m.root.Mkdir(p, 0o755)
	}
	return d.osError("mkdir", name, err)
}

func (d *davFS) RemoveAll(ctx context.Context, name string) error {
	p, err := d.clean(name)
	if err == nil {
		if err = d.m.keepInPlace(p); err == nil {
			err = d.m.removeTree(ctx, p, nil)
		}
	}
	return d.osError("remove", name, err)
}

func (d *davFS) Rename(_ context.Context, oldName, newNameArg string) error {
	from, err := d.clean(oldName)
	if err != nil {
		return d.osError("rename", oldName, err)
	}
	to, err := d.clean(newNameArg)
	if err == nil {
		err = errors.Join(newName(to), d.m.keepInPlace(from), d.m.keepInPlace(to))
	}
	if err == nil {
		err = d.m.root.Rename(from, to)
	}
	return d.osError("rename", newNameArg, err)
}

func (d *davFS) Stat(_ context.Context, name string) (os.FileInfo, error) {
	p, err := d.clean(name)
	if err != nil {
		return nil, d.osError("stat", name, err)
	}
	info, err := d.m.root.Stat(p)
	if err != nil {
		return nil, d.osError("stat", name, err)
	}
	return davInfo{info}, nil
}

func (d *davFS) OpenFile(_ context.Context, name string, flag int, _ os.FileMode) (webdav.File, error) {
	p, err := d.clean(name)
	if err != nil {
		return nil, d.osError("open", name, err)
	}
	if flag&os.O_CREATE != 0 {
		w, err := d.create(p)
		if err != nil {
			return nil, d.osError("open", name, err)
		}
		return w, nil
	}
	info, err := d.m.root.Stat(p)
	if err != nil {
		return nil, d.osError("open", name, err)
	}
	out := &davFile{fs: d, path: p, info: davInfo{info}}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return out, nil // a pipe or socket: it can be listed, not read
	}
	if out.f, err = d.m.root.OpenFile(p, os.O_RDONLY|openNonblock, 0); err != nil {
		return nil, d.osError("open", name, err)
	}
	return out, nil
}

// davInfo gives the library a file's type and version without opening it.
type davInfo struct{ fs.FileInfo }

func (i davInfo) ContentType(context.Context) (string, error) { return TypeByName(i.Name()), nil }
func (i davInfo) ETag(context.Context) (string, error)        { return etag(i.FileInfo), nil }

// davFile is a file or folder open for reading.
type davFile struct {
	fs   *davFS
	path string
	f    *os.File // nil for a pipe or socket
	info davInfo
}

func (f *davFile) Stat() (fs.FileInfo, error) { return f.info, nil }

func (f *davFile) Close() error {
	if f.f == nil {
		return nil
	}
	return f.f.Close()
}

func (f *davFile) Read(b []byte) (int, error) {
	if f.f == nil {
		return 0, io.EOF
	}
	return f.f.Read(b)
}

func (f *davFile) Seek(offset int64, whence int) (int64, error) {
	if f.f == nil {
		return 0, nil
	}
	return f.f.Seek(offset, whence)
}

func (f *davFile) Write([]byte) (int, error) { return 0, fs.ErrPermission }

func (f *davFile) Readdir(n int) ([]fs.FileInfo, error) {
	if f.f == nil {
		return nil, fs.ErrInvalid
	}
	all, err := f.f.Readdir(n)
	out := make([]fs.FileInfo, 0, len(all))
	for _, info := range all {
		if !strings.HasPrefix(info.Name(), tmpPrefix) {
			out = append(out, davInfo{info})
		}
	}
	return out, err
}

const microsoftNS = "urn:schemas-microsoft-com:"

// DeadProps: no properties beyond the standard ones are kept.
func (f *davFile) DeadProps() (map[xml.Name]webdav.Property, error) { return nil, nil }

// Patch accepts the file times Windows sends after each copy, which keeps
// the modification time, and refuses any other property.
func (f *davFile) Patch(patches []webdav.Proppatch) ([]webdav.Propstat, error) {
	ok, refused := webdav.Propstat{Status: http.StatusOK}, webdav.Propstat{Status: http.StatusForbidden}
	for _, p := range patches {
		for _, prop := range p.Props {
			name := webdav.Property{XMLName: prop.XMLName}
			if prop.XMLName.Space != microsoftNS {
				refused.Props = append(refused.Props, name)
				continue
			}
			if prop.XMLName.Local == "Win32LastModifiedTime" && !p.Remove {
				if t, err := http.ParseTime(strings.TrimSpace(string(prop.InnerXML))); err == nil && saneTime(t) {
					_ = f.fs.m.root.Chtimes(f.path, t, t)
				}
			}
			ok.Props = append(ok.Props, name)
		}
	}
	var out []webdav.Propstat
	for _, s := range []webdav.Propstat{ok, refused} {
		if len(s.Props) > 0 {
			out = append(out, s)
		}
	}
	return out, nil
}

// davWriter is a file being stored. It becomes visible when it is
// complete; a broken connection leaves the old file as it was.
type davWriter struct {
	fs     *davFS
	t      place
	tmp    string // "" when it is written in place, through a link
	f      *os.File
	mode   fs.FileMode
	failed bool
}

func (d *davFS) create(p string) (*davWriter, error) {
	if err := newName(p); err != nil {
		return nil, err
	}
	t, err := d.m.settle(p, ConflictOverwrite)
	if err != nil {
		return nil, err
	}
	w := &davWriter{fs: d, t: t, mode: 0o644}
	if t.old != nil {
		w.mode = t.old.Mode().Perm()
	}
	if t.link {
		w.f, err = d.m.root.OpenFile(p, os.O_WRONLY|os.O_TRUNC|openNonblock, 0)
		return w, err
	}
	// Without its folder the answer must be "conflict", which the library
	// gives when the error says that something does not exist.
	if _, err := d.m.root.Stat(path.Dir(p)); err != nil {
		return nil, err
	}
	w.tmp, w.f, err = d.m.tempFile(path.Dir(p))
	return w, err
}

func (w *davWriter) Write(b []byte) (int, error) {
	n, err := w.f.Write(b)
	if err != nil {
		w.failed = true
		w.fs.st.note(err)
	}
	return n, err
}

// ReadFrom copies the request's body, and sees when the client is gone.
func (w *davWriter) ReadFrom(r io.Reader) (int64, error) {
	n, err := io.Copy(struct{ io.Writer }{w}, r)
	if err != nil {
		w.failed = true
	}
	return n, err
}

func (w *davWriter) Stat() (fs.FileInfo, error) {
	info, err := w.f.Stat()
	if err != nil {
		return nil, err
	}
	return davInfo{info}, nil
}

func (w *davWriter) Close() error {
	err := w.f.Chmod(w.mode)
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	if w.tmp == "" {
		return err
	}
	if err == nil && !w.failed {
		if err = w.fs.m.root.Rename(w.tmp, w.t.path); err == nil {
			return nil
		}
	}
	w.fs.st.note(err)
	_ = w.fs.m.root.Remove(w.tmp)
	return err
}

func (w *davWriter) Read([]byte) (int, error)           { return 0, io.EOF }
func (w *davWriter) Seek(int64, int) (int64, error)     { return 0, nil }
func (w *davWriter) Readdir(int) ([]fs.FileInfo, error) { return nil, fs.ErrInvalid }

// davLocks remembers until when locks are held, so the service does not
// stop, and lose them, while somebody has a file open.
type davLocks struct {
	webdav.LockSystem
	mu    sync.Mutex
	until map[string]time.Time
}

func (l *davLocks) held() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for token, t := range l.until {
		if now.After(t) {
			delete(l.until, token)
		}
	}
	return len(l.until) > 0
}

func (l *davLocks) set(token string, t time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t.IsZero() {
		delete(l.until, token)
	} else {
		l.until[token] = t
	}
}

func capped(d time.Duration) time.Duration {
	if d < 0 || d > davLockTime {
		return davLockTime
	}
	return d
}

func (l *davLocks) Create(now time.Time, details webdav.LockDetails) (string, error) {
	details.Duration = capped(details.Duration)
	token, err := l.LockSystem.Create(now, details)
	if err == nil {
		l.set(token, now.Add(details.Duration))
	}
	return token, err
}

func (l *davLocks) Refresh(now time.Time, token string, d time.Duration) (webdav.LockDetails, error) {
	details, err := l.LockSystem.Refresh(now, token, capped(d))
	if err == nil {
		l.set(token, now.Add(capped(d)))
	}
	return details, err
}

func (l *davLocks) Unlock(now time.Time, token string) error {
	err := l.LockSystem.Unlock(now, token)
	if err == nil {
		l.set(token, time.Time{})
	}
	return err
}

// folderLocks names locks by their place in the home, so two logins with
// different folders respect each other's locks.
type folderLocks struct {
	*davLocks
	folder string
}

func (l *folderLocks) full(name string) string {
	if name == "" || l.folder == "." {
		return name
	}
	return path.Join("/"+l.folder, name)
}

func (l *folderLocks) Confirm(now time.Time, name0, name1 string, conditions ...webdav.Condition) (func(), error) {
	return l.davLocks.Confirm(now, l.full(name0), l.full(name1), conditions...)
}

func (l *folderLocks) Create(now time.Time, details webdav.LockDetails) (string, error) {
	details.Root = l.full(details.Root)
	return l.davLocks.Create(now, details)
}

func (l *folderLocks) Refresh(now time.Time, token string, d time.Duration) (webdav.LockDetails, error) {
	details, err := l.davLocks.Refresh(now, token, d)
	if l.folder != "." {
		details.Root = "/" + strings.TrimPrefix(strings.TrimPrefix(details.Root, "/"+l.folder), "/")
	}
	return details, err
}
