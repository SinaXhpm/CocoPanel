package filemgr

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"time"
)

// copyPiece is how much is copied between two looks at the context.
const copyPiece = 4 << 20

// copyCtx copies until in ends, the context does, or something fails.
func copyCtx(ctx context.Context, out io.Writer, in io.Reader, count func(int64)) (int64, error) {
	var n int64
	for {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		// CopyN hands two open files to the kernel, which copies without
		// moving the data through this process.
		k, err := io.CopyN(out, in, copyPiece)
		n += k
		if count != nil {
			count(k)
		}
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}

// source remembers an error of the sender, to tell it apart from one of
// the disk.
type source struct {
	r   io.Reader
	err error
}

func (s *source) Read(b []byte) (int, error) {
	n, err := s.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// tempFile makes a hidden file in dir, to be renamed into place once it is
// complete, so nobody ever sees half a file.
func (m *Manager) tempFile(dir string) (string, *os.File, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, err
	}
	p := path.Join(dir, tmpPrefix+hex.EncodeToString(b[:]))
	f, err := m.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", nil, explain(err, dir)
	}
	return p, f, nil
}

// place is where a file goes, once conflicts are settled.
type place struct {
	path string
	old  fs.FileInfo // what it replaces
	link bool        // through a link: the file it points to is rewritten
	skip bool
}

// settle decides where a file meant for p goes.
func (m *Manager) settle(p, conflict string) (place, error) {
	info, err := m.root.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return place{path: p}, nil
	}
	if err != nil {
		return place{}, explain(err, p)
	}
	switch conflict {
	case ConflictFail:
		return place{}, fail(CodeExists, "%s already exists", shown(p))
	case ConflictSkip:
		return place{path: p, skip: true}, nil
	case ConflictRename:
		free, err := m.freeName(p)
		return place{path: free}, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		t, err := m.root.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return place{path: p}, nil // a dead link is replaced
		}
		if err != nil {
			return place{}, explain(err, p)
		}
		if !t.Mode().IsRegular() {
			return place{}, fail(CodeExists, "%s leads to something that is not a file", shown(p))
		}
		return place{path: p, old: t, link: true}, nil
	}
	if info.IsDir() {
		return place{}, fail(CodeExists, "there is already a folder named %s", shown(p))
	}
	if !info.Mode().IsRegular() {
		return place{}, fail(CodeDenied, "%s is not an ordinary file", shown(p))
	}
	return place{path: p, old: info}, nil
}

// SaveOptions say how Save stores a file.
type SaveOptions struct {
	// Mode is octal permissions; "" keeps the replaced file's, or 0644.
	Mode string
	// Conflict is what to do with a file that is there; "" replaces it.
	Conflict string
	// IfMatch replaces only the version with this ETag, so two people
	// editing one file do not undo each other's work.
	IfMatch string
	// Parents makes missing folders above the file.
	Parents bool
	// MTime is the file's modification time in Unix seconds; 0 is now.
	MTime int64
	// Size is how much will arrive, when known; it must fit the quota.
	Size int64
}

// Saved is a stored file.
type Saved struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ETag    string `json:"etag,omitempty"`
	Created bool   `json:"created"`
	Skipped bool   `json:"skipped,omitempty"`
}

// prepare checks a save before any data is read.
func (m *Manager) prepare(p string, o SaveOptions) (place, fs.FileMode, error) {
	p, err := Clean(p)
	if err != nil {
		return place{}, 0, err
	}
	if err := newName(p); err != nil {
		return place{}, 0, err
	}
	conflict, err := checkConflict(o.Conflict, ConflictOverwrite)
	if err != nil {
		return place{}, 0, err
	}
	mode, err := ParseMode(o.Mode, 0o644)
	if err != nil {
		return place{}, 0, err
	}
	t, err := m.settle(p, conflict)
	if err != nil || t.skip {
		return t, 0, err
	}
	if t.old != nil && o.Mode == "" {
		mode = t.old.Mode().Perm()
	}
	if o.IfMatch != "" {
		if t.old == nil {
			return place{}, 0, fail(CodeChanged, "%s was deleted or renamed since you opened it", shown(p))
		}
		if etag(t.old) != o.IfMatch {
			return place{}, 0, fail(CodeChanged, "%s was changed by someone else since you opened it", shown(p))
		}
	}
	if o.Parents {
		if err := m.mkParents(t.path); err != nil {
			return place{}, 0, err
		}
	}
	return t, mode, nil
}

func (m *Manager) mkParents(p string) error {
	dir := path.Dir(p)
	if dir == "." {
		return nil
	}
	return explain(m.root.MkdirAll(dir, 0o755), dir)
}

// Save stores what in holds as the file p. The old file stays complete
// until the new one is, and keeps its permissions.
func (m *Manager) Save(ctx context.Context, p string, in io.Reader, o SaveOptions) (*Saved, error) {
	t, mode, err := m.prepare(p, o)
	if err != nil {
		return nil, err
	}
	if t.skip {
		return &Saved{Path: t.path, Skipped: true}, nil
	}
	if o.Size > 0 {
		if err := m.needRoom(o.Size, 1); err != nil {
			return nil, err
		}
	}
	src := &source{r: in}
	sent := func(err error) error {
		if src.err != nil {
			if fe := (*Error)(nil); errors.As(src.err, &fe) {
				return fe // such as a quota that is full
			}
			return fail(CodeCancelled, "the file did not arrive completely; send it again")
		}
		return explain(err, t.path)
	}
	if t.link {
		// Renaming over a link would replace the link, not its file.
		f, err := m.root.OpenFile(t.path, os.O_WRONLY|os.O_TRUNC|openNonblock, 0)
		if err != nil {
			return nil, explain(err, t.path)
		}
		n, err := copyCtx(ctx, f, src, nil)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, sent(err)
		}
		return m.saved(t, n)
	}
	tmp, f, err := m.tempFile(path.Dir(t.path))
	if err != nil {
		return nil, err
	}
	n, err := copyCtx(ctx, f, src, nil)
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = m.finish(tmp, t.path, o.MTime)
	}
	if err != nil {
		_ = m.root.Remove(tmp)
		return nil, sent(err)
	}
	return m.saved(t, n)
}

// finish puts a complete temporary file in its place.
func (m *Manager) finish(tmp, p string, mtime int64) error {
	if t := time.Unix(mtime, 0); mtime > 0 && saneTime(t) {
		if err := m.root.Chtimes(tmp, t, t); err != nil {
			return err
		}
	}
	return m.root.Rename(tmp, p)
}

func (m *Manager) saved(t place, n int64) (*Saved, error) {
	out := &Saved{Path: t.path, Size: n, Created: t.old == nil}
	if info, err := m.root.Stat(t.path); err == nil {
		out.Size, out.ETag = info.Size(), etag(info)
	}
	return out, nil
}

// Append adds data to the end of a file, making it when it is missing.
func (m *Manager) Append(p string, data []byte, mode string) (*Saved, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, err
	}
	if err := newName(p); err != nil {
		return nil, err
	}
	perm, err := ParseMode(mode, 0o644)
	if err != nil {
		return nil, err
	}
	t, err := m.settle(p, ConflictOverwrite) // never appends to a pipe
	if err != nil {
		return nil, err
	}
	f, err := m.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND|openNonblock, perm)
	if err != nil {
		return nil, explain(err, p)
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, explain(err, p)
	}
	return m.saved(t, 0)
}

// NewFile makes an empty file; something already there is an error.
func (m *Manager) NewFile(ctx context.Context, p, mode string) (*Saved, error) {
	return m.Save(ctx, p, bytes.NewReader(nil), SaveOptions{Mode: mode, Conflict: ConflictFail})
}

// Uploads in parts. A large file arrives in pieces, possibly over several
// connections and days, and grows in a private folder of the home, so it
// counts against the account's space from the start and never shows up in
// a site before it is complete.

const uploadDir = ".coco-uploads"

var partID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Part is how much of an upload has arrived.
type Part struct {
	ID string `json:"id"`
	// Received is -1 when there is no such upload.
	Received int64 `json:"received"`
}

func partPath(id string) (string, error) {
	if !partID.MatchString(id) {
		return "", fail(CodeInvalid, "no such upload")
	}
	return uploadDir + "/" + id, nil
}

// PartSize looks at an upload.
func (m *Manager) PartSize(id string) *Part {
	out := &Part{ID: id, Received: -1}
	if p, err := partPath(id); err == nil {
		if info, err := m.root.Lstat(p); err == nil && info.Mode().IsRegular() {
			out.Received = info.Size()
		}
	}
	return out
}

// StartPart begins an upload of size bytes to p. Whatever would stop it at
// the end is checked now: the name, a conflict, and the room it needs.
func (m *Manager) StartPart(id, p string, size int64, o SaveOptions) (*Part, error) {
	part, err := partPath(id)
	if err != nil {
		return nil, err
	}
	o.Parents = false // made at the end
	if _, _, err := m.prepare(p, o); err != nil {
		return nil, err
	}
	if err := m.needRoom(size, 1); err != nil {
		return nil, err
	}
	if err := m.root.MkdirAll(uploadDir, 0o700); err != nil {
		return nil, explain(err, uploadDir)
	}
	f, err := m.root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, explain(err, part)
	}
	return &Part{ID: id}, f.Close()
}

// WritePart adds a piece that starts at offset, which must be exactly what
// has arrived so far. A piece that does not arrive whole is dropped again.
func (m *Manager) WritePart(ctx context.Context, id string, offset int64, in io.Reader) (*Part, error) {
	part, err := partPath(id)
	if err != nil {
		return nil, err
	}
	have := m.PartSize(id)
	if have.Received < 0 {
		return nil, fail(CodeNotFound, "no such upload")
	}
	if offset != have.Received {
		return have, fail(CodeChanged, "continue from the bytes already received")
	}
	f, err := m.root.OpenFile(part, os.O_WRONLY, 0)
	if err != nil {
		return nil, explain(err, part)
	}
	src := &source{r: in}
	n, err := copyCtx(ctx, io.NewOffsetWriter(f, offset), src, nil)
	if err != nil {
		_ = f.Truncate(offset)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if src.err != nil {
		return have, fail(CodeCancelled, "this piece did not arrive completely; send it again")
	}
	if err != nil {
		return have, explain(err, part)
	}
	return &Part{ID: id, Received: offset + n}, nil
}

// FinishPart puts a complete upload of size bytes in its place.
func (m *Manager) FinishPart(id, p string, size int64, o SaveOptions) (*Saved, error) {
	part, err := partPath(id)
	if err != nil {
		return nil, err
	}
	have := m.PartSize(id)
	if have.Received < 0 {
		return nil, fail(CodeNotFound, "the uploaded data is gone; upload the file again")
	}
	if have.Received != size {
		return nil, fail(CodeInvalid, "the upload is not complete: %d of %d bytes", have.Received, size)
	}
	t, mode, err := m.prepare(p, o)
	if err != nil {
		return nil, err
	}
	if t.skip {
		return &Saved{Path: t.path, Skipped: true}, m.DropPart(id)
	}
	if t.link {
		// Through a link: rewrite the file it points to.
		f, err := m.openFile(part)
		if err != nil {
			return nil, err
		}
		defer m.DropPart(id)
		defer f.Close()
		return m.Save(context.Background(), p, f, o)
	}
	if err := m.root.Chmod(part, mode); err != nil {
		return nil, explain(err, part)
	}
	// The file is as new as its upload, not as its first piece.
	if o.MTime == 0 {
		o.MTime = time.Now().Unix()
	}
	if err := m.finish(part, t.path, o.MTime); err != nil {
		return nil, explain(err, t.path)
	}
	_ = m.root.Remove(uploadDir) // when it was the last one
	return m.saved(t, size)
}

// DropPart forgets an upload and its data.
func (m *Manager) DropPart(id string) error {
	part, err := partPath(id)
	if err != nil {
		return err
	}
	if err := m.root.Remove(part); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return explain(err, part)
	}
	_ = m.root.Remove(uploadDir)
	return nil
}
