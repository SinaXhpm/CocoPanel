package filemgr

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"sync/atomic"
	"syscall"
)

// Progress counts a job's work. Another goroutine may read it at any time;
// a nil Progress counts nothing.
type Progress struct {
	files, bytes, totalFiles, totalBytes atomic.Int64
}

func (p *Progress) add(files, bytes int64) {
	if p != nil {
		p.files.Add(files)
		p.bytes.Add(bytes)
	}
}

func (p *Progress) expect(files, bytes int64) {
	if p != nil {
		p.totalFiles.Store(files)
		p.totalBytes.Store(bytes)
	}
}

// measure adds up what trees hold: files, folders and links, and the space
// the files take.
func (m *Manager) measure(ctx context.Context, paths []string) (count, bytes int64, err error) {
	for _, p := range paths {
		err = m.walk(ctx, p, func(_ string, info fs.FileInfo) error {
			count++
			if info.Mode().IsRegular() {
				bytes += diskBytes(info)
			}
			return nil
		})
		if err != nil {
			return count, bytes, err
		}
	}
	return count, bytes, nil
}

// walk calls f for p and everything below it, folders before what they
// hold. Links are not followed. Folders that cannot be read are passed
// over. f may return fs.SkipDir for a folder.
func (m *Manager) walk(ctx context.Context, p string, f func(p string, info fs.FileInfo) error) error {
	if err := ctx.Err(); err != nil {
		return explain(err, p)
	}
	info, err := m.root.Lstat(p)
	if err != nil {
		return explain(err, p)
	}
	return m.walkInto(ctx, p, info, f)
}

func (m *Manager) walkInto(ctx context.Context, p string, info fs.FileInfo, f func(string, fs.FileInfo) error) error {
	if err := f(p, info); err != nil {
		if errors.Is(err, fs.SkipDir) && info.IsDir() {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}
	entries, err := m.readDir(p)
	if err != nil {
		return nil
	}
	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return explain(err, p)
		}
		child, err := de.Info()
		if err != nil {
			continue // gone meanwhile
		}
		if err := m.walkInto(ctx, path.Join(p, de.Name()), child, f); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) readDir(p string) ([]fs.DirEntry, error) {
	d, err := m.root.Open(p)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.ReadDir(-1)
}

// TransferOptions say what Copy and Move move where.
type TransferOptions struct {
	Sources []string
	// To is the folder the sources go into. With one source and Into off,
	// it may also be the new path itself.
	To       string
	Into     bool
	Conflict string // "" refuses when something is in the way
}

// TransferResult is what Copy and Move did.
type TransferResult struct {
	// To is where each source is now; "" when it was skipped.
	To      []string `json:"to"`
	Files   int64    `json:"files"`
	Bytes   int64    `json:"bytes"`
	Skipped int64    `json:"skipped"`
}

type transfer struct {
	m        *Manager
	ctx      context.Context
	conflict string
	prog     *Progress
	res      *TransferResult
	// made is the folder a copy creates. Reached again as part of the
	// source (through a link), it is left out, or the copy would not end.
	made fs.FileInfo
}

// step is one source and where it goes.
type step struct{ from, to string }

// plan settles every destination before anything is touched, so a conflict
// leaves nothing half done.
func (m *Manager) plan(o TransferOptions, moving bool) ([]step, string, error) {
	conflict, err := checkConflict(o.Conflict, ConflictFail)
	if err != nil {
		return nil, "", err
	}
	sources, err := cleanAll(o.Sources)
	if err != nil {
		return nil, "", err
	}
	to, err := Clean(o.To)
	if err != nil {
		return nil, "", err
	}
	info, err := m.root.Stat(to)
	into := err == nil && info.IsDir()
	if o.Into || len(sources) > 1 {
		if err != nil {
			return nil, "", explain(err, to)
		}
		if !into {
			return nil, "", fail(CodeInvalid, "%s is not a folder", shown(to))
		}
	}
	if !into {
		if err := newName(to); err != nil {
			return nil, "", err
		}
		if p, err := m.root.Stat(path.Dir(to)); err != nil || !p.IsDir() {
			return nil, "", fail(CodeNotFound, "there is no folder %s", shown(path.Dir(to)))
		}
	}
	taken := map[string]bool{}
	steps := make([]step, 0, len(sources))
	for _, src := range sources {
		if moving {
			if err := m.keepInPlace(src); err != nil {
				return nil, "", err
			}
		}
		from, err := m.root.Lstat(src)
		if err != nil {
			return nil, "", explain(err, src)
		}
		dst := to
		if into {
			name := path.Base(src)
			if src == "." {
				name = "home"
			}
			dst = path.Join(to, name)
		}
		if dst == src {
			if moving {
				return nil, "", fail(CodeInvalid, "%s is already there", shown(src))
			}
			if conflict == ConflictOverwrite {
				return nil, "", fail(CodeInvalid, "%s cannot be copied onto itself", shown(src))
			}
		} else if from.IsDir() && inside(dst, src) {
			return nil, "", fail(CodeInvalid, "a folder cannot be copied or moved into itself")
		}
		there, err := m.root.Lstat(dst)
		switch {
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return nil, "", explain(err, dst)
		case err != nil && !taken[dst]: // free
		case conflict == ConflictRename:
			if dst, err = m.freeNameBut(dst, taken); err != nil {
				return nil, "", err
			}
		case conflict == ConflictFail:
			return nil, "", fail(CodeExists, "%s already exists", shown(dst))
		case conflict == ConflictSkip && !(from.IsDir() && there != nil && there.IsDir()):
			dst = ""
		case taken[dst]:
			return nil, "", fail(CodeExists, "two of the chosen items are named %s", path.Base(dst))
		default:
			if moving {
				if err := m.keepInPlace(dst); err != nil && !there.IsDir() {
					return nil, "", err
				}
			}
			if from.IsDir() != there.IsDir() {
				return nil, "", fail(CodeExists, "%s is a %s and cannot be replaced by a %s", shown(dst), word(there), word(from))
			}
		}
		if dst != "" {
			taken[dst] = true
		}
		steps = append(steps, step{src, dst})
	}
	return steps, conflict, nil
}

func word(info fs.FileInfo) string {
	if info.IsDir() {
		return "folder"
	}
	return "file"
}

// freeNameBut is freeName, also avoiding names other sources take.
func (m *Manager) freeNameBut(p string, taken map[string]bool) (string, error) {
	if !taken[p] {
		free, err := m.freeName(p)
		if err != nil || !taken[free] {
			return free, err
		}
	}
	stem, ext := splitExt(path.Base(p))
	for i := 1; i < 10_000; i++ {
		c := path.Join(path.Dir(p), numbered(stem, ext, i))
		if taken[c] {
			continue
		}
		if _, err := m.root.Lstat(c); errors.Is(err, fs.ErrNotExist) {
			return c, nil
		}
	}
	return "", fail(CodeExists, "%s already exists", shown(p))
}

// cleanAll cleans a list of paths and leaves out repeated ones and those
// inside another one of the list.
func cleanAll(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, fail(CodeInvalid, "choose at least one file or folder")
	}
	if len(paths) > 10_000 {
		return nil, fail(CodeInvalid, "choose at most 10000 items at a time")
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		c, err := Clean(p)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	set := map[string]bool{}
	for _, p := range out {
		set[p] = true
	}
	covered := func(p string) bool {
		for d := path.Dir(p); p != "."; p, d = d, path.Dir(d) {
			if set[d] {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	return slices.DeleteFunc(out, func(p string) bool {
		if seen[p] || covered(p) {
			return true
		}
		seen[p] = true
		return false
	}), nil
}

// Copy copies files and whole folders, with permissions, times and links.
// When it fails or is stopped, what it had made is removed again.
func (m *Manager) Copy(ctx context.Context, o TransferOptions, prog *Progress) (*TransferResult, error) {
	steps, conflict, err := m.plan(o, false)
	if err != nil {
		return nil, err
	}
	var sources []string
	for _, s := range steps {
		if s.to != "" {
			sources = append(sources, s.from)
		}
	}
	files, bytes, err := m.measure(ctx, sources)
	if err != nil {
		return nil, err
	}
	if err := m.needRoom(bytes, files); err != nil {
		return nil, err
	}
	prog.expect(files, bytes)
	t := &transfer{m: m, ctx: ctx, conflict: conflict, prog: prog, res: &TransferResult{To: []string{}}}
	for _, s := range steps {
		if s.to == "" {
			t.res.Skipped++
			t.res.To = append(t.res.To, "")
			continue
		}
		_, lerr := m.root.Lstat(s.to)
		fresh := errors.Is(lerr, fs.ErrNotExist)
		t.made = nil
		if err := t.copy(s.from, s.to); err != nil {
			if fresh {
				_ = m.removeTree(context.WithoutCancel(ctx), s.to, nil)
			}
			return nil, err
		}
		t.res.To = append(t.res.To, s.to)
	}
	return t.res, nil
}

func (t *transfer) copy(src, dst string) error {
	if err := t.ctx.Err(); err != nil {
		return explain(err, src)
	}
	info, err := t.m.root.Lstat(src)
	if err != nil {
		return explain(err, src)
	}
	switch {
	case info.IsDir():
		if t.made != nil && os.SameFile(info, t.made) {
			return nil
		}
		return t.copyDir(src, dst, info)
	case info.Mode()&fs.ModeSymlink != 0:
		return t.copyLink(src, dst)
	case info.Mode().IsRegular():
		return t.copyFile(src, dst, info)
	}
	t.res.Skipped++ // a pipe, socket or device
	return nil
}

func (t *transfer) copyDir(src, dst string, info fs.FileInfo) error {
	root := t.m.root
	fresh := false
	switch there, err := root.Stat(dst); {
	case err == nil && there.IsDir():
	case err == nil:
		if t.conflict == ConflictSkip {
			t.res.Skipped++
			return nil
		}
		return fail(CodeExists, "%s is a file and cannot be replaced by a folder", shown(dst))
	case errors.Is(err, fs.ErrNotExist):
		// Writable while it is filled; its own permissions come last.
		if err := root.Mkdir(dst, 0o700); err != nil {
			return explain(err, dst)
		}
		fresh = true
		if t.made == nil {
			t.made, _ = root.Lstat(dst)
		}
	default:
		return explain(err, dst)
	}
	entries, err := t.m.readDir(src)
	if err != nil {
		return explain(err, src)
	}
	for _, de := range entries {
		if err := t.copy(path.Join(src, de.Name()), path.Join(dst, de.Name())); err != nil {
			return err
		}
	}
	t.prog.add(1, 0)
	if fresh {
		if err := root.Chmod(dst, info.Mode().Perm()); err != nil {
			return explain(err, dst)
		}
		_ = root.Chtimes(dst, info.ModTime(), info.ModTime())
	}
	return nil
}

// inTheWay settles one file or link below the top: skip it, or replace
// what is there.
func (t *transfer) inTheWay(dst string) (replace, skip bool, err error) {
	there, err := t.m.root.Lstat(dst)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, explain(err, dst)
	}
	switch {
	case t.conflict == ConflictSkip:
		t.res.Skipped++
		return false, true, nil
	case there.IsDir():
		return false, false, fail(CodeExists, "%s is a folder and cannot be replaced by a file", shown(dst))
	case t.conflict == ConflictOverwrite:
		return true, false, nil
	}
	return false, false, fail(CodeExists, "%s already exists", shown(dst))
}

func (t *transfer) copyLink(src, dst string) error {
	replace, skip, err := t.inTheWay(dst)
	if err != nil || skip {
		return err
	}
	target, err := t.m.root.Readlink(src)
	if err != nil {
		return explain(err, src)
	}
	if replace {
		if err := t.m.root.Remove(dst); err != nil {
			return explain(err, dst)
		}
	}
	if err := t.m.root.Symlink(target, dst); err != nil {
		return explain(err, dst)
	}
	t.res.Files++
	t.prog.add(1, 0)
	return nil
}

func (t *transfer) copyFile(src, dst string, info fs.FileInfo) error {
	replace, skip, err := t.inTheWay(dst)
	if err != nil || skip {
		return err
	}
	root := t.m.root
	in, err := t.m.openFile(src)
	if err != nil {
		return err
	}
	defer in.Close()
	// A file that is being replaced stays whole until the copy is.
	tmp := dst
	var out *os.File
	if replace {
		tmp, out, err = t.m.tempFile(path.Dir(dst))
	} else {
		out, err = root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err != nil {
		return explain(err, dst)
	}
	n, err := copyCtx(t.ctx, out, in, func(k int64) { t.prog.add(0, k) })
	if err == nil {
		err = out.Chmod(info.Mode().Perm())
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		_ = root.Chtimes(tmp, info.ModTime(), info.ModTime())
		if replace {
			err = root.Rename(tmp, dst)
		}
	}
	if err != nil {
		_ = root.Remove(tmp)
		return explain(err, dst)
	}
	t.res.Files++
	t.res.Bytes += n
	t.prog.add(1, 0)
	return nil
}

// Move moves or renames files and folders. Nothing is copied, so it is
// done at once, whatever the size.
func (m *Manager) Move(ctx context.Context, o TransferOptions, prog *Progress) (*TransferResult, error) {
	steps, conflict, err := m.plan(o, true)
	if err != nil {
		return nil, err
	}
	prog.expect(int64(len(steps)), 0)
	t := &transfer{m: m, ctx: ctx, conflict: conflict, prog: prog, res: &TransferResult{To: []string{}}}
	for _, s := range steps {
		if s.to == "" {
			t.res.Skipped++
		} else if err := t.move(s.from, s.to); err != nil {
			return nil, err
		}
		t.res.To = append(t.res.To, s.to)
	}
	return t.res, nil
}

func (t *transfer) move(src, dst string) error {
	if err := t.ctx.Err(); err != nil {
		return explain(err, src)
	}
	root := t.m.root
	from, err := root.Lstat(src)
	if err != nil {
		return explain(err, src)
	}
	there, err := root.Lstat(dst)
	if err == nil && from.IsDir() && there.IsDir() {
		// Both are folders: what is inside moves over, one by one.
		entries, err := t.m.readDir(src)
		if err != nil {
			return explain(err, src)
		}
		for _, de := range entries {
			if err := t.move(path.Join(src, de.Name()), path.Join(dst, de.Name())); err != nil {
				return err
			}
		}
		if err := root.Remove(src); err != nil && !errors.Is(err, syscall.ENOTEMPTY) {
			return explain(err, src)
		}
		return nil
	}
	if err == nil {
		if from.IsDir() {
			if t.conflict == ConflictSkip {
				t.res.Skipped++
				return nil
			}
			return fail(CodeExists, "%s is a file and cannot be replaced by a folder", shown(dst))
		}
		if _, skip, err := t.inTheWay(dst); err != nil || skip {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return explain(err, dst)
	}
	err = root.Rename(src, dst)
	if errors.Is(err, syscall.EXDEV) {
		// Something else is mounted in between; copy, then delete.
		if err = t.copy(src, dst); err == nil {
			err = t.m.removeTree(t.ctx, src, nil)
		}
	}
	if err != nil {
		return explain(err, dst)
	}
	t.res.Files++
	t.prog.add(1, 0)
	return nil
}

// removeTree deletes p and everything below it. Links are removed, never
// followed. Folders the owner may not write are opened up first: the
// account could do the same, so it only saves a step.
func (m *Manager) removeTree(ctx context.Context, p string, prog *Progress) error {
	if err := ctx.Err(); err != nil {
		return explain(err, p)
	}
	info, err := m.root.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return explain(err, p)
	}
	if info.IsDir() {
		entries, err := m.readDir(p)
		if err == nil && info.Mode().Perm()&0o300 != 0o300 && len(entries) > 0 {
			err = m.root.Chmod(p, info.Mode().Perm()|0o700)
		} else if errors.Is(err, fs.ErrPermission) {
			if err = m.root.Chmod(p, info.Mode().Perm()|0o700); err == nil {
				entries, err = m.readDir(p)
			}
		}
		if err != nil {
			return explain(err, p)
		}
		for _, de := range entries {
			if err := m.removeTree(ctx, path.Join(p, de.Name()), prog); err != nil {
				return err
			}
		}
	}
	if err := m.root.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return explain(err, p)
	}
	var size int64
	if info.Mode().IsRegular() {
		size = info.Size()
	}
	prog.add(1, size)
	return nil
}

// ChmodOptions say which permissions Chmod sets.
type ChmodOptions struct {
	// Mode is for everything; FileMode and DirMode, when given, for files
	// and folders. With only Mode, folders also get x wherever they get r,
	// since a folder without it cannot be opened.
	Mode, FileMode, DirMode string
	Recursive               bool
}

// Chmod sets permissions, also of everything below a folder. Links keep
// theirs. It returns how many files and folders it changed.
func (m *Manager) Chmod(ctx context.Context, paths []string, o ChmodOptions, prog *Progress) (int64, error) {
	if o.Mode == "" && o.FileMode == "" && o.DirMode == "" {
		return 0, fail(CodeInvalid, "permissions are octal, such as 0644 or 0755")
	}
	all, err := cleanAll(paths)
	if err != nil {
		return 0, err
	}
	base, err := ParseMode(o.Mode, 0)
	if err != nil {
		return 0, err
	}
	file, err := ParseMode(o.FileMode, base)
	if err != nil {
		return 0, err
	}
	openable := base
	if o.Recursive {
		openable |= base & 0o444 >> 2
	}
	dir, err := ParseMode(o.DirMode, openable)
	if err != nil {
		return 0, err
	}
	setFiles, setDirs := o.Mode != "" || o.FileMode != "", o.Mode != "" || o.DirMode != ""
	var n int64
	set := func(p string, info fs.FileInfo) error {
		want, wanted := file, setFiles
		if info.IsDir() {
			want, wanted = dir, setDirs
		}
		if !wanted || info.Mode().Perm() == want {
			return nil
		}
		if err := m.root.Chmod(p, want); err != nil {
			return explain(err, p)
		}
		n++
		prog.add(1, 0)
		return nil
	}
	var tree func(p string, info fs.FileInfo) error
	tree = func(p string, info fs.FileInfo) error {
		if err := ctx.Err(); err != nil {
			return explain(err, p)
		}
		if info.Mode()&fs.ModeSymlink != 0 || !(info.IsDir() || info.Mode().IsRegular()) {
			return nil
		}
		if info.IsDir() && o.Recursive {
			// The folder itself comes last: its new permissions may close it.
			entries, err := m.readDir(p)
			if errors.Is(err, fs.ErrPermission) {
				if err = m.root.Chmod(p, info.Mode().Perm()|0o700); err == nil {
					entries, err = m.readDir(p)
				}
			}
			if err != nil {
				return explain(err, p)
			}
			for _, de := range entries {
				child, err := de.Info()
				if err != nil {
					continue
				}
				if err := tree(path.Join(p, de.Name()), child); err != nil {
					return err
				}
			}
			if info, err = m.root.Lstat(p); err != nil {
				return explain(err, p)
			}
		}
		return set(p, info)
	}
	for _, p := range all {
		info, err := m.root.Lstat(p)
		if err != nil {
			return n, explain(err, p)
		}
		if err := tree(p, info); err != nil {
			return n, err
		}
	}
	return n, nil
}
