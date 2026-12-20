package filemgr

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The trash. It follows the freedesktop.org Trash specification, so tools
// such as trash-cli see the same files over SSH: each deleted item lies in
// files/ under a unique name, and info/<name>.trashinfo says where it was
// and when it was deleted. What is in the trash still counts against the
// account's space.

const (
	trashDir    = ".local/share/Trash"
	trashFiles  = trashDir + "/files"
	trashInfo   = trashDir + "/info"
	trashSuffix = ".trashinfo"
	trashTime   = "2006-01-02T15:04:05"
)

// TrashItem is one deleted file or folder.
type TrashItem struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Path is where it was; "" when that is not known.
	Path      string `json:"path"`
	DeletedAt int64  `json:"deleted_at"`
	Type      string `json:"type"`
	// Size is the space it takes; -1 when it was not added up in time.
	Size int64 `json:"size"`
}

// Deleted is what Delete did.
type Deleted struct {
	Removed int64 `json:"removed"`
	// Trashed are the items now in the trash, to restore them by ID.
	Trashed []string `json:"trashed,omitempty"`
}

// Delete moves files and folders to the trash, or deletes them for good.
// Things already in the trash are always deleted for good.
func (m *Manager) Delete(ctx context.Context, paths []string, permanent bool, prog *Progress) (*Deleted, error) {
	all, err := cleanAll(paths)
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		if err := m.keepInPlace(p); err != nil {
			return nil, err
		}
		if _, err := m.root.Lstat(p); err != nil {
			return nil, explain(err, p)
		}
		if !permanent && p != trashDir && inside(trashDir, p) {
			return nil, fail(CodeInvalid, "%s holds the trash itself; delete it permanently or empty the trash", shown(p))
		}
	}
	out := &Deleted{}
	var count Progress
	if prog == nil {
		prog = &count
	}
	for _, p := range all {
		if permanent || inside(p, trashDir) {
			if err := m.removeTree(ctx, p, prog); err != nil {
				return nil, err
			}
			// A trashed item goes with its record.
			if path.Dir(p) == trashFiles {
				_ = m.root.Remove(trashInfo + "/" + path.Base(p) + trashSuffix)
			}
			continue
		}
		id, err := m.toTrash(p)
		if err != nil {
			return nil, err
		}
		out.Trashed = append(out.Trashed, id)
		prog.add(1, 0)
	}
	out.Removed = prog.files.Load()
	return out, nil
}

// toTrash moves one item to the trash and returns its ID there.
func (m *Manager) toTrash(p string) (string, error) {
	noRoom := func(err error) error {
		if ErrorCode(explain(err, p)) == CodeNoSpace {
			return fail(CodeNoSpace, "your disk space is used up, so nothing can go to the trash; delete permanently, or empty the trash")
		}
		return explain(err, p)
	}
	for _, d := range []string{trashFiles, trashInfo} {
		if err := m.root.MkdirAll(d, 0o700); err != nil {
			return "", noRoom(err)
		}
	}
	base := path.Base(p)
	for len(base) > 200 { // room for a number and the suffix
		_, n := utf8.DecodeLastRuneInString(base)
		base = base[:len(base)-n]
	}
	record := fmt.Sprintf("[Trash Info]\nPath=%s\nDeletionDate=%s\n",
		(&url.URL{Path: m.home + "/" + p}).EscapedPath(), time.Now().Format(trashTime))
	for i := 1; i < 100_000; i++ {
		id := base
		if i > 1 {
			id = fmt.Sprintf("%s.%d", base, i)
		}
		if _, err := m.root.Lstat(trashFiles + "/" + id); err == nil {
			continue
		}
		// The record comes first: only one can be made with this name.
		info := trashInfo + "/" + id + trashSuffix
		f, err := m.root.OpenFile(info, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", noRoom(err)
		}
		_, err = io.WriteString(f, record)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			err = m.root.Rename(p, trashFiles+"/"+id)
		}
		if err != nil {
			_ = m.root.Remove(info)
			return "", noRoom(err)
		}
		return id, nil
	}
	return "", fail(CodeFailed, "the trash holds too many items with this name; empty it first")
}

// trashID checks an ID from a request.
func trashID(id string) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\x00") {
		return fail(CodeInvalid, "no such item in the trash")
	}
	return nil
}

// trashRecord reads where an item was and when it was deleted.
func (m *Manager) trashRecord(id string) (string, time.Time) {
	f, err := m.openFile(trashInfo + "/" + id + trashSuffix)
	if err != nil {
		return "", time.Time{}
	}
	defer f.Close()
	var from string
	var at time.Time
	lines := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for lines.Scan() {
		key, value, _ := strings.Cut(strings.TrimSpace(lines.Text()), "=")
		switch key {
		case "Path":
			if u, err := url.PathUnescape(value); err == nil && from == "" {
				// Records name the whole path. After a restore on another
				// server the home may be elsewhere; then only the name counts.
				if rest, ok := strings.CutPrefix(u, m.home+"/"); ok {
					from, _ = Clean(rest)
				} else {
					from, _ = Clean(path.Base(u))
				}
			}
		case "DeletionDate":
			at, _ = time.ParseInLocation(trashTime, value, time.Local)
		}
	}
	if from == "." {
		from = ""
	}
	return from, at
}

// Trash lists the trash, the newest first. Sizes are added up for a few
// seconds at most.
func (m *Manager) Trash(ctx context.Context) ([]TrashItem, error) {
	out := []TrashItem{}
	entries, err := m.readDir(trashFiles)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, explain(err, trashFiles)
	}
	sizing, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for _, de := range entries {
		info, err := de.Info()
		if err != nil {
			continue
		}
		from, at := m.trashRecord(de.Name())
		it := TrashItem{ID: de.Name(), Path: from, Name: path.Base(from), DeletedAt: at.Unix(), Type: kind(info.Mode()), Size: -1}
		if from == "" {
			it.Name = de.Name()
		}
		if at.IsZero() {
			it.DeletedAt = info.ModTime().Unix()
		}
		if _, bytes, err := m.measure(sizing, []string{trashFiles + "/" + de.Name()}); err == nil {
			it.Size = bytes
		}
		out = append(out, it)
	}
	slices.SortFunc(out, func(a, b TrashItem) int {
		if c := cmpInt(b.DeletedAt, a.DeletedAt); c != 0 {
			return c
		}
		return NaturalCompare(a.ID, b.ID)
	})
	return out, nil
}

// Restore puts items back where they were, making folders that are gone.
// When something else is there now, the default is a free name.
func (m *Manager) Restore(ctx context.Context, ids []string, conflict string, prog *Progress) (*TransferResult, error) {
	conflict, err := checkConflict(conflict, ConflictRename)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, fail(CodeInvalid, "choose what to restore")
	}
	for _, id := range ids {
		if err := trashID(id); err != nil {
			return nil, err
		}
		if _, err := m.root.Lstat(trashFiles + "/" + id); err != nil {
			return nil, fail(CodeNotFound, "%q is no longer in the trash", id)
		}
	}
	t := &transfer{m: m, ctx: ctx, conflict: conflict, res: &TransferResult{To: []string{}}}
	prog.expect(int64(len(ids)), 0)
	for _, id := range ids {
		dst, _ := m.trashRecord(id)
		if dst == "" {
			dst = id
		}
		to, err := m.restoreTo(dst, conflict)
		if err == nil && to != "" {
			if err = m.mkParents(to); err == nil {
				err = t.move(trashFiles+"/"+id, to)
			}
		}
		if err != nil {
			return nil, err
		}
		if to == "" {
			t.res.Skipped++
		} else if _, err := m.root.Lstat(trashFiles + "/" + id); errors.Is(err, fs.ErrNotExist) {
			// With conflict skip, parts of a folder may stay in the trash.
			_ = m.root.Remove(trashInfo + "/" + id + trashSuffix)
		}
		t.res.To = append(t.res.To, to)
		prog.add(1, 0)
	}
	return t.res, nil
}

// restoreTo decides where an item from dst goes back to; "" leaves it in
// the trash.
func (m *Manager) restoreTo(dst, conflict string) (string, error) {
	if _, err := m.root.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
		return dst, nil
	} else if err != nil && ErrorCode(explain(err, dst)) != CodeInvalid {
		return "", explain(err, dst)
	}
	switch conflict {
	case ConflictFail:
		return "", fail(CodeExists, "%s already exists", shown(dst))
	case ConflictSkip:
		return "", nil
	case ConflictRename:
		return m.freeName(dst)
	}
	return dst, nil
}

// EmptyTrash deletes items for good: the given ones, or without any, all
// of them, or all deleted before a time. It returns how many items went.
func (m *Manager) EmptyTrash(ctx context.Context, ids []string, before time.Time, prog *Progress) (int64, error) {
	if len(ids) == 0 {
		entries, err := m.readDir(trashFiles)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, explain(err, trashFiles)
		}
		for _, de := range entries {
			if !before.IsZero() {
				_, at := m.trashRecord(de.Name())
				if at.IsZero() {
					if info, err := de.Info(); err == nil {
						at = info.ModTime()
					}
				}
				if !at.Before(before) {
					continue
				}
			}
			ids = append(ids, de.Name())
		}
	}
	var n int64
	for _, id := range ids {
		if err := trashID(id); err != nil {
			return n, err
		}
		if err := m.removeTree(ctx, trashFiles+"/"+id, prog); err != nil {
			return n, err
		}
		_ = m.root.Remove(trashInfo + "/" + id + trashSuffix)
		n++
	}
	if before.IsZero() {
		m.sweepRecords()
	}
	return n, nil
}

// sweepRecords removes records whose item is gone.
func (m *Manager) sweepRecords() {
	entries, _ := m.readDir(trashInfo)
	for _, de := range entries {
		id := strings.TrimSuffix(de.Name(), trashSuffix)
		if _, err := m.root.Lstat(trashFiles + "/" + id); errors.Is(err, fs.ErrNotExist) {
			_ = m.root.Remove(trashInfo + "/" + de.Name())
		}
	}
}
