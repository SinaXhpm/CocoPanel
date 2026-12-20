package filemgr

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

var bg = context.Background()

// home makes a home with files; a path ending in "/" is a folder.
func home(t *testing.T, files map[string]string) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	for p, text := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if strings.HasSuffix(p, "/") {
			must(t, os.MkdirAll(full, 0o755))
			continue
		}
		must(t, os.MkdirAll(filepath.Dir(full), 0o755))
		must(t, os.WriteFile(full, []byte(text), 0o644))
	}
	m, err := Open(dir)
	must(t, err)
	t.Cleanup(func() { m.Close() })
	return m, dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func text(t *testing.T, dir, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(dir, p string) bool {
	_, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p)))
	return err == nil
}

// tree lists every path below dir, for comparisons.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	must(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		r, _ := filepath.Rel(dir, p)
		r = filepath.ToSlash(r)
		if d.IsDir() {
			r += "/"
		}
		out = append(out, r)
		return nil
	}))
	slices.Sort(out)
	return out
}

func wantCode(t *testing.T, err error, code, what string) {
	t.Helper()
	if err == nil || ErrorCode(err) != code {
		t.Fatalf("%s: got %v (%s), want %s", what, err, ErrorCode(err), code)
	}
}

func symlink(t *testing.T, target, p string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("links need administrator rights on Windows")
	}
	must(t, os.Symlink(target, p))
}

func names(l *Listing) []string {
	out := []string{}
	for _, e := range l.Entries {
		out = append(out, e.Name)
	}
	return out
}

func TestList(t *testing.T) {
	m, dir := home(t, map[string]string{"web/img10.png": "xxxxx", "web/img2.png": "x", "web/Zeta.txt": "xx", "web/alpha.txt": "xxx",
		"web/css/": "", "web/Assets/": "", "web/.env": "secret", "web/" + tmpPrefix + "1": "half"})
	l, err := m.List("/web/", ListOptions{})
	must(t, err)
	if got := names(l); !slices.Equal(got, []string{"Assets", "css", "alpha.txt", "img2.png", "img10.png", "Zeta.txt"}) {
		t.Fatalf("natural order, folders first: %v", got)
	}
	if l.Path != "web" || l.Total != 6 || l.HiddenCount != 1 || l.Truncated {
		t.Fatalf("listing: %+v", l)
	}
	if l.Entries[3].MIME != "image/png" || l.Entries[3].Type != "file" || l.Entries[0].Type != "dir" {
		t.Fatalf("entries: %+v", l.Entries[:4])
	}
	l, err = m.List("web", ListOptions{Hidden: true, Sort: "size", Desc: true})
	must(t, err)
	if got := names(l); !slices.Equal(got, []string{"Assets", "css", ".env", "img10.png", "alpha.txt", "Zeta.txt", "img2.png"}) {
		t.Fatalf("by size: %v", got)
	}
	old := time.Now().Add(-time.Hour)
	must(t, os.Chtimes(filepath.Join(dir, "web", "img10.png"), old, old))
	l, err = m.List("web", ListOptions{Sort: "mtime"})
	must(t, err)
	if l.Entries[2].Name != "img10.png" {
		t.Fatalf("by time: %v", names(l))
	}
	l, err = m.List("web", ListOptions{Offset: 2, Limit: 2})
	must(t, err)
	if got := names(l); !slices.Equal(got, []string{"alpha.txt", "img2.png"}) || !l.Truncated || l.Total != 6 {
		t.Fatalf("a page: %v %+v", got, l)
	}
	l, err = m.List("web", ListOptions{OnlyDir: true})
	must(t, err)
	if len(l.Entries) != 2 {
		t.Fatalf("folders only: %v", names(l))
	}
	_, err = m.List("web/alpha.txt", ListOptions{})
	wantCode(t, err, CodeInvalid, "listing a file")
	_, err = m.List("nowhere", ListOptions{})
	wantCode(t, err, CodeNotFound, "a missing folder")
	_, err = m.List("web", ListOptions{Sort: "color"})
	wantCode(t, err, CodeInvalid, "an unknown order")
}

func TestLinksStayInside(t *testing.T) {
	m, dir := home(t, map[string]string{"web/index.php": "hi", "web/real/": ""})
	outside := t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("s3cret"), 0o600))
	symlink(t, filepath.Join(outside, "secret"), filepath.Join(dir, "web", "steal"))
	symlink(t, "../../../../../../../../etc", filepath.Join(dir, "web", "etc"))
	symlink(t, "index.php", filepath.Join(dir, "web", "good"))
	symlink(t, "gone", filepath.Join(dir, "web", "dead"))
	l, err := m.List("web", ListOptions{})
	must(t, err)
	got := map[string]string{}
	for _, e := range l.Entries {
		if e.Type == "link" {
			got[e.Name] = e.TargetType
		}
	}
	if got["good"] != "file" || got["steal"] != "" || got["etc"] != "" || got["dead"] != "" {
		t.Fatalf("link targets: %v", got)
	}
	for _, p := range []string{"web/steal", "web/etc/passwd", "../" + filepath.Base(outside) + "/secret"} {
		if _, err := m.Read(p, 0); err == nil {
			t.Fatalf("read %s", p)
		}
		if _, err := m.Save(bg, p, strings.NewReader("x"), SaveOptions{}); err == nil && strings.HasPrefix(p, "web/") {
			t.Fatalf("wrote %s", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "secret")); string(b) != "s3cret" {
		t.Fatal("a file outside the home changed")
	}
	// Through a link inside the home, its file is written and stays a link.
	_, err = m.Save(bg, "web/good", strings.NewReader("new"), SaveOptions{})
	must(t, err)
	if fi, _ := os.Lstat(filepath.Join(dir, "web", "good")); text(t, dir, "web/index.php") != "new" || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatal("saving through a link")
	}
	// New links are relative, and only to what exists.
	to, err := m.Link("web/real/again", "web/index.php")
	must(t, err)
	if to != "../index.php" || text(t, dir, "web/real/again") != "new" {
		t.Fatalf("link: %s", to)
	}
	_, err = m.Link("web/x", "nowhere")
	wantCode(t, err, CodeNotFound, "a link to nothing")
	// Deleting a link leaves what it points to.
	_, err = m.Delete(bg, []string{"web/good", "web/etc"}, true, nil)
	must(t, err)
	if !exists(dir, "web/index.php") || exists(dir, "web/etc") {
		t.Fatal("delete followed a link")
	}
}

func TestOddNames(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("such names exist on Linux")
	}
	m, dir := home(t, nil)
	must(t, os.WriteFile(filepath.Join(dir, "caf\xe9.txt"), []byte("latin"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, `images\logo.png`), []byte("win"), 0o644))
	l, err := m.List("", ListOptions{})
	must(t, err)
	e := l.Entries[0]
	if e.Name != "caf\uFFFD.txt" || e.RawB64 == "" || l.Entries[1].Name != `images\logo.png` {
		t.Fatalf("entries: %+v", l.Entries)
	}
	r := Request{PathB64: e.RawB64}
	must(t, r.decodeNames())
	part, err := m.Read(r.Path, 0)
	must(t, err)
	if part.Size != 5 {
		t.Fatalf("read by raw name: %+v", part)
	}
	for _, bad := range []string{"a\nb", strings.Repeat("x", 256), "a\x00b", ""} {
		if _, err := m.NewFile(bg, bad, ""); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

type failingReader struct{ left int }

func (f *failingReader) Read(b []byte) (int, error) {
	if f.left <= 0 {
		return 0, errors.New("connection reset")
	}
	n := min(len(b), f.left)
	f.left -= n
	return n, nil
}

func TestSave(t *testing.T) {
	m, dir := home(t, map[string]string{"web/a.txt": "one", "web/folder/": ""})
	if runtime.GOOS != "windows" {
		must(t, os.Chmod(filepath.Join(dir, "web", "a.txt"), 0o600))
	}
	info, err := m.Info("web/a.txt")
	must(t, err)
	if !info.Text || info.ETag == "" || info.Path != "web/a.txt" {
		t.Fatalf("info: %+v", info)
	}
	res, err := m.Save(bg, "web/a.txt", strings.NewReader("two"), SaveOptions{IfMatch: info.ETag, MTime: 1_700_000_000})
	must(t, err)
	if res.Created || res.Size != 3 || res.ETag == info.ETag || text(t, dir, "web/a.txt") != "two" {
		t.Fatalf("saved: %+v", res)
	}
	fi, _ := os.Stat(filepath.Join(dir, "web", "a.txt"))
	if fi.ModTime().Unix() != 1_700_000_000 || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("times and permissions: %v %v", fi.ModTime(), fi.Mode())
	}
	// Somebody else's change is not undone.
	_, err = m.Save(bg, "web/a.txt", strings.NewReader("three"), SaveOptions{IfMatch: info.ETag})
	wantCode(t, err, CodeChanged, "a stale ETag")
	_, err = m.Save(bg, "web/gone.txt", strings.NewReader("x"), SaveOptions{IfMatch: info.ETag})
	wantCode(t, err, CodeChanged, "a deleted file")
	// A connection that breaks leaves the old file, and no rest.
	_, err = m.Save(bg, "web/a.txt", &failingReader{left: 1 << 20}, SaveOptions{})
	wantCode(t, err, CodeCancelled, "a broken connection")
	ctx, cancel := context.WithCancel(bg)
	cancel()
	_, err = m.Save(ctx, "web/a.txt", strings.NewReader("x"), SaveOptions{})
	wantCode(t, err, CodeCancelled, "a stopped save")
	if text(t, dir, "web/a.txt") != "two" || len(tree(t, filepath.Join(dir, "web"))) != 2 {
		t.Fatalf("left behind: %v", tree(t, dir))
	}
	// Conflicts.
	_, err = m.Save(bg, "web/a.txt", strings.NewReader("x"), SaveOptions{Conflict: ConflictFail})
	wantCode(t, err, CodeExists, "conflict fail")
	res, err = m.Save(bg, "web/a.txt", strings.NewReader("x"), SaveOptions{Conflict: ConflictSkip})
	must(t, err)
	if !res.Skipped || text(t, dir, "web/a.txt") != "two" {
		t.Fatalf("conflict skip: %+v", res)
	}
	for _, want := range []string{"web/a (1).txt", "web/a (2).txt"} {
		res, err = m.Save(bg, "web/a.txt", strings.NewReader("x"), SaveOptions{Conflict: ConflictRename})
		must(t, err)
		if res.Path != want || !res.Created {
			t.Fatalf("conflict rename: %+v", res)
		}
	}
	_, err = m.Save(bg, "web/folder", strings.NewReader("x"), SaveOptions{})
	wantCode(t, err, CodeExists, "a file over a folder")
	_, err = m.Save(bg, "new/deep/x.txt", strings.NewReader("x"), SaveOptions{})
	wantCode(t, err, CodeNotFound, "a missing folder")
	_, err = m.Save(bg, "new/deep/x.txt", strings.NewReader("x"), SaveOptions{Parents: true, Mode: "0640"})
	must(t, err)
	_, err = m.Save(bg, "x", strings.NewReader("x"), SaveOptions{Mode: "4755"})
	wantCode(t, err, CodeInvalid, "setuid")
	// Appending.
	_, err = m.Append("web/log", []byte("a"), "")
	must(t, err)
	res, err = m.Append("web/log", []byte("bc"), "")
	must(t, err)
	if res.Size != 3 || text(t, dir, "web/log") != "abc" {
		t.Fatalf("append: %+v", res)
	}
	_, err = m.NewFile(bg, "web/log", "")
	wantCode(t, err, CodeExists, "a new file over an old one")
}

func TestUploadInParts(t *testing.T) {
	m, dir := home(t, map[string]string{"web/": "", "web/old.bin": "old"})
	id := strings.Repeat("a1", 16)
	_, err := m.StartPart("../../etc/passwd", "web/x", 3, SaveOptions{})
	wantCode(t, err, CodeInvalid, "a bad ID")
	_, err = m.StartPart(id, "web/old.bin", 3, SaveOptions{Conflict: ConflictFail})
	wantCode(t, err, CodeExists, "a conflict is told at the start")
	_, err = m.StartPart(id, "web/new.bin", 6, SaveOptions{})
	must(t, err)
	p, err := m.WritePart(bg, id, 0, strings.NewReader("abc"))
	must(t, err)
	if p.Received != 3 || exists(dir, "web/new.bin") {
		t.Fatalf("first piece: %+v", p)
	}
	p, err = m.WritePart(bg, id, 0, strings.NewReader("abc"))
	wantCode(t, err, CodeChanged, "the same piece again")
	if p.Received != 3 {
		t.Fatalf("where to continue: %+v", p)
	}
	_, err = m.WritePart(bg, id, 3, &failingReader{left: 2})
	wantCode(t, err, CodeCancelled, "a broken piece")
	if got := m.PartSize(id); got.Received != 3 {
		t.Fatalf("a broken piece was kept: %+v", got)
	}
	_, err = m.FinishPart(id, "web/new.bin", 6, SaveOptions{})
	wantCode(t, err, CodeInvalid, "an incomplete upload")
	_, err = m.WritePart(bg, id, 3, strings.NewReader("def"))
	must(t, err)
	res, err := m.FinishPart(id, "web/new.bin", 6, SaveOptions{})
	must(t, err)
	if res.Size != 6 || text(t, dir, "web/new.bin") != "abcdef" || exists(dir, uploadDir) {
		t.Fatalf("finished: %+v %v", res, tree(t, dir))
	}
	if fi, _ := os.Stat(filepath.Join(dir, "web", "new.bin")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Fatalf("permissions: %v", fi.Mode())
	}
	must(t, func() error { _, err := m.StartPart(id, "web/x", 3, SaveOptions{}); return err }())
	must(t, m.DropPart(id))
	if exists(dir, uploadDir) || m.PartSize(id).Received != -1 {
		t.Fatal("a stopped upload left its data")
	}
}

func TestCopy(t *testing.T) {
	m, dir := home(t, map[string]string{"site/index.php": "v1", "site/css/a.css": "a", "site/empty/": "", "other/index.php": "o", "other/extra": "e"})
	if runtime.GOOS != "windows" {
		must(t, os.Chmod(filepath.Join(dir, "site", "index.php"), 0o600))
		must(t, os.Chmod(filepath.Join(dir, "site", "css"), 0o750))
		symlink(t, "css/a.css", filepath.Join(dir, "site", "link"))
	}
	old := time.Unix(1_600_000_000, 0)
	must(t, os.Chtimes(filepath.Join(dir, "site", "css", "a.css"), old, old))
	var prog Progress
	res, err := m.Copy(bg, TransferOptions{Sources: []string{"site"}, To: "backup"}, &prog)
	must(t, err)
	if !slices.Equal(res.To, []string{"backup"}) || text(t, dir, "backup/css/a.css") != "a" || !exists(dir, "backup/empty") {
		t.Fatalf("copy: %+v %v", res, tree(t, dir))
	}
	if prog.files.Load() != prog.totalFiles.Load() {
		t.Fatalf("progress: %d of %d", prog.files.Load(), prog.totalFiles.Load())
	}
	if fi, _ := os.Stat(filepath.Join(dir, "backup", "css", "a.css")); !fi.ModTime().Equal(old) {
		t.Fatalf("time: %v", fi.ModTime())
	}
	if runtime.GOOS != "windows" {
		a, _ := os.Stat(filepath.Join(dir, "backup", "index.php"))
		b, _ := os.Stat(filepath.Join(dir, "backup", "css"))
		l, _ := os.Readlink(filepath.Join(dir, "backup", "link"))
		if a.Mode().Perm() != 0o600 || b.Mode().Perm() != 0o750 || l != "css/a.css" {
			t.Fatalf("permissions and links: %v %v %q", a.Mode(), b.Mode(), l)
		}
	}
	// An existing folder takes the source in, under its name.
	res, err = m.Copy(bg, TransferOptions{Sources: []string{"site/index.php"}, To: "other/"}, nil)
	wantCode(t, err, CodeExists, "a file in the way")
	if text(t, dir, "other/index.php") != "o" {
		t.Fatal("replaced without being told to")
	}
	res, err = m.Copy(bg, TransferOptions{Sources: []string{"site/index.php"}, To: "other", Conflict: ConflictRename}, nil)
	must(t, err)
	if res.To[0] != "other/index (1).php" {
		t.Fatalf("rename: %+v", res)
	}
	res, err = m.Copy(bg, TransferOptions{Sources: []string{"site/index.php", "site/css"}, To: "other", Conflict: ConflictSkip}, nil)
	must(t, err)
	if res.Skipped != 1 || res.To[0] != "" || text(t, dir, "other/index.php") != "o" || !exists(dir, "other/css/a.css") {
		t.Fatalf("skip: %+v", res)
	}
	// Overwrite merges folders and keeps what only the target has.
	must(t, os.MkdirAll(filepath.Join(dir, "target", "site"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "target", "site", "mine"), []byte("m"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "target", "site", "index.php"), []byte("old"), 0o644))
	_, err = m.Copy(bg, TransferOptions{Sources: []string{"site"}, To: "target", Conflict: ConflictOverwrite}, nil)
	must(t, err)
	if text(t, dir, "target/site/index.php") != "v1" || text(t, dir, "target/site/mine") != "m" {
		t.Fatal("merge")
	}
	// A copy next to the original, and refusals.
	res, err = m.Copy(bg, TransferOptions{Sources: []string{"site"}, To: ".", Conflict: ConflictRename}, nil)
	must(t, err)
	if res.To[0] != "site (1)" {
		t.Fatalf("a copy beside: %+v", res)
	}
	for name, o := range map[string]TransferOptions{
		"into itself":             {Sources: []string{"site"}, To: "site"},
		"into a folder of itself": {Sources: []string{"site"}, To: "site/css"},
		"a new folder in itself":  {Sources: []string{"site"}, To: "site/new"},
		"several onto a file":     {Sources: []string{"site", "other"}, To: "other/extra"},
		"nothing":                 {To: "x"},
		"the home into itself":    {Sources: []string{"/"}, To: "other"},
	} {
		if _, err := m.Copy(bg, o, nil); err == nil {
			t.Fatalf("copied %s", name)
		}
	}
	if slices.ContainsFunc(tree(t, dir), func(p string) bool { return strings.Contains(p, "site/site") || strings.Contains(p, "css/site") }) {
		t.Fatalf("a folder in itself: %v", tree(t, dir))
	}
	_, err = m.Copy(bg, TransferOptions{Sources: []string{"site"}, To: "nowhere/deep"}, nil)
	wantCode(t, err, CodeNotFound, "a missing target folder")
	// A stopped copy leaves nothing.
	ctx, cancel := context.WithCancel(bg)
	cancel()
	_, err = m.Copy(ctx, TransferOptions{Sources: []string{"site"}, To: "never"}, nil)
	wantCode(t, err, CodeCancelled, "a stopped copy")
	if exists(dir, "never") {
		t.Fatal("a stopped copy left files")
	}
}

// A target that is a link back into the source must not copy for ever.
func TestCopyThroughLinkIntoSource(t *testing.T) {
	m, dir := home(t, map[string]string{"a/b/file": "x"})
	symlink(t, "a/b", filepath.Join(dir, "way"))
	_, err := m.Copy(bg, TransferOptions{Sources: []string{"a"}, To: "way"}, nil)
	must(t, err)
	if text(t, dir, "a/b/a/b/file") != "x" || exists(dir, "a/b/a/b/a") {
		t.Fatalf("tree: %v", tree(t, dir))
	}
}

func TestMoveAndRename(t *testing.T) {
	m, dir := home(t, map[string]string{"a/one": "1", "a/sub/two": "2", "b/one": "b", "b/sub/three": "3", "logs/x": "", "file": "f"})
	_, err := m.Move(bg, TransferOptions{Sources: []string{"a"}, To: "c"}, nil)
	must(t, err)
	if exists(dir, "a") || text(t, dir, "c/sub/two") != "2" {
		t.Fatalf("move: %v", tree(t, dir))
	}
	// Merging two folders.
	must(t, os.Rename(filepath.Join(dir, "c"), filepath.Join(dir, "x")))
	must(t, os.MkdirAll(filepath.Join(dir, "to"), 0o755))
	must(t, os.Rename(filepath.Join(dir, "b"), filepath.Join(dir, "to", "x")))
	_, err = m.Move(bg, TransferOptions{Sources: []string{"x"}, To: "to"}, nil)
	wantCode(t, err, CodeExists, "a folder in the way")
	res, err := m.Move(bg, TransferOptions{Sources: []string{"x"}, To: "to", Conflict: ConflictSkip}, nil)
	must(t, err)
	if res.Skipped != 1 || text(t, dir, "to/x/one") != "b" || text(t, dir, "x/one") != "1" || text(t, dir, "to/x/sub/two") != "2" {
		t.Fatalf("merge, keeping: %+v %v", res, tree(t, dir))
	}
	_, err = m.Move(bg, TransferOptions{Sources: []string{"x"}, To: "to", Conflict: ConflictOverwrite}, nil)
	must(t, err)
	if text(t, dir, "to/x/one") != "1" || text(t, dir, "to/x/sub/three") != "3" || exists(dir, "x") {
		t.Fatalf("merge, replacing: %v", tree(t, dir))
	}
	for name, o := range map[string]TransferOptions{
		"the home":         {Sources: []string{"/"}, To: "to"},
		"the logs":         {Sources: []string{"logs"}, To: "to"},
		"to where it is":   {Sources: []string{"file"}, To: "/"},
		"into itself":      {Sources: []string{"to"}, To: "to/x"},
		"a folder on file": {Sources: []string{"to"}, To: "file", Conflict: ConflictOverwrite},
	} {
		if _, err := m.Move(bg, o, nil); err == nil {
			t.Fatalf("moved %s", name)
		}
	}
	rename := func(r Request) (any, error) { return m.rename(bg, &r) }
	_, err = rename(Request{Path: "file", Name: "new name.txt"})
	must(t, err)
	_, err = rename(Request{Path: "new name.txt", To: "to"})
	wantCode(t, err, CodeExists, "renaming onto a folder")
	_, err = rename(Request{Path: "new name.txt", Name: "a/b"})
	wantCode(t, err, CodeInvalid, "a name with a slash")
	_, err = rename(Request{Path: "new name.txt", To: "to/moved.txt"})
	must(t, err)
	if text(t, dir, "to/moved.txt") != "f" {
		t.Fatal("rename to another folder")
	}
}

func TestTrash(t *testing.T) {
	m, dir := home(t, map[string]string{"web/index.php": "v1", "web/img/a.png": "a", "logs/x.log": "l", "mail/": ""})
	res, err := m.Delete(bg, []string{"web/index.php", "web/img", "web/img/a.png"}, false, nil)
	must(t, err)
	if !slices.Equal(res.Trashed, []string{"index.php", "img"}) || exists(dir, "web/index.php") || exists(dir, "web/img") {
		t.Fatalf("trash: %+v %v", res, tree(t, dir))
	}
	must(t, os.WriteFile(filepath.Join(dir, "web", "index.php"), []byte("v2"), 0o644))
	res, err = m.Delete(bg, []string{"web/index.php"}, false, nil)
	must(t, err)
	if res.Trashed[0] != "index.php.2" {
		t.Fatalf("a second one: %+v", res)
	}
	items, err := m.Trash(bg)
	must(t, err)
	byID := map[string]TrashItem{}
	for _, it := range items {
		byID[it.ID] = it
	}
	if len(items) != 3 || byID["index.php.2"].Path != "web/index.php" || byID["index.php.2"].Name != "index.php" || byID["img"].Type != "dir" || time.Since(time.Unix(byID["img"].DeletedAt, 0)) > time.Minute {
		t.Fatalf("items: %+v", items)
	}
	// The record is the one other tools read.
	if raw := text(t, dir, trashInfo+"/img.trashinfo"); !strings.HasPrefix(raw, "[Trash Info]\nPath=") || !strings.Contains(raw, "/web/img\nDeletionDate=") {
		t.Fatalf("record: %q", raw)
	}
	back, err := m.Restore(bg, []string{"index.php", "index.php.2", "img"}, "", nil)
	must(t, err)
	if !slices.Equal(back.To, []string{"web/index.php", "web/index (1).php", "web/img"}) || text(t, dir, "web/index.php") != "v1" || text(t, dir, "web/index (1).php") != "v2" {
		t.Fatalf("restored: %+v", back)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, filepath.FromSlash(trashInfo))); len(left) != 0 {
		t.Fatalf("records left: %v", left)
	}
	// Back to a folder that is gone; and a refusal that changes nothing.
	_, err = m.Delete(bg, []string{"web/img/a.png"}, false, nil)
	must(t, err)
	_, err = m.Delete(bg, []string{"web"}, true, nil)
	must(t, err)
	_, err = m.Restore(bg, []string{"a.png"}, ConflictFail, nil)
	must(t, err)
	if text(t, dir, "web/img/a.png") != "a" {
		t.Fatal("restore into a missing folder")
	}
	_, err = m.Delete(bg, []string{"web/img/a.png"}, false, nil)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "web", "img", "a.png"), []byte("new"), 0o644))
	_, err = m.Restore(bg, []string{"a.png"}, ConflictFail, nil)
	wantCode(t, err, CodeExists, "restore onto something")
	if text(t, dir, "web/img/a.png") != "new" || !exists(dir, trashFiles+"/a.png") {
		t.Fatal("a refused restore changed something")
	}
	_, err = m.Restore(bg, []string{"../../../web"}, "", nil)
	wantCode(t, err, CodeInvalid, "an ID with slashes")

	// Only what is old enough goes, then everything.
	n, err := m.EmptyTrash(bg, nil, time.Now().Add(-time.Hour), nil)
	must(t, err)
	if n != 0 {
		t.Fatalf("emptied new items: %d", n)
	}
	rec := filepath.Join(dir, filepath.FromSlash(trashInfo), "a.png.trashinfo")
	must(t, os.WriteFile(rec, []byte("[Trash Info]\nPath=/elsewhere/home/web/a%20b.png\nDeletionDate=2020-01-02T03:04:05\n"), 0o600))
	items, _ = m.Trash(bg)
	if items[0].Path != "a b.png" || time.Unix(items[0].DeletedAt, 0).Year() != 2020 {
		t.Fatalf("a record of another server: %+v", items[0])
	}
	n, err = m.EmptyTrash(bg, nil, time.Now().Add(-time.Hour), nil)
	must(t, err)
	if n != 1 || exists(dir, trashFiles+"/a.png") || exists(dir, trashInfo+"/a.png.trashinfo") {
		t.Fatalf("emptied: %d %v", n, tree(t, dir))
	}
	// What the server needs stays; what is inside may go.
	for _, p := range []string{"logs", "mail", "tmp", "/", ".local"} {
		if _, err := m.Delete(bg, []string{p}, false, nil); err == nil {
			t.Fatalf("deleted %s", p)
		}
	}
	_, err = m.Delete(bg, []string{"logs/x.log"}, true, nil)
	must(t, err)
	if exists(dir, "logs/x.log") || !exists(dir, "logs") {
		t.Fatal("logs")
	}
}

func TestDeleteReadOnlyFolders(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs an ordinary Linux user")
	}
	m, dir := home(t, map[string]string{"vendor/pkg/a": "a", "vendor/pkg/b": "b"})
	must(t, os.Chmod(filepath.Join(dir, "vendor", "pkg"), 0o500))
	must(t, os.Chmod(filepath.Join(dir, "vendor"), 0o000))
	_, err := m.Delete(bg, []string{"vendor"}, true, nil)
	must(t, err)
	if exists(dir, "vendor") {
		t.Fatal("still there")
	}
}

func TestChmod(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissions")
	}
	m, dir := home(t, map[string]string{"web/a.php": "", "web/sub/b.php": "", "keep": ""})
	must(t, os.Chmod(filepath.Join(dir, "web", "sub", "b.php"), 0o777))
	must(t, os.Chmod(filepath.Join(dir, "web", "sub"), 0o777))
	mode := func(p string) fs.FileMode { fi, _ := os.Stat(filepath.Join(dir, p)); return fi.Mode().Perm() }
	n, err := m.Chmod(bg, []string{"web"}, ChmodOptions{Mode: "0640", Recursive: true}, nil)
	must(t, err)
	if n != 4 || mode("web/sub/b.php") != 0o640 || mode("web/sub") != 0o750 || mode("web") != 0o750 {
		t.Fatalf("recursive: %d %v %v", n, mode("web/sub"), mode("web/sub/b.php"))
	}
	n, err = m.Chmod(bg, []string{"web"}, ChmodOptions{FileMode: "0644", DirMode: "0755", Recursive: true}, nil)
	must(t, err)
	if n != 4 || mode("web/a.php") != 0o644 || mode("web/sub") != 0o755 {
		t.Fatalf("files and folders apart: %d", n)
	}
	n, err = m.Chmod(bg, []string{"web/sub"}, ChmodOptions{Mode: "0700"}, nil)
	must(t, err)
	if n != 1 || mode("web/sub/b.php") != 0o644 {
		t.Fatalf("one folder only: %d", n)
	}
	for _, bad := range []string{"4755", "999", "abc", ""} {
		if _, err := m.Chmod(bg, []string{"keep"}, ChmodOptions{Mode: bad}, nil); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	symlink(t, "../keep", filepath.Join(dir, "web", "link"))
	must(t, os.Chmod(filepath.Join(dir, "keep"), 0o600))
	_, err = m.Chmod(bg, []string{"web"}, ChmodOptions{Mode: "0644", Recursive: true}, nil)
	must(t, err)
	if mode("keep") != 0o600 {
		t.Fatal("followed a link")
	}
}

func TestSearchAndUsage(t *testing.T) {
	m, dir := home(t, map[string]string{
		"web/wp-config.php":          "<?php\ndefine('DB_NAME', 'alice_wp');\ndefine('DB_USER', 'alice_wp');\n",
		"web/Config.PHP":             "nothing here",
		"web/node_modules/config.js": "alice_wp",
		"web/.hidden/config":         "alice_wp",
		"web/big.bin":                "\x00" + strings.Repeat("x", 100_000) + "alice_wp",
		"notes.txt":                  strings.Repeat("a ", 400) + "ALICE_WP" + strings.Repeat(" b", 400),
	})
	found := func(o SearchOptions) []string {
		t.Helper()
		res, err := m.Search(bg, "", o, nil)
		must(t, err)
		var out []string
		for _, f := range res.Matches {
			out = append(out, f.Path)
		}
		slices.Sort(out)
		return out
	}
	if got := found(SearchOptions{Name: "config"}); !slices.Equal(got, []string{"web/Config.PHP", "web/node_modules/config.js", "web/wp-config.php"}) {
		t.Fatalf("by name: %v", got)
	}
	if got := found(SearchOptions{Name: "*.php", CaseSensitive: true}); !slices.Equal(got, []string{"web/wp-config.php"}) {
		t.Fatalf("by pattern: %v", got)
	}
	if got := found(SearchOptions{Name: "config", Hidden: true, Skip: []string{"node_modules"}, Type: "file"}); !slices.Equal(got, []string{"web/.hidden/config", "web/Config.PHP", "web/wp-config.php"}) {
		t.Fatalf("hidden, skipping: %v", got)
	}
	if got := found(SearchOptions{MinSize: 1000, MaxSize: 2000}); !slices.Equal(got, []string{"notes.txt"}) {
		t.Fatalf("by size: %v", got)
	}
	res, err := m.Search(bg, "", SearchOptions{Content: "alice_wp"}, nil)
	must(t, err)
	if len(res.Matches) != 3 {
		t.Fatalf("by content: %+v", res.Matches)
	}
	for _, f := range res.Matches {
		switch f.Path {
		case "web/wp-config.php":
			if f.Line != 2 || f.Matches != 2 || f.Text != "define('DB_NAME', 'alice_wp');" {
				t.Fatalf("where: %+v", f)
			}
		case "notes.txt":
			if len(f.Text) > maxExcerpt || !strings.Contains(f.Text, "ALICE_WP") {
				t.Fatalf("a long line: %q", f.Text)
			}
		}
	}
	res, err = m.Search(bg, "", SearchOptions{Limit: 1}, nil)
	must(t, err)
	if len(res.Matches) != 1 || !res.Truncated || res.Why != "limit" {
		t.Fatalf("limit: %+v", res)
	}
	late, cancel := context.WithDeadline(bg, time.Now().Add(-time.Second))
	defer cancel()
	if res, err := m.Search(late, "", SearchOptions{}, nil); err != nil || !res.Truncated || res.Why != "time" {
		t.Fatalf("out of time: %+v %v", res, err)
	}

	if runtime.GOOS == "linux" {
		must(t, os.Link(filepath.Join(dir, "web", "big.bin"), filepath.Join(dir, "web", "same.bin")))
	}
	u, err := m.Usage(bg, "", nil)
	must(t, err)
	if u.Children[0].Name != "web" || !strings.HasSuffix(u.Largest[0].Path, ".bin") || u.Bytes < 100_000 || u.Bytes > 190_000 || len(u.Largest) != 6 {
		t.Fatalf("usage: %+v", u)
	}
	sum, err := m.Checksum(bg, "web/Config.PHP", "", nil)
	must(t, err)
	// sha256sum and md5sum of "nothing here".
	if want := fmt.Sprintf("%x", sha256.Sum256([]byte("nothing here"))); sum != want {
		t.Fatalf("checksum: %s", sum)
	}
	if md, _ := m.Checksum(bg, "web/Config.PHP", "md5", nil); md != fmt.Sprintf("%x", md5.Sum([]byte("nothing here"))) {
		t.Fatalf("md5: %s", md)
	}
}

func TestNaturalCompare(t *testing.T) {
	in := []string{"file10", "File2", "file1", "a", "B", "file02", "2", "10", "1"}
	slices.SortFunc(in, NaturalCompare)
	if !slices.Equal(in, []string{"1", "2", "10", "a", "B", "file1", "File2", "file02", "file10"}) {
		t.Fatalf("order: %v", in)
	}
}

func TestErrorsAreReadable(t *testing.T) {
	m, dir := home(t, map[string]string{"a/b": ""})
	_, err := m.Read("a/b/c", 0)
	if err == nil || strings.Contains(err.Error(), "openat") || strings.Contains(err.Error(), dir) {
		t.Fatalf("message: %v", err)
	}
	for _, c := range []struct{ name, ext, stem string }{{"a.tar.gz", ".tar.gz", "a"}, {".env", "", ".env"}, {"x.txt", ".txt", "x"}, {"none", "", "none"}} {
		if s, e := splitExt(c.name); s != c.stem || e != c.ext {
			t.Fatalf("%s: %q %q", c.name, s, e)
		}
	}
	if human(1536) != "1.5 KiB" || human(5) != "5 B" || human(200<<20) != "200 MiB" {
		t.Fatal("sizes")
	}
}
