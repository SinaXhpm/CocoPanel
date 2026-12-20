package filemgr

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestArchiveRoundTrip(t *testing.T) {
	m, dir := home(t, map[string]string{"web/index.php": "<?php", "web/img/logo.png": strings.Repeat("p", 70_000), "web/empty/": "",
		"web/node_modules/x/y.js": "js", "web/app.log": "log", "notes.txt": "n"})
	links := runtime.GOOS != "windows"
	if links {
		must(t, os.Symlink("img/logo.png", filepath.Join(dir, "web", "logo")))
		must(t, os.Chmod(filepath.Join(dir, "web", "index.php"), 0o755))
	}
	old := time.Unix(1_600_000_000, 0)
	must(t, os.Chtimes(filepath.Join(dir, "web", "index.php"), old, old))
	for _, name := range []string{"a.zip", "b.tar", "c.tar.gz", "d.tgz", "e.tar.zst"} {
		res, err := m.Compress(bg, PackOptions{Sources: []string{"web", "notes.txt"}, To: name, Exclude: []string{"node_modules", "*.log"}}, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Archive != name || res.Files != 3 || res.Size == 0 {
			t.Fatalf("%s: %+v", name, res)
		}
		list, err := m.ListArchive(bg, name, nil)
		must(t, err)
		if list.Files != 3 || !slices.ContainsFunc(list.Entries, func(e ArchiveEntry) bool { return strings.TrimSuffix(e.Name, "/") == "web/empty" && e.Type == "dir" }) {
			t.Fatalf("%s: contents %+v", name, list)
		}
		out := "out-" + strings.ReplaceAll(name, ".", "-")
		got, err := m.Extract(bg, name, out, "", nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if text(t, dir, out+"/web/index.php") != "<?php" || text(t, dir, out+"/notes.txt") != "n" || len(text(t, dir, out+"/web/img/logo.png")) != 70_000 || !exists(dir, out+"/web/empty") || exists(dir, out+"/web/node_modules") || exists(dir, out+"/web/app.log") {
			t.Fatalf("%s: %v", name, tree(t, filepath.Join(dir, out)))
		}
		fi, _ := os.Stat(filepath.Join(dir, out, "web", "index.php"))
		if fi.ModTime().Unix() != old.Unix() {
			t.Fatalf("%s: time %v", name, fi.ModTime())
		}
		if links {
			if l, _ := os.Readlink(filepath.Join(dir, out, "web", "logo")); l != "img/logo.png" || fi.Mode().Perm() != 0o755 {
				t.Fatalf("%s: link %q, permissions %v", name, l, fi.Mode())
			}
		}
		if got.Skipped != 0 {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	_, err := m.Compress(bg, PackOptions{Sources: []string{"web"}, To: "a.zip"}, nil)
	wantCode(t, err, CodeExists, "an archive was overwritten")
	res, err := m.Compress(bg, PackOptions{Sources: []string{"web"}, To: "a.zip", Conflict: ConflictRename}, nil)
	must(t, err)
	if res.Archive != "a (1).zip" {
		t.Fatalf("renamed: %+v", res)
	}
	_, err = m.Compress(bg, PackOptions{Sources: []string{"web"}, To: "a.rar"}, nil)
	wantCode(t, err, CodeInvalid, "an unknown format")
	// Into the folder that is being packed: the archive leaves itself out.
	_, err = m.Compress(bg, PackOptions{Sources: []string{"web"}, To: "web/self.tar"}, nil)
	must(t, err)
	if list, _ := m.ListArchive(bg, "web/self.tar", nil); slices.ContainsFunc(list.Entries, func(e ArchiveEntry) bool {
		return strings.Contains(e.Name, "self") || strings.Contains(e.Name, tmpPrefix)
	}) {
		t.Fatalf("the archive holds itself: %+v", list.Entries)
	}
	// Two sources with one name.
	must(t, os.MkdirAll(filepath.Join(dir, "x"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "x", "notes.txt"), []byte("2"), 0o644))
	_, err = m.Compress(bg, PackOptions{Sources: []string{"notes.txt", "x/notes.txt"}, To: "two.zip"}, nil)
	must(t, err)
	if list, _ := m.ListArchive(bg, "two.zip", nil); len(list.Entries) != 2 || list.Entries[1].Name != "notes (1).txt" {
		t.Fatalf("names: %+v", list.Entries)
	}
}

type tarEntry struct {
	name, body, link string
	kind             byte
}

func makeTar(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		if e.kind == 0 {
			e.kind = tar.TypeReg
		}
		must(t, w.WriteHeader(&tar.Header{Name: e.name, Typeflag: e.kind, Size: int64(len(e.body)), Mode: 0o666, Linkname: e.link, ModTime: time.Unix(1_600_000_000, 0)}))
		_, err := w.Write([]byte(e.body))
		must(t, err)
	}
	must(t, w.Close())
	return b.Bytes()
}

func TestHostileArchives(t *testing.T) {
	m, dir := home(t, map[string]string{".ssh/authorized_keys": "mine", "in/": ""})
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for _, n := range []string{"../../escape.txt", "/abs.txt", `win\dir\file.txt`, "a/../../b.txt"} {
		w, err := zw.Create(n)
		must(t, err)
		_, _ = w.Write([]byte(n))
	}
	must(t, zw.Close())
	must(t, os.WriteFile(filepath.Join(dir, "evil.zip"), zb.Bytes(), 0o644))
	res, err := m.Extract(bg, "evil.zip", "in", "", nil)
	must(t, err)
	if got := tree(t, filepath.Join(dir, "in")); res.Files != 4 || !slices.Equal(got, []string{"abs.txt", "b.txt", "escape.txt", "win/", "win/dir/", "win/dir/file.txt"}) {
		t.Fatalf("zip slip: %v", got)
	}
	if exists(filepath.Dir(dir), "escape.txt") {
		t.Fatal("wrote outside the home")
	}

	// Links that lead out are not made, and nothing is written through one.
	must(t, os.WriteFile(filepath.Join(dir, "evil.tar"), makeTar(t,
		tarEntry{name: "way", kind: tar.TypeSymlink, link: "../.ssh"},
		tarEntry{name: "way/authorized_keys", body: "attacker"},
		tarEntry{name: "passwd", kind: tar.TypeSymlink, link: "/etc/passwd"},
		tarEntry{name: "sneaky", kind: tar.TypeSymlink, link: "b/../../.ssh/authorized_keys"},
		tarEntry{name: "fine", kind: tar.TypeSymlink, link: "way/authorized_keys"},
		tarEntry{name: "pipe", kind: tar.TypeFifo},
		tarEntry{name: "device", kind: tar.TypeBlock},
		tarEntry{name: "copy", kind: tar.TypeLink, link: "way/authorized_keys"},
		tarEntry{name: "gone", kind: tar.TypeLink, link: "../.ssh/authorized_keys"},
	), 0o644))
	res, err = m.Extract(bg, "evil.tar", "t", "", nil)
	must(t, err)
	if text(t, dir, ".ssh/authorized_keys") != "mine" || text(t, dir, "t/way/authorized_keys") != "attacker" || text(t, dir, "t/copy") != "attacker" {
		t.Fatal("wrote through a link")
	}
	for _, p := range []string{"t/passwd", "t/sneaky", "t/pipe", "t/device", "t/gone"} {
		if exists(dir, p) {
			t.Fatalf("made %s", p)
		}
	}
	if runtime.GOOS != "windows" && (res.Files != 3 || text(t, dir, "t/fine") != "attacker") {
		t.Fatalf("result: %+v", res)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "t", "copy")); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644 {
		t.Fatalf("permissions: %v", fi.Mode())
	}

	for _, bad := range []struct{ name, content, code string }{
		{"cut.tar.gz", "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff", CodeInvalid},
		{"x.zip", "PK\x03\x04 broken", CodeInvalid},
		{"x.rar", "Rar!\x1a\x07\x00", CodeUnsupported},
		{"x.7z", "7z\xbc\xaf\x27\x1c", CodeUnsupported},
		{"x.txt", "just text", CodeUnsupported},
		{"empty.zip", "", CodeInvalid},
	} {
		must(t, os.WriteFile(filepath.Join(dir, bad.name), []byte(bad.content), 0o644))
		_, err := m.Extract(bg, bad.name, "bad", "", nil)
		wantCode(t, err, bad.code, bad.name)
		if exists(dir, "bad") {
			t.Fatalf("%s left its folder", bad.name)
		}
	}
}

func TestExtractConflictsAndUndo(t *testing.T) {
	m, dir := home(t, map[string]string{"web/a.txt": "old", "web/mine": "m"})
	must(t, os.WriteFile(filepath.Join(dir, "s.tar"), makeTar(t, tarEntry{name: "a.txt", body: "new"}, tarEntry{name: "sub/b.txt", body: "b"}), 0o644))
	_, err := m.Extract(bg, "s.tar", "web", ConflictFail, nil)
	wantCode(t, err, CodeExists, "conflict fail")
	if exists(dir, "web/sub") {
		t.Fatal("a refused archive was unpacked in part")
	}
	res, err := m.Extract(bg, "s.tar", "web", ConflictSkip, nil)
	must(t, err)
	if res.Files != 1 || res.Skipped != 1 || text(t, dir, "web/a.txt") != "old" {
		t.Fatalf("conflict skip: %+v", res)
	}
	res, err = m.Extract(bg, "s.tar", "web", ConflictRename, nil)
	must(t, err)
	if res.To != "web (1)" || text(t, dir, "web (1)/a.txt") != "new" {
		t.Fatalf("conflict rename: %+v", res)
	}
	res, err = m.Extract(bg, "s.tar", "web", "", nil)
	must(t, err)
	if text(t, dir, "web/a.txt") != "new" || text(t, dir, "web/mine") != "m" {
		t.Fatalf("overwrite: %+v", res)
	}

	// An archive that breaks off leaves nothing new, and keeps old files.
	full := makeTar(t, tarEntry{name: "one", body: "1"}, tarEntry{name: "web/mine", body: "replaced"}, tarEntry{name: "deep/er/two", body: "2"}, tarEntry{name: "big", body: strings.Repeat("x", 50_000)})
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write(full)
	must(t, w.Close())
	must(t, os.WriteFile(filepath.Join(dir, "cut.tar.gz"), gz.Bytes()[:gz.Len()-40], 0o644))
	before := tree(t, dir)
	_, err = m.Extract(bg, "cut.tar.gz", "fresh", "", nil)
	wantCode(t, err, CodeInvalid, "an archive that breaks off")
	if after := tree(t, dir); !slices.Equal(before, after) {
		t.Fatalf("left behind: %v", after)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	_, err = m.Extract(ctx, "s.tar", "stopped", "", nil)
	wantCode(t, err, CodeCancelled, "a stopped job")
	if exists(dir, "stopped") {
		t.Fatal("a stopped job left its folder")
	}

	// One packed file that is no archive.
	gz.Reset()
	w = gzip.NewWriter(&gz)
	_, _ = w.Write([]byte("CREATE TABLE x;"))
	must(t, w.Close())
	must(t, os.WriteFile(filepath.Join(dir, "dump.sql.gz"), gz.Bytes(), 0o644))
	res, err = m.Extract(bg, "dump.sql.gz", ".", "", nil)
	must(t, err)
	if res.Files != 1 || text(t, dir, "dump.sql") != "CREATE TABLE x;" {
		t.Fatalf("one file: %+v", res)
	}
}

func TestStaysInside(t *testing.T) {
	for _, c := range []struct {
		at, to, dir string
		want        bool
	}{
		{"d/a", "b", "d", true}, {"d/x/a", "../b", "d", true}, {"d/a", "../b", "d", false}, {"d/a", "/d/b", "d", false},
		{"d/a", "x/../../b", "d", false}, {"a", "../b", ".", false}, {"a", "b", ".", true}, {"a", "", ".", false},
		{"d/a", "./b/c", "d", true}, {"d/a", "x/..", "d", false},
	} {
		if got := staysInside(c.at, c.to, c.dir); got != c.want {
			t.Errorf("%s -> %s in %s: %v", c.at, c.to, c.dir, got)
		}
	}
}

// Real archives of the tools people use, when they are installed.
func TestArchivesOfOtherTools(t *testing.T) {
	m, dir := home(t, map[string]string{"web/index.php": "<?php", "web/sub/x": "x"})
	for _, c := range []struct {
		file string
		cmd  []string
	}{
		{"o.zip", []string{"zip", "-qry", "o.zip", "web"}},
		{"o.tar.bz2", []string{"tar", "-cjf", "o.tar.bz2", "web"}},
		{"o.tar.zst", []string{"tar", "--zstd", "-cf", "o.tar.zst", "web"}},
		{"p.zip", []string{"zip", "-qrP", "secret", "p.zip", "web"}},
	} {
		if !runTool(dir, c.cmd...) {
			t.Logf("%s is not installed", c.cmd[0])
			continue
		}
		res, err := m.Extract(bg, c.file, "from-"+c.file, "", nil)
		if c.file == "p.zip" {
			wantCode(t, err, CodeUnsupported, "an archive with a password")
			continue
		}
		must(t, err)
		if res.Files != 2 || text(t, dir, "from-"+c.file+"/web/sub/x") != "x" {
			t.Fatalf("%s: %+v", c.file, res)
		}
	}
	// And ours open with theirs.
	for _, c := range []struct {
		file string
		cmd  []string
	}{{"m.zip", []string{"unzip", "-q", "m.zip", "-d", "m-zip"}}, {"m.tar.gz", []string{"tar", "-xzf", "m.tar.gz", "--one-top-level=m-gz"}}, {"m.tar.zst", []string{"tar", "--zstd", "-xf", "m.tar.zst", "--one-top-level=m-zst"}}} {
		_, err := m.Compress(bg, PackOptions{Sources: []string{"web"}, To: c.file}, nil)
		must(t, err)
		if !runTool(dir, c.cmd...) {
			t.Logf("%s is not installed, or could not open %s", c.cmd[0], c.file)
			continue
		}
		out := c.cmd[len(c.cmd)-1]
		out = strings.TrimPrefix(out, "--one-top-level=")
		if text(t, dir, out+"/web/index.php") != "<?php" {
			t.Fatalf("%s: %v", c.file, tree(t, dir))
		}
	}
}
