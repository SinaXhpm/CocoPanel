package filemgr

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestFolderRequests(t *testing.T) {
	s, ts, dir := service(t, map[string]string{"site/index.html": "hi", "site/sub/a.txt": "a", "private/key": "k", "mail/box/1": "m"})
	in := func(r Request) (int, reply) {
		t.Helper()
		r.Folder = "site"
		return op(t, ts, r)
	}
	code, r := in(Request{Op: "list", Hidden: true})
	var l Listing
	must(t, json.Unmarshal(r.Result, &l))
	if code != 200 || strings.Join(names(&l), ",") != "sub,index.html" {
		t.Fatalf("list: %d %+v %v", code, r, names(&l))
	}
	// ".." stays in the folder.
	if code, r := in(Request{Op: "read", Path: "../private/key"}); code != 404 {
		t.Fatalf("read out of the folder: %d %+v", code, r)
	}
	if code, r := in(Request{Op: "read", Path: "sub/a.txt"}); code != 200 || !strings.Contains(string(r.Result), base64.StdEncoding.EncodeToString([]byte("a"))) {
		t.Fatalf("read: %d %+v", code, r)
	}
	for _, c := range []Request{
		{Op: "write", Path: "new.txt", ContentB64: base64.StdEncoding.EncodeToString([]byte("new"))},
		{Op: "mkdir", Path: "dir"},
		{Op: "new-file", Path: "dir/empty"},
		{Op: "rename", Path: "new.txt", Name: "renamed.txt"},
		{Op: "rename", Path: "renamed.txt", To: "../outside.txt"},
		{Op: "info", Path: "/"},
	} {
		if code, r := in(c); code != 200 {
			t.Fatalf("%s: %d %+v", c.Op, code, r)
		}
	}
	if text(t, dir, "site/outside.txt") != "new" || !exists(dir, "site/dir/empty") || exists(dir, "outside.txt") {
		t.Fatalf("changes landed elsewhere: %v", tree(t, dir))
	}
	// Deleting is for good: no trash in the folder, or in the home.
	if code, r := in(Request{Op: "delete", Paths: []string{"sub", "outside.txt"}}); code != 200 {
		t.Fatalf("delete: %d %+v", code, r)
	}
	if exists(dir, "site/sub") || exists(dir, "site/outside.txt") || exists(dir, "site/.local") || exists(dir, ".local") {
		t.Fatalf("delete: %v", tree(t, dir))
	}
	if _, r := op(t, ts, Request{Op: "jobs"}); strings.Contains(string(r.Result), "site/") {
		t.Fatalf("a finished delete is still listed: %s", r.Result)
	}
	if code, _ := in(Request{Op: "delete", Path: "/"}); code != 400 || !exists(dir, "site") {
		t.Fatalf("the folder itself was deleted: %d", code)
	}
	// Only the few operations of an FTP login.
	for _, o := range []string{"copy", "move", "link", "chmod", "fix-permissions", "compress", "extract", "archive", "search",
		"usage", "checksum", "trash", "restore", "empty-trash", "space", "jobs", "job", "job-stop", "upload-start",
		"upload-finish", "upload-stop", "upload-status", "nonsense"} {
		if code, r := in(Request{Op: o, Path: "index.html", To: "x"}); code != 403 || r.Code != CodeDenied {
			t.Fatalf("%s: %d %+v", o, code, r)
		}
	}
	if code, r := op(t, ts, Request{Op: "list", Folder: "gone"}); code != 404 {
		t.Fatalf("a folder that is gone: %d %+v", code, r)
	}
	// "." is the whole home; the server's folders stay.
	if code, r := op(t, ts, Request{Op: "delete", Path: "mail", Folder: "."}); code != 403 || !exists(dir, "mail/box/1") {
		t.Fatalf("mail deleted: %d %+v", code, r)
	}
	if code, r := op(t, ts, Request{Op: "delete", Path: "private/key", Folder: "/"}); code != 200 || exists(dir, "private/key") || exists(dir, ".local") {
		t.Fatalf("delete in the home: %d %+v %v", code, r, tree(t, dir))
	}
	// Run, as coco-files run does.
	if _, err := s.Run(bg, Request{Op: "delete", Path: "index.html", Folder: "site"}); err != nil || exists(dir, "site/index.html") {
		t.Fatalf("run: %v", err)
	}
	if _, err := s.Run(bg, Request{Op: "copy", Path: "dir", To: "x", Folder: "site"}); ErrorCode(err) != CodeDenied {
		t.Fatalf("run copy: %v", err)
	}
}

func TestFolderQuota(t *testing.T) {
	_, ts, dir := service(t, map[string]string{"site/index.html": "hi"})
	const quota = 64 << 10
	write := func(n int) (int, reply) {
		return op(t, ts, Request{Op: "write", Path: "f", ContentB64: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), n)),
			Folder: "site", QuotaBytes: quota})
	}
	if code, r := write(10); code != 200 {
		t.Fatalf("a small file: %d %+v", code, r)
	}
	if code, r := write(100 << 10); code != 507 || r.Code != CodeNoSpace || len(text(t, dir, "site/f")) != 10 {
		t.Fatalf("over the quota: %d %+v", code, r)
	}
	put := func(body io.Reader, quota string) (int, string) {
		res, b := do(t, "PUT", ts.URL+"/content?path=up&conflict=overwrite", body, FolderHeader, "site", FolderQuotaHeader, quota)
		return res.StatusCode, b
	}
	if code, b := put(strings.NewReader("up"), "65536"); code != 200 || text(t, dir, "site/up") != "up" {
		t.Fatalf("upload: %d %s", code, b)
	}
	big := strings.Repeat("y", 100<<10)
	if code, b := put(strings.NewReader(big), "65536"); code != 507 || text(t, dir, "site/up") != "up" {
		t.Fatalf("upload over the quota: %d %s", code, b)
	}
	// Of unknown length: stopped when it passes the quota.
	if code, b := put(io.MultiReader(strings.NewReader(big)), "65536"); code != 507 || text(t, dir, "site/up") != "up" {
		t.Fatalf("upload of unknown length: %d %s", code, b)
	}
	if code, b := put(strings.NewReader(big), "0"); code != 200 || len(text(t, dir, "site/up")) != len(big) {
		t.Fatalf("no quota: %d %s", code, b)
	}
	for _, e := range tree(t, dir) {
		if strings.Contains(e, tmpPrefix) {
			t.Fatalf("a temporary file is left: %v", tree(t, dir))
		}
	}
}

func TestFolderTransfers(t *testing.T) {
	_, ts, dir := service(t, map[string]string{"site/sub/a.txt": "a", "private/key": "k"})
	get := func(u string, header ...string) (int, string) {
		res, b := do(t, "GET", ts.URL+u, nil, header...)
		return res.StatusCode, b
	}
	if code, b := get("/content?path=sub/a.txt", FolderHeader, "site"); code != 200 || b != "a" {
		t.Fatalf("download: %d %q", code, b)
	}
	if code, b := get("/content?path=../private/key", FolderHeader, "site"); code != 404 || b == "k" {
		t.Fatalf("download out of the folder: %d %q", code, b)
	}
	if code, b := get("/content?path=private/key", FolderHeader, "."); code != 200 || b != "k" {
		t.Fatalf("download in the whole home: %d %q", code, b)
	}
	if code, _ := get("/content?path=a.txt", FolderHeader, "gone"); code != 404 {
		t.Fatalf("a folder that is gone: %d", code)
	}
	code, b := get("/zip?"+url.Values{"path": {"sub", "../private"}}.Encode(), FolderHeader, "site")
	if code != 404 {
		t.Fatalf("zip out of the folder: %d", code)
	}
	code, b = get("/zip?path=sub", FolderHeader, "site")
	z, err := zip.NewReader(strings.NewReader(b), int64(len(b)))
	if code != 200 || err != nil || len(z.File) == 0 || strings.Contains(b, "private") {
		t.Fatalf("zip: %d %v", code, err)
	}
	for _, f := range z.File {
		if !strings.HasPrefix(f.Name, "sub/") {
			t.Fatalf("zip holds %s", f.Name)
		}
	}
	res, _ := do(t, "PUT", ts.URL+"/part?id=0123456789abcdef&offset=0", strings.NewReader("x"), FolderHeader, "site")
	if res.StatusCode != 403 {
		t.Fatalf("an upload in parts: %d", res.StatusCode)
	}
	if exists(dir, "site/.local") {
		t.Fatal("an upload in parts left something")
	}
}

func TestFolderLinksStayInside(t *testing.T) {
	_, ts, dir := service(t, map[string]string{"site/a": "a", "private/key": "k"})
	symlink(t, "../private/key", filepath.Join(dir, "site", "leak"))
	symlink(t, "../private", filepath.Join(dir, "site", "dir"))
	for _, p := range []string{"leak", "dir/key"} {
		if code, r := op(t, ts, Request{Op: "read", Path: p, Folder: "site"}); code == 200 {
			t.Fatalf("read %s through a link: %+v", p, r)
		}
		if res, b := do(t, "GET", ts.URL+"/content?path="+p, nil, FolderHeader, "site"); res.StatusCode == 200 || b == "k" {
			t.Fatalf("download %s through a link: %d", p, res.StatusCode)
		}
	}
	if code, _ := op(t, ts, Request{Op: "write", Path: "dir/key", ContentB64: "eA==", Folder: "site"}); code == 200 || text(t, dir, "private/key") != "k" {
		t.Fatal("wrote through a link")
	}
	// Deleting the links leaves what they point to.
	if code, r := op(t, ts, Request{Op: "delete", Paths: []string{"leak", "dir"}, Folder: "site"}); code != 200 || !exists(dir, "private/key") {
		t.Fatalf("delete followed a link: %d %+v", code, r)
	}
}
