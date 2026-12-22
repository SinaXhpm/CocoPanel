package panelapi

import (
	"archive/zip"
	"bytes"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func TestFTPLoginFiles(t *testing.T) {
	e := newSubEnv(t)
	h := e.srv.Handler()
	const ftp, whole = "deploy@alice.example.test", "site@shop.example.test"
	e.homes.write("alice", "public_html/shop/index.html", "shop")
	e.homes.write("alice", "public_html/shop/img/logo.png", "png")
	e.homes.write("alice", "public_html/private.php", "secret")
	e.homes.write("alice", "mail/alice.example.test/info/new/1", "mail")
	for _, l := range []struct {
		login, folder string
		quota         int
	}{{ftp, "public_html/shop", 1}, {whole, "", 0}} {
		if code, out := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "add", "login": l.login,
			"password": subPassword, "folder": l.folder, "quota_mib": l.quota}); code != 200 {
			t.Fatalf("add %s: %d %v", l.login, code, out)
		}
		e.turnOn(t, e.alice, panelauth.RoleFTP, l.login, true)
	}
	_, f := signIn(t, h, ftp, subPassword)
	if f == nil {
		t.Fatal("sign-in failed")
	}
	names := func(c *testClient, p string) string {
		t.Helper()
		code, out := c.do("GET", "/api/v1/sub/files?hidden=1&path="+p, nil)
		if code != 200 {
			t.Fatalf("list %q: %d %v", p, code, out)
		}
		var got []string
		for _, x := range out["entries"].([]any) {
			got = append(got, x.(map[string]any)["name"].(string))
		}
		return strings.Join(got, ",")
	}

	// Its folder, and nothing above it.
	for _, p := range []string{"", "/", "..", "../.."} {
		if got := names(f, p); got != "img,index.html" {
			t.Fatalf("list %q: %s", p, got)
		}
	}
	if w := f.raw("GET", "/api/v1/sub/files/download?path=index.html", nil); w.Code != 200 || w.Body.String() != "shop" ||
		!strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("download: %d %q", w.Code, w.Body.String())
	}
	if w := f.raw("GET", "/api/v1/sub/files/download?path=../private.php", nil); w.Code != 404 || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("download out of the folder: %d %q", w.Code, w.Body.String())
	}
	w := f.raw("GET", "/api/v1/sub/files/download?path=img", nil)
	if z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len())); w.Code != 200 || err != nil || len(z.File) == 0 || z.File[0].Name != "img/" {
		t.Fatalf("zip: %d %v", w.Code, err)
	}

	// Uploads, within its FTP quota of 1 MiB.
	if w := f.raw("PUT", "/api/v1/sub/files/content?path=up.txt", []byte("up")); w.Code != 200 || e.homes.read("alice", "public_html/shop/up.txt") != "up" {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	if w := f.raw("PUT", "/api/v1/sub/files/content?path=big.bin", bytes.Repeat([]byte("x"), 2<<20)); w.Code != 507 {
		t.Fatalf("upload past the quota: %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(e.homes.path("alice", "public_html", "shop", "big.bin")); err == nil {
		t.Fatal("the upload past the quota was kept")
	}
	if runtime.GOOS != "windows" { // permissions stay with the owner
		if w := f.raw("PUT", "/api/v1/sub/files/content?path=mode.txt&mode=0777", []byte("m")); w.Code != 200 {
			t.Fatalf("upload with a mode: %d %s", w.Code, w.Body.String())
		}
		if info, err := os.Stat(e.homes.path("alice", "public_html", "shop", "mode.txt")); err != nil || info.Mode().Perm() == 0o777 {
			t.Fatalf("an FTP login set a mode: %v %v", info, err)
		}
		_ = os.Remove(e.homes.path("alice", "public_html", "shop", "mode.txt"))
	}

	// Changes.
	for _, c := range []map[string]any{
		{"op": "mkdir", "path": "new"},
		{"op": "new-file", "path": "new/a.txt"},
		{"op": "write", "path": "new/a.txt", "content_b64": b64("edited")},
		{"op": "rename", "path": "up.txt", "name": "moved.txt"},
		{"op": "rename", "path": "moved.txt", "to": "../../escape.txt"},
	} {
		if code, out := f.do("POST", "/api/v1/sub/files/action", c); code != 200 {
			t.Fatalf("%v: %d %v", c, code, out)
		}
	}
	if e.homes.read("alice", "public_html/shop/new/a.txt") != "edited" || e.homes.read("alice", "public_html/shop/escape.txt") != "up" {
		t.Fatalf("changes landed elsewhere: %s", names(f, ""))
	}
	if code, out := f.do("POST", "/api/v1/sub/files/action", map[string]any{"op": "write", "path": "huge", "content_b64": b64(strings.Repeat("x", 1<<20))}); code != 400 && code != 507 {
		t.Fatalf("a write past the quota: %d %v", code, out)
	}
	// Deleting is for good: no trash in the folder or the home.
	if code, out := f.do("POST", "/api/v1/sub/files/action", map[string]any{"op": "delete", "paths": []string{"new", "escape.txt"}}); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	for _, p := range []string{"public_html/shop/new", "public_html/shop/.local", ".local"} {
		if _, err := os.Stat(e.homes.path("alice", p)); err == nil {
			t.Fatalf("%s is there after a delete", p)
		}
	}
	if code, _ := f.do("POST", "/api/v1/sub/files/action", map[string]any{"op": "delete", "path": "/"}); code != 400 || names(f, "") != "img,index.html" {
		t.Fatalf("deleted its own folder: %d", code)
	}
	for _, op := range []string{"copy", "move", "chmod", "link", "compress", "extract", "restore", "empty-trash"} {
		if code, out := f.do("POST", "/api/v1/sub/files/action", map[string]any{"op": op, "path": "index.html", "to": "../x"}); code != 400 {
			t.Fatalf("%s: %d %v", op, code, out)
		}
	}
	// The audit log shows paths from the home, as the FTP login's.
	found := false
	for _, a := range e.audits(t, "file-mkdir") {
		found = found || (a.Actor == ftp && a.Role == panelauth.RoleFTP && a.Target == "alice:public_html/shop/new")
	}
	if !found {
		t.Fatalf("audit: %+v", e.audits(t, "file-mkdir"))
	}
	// The general file routes stay closed.
	if code, out := f.do("GET", "/api/v1/files?account=alice&path=public_html", nil); code != 403 || out["error"] != errSubRoute {
		t.Fatalf("files: %d %v", code, out)
	}

	// The owner moves the login's folder: the next request follows it.
	if code, out := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "change", "login": ftp, "folder": "public_html/shop/img"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	if got := names(f, ""); got != "logo.png" {
		t.Fatalf("after the move: %s", got)
	}
	// A login for the whole home sees it all, but the server's folders stay.
	_, all := signIn(t, h, whole, subPassword)
	if all == nil {
		t.Fatal("sign-in failed")
	}
	if got := names(all, ""); !strings.Contains(got, "public_html") || !strings.Contains(got, "mail") {
		t.Fatalf("whole home: %s", got)
	}
	if code, out := all.do("POST", "/api/v1/sub/files/action", map[string]any{"op": "delete", "path": "mail"}); code != 403 {
		t.Fatalf("deleted mail: %d %v", code, out)
	}
	// A plan without the file manager closes it for FTP logins too.
	e.setPlans(`{"plans":{"starter":{"MaxFtpAccounts":2,"DisabledFeatures":["files"]}}}`)
	if code, out := f.do("GET", "/api/v1/sub/files", nil); code != 403 || !strings.Contains(out["error"].(string), "plan") {
		t.Fatalf("plan without files: %d %v", code, out)
	}
	if w := f.raw("GET", "/api/v1/sub/files/download?path=logo.png", nil); w.Code != 403 {
		t.Fatalf("download on a plan without files: %d", w.Code)
	}
	e.setPlans(`{"plans":{"starter":{"MaxFtpAccounts":2,"DisabledFeatures":[]}}}`)
	// Deleted from the FTP server: its file manager goes with it.
	if code, out := e.alice.do("POST", "/api/v1/ftp", map[string]any{"account": "alice", "action": "delete", "login": ftp}); code != 200 {
		t.Fatalf("delete login: %d %v", code, out)
	}
	if code, _ := f.do("GET", "/api/v1/sub/files", nil); code != 401 {
		t.Fatalf("a deleted login lists files: %d", code)
	}
}

// The owner's own requests take no folder.
func TestOwnerFileActionsTakeNoFolder(t *testing.T) {
	e := newSubEnv(t)
	e.homes.write("alice", "public_html/index.html", "hi")
	if code, out := e.alice.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "mkdir", "path": "made", "folder": "public_html"}); code != 200 {
		t.Fatalf("mkdir: %d %v", code, out)
	}
	if _, err := os.Stat(e.homes.path("alice", "made")); err != nil {
		t.Fatalf("the folder went elsewhere: %v", err)
	}
}
