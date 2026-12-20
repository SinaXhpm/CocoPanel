package panelapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/filemgr"
)

// fileHomes runs a real file service per account, over a folder each.
type fileHomes struct {
	t    *testing.T
	base string
	mu   sync.Mutex
	addr map[string]string
	down map[string]bool
}

func newFileHomes(t *testing.T) *fileHomes {
	return &fileHomes{t: t, base: t.TempDir(), addr: map[string]string{}, down: map[string]bool{}}
}

func (f *fileHomes) path(account string, p ...string) string {
	return filepath.Join(append([]string{f.base, account}, p...)...)
}

func (f *fileHomes) write(account, p, content string) {
	f.t.Helper()
	file := f.path(account, filepath.FromSlash(p))
	if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(content), 0o644)); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fileHomes) read(account, p string) string {
	b, err := os.ReadFile(f.path(account, filepath.FromSlash(p)))
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

func (f *fileHomes) setDown(account string, down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down[account] = down
}

func (f *fileHomes) dial(ctx context.Context, account string) (net.Conn, error) {
	f.mu.Lock()
	addr, down := f.addr[account], f.down[account]
	if addr == "" && !down {
		if err := os.MkdirAll(f.path(account, "public_html"), 0o755); err != nil {
			f.t.Error(err)
		}
		m, err := filemgr.Open(f.path(account))
		if err != nil {
			f.mu.Unlock()
			return nil, err
		}
		s := filemgr.NewServer(m)
		ts := httptest.NewServer(s)
		f.t.Cleanup(func() { ts.Close(); s.Close(); m.Close() })
		addr = ts.Listener.Addr().String()
		f.addr[account] = addr
	}
	f.mu.Unlock()
	if down {
		return nil, &net.OpError{Op: "dial", Err: errors.New("no such socket")}
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
}

// raw sends a request as the browser does and returns the whole answer.
func (c *testClient) raw(method, path string, body []byte, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	r.RemoteAddr = here
	r.AddCookie(c.cookie)
	r.Header.Set("X-CSRF-Token", c.csrf)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestFileManager(t *testing.T) {
	homes := newFileHomes(t)
	e := newCertEnv(t, Config{FilesDial: homes.dial})
	a := e.alice
	content := strings.Repeat("0123456789", 60_000) // 600 KB
	homes.write("alice", "public_html/index.php", "<?php echo 1;")
	homes.write("alice", "public_html/big.txt", content)
	homes.write("alice", "public_html/.htaccess", "x")

	code, out := a.do("GET", "/api/v1/files?account=alice&path=public_html", nil)
	if code != 200 || len(out["entries"].([]any)) != 2 {
		t.Fatalf("list: %d %v", code, out)
	}
	if _, out := a.do("GET", "/api/v1/files?account=alice&path=public_html&hidden=1", nil); len(out["entries"].([]any)) != 3 {
		t.Fatalf("with hidden files: %v", out)
	}
	if code, _ := a.do("GET", "/api/v1/files?account=bob&path=", nil); code != 403 {
		t.Fatal("another account's files")
	}
	if code, out := a.do("GET", "/api/v1/files?account=alice&path=nope", nil); code != 404 || out["code"] != "not-found" {
		t.Fatalf("a missing folder: %d %v", code, out)
	}

	// Writing, with the version the editor read.
	if code, out := a.do("POST", "/api/v1/files/write", map[string]any{"account": "alice", "path": "a.txt", "content_b64": "not base64!"}); code != 400 {
		t.Fatalf("bad base64: %d %v", code, out)
	}
	code, out = a.do("POST", "/api/v1/files/write", map[string]any{"account": "alice", "path": "a.txt", "content_b64": b64("one")})
	if code != 200 || homes.read("alice", "a.txt") != "one" {
		t.Fatalf("write: %d %v", code, out)
	}
	res := a.raw("GET", "/api/v1/files/content?account=alice&path=a.txt", nil)
	tag := res.Header().Get("ETag")
	if res.Code != 200 || res.Body.String() != "one" || tag == "" || !strings.HasPrefix(res.Header().Get("Content-Type"), "text/plain") ||
		!strings.Contains(res.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("content: %d %q %v", res.Code, res.Body, res.Header())
	}
	if res := a.raw("PUT", "/api/v1/files/content?account=alice&path=a.txt&conflict=overwrite", []byte("two"), "If-Match", tag); res.Code != 200 || homes.read("alice", "a.txt") != "two" {
		t.Fatalf("saving: %d %s", res.Code, res.Body)
	}
	if res := a.raw("PUT", "/api/v1/files/content?account=alice&path=a.txt&conflict=overwrite", []byte("three"), "If-Match", tag); res.Code != 409 || !strings.Contains(res.Body.String(), `"changed"`) {
		t.Fatalf("saving over somebody else's change: %d %s", res.Code, res.Body)
	}
	if res := a.raw("PUT", "/api/v1/files/content?account=alice&path=new/deep/b.html&parents=1", []byte("<b>")); res.Code != 200 {
		t.Fatalf("a new file in a new folder: %d %s", res.Code, res.Body)
	}
	// A page of the customer is shown as text, never run.
	if res := a.raw("GET", "/api/v1/files/content?account=alice&path=new/deep/b.html", nil); !strings.HasPrefix(res.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("HTML as %s", res.Header().Get("Content-Type"))
	}

	// Actions: an unknown one, the home itself, and a conflict.
	if code, _ := a.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "format", "path": "x"}); code != 400 {
		t.Fatal("an unknown op")
	}
	if code, out := a.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "delete", "path": "/"}); code != 400 && code != 403 {
		t.Fatalf("deleting the home: %d %v", code, out)
	}
	homes.write("alice", "copy/a.txt", "old")
	cp := map[string]any{"account": "alice", "op": "copy", "path": "a.txt", "to": "copy", "into": true}
	if code, out := a.do("POST", "/api/v1/files/action", cp); code != 409 || out["code"] != "exists" {
		t.Fatalf("a file in the way: %d %v", code, out)
	}
	cp["conflict"] = "rename"
	if code, out := a.do("POST", "/api/v1/files/action", cp); code != 200 || homes.read("alice", "copy/a (1).txt") != "two" || homes.read("alice", "copy/a.txt") != "old" {
		t.Fatalf("keeping both: %d %v", code, out)
	}

	// Deleting goes to the trash unless the owner says otherwise.
	if code, out := a.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "delete", "path": "a.txt"}); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	_, trash := a.do("GET", "/api/v1/files/trash?account=alice", nil)
	items := trash["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("trash: %v", trash)
	}
	id := items[0].(map[string]any)["id"]
	if code, out := a.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "restore", "ids": []any{id}}); code != 200 || homes.read("alice", "a.txt") != "two" {
		t.Fatalf("restore: %d %v", code, out)
	}
	if code, out := a.do("POST", "/api/v1/files/settings", map[string]any{"account": "alice", "use_trash": false, "show_hidden": true}); code != 200 || out["settings"].(map[string]any)["trash_days"] != 30.0 {
		t.Fatalf("settings: %d %v", code, out)
	}
	if code, _ := a.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "delete", "path": "a.txt"}); code != 200 {
		t.Fatal("delete for good")
	}
	if _, trash := a.do("GET", "/api/v1/files/trash?account=alice", nil); len(trash["items"].([]any)) != 0 {
		t.Fatalf("the trash after deleting for good: %v", trash)
	}
	if _, out := a.do("GET", "/api/v1/files?account=alice&path=public_html", nil); len(out["entries"].([]any)) != 3 {
		t.Fatalf("hidden files by preference: %v", out)
	}
	for _, bad := range []map[string]any{{"sort": "color"}, {"trash_days": 900}, {"file_mode": "9"}, {"colour": 1}, {"start_folder": "a\x00b"}} {
		bad["account"] = "alice"
		if code, _ := a.do("POST", "/api/v1/files/settings", bad); code != 400 {
			t.Fatalf("a bad setting was taken: %v", bad)
		}
	}
	if n := len(e.audits(t, "file-delete")); n != 3 {
		t.Fatalf("deletes audited: %d", n)
	}

	// Searching, and what takes space.
	code, out = a.do("GET", "/api/v1/files/search?account=alice&path=public_html&content=echo", nil)
	if code != 200 || len(out["matches"].([]any)) != 1 {
		t.Fatalf("search: %d %v", code, out)
	}
	if code, out := a.do("GET", "/api/v1/files/usage?account=alice", nil); code != 200 || out["bytes"].(float64) < 600_000 {
		t.Fatalf("usage: %d %v", code, out)
	}

	// Downloads: whole, continued, and a folder as a zip.
	res = a.raw("GET", "/api/v1/files/download?account=alice&path=public_html/big.txt", nil)
	if res.Code != 200 || res.Body.String() != content || !strings.Contains(res.Header().Get("Content-Disposition"), `big.txt`) {
		t.Fatalf("download: %d, %d bytes, %v", res.Code, res.Body.Len(), res.Header())
	}
	res = a.raw("GET", "/api/v1/files/download?account=alice&path=public_html/big.txt", nil, "Range", "bytes=599990-")
	if res.Code != 206 || res.Body.String() != "0123456789" || res.Header().Get("Content-Range") != "bytes 599990-599999/600000" {
		t.Fatalf("the rest of a download: %d %q %v", res.Code, res.Body, res.Header())
	}
	res = a.raw("GET", "/api/v1/files/download?account=alice&path=public_html", nil)
	if res.Code != 200 || !bytes.HasPrefix(res.Body.Bytes(), []byte("PK")) || !strings.Contains(res.Header().Get("Content-Disposition"), "public_html.zip") {
		t.Fatalf("a folder: %d %v", res.Code, res.Header())
	}

	// A suspended account's files are closed.
	acct, _ := e.auth.GetManagedAccount(context.Background(), "alice")
	acct.Suspended = true
	_ = e.auth.UpsertManagedAccount(context.Background(), acct)
	if code, _ := e.root(t).do("GET", "/api/v1/files?account=alice", nil); code != 403 {
		t.Fatal("a suspended account's files")
	}
}

func TestFileServiceIsRepaired(t *testing.T) {
	homes := newFileHomes(t)
	e := newCertEnv(t, Config{FilesDial: homes.dial})
	homes.setDown("alice", true)
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "open-files" && req["Owner"] == "seller1" {
			homes.setDown("alice", false)
		}
		return agentclient.Response{OK: true}, nil
	}
	if code, out := e.alice.do("GET", "/api/v1/files?account=alice", nil); code != 200 {
		t.Fatalf("after the agent repaired it: %d %v", code, out)
	}
	if n := len(e.actions("open-files")); n != 1 {
		t.Fatalf("repairs: %d", n)
	}
	// One that stays away is asked to be repaired once, not for ever.
	homes.setDown("alice", true)
	e.hook = func(map[string]any) (agentclient.Response, error) { return agentclient.Response{OK: true}, nil }
	if code, out := e.alice.do("GET", "/api/v1/files?account=alice", nil); code != 503 || !strings.Contains(out["error"].(string), "does not answer") {
		t.Fatalf("a service that stays away: %d %v", code, out)
	}
	if n := len(e.actions("open-files")); n != 2 {
		t.Fatalf("repairs: %d", n)
	}
}

func TestTrashIsEmptiedByAge(t *testing.T) {
	homes := newFileHomes(t)
	e := newCertEnv(t, Config{FilesDial: homes.dial})
	homes.write("alice", "old.txt", "x")
	if code, _ := e.alice.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "delete", "path": "old.txt"}); code != 200 {
		t.Fatal("delete")
	}
	count := func() int {
		_, trash := e.alice.do("GET", "/api/v1/files/trash?account=alice", nil)
		return len(trash["items"].([]any))
	}
	ctx := context.Background()
	e.srv.fileChores(ctx, time.Now().Add(24*time.Hour))
	if count() != 1 {
		t.Fatal("the trash was emptied on the first day")
	}
	e.srv.fileChores(ctx, time.Now().Add(31*24*time.Hour))
	for i := 0; i < 50 && count() != 0; i++ { // it is a job
		time.Sleep(20 * time.Millisecond)
	}
	if n := count(); n != 0 {
		t.Fatalf("in the trash after 31 days: %d", n)
	}
	// A deleted account leaves nothing behind.
	e.srv.forgetFiles(ctx, "alice")
	if left, _ := e.auth.MetaWithPrefix(ctx, "files_"); len(left) != 0 {
		t.Fatalf("left over: %v", left)
	}
}

func TestTooManyTransfers(t *testing.T) {
	var f fileState
	var leave []func()
	for range maxTransfersPerLogin {
		l, ok := f.enter("alice")
		if !ok {
			t.Fatal("refused too early")
		}
		leave = append(leave, l)
	}
	if _, ok := f.enter("alice"); ok {
		t.Fatal("more transfers than allowed")
	}
	if l, ok := f.enter("bob"); !ok {
		t.Fatal("somebody else has to wait")
	} else {
		l()
	}
	leave[0]()
	if _, ok := f.enter("alice"); !ok {
		t.Fatal("no place after one left")
	}
}

var _ io.Reader = (*patient)(nil)
