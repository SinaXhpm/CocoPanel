package panelapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// visit fetches an address as a stranger: no session.
func visit(h http.Handler, method, path string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "198.51.100.7:1"
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestFileShares(t *testing.T) {
	e := newSubEnv(t)
	h := e.srv.Handler()
	ctx := context.Background()
	e.homes.write("alice", "public_html/report.pdf", "report")
	e.homes.write("alice", "public_html/dir/x", "x")
	share := func(body map[string]any) (int, map[string]any, string) {
		t.Helper()
		body["account"] = "alice"
		code, out := e.alice.do("POST", "/api/v1/files/shares", body)
		if code != 200 {
			return code, out, ""
		}
		u, err := url.Parse(out["url"].(string))
		if err != nil || !regexp.MustCompile(`^/share/[0-9a-f]{32}/[0-9a-f]{64}$`).MatchString(u.Path) || u.Port() != "2083" {
			t.Fatalf("address: %v", out["url"])
		}
		return code, out, u.Path
	}
	list := func() []any {
		t.Helper()
		code, out := e.alice.do("GET", "/api/v1/files/shares?account=alice", nil)
		if code != 200 {
			t.Fatalf("list: %d %v", code, out)
		}
		return out["shares"].([]any)
	}

	for _, bad := range []map[string]any{
		{"path": "public_html/dir"},
		{"path": ""},
		{"path": "/"},
		{"path": "public_html/report.pdf", "days": 0},
		{"path": "public_html/report.pdf", "days": 31},
		{"path": "public_html/report.pdf", "max_downloads": -1},
	} {
		if code, out, _ := share(bad); code != 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if code, _, _ := share(map[string]any{"path": "public_html/gone.pdf"}); code != 404 {
		t.Fatalf("a file that is not there: %d", code)
	}

	// Anyone with the address downloads the file, as a download.
	_, out, link := share(map[string]any{"path": "/public_html/../public_html/report.pdf"})
	id := out["share"].(map[string]any)["id"].(string)
	key := link[strings.LastIndexByte(link, '/')+1:]
	w := visit(h, "GET", link)
	if w.Code != 200 || w.Body.String() != "report" || !strings.Contains(w.Header().Get("Content-Disposition"), `attachment; filename=report.pdf`) ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") || w.Header().Get("X-Robots-Tag") == "" ||
		w.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	// Continued: a range does not count again.
	if w := visit(h, "GET", link, "Range", "bytes=2-"); w.Code != 206 || w.Body.String() != "port" {
		t.Fatalf("range: %d %q", w.Code, w.Body.String())
	}
	if w := visit(h, "HEAD", link); w.Code != 200 {
		t.Fatalf("head: %d", w.Code)
	}
	l := list()
	if len(l) != 1 {
		t.Fatalf("list: %v", l)
	}
	if s := l[0].(map[string]any); s["path"] != "public_html/report.pdf" || s["downloads"] != float64(1) || s["active"] != true ||
		s["created_by"] != "alice" || s["hash"] != nil {
		t.Fatalf("listed as %v", s)
	}
	// The panel keeps no key.
	if raw, _ := e.auth.GetMeta(ctx, sharePrefix+id); raw == "" || strings.Contains(raw, key) {
		t.Fatalf("kept: %s", raw)
	}
	if code, out := e.alice.do("GET", "/api/v1/files/shares?account=alice", nil); code != 200 || strings.Contains(jsonText(out), key) {
		t.Fatal("the list shows the key")
	}

	// Wrong addresses say nothing.
	for _, p := range []string{
		"/share/" + id + "/" + strings.Repeat("0", 64),
		"/share/" + strings.Repeat("a", 32) + "/" + key,
		"/share/" + id + "/" + key[:63],
		"/share/" + id + "/" + strings.ToUpper(key),
	} {
		if w := visit(h, "GET", p); w.Code != 404 || strings.Contains(w.Body.String(), "report") {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body.String())
		}
	}

	// A download limit counts every download, whole.
	_, out, limited := share(map[string]any{"path": "public_html/report.pdf", "max_downloads": 2, "days": 1})
	if out["share"].(map[string]any)["expires"].(float64) > float64(time.Now().Add(25*time.Hour).Unix()) {
		t.Fatalf("expires: %v", out)
	}
	for i := range 2 {
		if w := visit(h, "GET", limited, "Range", "bytes=2-"); w.Code != 200 || w.Body.String() != "report" {
			t.Fatalf("limited download %d: %d %q", i, w.Code, w.Body.String())
		}
	}
	if w := visit(h, "GET", limited); w.Code != 410 {
		t.Fatalf("past the limit: %d", w.Code)
	}

	// Expired.
	f, _ := e.srv.loadShare(ctx, id)
	f.Expires = time.Now().Add(-time.Minute).Unix()
	_ = e.srv.saveShare(ctx, f)
	if w := visit(h, "GET", link); w.Code != 410 {
		t.Fatalf("expired: %d", w.Code)
	}
	if l := list(); len(l) != 2 || l[0].(map[string]any)["active"] != false || l[1].(map[string]any)["active"] != false {
		t.Fatalf("listed: %v", l)
	}
	// Forgotten a day after they end.
	e.srv.pruneShares(ctx, time.Now())
	if len(list()) != 2 {
		t.Fatal("pruned too early")
	}
	e.srv.pruneShares(ctx, time.Now().Add(25*time.Hour))
	if len(list()) != 0 {
		t.Fatal("not pruned")
	}

	// Gone, moved or suspended: the visitor learns nothing of the home.
	_, _, link = share(map[string]any{"path": "public_html/report.pdf"})
	if err := os.Remove(e.homes.path("alice", "public_html", "report.pdf")); err != nil {
		t.Fatal(err)
	}
	if w := visit(h, "GET", link); w.Code != 404 || strings.Contains(w.Body.String(), "public_html") {
		t.Fatalf("file gone: %d %s", w.Code, w.Body.String())
	}
	e.homes.write("alice", "public_html/report.pdf", "again")
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Suspended = true
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	if w := visit(h, "GET", link); w.Code != 404 || strings.Contains(w.Body.String(), "again") {
		t.Fatalf("suspended: %d %s", w.Code, w.Body.String())
	}
	acct.Suspended = false
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	e.setPlans(`{"plans":{"starter":{"MaxFtpAccounts":2,"DisabledFeatures":["files"]}}}`)
	if w := visit(h, "GET", link); w.Code != 404 {
		t.Fatalf("plan without files: %d", w.Code)
	}
	e.setPlans(`{"plans":{"starter":{"MaxFtpAccounts":2,"DisabledFeatures":[]}}}`)
	if w := visit(h, "GET", link); w.Code != 200 || w.Body.String() != "again" {
		t.Fatalf("again: %d %s", w.Code, w.Body.String())
	}

	// Another account's owner sees and ends none of them.
	if _, err := e.auth.CreateUser(ctx, "bob", panelauth.RoleUser, "seller2", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	bob := login(t, h, "bob", "Password-1234!", "")
	id = list()[0].(map[string]any)["id"].(string)
	if code, _ := bob.do("GET", "/api/v1/files/shares?account=alice", nil); code != 403 {
		t.Fatal("bob listed alice's links")
	}
	if code, _ := bob.do("POST", "/api/v1/files/shares", map[string]any{"account": "alice", "path": "public_html/report.pdf"}); code != 403 {
		t.Fatal("bob shared alice's file")
	}
	if code, _ := bob.do("DELETE", "/api/v1/files/shares/"+id+"?account=alice", nil); code != 403 {
		t.Fatal("bob ended alice's link")
	}
	if code, _ := bob.do("DELETE", "/api/v1/files/shares/"+id+"?account=bob", nil); code == 200 {
		t.Fatal("bob ended alice's link through his own account")
	}
	// Ended by its account.
	if code, out := e.alice.do("DELETE", "/api/v1/files/shares/"+id+"?account=alice", nil); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	if w := visit(h, "GET", link); w.Code != 404 {
		t.Fatalf("after delete: %d", w.Code)
	}
	if len(e.audits(t, "file-share")) != 3 || len(e.audits(t, "file-unshare")) != 1 {
		t.Fatalf("audit: %d %d", len(e.audits(t, "file-share")), len(e.audits(t, "file-unshare")))
	}
	// A deleted account takes its links along.
	_, _, link = share(map[string]any{"path": "public_html/report.pdf"})
	e.srv.forgetFiles(ctx, "alice")
	if w := visit(h, "GET", link); w.Code != 404 || len(list()) != 0 {
		t.Fatalf("after the account: %d", w.Code)
	}
}
