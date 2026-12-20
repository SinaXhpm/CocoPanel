package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func jsonText(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestWebDisk(t *testing.T) {
	homes := newFileHomes(t)
	var events bytes.Buffer
	e := newCertEnv(t, Config{FilesDial: homes.dial, AuthEvents: &events})
	a := e.alice
	homes.write("alice", "public_html/index.html", "<h1>")
	homes.write("alice", "secret.txt", "secret")

	add := func(body map[string]any) (string, string) {
		t.Helper()
		body["account"], body["op"] = "alice", "add"
		code, out := a.do("POST", "/api/v1/webdisk", body)
		if code != 200 {
			t.Fatalf("add: %d %v", code, out)
		}
		if out["url"] != "https://example.com:2078/" || len(out["connect"].([]any)) < 4 {
			t.Fatalf("how to connect: %v", out)
		}
		return out["login"].(map[string]any)["username"].(string), out["password"].(string)
	}
	login, pw := add(map[string]any{"login": "My Laptop"})
	if login != "alice_my-laptop" || len(pw) != 23 {
		t.Fatalf("login %q, password of %d", login, len(pw))
	}
	site, sitePW := add(map[string]any{"login": "designer", "folder": "/public_html"})
	viewer, viewerPW := add(map[string]any{"login": "viewer", "folder": "new/photos", "read_only": true})
	if code, _ := a.do("POST", "/api/v1/webdisk", map[string]any{"account": "alice", "op": "add", "login": "my laptop"}); code != 409 {
		t.Fatal("the same login twice")
	}
	for _, bad := range []map[string]any{
		{"op": "add", "login": ""}, {"op": "add", "login": "a/b"}, {"op": "add", "login": "x", "folder": "secret.txt"},
		{"op": "burn", "login": "designer"}, {"op": "password", "login": "nobody"},
	} {
		bad["account"] = "alice"
		if code, out := a.do("POST", "/api/v1/webdisk", bad); code < 400 {
			t.Fatalf("%v: %d %v", bad, code, out)
		}
	}
	if code, _ := a.do("GET", "/api/v1/webdisk?account=bob", nil); code != 403 {
		t.Fatal("another account's logins")
	}

	dav := func(user, pass, method, target string, body string, header ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.Host, r.RemoteAddr = "example.com:2078", here
		r.Header.Set(webDiskHeader, webDiskService)
		if user != "" {
			r.SetBasicAuth(user, pass)
		}
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w
	}
	// Who may come in.
	events.Reset()
	if w := dav("", "", "PROPFIND", "/", ""); w.Code != 401 || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("without a login: %d", w.Code)
	}
	if events.Len() != 0 {
		t.Fatalf("a missing password is no attempt: %s", events.String())
	}
	for range 3 { // a device with an old password: noted once
		if w := dav(login, "old-password", "PROPFIND", "/", ""); w.Code != 401 {
			t.Fatalf("a wrong password: %d", w.Code)
		}
	}
	_ = dav(login, "another", "PROPFIND", "/", "")
	if n := strings.Count(events.String(), "auth-failure ip=203.0.113.5 user=alice_my-laptop"); n != 2 {
		t.Fatalf("failures noted: %d\n%s", n, events.String())
	}
	for _, user := range []string{login, "Alice_my-laptop", `EXAMPLE\alice_my-laptop`} {
		w := dav(user, strings.ToUpper(strings.ReplaceAll(pw, "-", "")), "PROPFIND", "/", "", "Depth", "1")
		if w.Code != 207 || !strings.Contains(w.Body.String(), "/public_html/") {
			t.Fatalf("%s: %d %s", user, w.Code, w.Body)
		}
	}
	if n := len(e.audits(t, "webdisk-connect")); n != 1 {
		t.Fatalf("connections noted: %d", n)
	}

	// Reading and writing, with the addresses the client uses.
	w := dav(login, pw, "GET", "/public_html/index.html", "")
	if w.Code != 200 || w.Body.String() != "<h1>" || w.Header().Get("Content-Disposition") != "attachment" ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("GET: %d %q %v", w.Code, w.Body, w.Header())
	}
	if w := dav(login, pw, "PUT", "/notes/a%20b.txt", "hi"); w.Code != 409 {
		t.Fatalf("a file in a missing folder: %d", w.Code)
	}
	if w := dav(login, pw, "MKCOL", "/notes", ""); w.Code != 201 {
		t.Fatalf("MKCOL: %d", w.Code)
	}
	if w := dav(login, pw, "PUT", "/notes/a%20b.txt", "hi"); w.Code != 201 || homes.read("alice", "notes/a b.txt") != "hi" {
		t.Fatalf("PUT: %d", w.Code)
	}
	if w := dav(login, pw, "MOVE", "/notes/a%20b.txt", "", "Destination", "https://example.com:2078/notes/c.txt", "Overwrite", "F"); w.Code != 201 || homes.read("alice", "notes/c.txt") != "hi" {
		t.Fatalf("MOVE: %d %s", w.Code, w.Body)
	}
	if w := dav(login, pw, "MOVE", "/notes/c.txt", "", "Destination", "https://other.example:2078/c.txt"); w.Code < 400 {
		t.Fatalf("MOVE to another server: %d", w.Code)
	}
	if w := dav(login, pw, "GET", "/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "network drive") {
		t.Fatalf("a browser: %d %s", w.Code, w.Body)
	}
	if w := dav(login, pw, "OPTIONS", "/", ""); w.Code != 200 || w.Header().Get("DAV") != "1, 2" || !strings.Contains(w.Header().Get("Allow"), "LOCK") {
		t.Fatalf("OPTIONS: %d %v", w.Code, w.Header())
	}
	if w := dav(login, pw, "TRACE", "/", ""); w.Code != 405 {
		t.Fatalf("TRACE: %d", w.Code)
	}

	// A login for one folder sees nothing else.
	if w := dav(site, sitePW, "GET", "/index.html", ""); w.Code != 200 {
		t.Fatalf("the folder's file: %d", w.Code)
	}
	for _, p := range []string{"/secret.txt", "/../secret.txt", "/%2e%2e/secret.txt"} {
		if w := dav(site, sitePW, "GET", p, ""); w.Code == 200 && strings.Contains(w.Body.String(), "secret") {
			t.Fatalf("%s left the folder", p)
		}
	}
	// A login for reading changes nothing.
	homes.write("alice", "new/photos/a.jpg", "jpg")
	if w := dav(viewer, viewerPW, "GET", "/a.jpg", ""); w.Code != 200 {
		t.Fatalf("reading: %d", w.Code)
	}
	for _, m := range []string{"PUT", "DELETE", "MKCOL", "MOVE", "LOCK", "PROPPATCH"} {
		if w := dav(viewer, viewerPW, m, "/a.jpg", "x", "Destination", "https://example.com:2078/b.jpg"); w.Code != 403 {
			t.Fatalf("%s by a reader: %d", m, w.Code)
		}
	}
	if w := dav(viewer, viewerPW, "OPTIONS", "/", ""); w.Header().Get("DAV") != "1" || strings.Contains(w.Header().Get("Allow"), "PUT") {
		t.Fatalf("OPTIONS for a reader: %v", w.Header())
	}

	// Other rights, another password, and none.
	if code, out := a.do("POST", "/api/v1/webdisk", map[string]any{"account": "alice", "op": "change", "login": "viewer", "read_only": false}); code != 200 || out["login"].(map[string]any)["folder"] != "new/photos" {
		t.Fatalf("change: %d %v", code, out)
	}
	if w := dav(viewer, viewerPW, "PUT", "/b.jpg", "x"); w.Code != 201 {
		t.Fatalf("writing after the change: %d", w.Code)
	}
	_, out := a.do("POST", "/api/v1/webdisk", map[string]any{"account": "alice", "op": "password", "login": viewer})
	if w := dav(viewer, viewerPW, "GET", "/a.jpg", ""); w.Code != 401 {
		t.Fatalf("the old password: %d", w.Code)
	}
	if w := dav(viewer, out["password"].(string), "GET", "/a.jpg", ""); w.Code != 200 {
		t.Fatalf("the new password: %d", w.Code)
	}
	if code, _ := a.do("POST", "/api/v1/webdisk", map[string]any{"account": "alice", "op": "delete", "login": "viewer"}); code != 200 {
		t.Fatal("delete")
	}
	_, list := a.do("GET", "/api/v1/webdisk?account=alice", nil)
	if l := list["logins"].([]any); len(l) != 2 || l[1].(map[string]any)["last_used"].(float64) == 0 || strings.Contains(jsonText(list), "digest") {
		t.Fatalf("list: %v", list)
	}

	// The panel itself does not answer on this port.
	if w := dav("", "", "GET", "/api/v1/health", ""); w.Code != 401 {
		t.Fatalf("the panel on the Web Disk's port: %d", w.Code)
	}

	// The plan, a suspension and the account's end stop it.
	e.hook = func(map[string]any) (agentclient.Response, error) {
		return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{"DisabledFeatures":["web-disk"]}}}`)}, nil
	}
	e.srv.plans.mu.Lock()
	e.srv.plans.at, e.srv.plans.failedAt = time.Time{}, time.Time{}
	e.srv.plans.mu.Unlock()
	if w := dav(login, pw, "GET", "/public_html/index.html", ""); w.Code != 403 {
		t.Fatalf("a plan without Web Disk: %d", w.Code)
	}
	ctx := context.Background()
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Suspended = true
	_ = e.auth.UpsertManagedAccount(ctx, acct)
	if w := dav(login, pw, "GET", "/public_html/index.html", ""); w.Code != 403 || !strings.Contains(w.Body.String(), "suspended") {
		t.Fatalf("a suspended account: %d %s", w.Code, w.Body)
	}
	_ = e.auth.DeleteManagedAccount(ctx, "alice")
	if w := dav(login, pw, "GET", "/public_html/index.html", ""); w.Code != 403 {
		t.Fatalf("a deleted account: %d", w.Code)
	}
}
