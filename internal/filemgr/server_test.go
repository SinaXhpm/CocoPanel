package filemgr

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func runTool(dir string, cmd ...string) bool {
	c := exec.Command(cmd[0], cmd[1:]...)
	c.Dir = dir
	return c.Run() == nil
}

type reply struct {
	Result json.RawMessage `json:"result"`
	Job    *JobView        `json:"job"`
	Error  string          `json:"error"`
	Code   string          `json:"code"`
}

func service(t *testing.T, files map[string]string) (*Server, *httptest.Server, string) {
	t.Helper()
	m, dir := home(t, files)
	s := NewServer(m)
	ts := httptest.NewServer(s)
	t.Cleanup(func() { ts.Close(); s.Close() })
	return s, ts, dir
}

func op(t *testing.T, ts *httptest.Server, r Request) (int, reply) {
	t.Helper()
	b, _ := json.Marshal(r)
	res, err := http.Post(ts.URL+"/op", "application/json", bytes.NewReader(b))
	must(t, err)
	defer res.Body.Close()
	var out reply
	must(t, json.NewDecoder(res.Body).Decode(&out))
	return res.StatusCode, out
}

func do(t *testing.T, method, u string, body io.Reader, header ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, u, body)
	must(t, err)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	must(t, err)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func TestServiceOperations(t *testing.T) {
	s, ts, dir := service(t, map[string]string{"web/index.php": "<?php", "web/a/b": "b"})
	code, r := op(t, ts, Request{Op: "list", Path: "web"})
	var l Listing
	must(t, json.Unmarshal(r.Result, &l))
	if code != 200 || len(l.Entries) != 2 {
		t.Fatalf("list: %d %+v", code, r)
	}
	for _, c := range []struct {
		r    Request
		want int
		code string
	}{
		{Request{Op: "list", Path: "nope"}, 404, CodeNotFound},
		{Request{Op: "format"}, 400, CodeInvalid},
		{Request{Op: "new-file", Path: "web/index.php"}, 409, CodeExists},
		{Request{Op: "delete", Path: "/"}, 400, CodeInvalid},
		{Request{Op: "delete"}, 400, CodeInvalid},
		{Request{Op: "delete", Path: "logs"}, 403, CodeDenied},
		{Request{Op: "write", Path: "x", ContentB64: "%%%"}, 400, CodeInvalid},
		{Request{Op: "job", ID: "x"}, 404, CodeNotFound},
		{Request{Op: "read", PathB64: "%%"}, 400, CodeInvalid},
	} {
		if code, r := op(t, ts, c.r); code != c.want || r.Code != c.code || r.Error == "" {
			t.Fatalf("%+v: %d %+v", c.r, code, r)
		}
	}
	if code, r := op(t, ts, Request{Op: "copy", Path: "web", To: "copy"}); code != 200 || !exists(dir, "copy/a/b") {
		t.Fatalf("copy: %d %+v", code, r)
	}
	if code, r := op(t, ts, Request{Op: "compress", Paths: []string{"web"}, To: "w.zip"}); code != 200 {
		t.Fatalf("compress: %d %+v", code, r)
	}
	// Without a target an archive is unpacked next to itself.
	must(t, os.Rename(filepath.Join(dir, "w.zip"), filepath.Join(dir, "copy", "w.zip")))
	if code, r := op(t, ts, Request{Op: "extract", Path: "copy/w.zip"}); code != 200 || !exists(dir, "copy/web/a/b") {
		t.Fatalf("extract: %d %+v", code, r)
	}
	if code, r := op(t, ts, Request{Op: "delete", Paths: []string{"copy"}}); code != 200 || exists(dir, "copy") {
		t.Fatalf("delete: %d %+v", code, r)
	}
	code, r = op(t, ts, Request{Op: "trash"})
	if code != 200 || !strings.Contains(string(r.Result), `"path":"copy"`) {
		t.Fatalf("trash: %s", r.Result)
	}
	if code, _ := op(t, ts, Request{Op: "restore", IDs: []string{"copy"}}); code != 200 || !exists(dir, "copy/a/b") {
		t.Fatal("restore")
	}
	if res, _ := do(t, "POST", ts.URL+"/op", strings.NewReader(`{"op":"list","shell":"rm"}`)); res.StatusCode != 400 {
		t.Fatalf("an unknown field: %d", res.StatusCode)
	}
	if s.Idle() <= 0 {
		t.Fatal("not idle although nothing is going on")
	}
}

func TestServiceContent(t *testing.T) {
	_, ts, dir := service(t, map[string]string{"web/a b.txt": "0123456789"})
	u := ts.URL + "/content?path=" + url.QueryEscape("web/a b.txt")
	res, body := do(t, "GET", u, nil)
	tag := res.Header.Get("ETag")
	if res.StatusCode != 200 || body != "0123456789" || tag == "" || res.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("get: %d %q %v", res.StatusCode, body, res.Header)
	}
	if res, body := do(t, "GET", u, nil, "Range", "bytes=2-4"); res.StatusCode != 206 || body != "234" {
		t.Fatalf("range: %d %q", res.StatusCode, body)
	}
	if res, _ := do(t, "GET", u, nil, "If-None-Match", tag); res.StatusCode != 304 {
		t.Fatalf("not modified: %d", res.StatusCode)
	}
	if res, body := do(t, "PUT", u, strings.NewReader("new"), "If-Match", tag); res.StatusCode != 200 || text(t, dir, "web/a b.txt") != "new" {
		t.Fatalf("put: %d %s", res.StatusCode, body)
	}
	if res, body := do(t, "PUT", u, strings.NewReader("late"), "If-Match", tag); res.StatusCode != 409 || !strings.Contains(body, CodeChanged) {
		t.Fatalf("a stale version: %d %s", res.StatusCode, body)
	}
	if res, _ := do(t, "GET", ts.URL+"/content?path=web", nil); res.StatusCode != 400 {
		t.Fatalf("a folder's content: %d", res.StatusCode)
	}

	res, body = do(t, "GET", ts.URL+"/zip?path=web&path=nope", nil)
	if res.StatusCode != 404 {
		t.Fatalf("a zip of nothing: %d %s", res.StatusCode, body)
	}
	res, body = do(t, "GET", ts.URL+"/zip?path=web", nil)
	zr, err := zip.NewReader(strings.NewReader(body), int64(len(body)))
	if res.StatusCode != 200 || err != nil || len(zr.File) != 2 {
		t.Fatalf("zip: %d %v", res.StatusCode, err)
	}

	id := strings.Repeat("0f", 16)
	if code, r := op(t, ts, Request{Op: "upload-start", ID: id, Path: "web/up.bin", Size: 6}); code != 200 {
		t.Fatalf("start: %+v", r)
	}
	part := ts.URL + "/part?id=" + id + "&offset="
	if res, body := do(t, "PUT", part+"0", strings.NewReader("abc")); res.StatusCode != 200 || !strings.Contains(body, `"received":3`) {
		t.Fatalf("part: %d %s", res.StatusCode, body)
	}
	if res, body := do(t, "PUT", part+"0", strings.NewReader("abc")); res.StatusCode != 409 || !strings.Contains(body, `"received":3`) {
		t.Fatalf("a repeated part: %d %s", res.StatusCode, body)
	}
	_, _ = do(t, "PUT", part+"3", strings.NewReader("def"))
	if code, r := op(t, ts, Request{Op: "upload-finish", ID: id, Path: "web/up.bin", Size: 6}); code != 200 || text(t, dir, "web/up.bin") != "abcdef" {
		t.Fatalf("finish: %+v", r)
	}
}

func TestServiceJobs(t *testing.T) {
	s, ts, dir := service(t, map[string]string{"web/x": "x"})
	// A job that waits until the test lets it go.
	gate := make(chan struct{})
	j, err := s.jobs.start("copy", "web", time.Minute, func(ctx context.Context, p *Progress) (any, error) {
		p.expect(4, 0)
		p.add(1, 0)
		select {
		case <-gate:
			return "finished", nil
		case <-ctx.Done():
			return nil, explain(ctx.Err(), "web")
		}
	})
	must(t, err)
	if s.Idle() != 0 {
		t.Fatal("idle while a job runs")
	}
	code, r := op(t, ts, Request{Op: "job", ID: j.id})
	var v JobView
	must(t, json.Unmarshal(r.Result, &v))
	if code != 200 || v.State != "running" || v.Percent != 25 {
		t.Fatalf("running: %+v", v)
	}
	close(gate)
	_, r = op(t, ts, Request{Op: "job", ID: j.id, Wait: 5})
	must(t, json.Unmarshal(r.Result, &v))
	if v.State != "done" || v.Percent != 100 || v.Result != "finished" {
		t.Fatalf("done: %+v", v)
	}
	// At most three at once; a stopped one says so.
	var ids []string
	for range maxRunning {
		j, err := s.jobs.start("copy", "web", time.Minute, func(ctx context.Context, _ *Progress) (any, error) {
			<-ctx.Done()
			return nil, explain(ctx.Err(), "web")
		})
		must(t, err)
		ids = append(ids, j.id)
	}
	if code, r := op(t, ts, Request{Op: "copy", Path: "web", To: "c"}); code != 429 || r.Code != CodeBusy || exists(dir, "c") {
		t.Fatalf("a fourth job: %d %+v", code, r)
	}
	_, r = op(t, ts, Request{Op: "job-stop", ID: ids[0]})
	must(t, json.Unmarshal(r.Result, &v))
	if v.State != "cancelled" {
		t.Fatalf("stopped: %+v", v)
	}
	// Not waiting gives the job at once, with its own status.
	code, r = op(t, ts, Request{Op: "copy", Path: "web", To: "c", Wait: -1})
	if code != 202 && code != 200 {
		t.Fatalf("without waiting: %d %+v", code, r)
	}
	if _, r := op(t, ts, Request{Op: "jobs"}); !strings.Contains(string(r.Result), ids[1]) {
		t.Fatalf("jobs: %s", r.Result)
	}
	bad, err := s.jobs.start("copy", "web", time.Minute, nil)
	if err == nil {
		<-bad.done
		if v := bad.view(); v.State != "failed" || strings.Contains(v.Error, "nil") {
			t.Fatalf("a crash: %+v", v)
		}
	}
}

// The requests a network drive makes, as Windows, macOS and cadaver do.
func TestWebDAV(t *testing.T) {
	s, ts, dir := service(t, map[string]string{"docs/report.txt": "v1", "docs/sub/x": "x", "private/key": "k", "logs/a": "", "web/": ""})
	dav := func(method, p string, body io.Reader, header ...string) (*http.Response, string) {
		t.Helper()
		return do(t, method, ts.URL+p, body, append([]string{DavHeader, "1"}, header...)...)
	}
	res, body := dav("PROPFIND", "/docs/", nil, "Depth", "1")
	if res.StatusCode != 207 || !strings.Contains(body, "/docs/report.txt") || !strings.Contains(body, "text/plain") || strings.Contains(body, "key") {
		t.Fatalf("propfind: %d %s", res.StatusCode, body)
	}
	if res, body := dav("PROPFIND", "/", nil); res.StatusCode != 403 || !strings.Contains(body, "finite-depth") {
		t.Fatalf("everything at once: %d %s", res.StatusCode, body)
	}
	if res, body := dav("GET", "/docs/report.txt", nil, "Range", "bytes=1-1"); res.StatusCode != 206 || body != "1" {
		t.Fatalf("get: %d %q", res.StatusCode, body)
	}
	if res, _ := dav("PUT", "/docs/new.txt", strings.NewReader("new")); res.StatusCode != 201 || text(t, dir, "docs/new.txt") != "new" {
		t.Fatalf("put: %d", res.StatusCode)
	}
	if res, _ := dav("PUT", "/nowhere/new.txt", strings.NewReader("new")); res.StatusCode != 409 {
		t.Fatalf("put without a folder: %d", res.StatusCode)
	}
	if res, _ := dav("MKCOL", "/docs/folder", nil); res.StatusCode != 201 {
		t.Fatalf("mkcol: %d", res.StatusCode)
	}
	if res, body := dav("MOVE", "/docs/new.txt", nil, "Destination", ts.URL+"/docs/folder/moved%20file.txt"); res.StatusCode != 201 || !exists(dir, "docs/folder/moved file.txt") {
		t.Fatalf("move: %d %s", res.StatusCode, body)
	}
	if res, _ := dav("COPY", "/docs/sub", nil, "Destination", ts.URL+"/docs/sub2"); res.StatusCode != 201 || text(t, dir, "docs/sub2/x") != "x" {
		t.Fatalf("copy: %d", res.StatusCode)
	}
	if res, _ := dav("DELETE", "/docs/sub2", nil); res.StatusCode != 204 || exists(dir, "docs/sub2") {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	for _, p := range []string{"/", "/logs", "/../logs"} {
		if res, _ := dav("DELETE", p, nil); res.StatusCode != 403 || !exists(dir, "logs/a") {
			t.Fatalf("delete %s: %d", p, res.StatusCode)
		}
	}

	// An upload that breaks off keeps the old file and leaves no rest.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("half"))
		for range 250 { // until the server has it
			if rest, _ := filepath.Glob(filepath.Join(dir, "docs", tmpPrefix+"*")); len(rest) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		pw.CloseWithError(io.ErrUnexpectedEOF)
	}()
	req, _ := http.NewRequest("PUT", ts.URL+"/docs/report.txt", pr)
	req.Header.Set(DavHeader, "1")
	if res, err := http.DefaultTransport.RoundTrip(req); err == nil {
		res.Body.Close()
	}
	for range 250 {
		if s.Idle() != 0 && len(tree(t, filepath.Join(dir, "docs"))) == 5 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if text(t, dir, "docs/report.txt") != "v1" || len(tree(t, filepath.Join(dir, "docs"))) != 5 {
		t.Fatalf("after a broken upload: %v", tree(t, dir))
	}

	// Locks: others wait, the holder writes, and the service stays up.
	lock := `<?xml version="1.0"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>me</D:owner></D:lockinfo>`
	res, body = dav("LOCK", "/docs/report.txt", strings.NewReader(lock), "Timeout", "Infinite, Second-4100000000")
	token := res.Header.Get("Lock-Token")
	if res.StatusCode != 200 || token == "" || !strings.Contains(body, "Second-3600") {
		t.Fatalf("lock: %d %s", res.StatusCode, body)
	}
	if s.Idle() != 0 {
		t.Fatal("idle while a file is locked")
	}
	if res, _ := dav("PUT", "/docs/report.txt", strings.NewReader("other")); res.StatusCode != 423 {
		t.Fatalf("write to a locked file: %d", res.StatusCode)
	}
	// A login limited to the folder sees the same lock under its own path.
	if res, _ := dav("PUT", "/report.txt", strings.NewReader("other"), DavFolderHeader, "docs"); res.StatusCode != 423 {
		t.Fatalf("a locked file through another login: %d", res.StatusCode)
	}
	if res, _ := dav("PUT", "/docs/report.txt", strings.NewReader("v2"), "If", "("+token+")"); res.StatusCode != 201 && res.StatusCode != 204 {
		t.Fatalf("write with the lock: %d", res.StatusCode)
	}
	if res, _ := dav("UNLOCK", "/docs/report.txt", nil, "Lock-Token", token); res.StatusCode != 204 || text(t, dir, "docs/report.txt") != "v2" {
		t.Fatalf("unlock: %d", res.StatusCode)
	}

	// Windows sets the file's time after copying it.
	patch := `<?xml version="1.0"?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32LastModifiedTime>Sun, 13 Sep 2020 12:26:40 GMT</Z:Win32LastModifiedTime><Z:Win32FileAttributes>00000020</Z:Win32FileAttributes></D:prop></D:set></D:propertyupdate>`
	res, body = dav("PROPPATCH", "/docs/report.txt", strings.NewReader(patch))
	fi, _ := os.Stat(filepath.Join(dir, "docs", "report.txt"))
	if res.StatusCode != 207 || !strings.Contains(body, "200 OK") || fi.ModTime().Unix() != 1_600_000_000 {
		t.Fatalf("proppatch: %d %s %v", res.StatusCode, body, fi.ModTime())
	}

	// A login limited to one folder cannot leave it.
	if res, body := dav("PROPFIND", "/", nil, "Depth", "1", DavFolderHeader, "docs"); res.StatusCode != 207 || !strings.Contains(body, "/report.txt") || strings.Contains(body, "private") {
		t.Fatalf("a limited login: %d %s", res.StatusCode, body)
	}
	for _, p := range []string{"/../private/key", "/%2e%2e/private/key", "/private/key"} {
		if res, body := dav("GET", p, nil, DavFolderHeader, "docs"); res.StatusCode != 404 && !strings.Contains(body, "404") {
			t.Fatalf("%s: %d %q", p, res.StatusCode, body)
		}
	}
	if res, _ := dav("GET", "/x", nil, DavFolderHeader, "gone"); res.StatusCode != 404 {
		t.Fatalf("a folder that is gone: %d", res.StatusCode)
	}
}

func TestLimitedLoginAndLinks(t *testing.T) {
	_, ts, dir := service(t, map[string]string{"docs/a": "a", "private/key": "k"})
	symlink(t, "../private/key", filepath.Join(dir, "docs", "leak"))
	res, body := do(t, "GET", ts.URL+"/leak", nil, DavHeader, "1", DavFolderHeader, "docs")
	if res.StatusCode == 200 || strings.Contains(body, "k\n") || body == "k" {
		t.Fatalf("read through a link: %d %q", res.StatusCode, body)
	}
	if res, body := do(t, "PROPFIND", ts.URL+"/", nil, DavHeader, "1", DavFolderHeader, "docs", "Depth", "1"); res.StatusCode != 207 || strings.Contains(body, "leak") {
		t.Fatalf("a link out of the folder is listed: %s", body)
	}
}

func TestCleanUpOldUploads(t *testing.T) {
	m, dir := home(t, nil)
	s := NewServer(m)
	for i, age := range []time.Duration{time.Hour, 100 * time.Hour} {
		id := strings.Repeat(strconv.Itoa(i), 32)
		_, err := m.StartPart(id, "x", 1, SaveOptions{})
		must(t, err)
		at := time.Now().Add(-age)
		must(t, os.Chtimes(filepath.Join(dir, uploadDir, id), at, at))
	}
	s.CleanUp()
	if left := tree(t, filepath.Join(dir, uploadDir)); len(left) != 1 || left[0][0] != '0' {
		t.Fatalf("left: %v", left)
	}
}
