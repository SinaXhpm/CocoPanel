package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

type uploadEnv struct {
	h          http.Handler
	auth       *panelauth.Store
	incoming   string
	free       int64
	rootSecret string
	homes      *fileHomes
	mu         sync.Mutex
	sent       []map[string]any
}

func newUploadEnv(t *testing.T) *uploadEnv {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	ctx := context.Background()
	e := &uploadEnv{auth: auth, incoming: t.TempDir(), free: -1}
	for _, u := range []struct{ name, owner string }{{"alice", "seller1"}, {"mallory", "seller1"}} {
		if _, err := auth.CreateUser(ctx, u.name, panelauth.RoleUser, u.owner, "Password-1234!", ""); err != nil {
			t.Fatal(err)
		}
	}
	e.rootSecret, _ = auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	now, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now())
	if err := auth.EnableTOTP(ctx, "root", now); err != nil {
		t.Fatal(err)
	}
	for _, a := range []panelauth.ManagedAccount{{Account: "alice", Owner: "seller1"}, {Account: "bob", Owner: "seller2"}} {
		a.Domain, a.Plan, a.Shell, a.Gen, a.Domains = a.Account+".example.test", "starter", "sftp", 4, "[]"
		_ = auth.UpsertManagedAccount(ctx, a)
	}
	e.homes = newFileHomes(t)
	srv, _ := NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock", IncomingDir: e.incoming, FilesDial: e.homes.dial,
		FreeBytes: func(string) int64 { return e.free },
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			e.mu.Lock()
			e.sent = append(e.sent, m)
			e.mu.Unlock()
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"backup_id":"20261217-120000","file":"alice-import.tar.gz"}`)}, nil
		},
	})
	e.h = srv.Handler()
	return e
}

func (e *uploadEnv) root(t *testing.T) *testClient {
	next, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now().Add(30*time.Second))
	return login(t, e.h, "root", "Password-1234!", next)
}

// put sends raw bytes, as the browser does for a chunk.
func put(c *testClient, path string, body []byte) (int, map[string]any) {
	r := httptest.NewRequest("PUT", path, bytes.NewReader(body))
	r.RemoteAddr = "203.0.113.5:1"
	r.AddCookie(c.cookie)
	r.Header.Set("X-CSRF-Token", c.csrf)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestUploadInChunks(t *testing.T) {
	e := newUploadEnv(t)
	alice := login(t, e.h, "alice", "Password-1234!", "")
	size := int64(uploadChunk + 1000)
	start := map[string]any{"account": "alice", "name": `C:\fakepath\cpmove-alice.tar.gz`, "size": size}
	if code, out := alice.do("POST", "/api/v1/backups/uploads", start); code != 403 {
		t.Fatalf("owners may not upload until the admin allows it: %d %v", code, out)
	}
	if _, out := alice.do("GET", "/api/v1/backups/upload-settings", nil); out["may_upload"] != false {
		t.Fatalf("settings for an owner: %v", out)
	}
	root := e.root(t)
	if code, _ := root.do("POST", "/api/v1/backups/upload-settings", map[string]any{"users_may_upload": true, "user_max_gib": 0, "max_gib": 50}); code != 400 {
		t.Fatal("a zero limit was accepted")
	}
	if code, _ := alice.do("POST", "/api/v1/backups/upload-settings", map[string]any{"users_may_upload": true, "user_max_gib": 1, "max_gib": 50}); code != 403 {
		t.Fatal("an owner changed the upload settings")
	}
	if code, out := root.do("POST", "/api/v1/backups/upload-settings", map[string]any{"users_may_upload": true, "user_max_gib": 1, "max_gib": 50}); code != 200 {
		t.Fatalf("settings: %d %v", code, out)
	}
	for _, bad := range []map[string]any{
		{"account": "alice", "name": "notes.txt", "size": 10},
		{"account": "alice", "name": "x.tar.gz", "size": 0},
		{"account": "bob", "name": "x.tar.gz", "size": 10},
	} {
		if code, _ := alice.do("POST", "/api/v1/backups/uploads", bad); code == 201 || code == 200 {
			t.Fatalf("accepted %v", bad)
		}
	}
	if code, _ := alice.do("POST", "/api/v1/backups/uploads", map[string]any{"account": "alice", "name": "big.tar.gz", "size": 2 << 30}); code != 413 {
		t.Fatalf("an upload over the owner's limit: %d", code)
	}

	code, out := alice.do("POST", "/api/v1/backups/uploads", start)
	if code != 201 || out["received"] != float64(0) || out["name"] != "cpmove-alice.tar.gz" {
		t.Fatalf("start: %d %v", code, out)
	}
	id := out["id"].(string)
	path := "/api/v1/backups/uploads/" + id
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i * 7)
	}
	if code, out := put(alice, path+"?offset=0", data[:uploadChunk]); code != 200 || out["received"] != float64(uploadChunk) {
		t.Fatalf("first chunk: %d %v", code, out)
	}
	// The same chunk again: the reply says where to continue.
	if code, out := put(alice, path+"?offset=0", data[:100]); code != 409 || out["received"] != float64(uploadChunk) {
		t.Fatalf("repeated chunk: %d %v", code, out)
	}
	// More than the rest of the file: refused, nothing kept.
	if code, _ := put(alice, path+"?offset="+strconv.Itoa(uploadChunk), make([]byte, 2000)); code != 413 {
		t.Fatalf("a chunk past the end: %d", code)
	}
	// Another user cannot see or touch it.
	mallory := login(t, e.h, "mallory", "Password-1234!", "")
	if code, _ := put(mallory, path+"?offset="+strconv.Itoa(uploadChunk), data[uploadChunk:]); code != 404 {
		t.Fatalf("another user wrote into the upload: %d", code)
	}
	if code, _ := alice.do("POST", path+"/finish", map[string]any{}); code != 409 {
		t.Fatalf("finished an incomplete upload: %d", code)
	}
	// Starting the same file again continues it.
	if code, out := alice.do("POST", "/api/v1/backups/uploads", start); code != 200 || out["id"] != id || out["resumed"] != true || out["received"] != float64(uploadChunk) {
		t.Fatalf("resume: %d %v", code, out)
	}
	if code, out := put(alice, path+"?offset="+strconv.Itoa(uploadChunk), data[uploadChunk:]); code != 200 || out["received"] != float64(size) {
		t.Fatalf("last chunk: %d %v", code, out)
	}
	code, out = alice.do("POST", path+"/finish", map[string]any{})
	if code != 200 {
		t.Fatalf("finish: %d %v", code, out)
	}
	e.mu.Lock()
	sent := e.sent[len(e.sent)-1]
	e.mu.Unlock()
	file := "up-" + id + ".tar.gz"
	if sent["Action"] != "import-backup-file" || sent["Account"] != "alice" || sent["FileName"] != file || sent["Generation"] != float64(5) {
		t.Fatalf("agent request: %v", sent)
	}
	got, err := os.ReadFile(filepath.Join(e.incoming, file))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("the uploaded file differs from what was sent")
	}
	if _, err := os.Stat(filepath.Join(e.incoming, ".up-"+id+".part")); !os.IsNotExist(err) {
		t.Fatal("the partial file was left behind")
	}
	if _, out := alice.do("GET", "/api/v1/backups/uploads?account=alice", nil); len(out["uploads"].([]any)) != 0 {
		t.Fatalf("finished upload still listed: %v", out)
	}
}

func TestUploadSpaceAndCount(t *testing.T) {
	e := newUploadEnv(t)
	root := e.root(t)
	start := func(name string, size int64) int {
		code, _ := root.do("POST", "/api/v1/backups/uploads", map[string]any{"account": "bob", "name": name, "size": size})
		return code
	}
	gib := int64(1 << 30)
	e.free = 4 * gib
	if code := start("a.tar.zst", gib); code != 201 {
		t.Fatalf("first: %d", code)
	}
	if code := start("b.tar.zst", gib); code != 201 {
		t.Fatalf("second: %d", code)
	}
	// Only 0.5 GiB more, but the first two still need 2 GiB and 2 GiB stay free.
	if code := start("c.tar.zst", gib/2); code != 507 {
		t.Fatalf("space reserved by running uploads was not counted: %d", code)
	}
	e.free = 100 * gib
	if code := start("c.tar.zst", gib/2); code != 201 {
		t.Fatalf("third: %d", code)
	}
	if code := start("d.tar.zst", gib/2); code != 429 {
		t.Fatalf("a fourth upload at once: %d", code)
	}
	_, out := root.do("GET", "/api/v1/backups/uploads?account=bob", nil)
	list := out["uploads"].([]any)
	if len(list) != 3 {
		t.Fatalf("list: %v", out)
	}
	id := list[0].(map[string]any)["id"].(string)
	if code, _ := root.do("DELETE", "/api/v1/backups/uploads/"+id, nil); code != 200 {
		t.Fatal("cancel")
	}
	if _, err := os.Stat(filepath.Join(e.incoming, ".up-"+id+".part")); !os.IsNotExist(err) {
		t.Fatal("a cancelled upload left its file")
	}
	if code := start("d.tar.zst", gib/2); code != 201 {
		t.Fatalf("after cancelling one: %d", code)
	}
}

func TestFileManagerUploads(t *testing.T) {
	e := newUploadEnv(t)
	alice := login(t, e.h, "alice", "Password-1234!", "")
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB
	// Account owners may upload files even where backup uploads are off.
	start := map[string]any{"account": "alice", "dest": "/public_html/video.bin", "size": len(data)}
	code, out := alice.do("POST", "/api/v1/files/uploads", start)
	if code != http.StatusCreated {
		t.Fatalf("start: %d %v", code, out)
	}
	id := out["id"].(string)
	if code, _ := alice.do("POST", "/api/v1/files/uploads", map[string]any{"account": "alice", "dest": "public_html/", "size": 10}); code != 400 {
		t.Fatal("a folder as the destination")
	}
	if code, out := alice.do("POST", "/api/v1/files/uploads", map[string]any{"account": "alice", "dest": "big.iso", "size": int64(1) << 60}); code != http.StatusInsufficientStorage {
		t.Fatalf("more than the account has room for: %d %v", code, out)
	}
	// The backup endpoints do not see file uploads, nor the other way round.
	if code, _ := put(alice, "/api/v1/backups/uploads/"+id+"?offset=0", data); code != 404 {
		t.Fatalf("a file upload through the backup endpoint: %d", code)
	}
	if _, out := alice.do("GET", "/api/v1/backups/uploads?account=alice", nil); len(out["uploads"].([]any)) != 0 {
		t.Fatalf("listed as a backup: %v", out)
	}
	half := len(data) / 2
	if code, out := put(alice, "/api/v1/files/uploads/"+id+"?offset=0", data[:half]); code != 200 || out["received"] != float64(half) {
		t.Fatalf("chunk: %d %v", code, out)
	}
	// Starting the same file again continues it, where it stopped.
	if code, out := alice.do("POST", "/api/v1/files/uploads", start); code != 200 || out["resumed"] != true || out["received"] != float64(half) || out["id"] != id {
		t.Fatalf("again: %d %v", code, out)
	}
	if code, out := put(alice, "/api/v1/files/uploads/"+id+"?offset=0", data[:10]); code != 409 || out["received"] != float64(half) {
		t.Fatalf("a chunk at the wrong place: %d %v", code, out)
	}
	if code, out := alice.do("POST", "/api/v1/files/uploads/"+id+"/finish", nil); code == 200 {
		t.Fatalf("half a file was finished: %v", out)
	}
	if code, out := put(alice, "/api/v1/files/uploads/"+id+"?offset="+strconv.Itoa(half), data[half:]); code != 200 || out["received"] != float64(len(data)) {
		t.Fatalf("second chunk: %d %v", code, out)
	}
	_, list := alice.do("GET", "/api/v1/files/uploads?account=alice", nil)
	if ups := list["uploads"].([]any); len(ups) != 1 || ups[0].(map[string]any)["dest"] != "public_html/video.bin" {
		t.Fatalf("list: %v", list)
	}
	// Something got there first: the owner decides, and nothing is sent again.
	e.homes.write("alice", "public_html/video.bin", "old")
	if code, out := alice.do("POST", "/api/v1/files/uploads/"+id+"/finish", nil); code != 409 || out["code"] != "exists" {
		t.Fatalf("a file in the way: %d %v", code, out)
	}
	code, out = alice.do("POST", "/api/v1/files/uploads/"+id+"/finish", map[string]any{"conflict": "overwrite"})
	if code != 200 || e.homes.read("alice", "public_html/video.bin") != string(data) {
		t.Fatalf("finish: %d %v", code, out)
	}
	// Nothing was stored in the panel's own folder, and the record is gone.
	if entries, _ := os.ReadDir(e.incoming); len(entries) != 0 {
		t.Fatalf("in the incoming folder: %v", entries)
	}
	if _, out := alice.do("GET", "/api/v1/files/uploads?account=alice", nil); len(out["uploads"].([]any)) != 0 {
		t.Fatalf("after finish: %v", out)
	}
	if code, _ := alice.do("POST", "/api/v1/files/uploads", map[string]any{"account": "bob", "dest": "x.bin", "size": 1}); code != 403 {
		t.Fatal("an upload into another account")
	}
	// A cancelled upload leaves nothing in the home.
	_, out = alice.do("POST", "/api/v1/files/uploads", map[string]any{"account": "alice", "dest": "x.bin", "size": 5})
	id = out["id"].(string)
	if code, _ := alice.do("DELETE", "/api/v1/files/uploads/"+id, nil); code != 200 {
		t.Fatal("cancel")
	}
	if left, _ := filepath.Glob(e.homes.path("alice", ".adios-uploads", "*")); len(left) != 0 {
		t.Fatalf("left after cancelling: %v", left)
	}
}
