package panelapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

func TestFileManager(t *testing.T) {
	e := newCertEnv(t, Config{})
	content := strings.Repeat("0123456789", 60_000) // 600 KB: two reads
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] != "file-op" {
			return agentclient.Response{OK: true}, nil
		}
		switch req["Op"] {
		case "list":
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"path":"public_html","entries":[{"name":"index.php","type":"file"}]}`)}, nil
		case "read":
			off := int(0)
			if v, ok := req["Offset"].(float64); ok {
				off = int(v)
			}
			end := min(off+512<<10, len(content))
			d, _ := json.Marshal(map[string]any{"size": len(content), "offset": off, "content_b64": base64.StdEncoding.EncodeToString([]byte(content[off:end])), "eof": end == len(content)})
			return agentclient.Response{OK: true, Details: d}, nil
		case "delete":
			if req["Path"] == "/" {
				return agentclient.Response{}, errors.New("the home folder itself cannot be deleted")
			}
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	code, out := e.alice.do("GET", "/api/v1/files?account=alice&path=public_html", nil)
	if code != 200 || len(out["entries"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	if code, _ := e.alice.do("GET", "/api/v1/files?account=bob&path=", nil); code != 403 {
		t.Fatal("another account's files")
	}
	if code, out := e.alice.do("POST", "/api/v1/files/write", map[string]any{"account": "alice", "path": "a.txt", "content_b64": "not base64!"}); code != 400 {
		t.Fatalf("bad base64: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/files/write", map[string]any{"account": "alice", "path": "a.txt", "content_b64": base64.StdEncoding.EncodeToString([]byte("hi")), "append": true}); code != 200 {
		t.Fatal("write")
	}
	if w := e.actions("file-op"); w[len(w)-1]["Append"] != true || w[len(w)-1]["Owner"] != "seller1" {
		t.Fatalf("write request: %v", w[len(w)-1])
	}
	if code, _ := e.alice.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "format", "path": "x"}); code != 400 {
		t.Fatal("an unknown op")
	}
	if code, out := e.alice.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "delete", "path": "/"}); code != 400 || !strings.Contains(out["error"].(string), "home folder") {
		t.Fatalf("the agent's refusal: %d %v", code, out)
	}
	if code, _ := e.alice.do("POST", "/api/v1/files/action", map[string]any{"account": "alice", "op": "delete", "path": "old"}); code != 200 {
		t.Fatal("delete")
	}
	if n := len(e.audits(t, "file-delete")); n != 1 {
		t.Fatalf("deletes audited: %d", n)
	}

	// A download streams the whole file over several reads.
	req := httptest.NewRequest("GET", "/api/v1/files/download?account=alice&path=public_html/big.txt", nil)
	req.RemoteAddr = here
	req.AddCookie(e.alice.cookie)
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != content || !strings.Contains(rec.Header().Get("Content-Disposition"), `"big.txt"`) {
		t.Fatalf("download: %d, %d bytes, %q", rec.Code, rec.Body.Len(), rec.Header().Get("Content-Disposition"))
	}
}
