package fileclient

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/filemgr"
)

// endless is a body that never ends by itself.
type endless struct{ n int64 }

func (e *endless) Read(b []byte) (int, error) {
	if e.n <= 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(b)), e.n))
	e.n -= int64(n)
	return n, nil
}

// socket serves one account's file service on a Unix socket, as systemd does.
func socket(t *testing.T, h http.Handler) *Client {
	t.Helper()
	dir := t.TempDir()
	l, err := net.Listen("unix", filepath.Join(dir, "alice.sock"))
	if err != nil {
		t.Skip(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return New(dir, nil)
}

// A disk that is full, or a lock, ends an upload in its middle. The reason
// must arrive, not just the broken connection.
func TestARefusalInTheMiddleOfAnUploadArrives(t *testing.T) {
	c := socket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.CopyN(io.Discard, r.Body, 20<<20)
		w.WriteHeader(http.StatusInsufficientStorage)
		_, _ = io.WriteString(w, `{"error":"the account is full","code":"no-space"}`)
	}))
	for i := range 12 {
		res, err := c.Send(context.Background(), "alice", "PUT", "/content?path=a", nil, &endless{200 << 20}, 200<<20)
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		var fe *filemgr.Error
		if err := Refusal(res); !errors.As(err, &fe) || fe.Code != filemgr.CodeNoSpace {
			t.Fatalf("attempt %d: %v", i, err)
		}
		res.Body.Close()
	}
}

func TestNobodyListens(t *testing.T) {
	c := New(t.TempDir(), nil)
	if _, err := c.Do(context.Background(), "alice", filemgr.Request{Op: "list"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no socket: %v", err)
	}
	for _, bad := range []string{"../alice", "a/b", "", strings.Repeat("a", 40)} {
		if _, err := c.Do(context.Background(), bad, filemgr.Request{Op: "list"}); err == nil {
			t.Fatalf("account %q was accepted", bad)
		}
	}
}

func TestAnswersAreNotTrusted(t *testing.T) {
	reply := ""
	c := socket(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, reply) }))
	for _, reply = range []string{"", "<html>", `{"error":"a\u0007b\nc","code":"denied"}`, `{"result":` + strings.Repeat(" ", maxReply) + `1}`} {
		_, err := c.Do(context.Background(), "alice", filemgr.Request{Op: "list"})
		if err == nil || strings.ContainsAny(err.Error(), "\a\n") {
			t.Fatalf("%.40q: %v", reply, err)
		}
	}
}
