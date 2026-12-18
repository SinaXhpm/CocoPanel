package guardclient

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func serveOnce(t *testing.T, reply string) (string, chan string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "g.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	got := make(chan string, 1)
	go func() {
		defer l.Close()
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		got <- line
		_, _ = c.Write([]byte(reply))
	}()
	return sock, got
}

func TestCallSendsOneLineAndParsesReply(t *testing.T) {
	sock, got := serveOnce(t, `{"ok":true,"decision":null}`+"\n")
	raw, err := Call(context.Background(), sock, map[string]string{"op": "lookup", "ip": "192.0.2.1"})
	if err != nil || !strings.Contains(string(raw), `"decision":null`) {
		t.Fatalf("call failed: %v %s", err, raw)
	}
	if line := <-got; line != `{"ip":"192.0.2.1","op":"lookup"}`+"\n" {
		t.Fatalf("unexpected request line %q", line)
	}
}

func TestCallTurnsGuardErrorsIntoErrors(t *testing.T) {
	sock, _ := serveOnce(t, `{"ok":false,"error":"invalid IP address"}`+"\n")
	if _, err := Call(context.Background(), sock, map[string]string{"op": "lift", "ip": "x"}); err == nil || err.Error() != "invalid IP address" {
		t.Fatalf("expected guard error, got %v", err)
	}
	sock, _ = serveOnce(t, "not json\n")
	if _, err := Call(context.Background(), sock, map[string]string{"op": "status"}); err == nil {
		t.Fatal("malformed reply accepted")
	}
	sock, _ = serveOnce(t, `{"ok":true,"incidents":["`+strings.Repeat("a", maxReply)+`"]}`+"\n")
	if _, err := Call(context.Background(), sock, map[string]string{"op": "incidents"}); !errors.Is(err, ErrReplyTooLarge) {
		t.Fatalf("expected the size limit, got %v", err)
	}
}
