package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunOneOperation(t *testing.T) {
	home := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(home, "a.txt"), []byte("a"), 0o644))
	var out bytes.Buffer
	must(run([]string{"run", "--home", home}, strings.NewReader(`{"op":"copy","path":"a.txt","to":"b.txt"}`), &out))
	if b, _ := os.ReadFile(filepath.Join(home, "b.txt")); string(b) != "a" || !strings.Contains(out.String(), `"to":["b.txt"]`) {
		t.Fatalf("copy: %s", out.String())
	}
	for _, bad := range []struct{ args, in string }{
		{"run", `{"op":"list"}`},
		{"run --home relative", `{"op":"list"}`},
		{"run --home " + home, `{"op":"shell"}`},
		{"run --home " + home, `{"op":"list","cmd":"x"}`},
		{"run --home " + home + " extra", `{"op":"list"}`},
		{"serve --home " + home, ""},
		{"list --home " + home, ""},
	} {
		if err := run(strings.Fields(bad.args), strings.NewReader(bad.in), io.Discard); err == nil {
			t.Fatalf("accepted %q with %q", bad.args, bad.in)
		}
	}
}

// The service answers, and ends by itself once nobody needs it.
func TestServeUntilIdle(t *testing.T) {
	home := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- serve(context.Background(), home, l, 400*time.Millisecond) }()
	url := "http://" + l.Addr().String() + "/op"
	for range 5 { // keeps it busy longer than the idle time
		res, err := http.Post(url, "application/json", strings.NewReader(`{"op":"list"}`))
		if err != nil {
			t.Fatal(err)
		}
		var rep struct {
			Result struct {
				Path string `json:"path"`
			} `json:"result"`
		}
		if err := json.NewDecoder(res.Body).Decode(&rep); err != nil || rep.Result.Path != "." {
			t.Fatalf("list: %+v %v", rep, err)
		}
		res.Body.Close()
		time.Sleep(150 * time.Millisecond)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
}

func TestServeStopsWhenTold(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- serve(ctx, t.TempDir(), l, time.Hour) }()
	cancel()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
}
