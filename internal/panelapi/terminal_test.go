package panelapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

// fakeSSHD stands in for this server's sshd: it lets in the account only
// with the key the agent was last asked to authorize, and echoes what is
// typed in capitals.
type fakeSSHD struct {
	addr       string
	hostKey    ssh.PublicKey
	mu         sync.Mutex
	authorized string
	sizes      chan [2]uint32
}

func newFakeSSHD(t *testing.T) *fakeSSHD {
	hostPub, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hostPriv)
	f := &fakeSSHD{sizes: make(chan [2]uint32, 4)}
	f.hostKey, _ = ssh.NewPublicKey(hostPub)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if c.User() == "alice" && strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) == f.authorized {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, requests, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for req := range requests {
							switch req.Type {
							case "pty-req", "shell":
								_ = req.Reply(true, nil)
							case "window-change":
								f.sizes <- [2]uint32{binary.BigEndian.Uint32(req.Payload[0:4]), binary.BigEndian.Uint32(req.Payload[4:8])}
							default:
								_ = req.Reply(false, nil)
							}
						}
					}()
					go func() {
						buf := make([]byte, 1024)
						for {
							n, err := ch.Read(buf)
							if n > 0 {
								_, _ = ch.Write(bytes.ToUpper(buf[:n]))
							}
							if err != nil {
								ch.Close()
								return
							}
						}
					}()
				}
			}()
		}
	}()
	return f
}

func TestTerminal(t *testing.T) {
	sshd := newFakeSSHD(t)
	e := newCertEnv(t, Config{TerminalSSHAddr: sshd.addr, TerminalHostKey: func() (ssh.PublicKey, error) { return sshd.hostKey, nil }})
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "terminal-key" {
			sshd.mu.Lock()
			sshd.authorized = req["PublicKey"].(string)
			sshd.mu.Unlock()
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{}`)}, nil
	}
	ctx := context.Background()
	// An SFTP-only plan gives no terminal.
	if code, out := e.alice.do("POST", "/api/v1/terminal", map[string]any{"account": "alice"}); code != 403 || !strings.Contains(out["error"].(string), "SFTP only") {
		t.Fatalf("sftp account: %d %v", code, out)
	}
	acct, _ := e.auth.GetManagedAccount(ctx, "alice")
	acct.Shell = "jailed"
	_ = e.auth.UpsertManagedAccount(ctx, acct)

	ts := httptest.NewServer(e.srv.Handler())
	defer ts.Close()
	ticket := func() string {
		t.Helper()
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/terminal", strings.NewReader(`{"account":"alice","cols":100,"rows":30}`))
		req.AddCookie(e.alice.cookie)
		req.Header.Set("X-CSRF-Token", e.alice.csrf)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode != 200 {
			t.Fatalf("ticket: %d %v", resp.StatusCode, out)
		}
		return out["ticket"].(string)
	}
	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/api/v1/terminal/ws?ticket="
	tk := ticket()
	ws, err := websocket.Dial(wsURL+tk, "", ts.URL)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = ws.SetDeadline(time.Now().Add(10 * time.Second))
	if err := websocket.Message.Send(ws, `{"i":"echo hi"}`); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for !bytes.Contains(got, []byte("ECHO HI")) {
		var chunk []byte
		if err := websocket.Message.Receive(ws, &chunk); err != nil {
			t.Fatalf("read: %v (so far %q)", err, got)
		}
		got = append(got, chunk...)
	}
	_ = websocket.Message.Send(ws, `{"r":[120,40]}`)
	select {
	case size := <-sshd.sizes:
		if size != [2]uint32{120, 40} {
			t.Fatalf("resize: %v", size)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no resize reached the shell")
	}
	ws.Close()
	if keys := e.actions("terminal-key"); len(keys) != 1 || keys[0]["Owner"] != "seller1" || !strings.HasPrefix(keys[0]["PublicKey"].(string), "ssh-ed25519 ") {
		t.Fatalf("agent requests: %v", keys)
	}

	// A ticket works once.
	if _, err := websocket.Dial(wsURL+tk, "", ts.URL); err == nil {
		t.Fatal("a ticket used twice")
	}
	// Another site's page cannot open one.
	if _, err := websocket.Dial(wsURL+ticket(), "", "https://evil.example"); err == nil {
		t.Fatal("a WebSocket from another origin")
	}
	// API tokens get no terminal.
	raw, _ := e.auth.CreateAPIToken(ctx, "alice", "ci", false, "", time.Now().Add(time.Hour))
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/terminal", strings.NewReader(`{"account":"alice"}`))
	req.Header.Set("Authorization", "Bearer "+raw)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 403 {
		t.Fatalf("API token: %v %v", resp, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(e.audits(t, "terminal")) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if a := e.audits(t, "terminal"); len(a) < 2 {
		t.Fatalf("audits: %v", a)
	}
}
