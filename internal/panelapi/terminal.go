package panelapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/websocket"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The web terminal (cPanel's Terminal): the account's shell in the browser.
// The panel logs in to this server's sshd as the account with a key it
// makes for the session; the agent lets sshd take that key once, from
// localhost, for accounts whose plan has a shell. So the account's own SSH
// rules and jail apply. A CSRF-protected request gives a ticket for one
// WebSocket, from the same address within 30 seconds; API tokens get none.
//
// On the WebSocket the browser sends JSON text: {"i": "keys typed"} or
// {"r": [cols, rows]}; the terminal's output comes back as binary frames.

const (
	terminalTicketTTL = 30 * time.Second
	terminalIdle      = 30 * time.Minute
	terminalMax       = 8 * time.Hour
	maxTerminals      = 20
)

type terminalTicket struct {
	account, owner string
	gen            int64
	user, role, ip string
	cols, rows     int
	expires        time.Time
}

type terminalState struct {
	mu      sync.Mutex
	tickets map[string]terminalTicket
	open    int
}

func (s *Server) terminalSSHAddr() string {
	if s.cfg.TerminalSSHAddr != "" {
		return s.cfg.TerminalSSHAddr
	}
	return "127.0.0.1:22"
}

// terminalHostKey is this server's own ed25519 host key, which the panel
// pins: nothing else on port 22 can take the session.
func (s *Server) terminalHostKey() (ssh.PublicKey, error) {
	if s.cfg.TerminalHostKey != nil {
		return s.cfg.TerminalHostKey()
	}
	raw, err := os.ReadFile("/etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		return nil, err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	return key, err
}

// POST /api/v1/terminal {account, cols, rows}: a ticket for the WebSocket.
func (s *Server) handleTerminalTicket(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Cols    int    `json:"cols"`
		Rows    int    `json:"rows"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	if acct.Shell != "jailed" {
		writeErr(w, http.StatusForbidden, "this account has no shell: its plan allows SFTP only")
		return
	}
	if acct.Suspended {
		writeErr(w, http.StatusForbidden, "the account is suspended")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	ticket := randomHex(32)
	now := time.Now()
	s.term.mu.Lock()
	if s.term.tickets == nil {
		s.term.tickets = map[string]terminalTicket{}
	}
	for k, t := range s.term.tickets {
		if now.After(t.expires) {
			delete(s.term.tickets, k)
		}
	}
	s.term.tickets[ticket] = terminalTicket{account: acct.Account, owner: acct.Owner, gen: acct.Gen,
		user: sess.Username, role: sess.Role, ip: peerIP(r).String(),
		cols: min(max(body.Cols, 20), 500), rows: min(max(body.Rows, 5), 200), expires: now.Add(terminalTicketTTL)}
	s.term.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ticket": ticket, "path": "/api/v1/terminal/ws?ticket=" + ticket})
}

// takeTicket uses a ticket up: it works once, from the address that got it.
func (s *Server) takeTicket(id, ip string) (terminalTicket, bool) {
	s.term.mu.Lock()
	defer s.term.mu.Unlock()
	t, ok := s.term.tickets[id]
	delete(s.term.tickets, id)
	if !ok || time.Now().After(t.expires) || t.ip != ip {
		return terminalTicket{}, false
	}
	return t, true
}

// GET /api/v1/terminal/ws?ticket=: the terminal itself.
func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	ip := peerIP(r)
	t, ok := s.takeTicket(r.URL.Query().Get("ticket"), ip.String())
	if !ok {
		s.logAuthEvent(false, ip, "terminal")
		writeErr(w, http.StatusUnauthorized, "the terminal ticket is not valid; ask for a new one")
		return
	}
	s.term.mu.Lock()
	busy := s.term.open >= maxTerminals
	if !busy {
		s.term.open++
	}
	s.term.mu.Unlock()
	if busy {
		writeErr(w, http.StatusServiceUnavailable, "too many terminals are open; try again later")
		return
	}
	defer func() {
		s.term.mu.Lock()
		s.term.open--
		s.term.mu.Unlock()
	}()
	srv := websocket.Server{
		// A page on another site cannot open the terminal.
		Handshake: func(cfg *websocket.Config, req *http.Request) error {
			o, err := url.Parse(req.Header.Get("Origin"))
			if err != nil || o.Host == "" || !strings.EqualFold(o.Host, req.Host) {
				return errors.New("bad origin")
			}
			cfg.Origin = o
			return nil
		},
		Handler: func(ws *websocket.Conn) { s.runTerminal(ws, t) },
	}
	srv.ServeHTTP(w, r)
}

func (s *Server) runTerminal(ws *websocket.Conn, t terminalTicket) {
	defer ws.Close()
	ws.PayloadType = websocket.BinaryFrame
	say := func(msg string) { _, _ = ws.Write([]byte("\r\n[" + msg + "]\r\n")) }
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), terminalMax)
	defer cancel()
	audit := func(result string) {
		_ = s.cfg.Auth.AppendAudit(context.Background(), t.user, t.role, "terminal", t.account, t.ip, result)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		say("could not open the terminal")
		return
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	sshPub, _ := ssh.NewPublicKey(pub)
	authorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if _, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, terminalKeyRequest{Action: "terminal-key",
		Account: t.account, Owner: t.owner, PublicKey: authorized, Generation: t.gen}); err != nil {
		say("the server refused the terminal: " + err.Error())
		audit("failed")
		return
	}
	hostKey, err := s.terminalHostKey()
	if err != nil {
		say("this server's SSH host key is missing")
		audit("failed")
		return
	}
	client, err := ssh.Dial("tcp", s.terminalSSHAddr(), &ssh.ClientConfig{
		User: t.account, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: 10 * time.Second,
	})
	if err != nil {
		say("could not log in: " + err.Error())
		audit("failed")
		return
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		say("could not start a session")
		audit("failed")
		return
	}
	defer session.Close()
	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}
	if err := session.RequestPty("xterm-256color", t.rows, t.cols, modes); err != nil {
		say("the account's plan gives it no terminal")
		audit("failed")
		return
	}
	if err := session.Shell(); err != nil {
		say("could not start the shell")
		audit("failed")
		return
	}
	audit("opened")

	activity := make(chan struct{}, 1)
	touch := func() {
		select {
		case activity <- struct{}{}:
		default:
		}
	}
	done := make(chan struct{})
	go func() { // the shell's output to the browser
		defer close(done)
		buf := make([]byte, 32<<10)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				touch()
				if _, werr := ws.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() { // the browser's keys and size to the shell
		for {
			var raw string
			if err := websocket.Message.Receive(ws, &raw); err != nil {
				_ = session.Close()
				return
			}
			var m struct {
				I string `json:"i"`
				R []int  `json:"r"`
			}
			if json.Unmarshal([]byte(raw), &m) != nil {
				continue
			}
			touch()
			if m.I != "" {
				if _, err := stdin.Write([]byte(m.I)); err != nil {
					return
				}
			}
			if len(m.R) == 2 {
				_ = session.WindowChange(min(max(m.R[1], 5), 200), min(max(m.R[0], 20), 500))
			}
		}
	}()
	idle := time.NewTimer(terminalIdle)
	defer idle.Stop()
	for {
		select {
		case <-done:
			audit("closed after " + time.Since(start).Round(time.Second).String())
			say("session ended")
			return
		case <-activity:
			idle.Reset(terminalIdle)
		case <-idle.C:
			say("closed after 30 minutes without activity")
			audit("closed idle")
			return
		case <-ctx.Done():
			say("closed after 8 hours")
			audit("closed at the time limit")
			return
		}
	}
}

// terminalKeyRequest asks the agent to let sshd take the session's key.
type terminalKeyRequest struct {
	Action     string `json:"Action"` // terminal-key
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	PublicKey  string `json:"PublicKey"`
	Generation int64  `json:"Generation"`
}
