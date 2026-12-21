package panelapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Calendars and address books of mailboxes. Radicale keeps them, and
// phones and mail programs reach them on port 2080 with the mailbox's own
// address and password. The agent lists and changes them in Radicale's
// storage, as Radicale's user; they go with their mailbox.

const davPort = "2080"

// davCollection is a calendar or address book as the agent lists it, with
// its address for programs that take one.
type davCollection struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"` // calendar, addressbook, subscription or other
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Color       string   `json:"color"`
	Components  []string `json:"components"`
	Items       int64    `json:"items"`
	Bytes       int64    `json:"bytes"`
	URL         string   `json:"url"`
}

// davChange is a change to a mailbox's calendars: action create (kind,
// name, description?, color?, id? for a retry), update (id and what
// changes) or delete (id).
type davChange struct {
	Email       string  `json:"email"`
	Action      string  `json:"action"`
	Kind        string  `json:"kind"`
	ID          string  `json:"id"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Color       *string `json:"color"`
}

// newDavID names a new calendar or address book: a random UUID (version
// 4), as calendar programs name theirs.
func newDavID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand since Go 1.24)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// davHome is where a mailbox's calendars and address books are.
func (s *Server) davHome(r *http.Request, email string) (server, home string) {
	host := s.publicHost(r)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		host = "[" + host + "]"
	}
	server = "https://" + host + ":" + davPort + "/"
	return server, server + url.PathEscape(email) + "/"
}

func (s *Server) davAgent(r *http.Request, acct panelauth.ManagedAccount, req agentclient.ManageDavRequest) (agentclient.Response, error) {
	req.Action, req.Account, req.Owner, req.Generation = "manage-dav", acct.Account, acct.Owner, acct.Gen
	return s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
}

// listCalendars answers with a mailbox's calendars and address books, and
// how to connect to them.
func (s *Server) listCalendars(w http.ResponseWriter, r *http.Request, acct panelauth.ManagedAccount, email string) {
	resp, err := s.davAgent(r, acct, agentclient.ManageDavRequest{Email: email, Op: "list"})
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	var out struct {
		Collections []davCollection `json:"collections"`
	}
	_ = json.Unmarshal(resp.Details, &out)
	server, home := s.davHome(r, email)
	list := make([]davCollection, 0, len(out.Collections))
	for _, c := range out.Collections {
		if c.Components == nil {
			c.Components = []string{}
		}
		c.URL = home + url.PathEscape(c.ID) + "/"
		list = append(list, c)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "email": email, "collections": list,
		"connect": map[string]any{"server": server, "home": home, "username": email,
			"note": "Phones and mail programs (iPhone, iPad and Mac, Thunderbird, DAVx5 on Android) need the server, the mailbox's address as the user name and the mailbox's password; they find its calendars and address books themselves."}})
}

// changeCalendar makes, changes or removes one of a mailbox's calendars or
// address books.
func (s *Server) changeCalendar(w http.ResponseWriter, r *http.Request, sess panelauth.Session, acct panelauth.ManagedAccount, email string, c davChange) {
	req := agentclient.ManageDavRequest{Email: email, Op: c.Action, ID: c.ID, Name: c.Name, Description: c.Description, Color: c.Color}
	switch c.Action {
	case "create":
		if c.Kind != "calendar" && c.Kind != "addressbook" {
			writeErr(w, http.StatusBadRequest, "kind is calendar or addressbook")
			return
		}
		req.Kind = c.Kind
		// The panel names it; a repeated request may name it again, and
		// then makes nothing twice.
		if req.ID == "" {
			req.ID = newDavID()
		}
	case "update", "delete":
		if c.ID == "" {
			writeErr(w, http.StatusBadRequest, "say which calendar or address book")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "action is create, update or delete")
		return
	}
	ctx, ip := r.Context(), peerIP(r).String()
	if _, err := s.davAgent(r, acct, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "mail-calendar-"+c.Action, email, ip, "failed")
		writeAgentErr(w, err)
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "mail-calendar-"+c.Action, email, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "email": email, "id": req.ID})
}

// GET /api/v1/email/calendars?email=ADDRESS
func (s *Server) handleGetCalendars(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if acct, email, ok := s.mailboxAccount(w, r, sess, r.URL.Query().Get("email")); ok {
		s.listCalendars(w, r, acct, email)
	}
}

// POST /api/v1/email/calendars {email, action, kind, id, name, description, color}
func (s *Server) handleSetCalendars(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body davChange
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if acct, email, ok := s.mailboxAccount(w, r, sess, body.Email); ok {
		s.changeCalendar(w, r, sess, acct, email, body)
	}
}

// GET /api/v1/sub/mailbox/calendars: the mailbox login's own calendars.
func (s *Server) handleSubGetCalendars(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return
	}
	if _, ok := s.subMailbox(r.Context(), sess); !ok {
		writeErr(w, http.StatusNotFound, "no such mailbox")
		return
	}
	s.listCalendars(w, r, acct, sess.Username)
}

// POST /api/v1/sub/mailbox/calendars {action, kind, id, name, description,
// color}, as POST /api/v1/email/calendars for the login's own mailbox.
func (s *Server) handleSubSetCalendars(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body davChange
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return
	}
	if _, ok := s.subMailbox(r.Context(), sess); !ok {
		writeErr(w, http.StatusNotFound, "no such mailbox")
		return
	}
	s.changeCalendar(w, r, sess, acct, sess.Username, body)
}
