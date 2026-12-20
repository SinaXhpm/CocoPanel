package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The server's root on its command line (whmapi1, uapi, /scripts). Such a
// request comes straight over the panel's Unix socket, and the kernel says
// who sent it, so it needs no password or token: root can change everything
// here anyway. It goes through the same code, locks and audit log as a
// request from a browser.

type localRootKey struct{}

// WithLocalRoot marks a request's context as sent by this server's root.
// Only the code that asked the kernel for the sender may call it.
func WithLocalRoot(ctx context.Context) context.Context {
	return context.WithValue(ctx, localRootKey{}, true)
}

func isLocalRoot(ctx context.Context) bool {
	v, _ := ctx.Value(localRootKey{}).(bool)
	return v
}

// ActAsHeader names the account root acts for, as "uapi --user" does. It
// means nothing in a request from anybody else.
const ActAsHeader = "X-Adios-User"

// localRootName is how root shows up in the audit log.
const localRootName = "root"

func localRootSession() panelauth.Session {
	return panelauth.Session{Username: localRootName, Role: panelauth.RoleAdmin, Owner: "root", TOTPVerified: true, SourceIP: "127.0.0.1"}
}

// localSession is the session of a request from root: root's own, or with
// ActAsHeader the account's, with what its plan allows.
func (s *Server) localSession(r *http.Request) (panelauth.Session, error) {
	account := r.Header.Get(ActAsHeader)
	if account == "" {
		return localRootSession(), nil
	}
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), account)
	if err != nil {
		return panelauth.Session{}, errCode(http.StatusNotFound, "there is no account "+account)
	}
	return panelauth.Session{Username: acct.Account, Role: panelauth.RoleUser, Owner: acct.Owner, TOTPVerified: true,
		SourceIP: "127.0.0.1", Via: localRootName}, nil
}

// innerCaller sends requests to the panel's own API for the compatible ones
// (UAPI and WHM), with the caller's credential: every check of the API
// applies to them too.
type innerCaller struct {
	s     *Server
	r     *http.Request
	token string // the caller's API token; empty for root on this server
	as    string // the account root acts for
}

// do calls the API and decodes its answer into out, which may be nil. An
// error is the API's own message.
func (c innerCaller) do(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(c.r.Context(), method, path, rd)
	if err != nil {
		return err
	}
	req.RemoteAddr, req.Host = c.r.RemoteAddr, c.r.Host
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	} else if c.as != "" {
		req.Header.Set(ActAsHeader, c.as)
	}
	rec := &answerBuffer{header: http.Header{}, code: http.StatusOK}
	c.s.mux.ServeHTTP(rec, req)
	if rec.code < 200 || rec.code > 299 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rec.body.Bytes(), &e) != nil || e.Error == "" {
			e.Error = "the panel could not do this"
		}
		return errors.New(e.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(rec.body.Bytes(), out)
}

// answerBuffer keeps an answer in memory.
type answerBuffer struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (b *answerBuffer) Header() http.Header         { return b.header }
func (b *answerBuffer) WriteHeader(code int)        { b.code = code }
func (b *answerBuffer) Write(p []byte) (int, error) { return b.body.Write(p) }
