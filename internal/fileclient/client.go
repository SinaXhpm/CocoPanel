// Package fileclient talks to the accounts' file services (adios-files).
// Each account has one, behind a socket only the panel's user can open. The
// service runs as the account itself, so its answers are treated like
// anything else an account sends: sizes are limited, and nothing of them
// reaches a browser unchecked.
package fileclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/filemgr"
)

// DefaultDir holds the sockets (the agent's FilesRunDir).
const DefaultDir = "/run/adios-files"

// maxReply limits one answer: a page of 5000 entries, or a list of matches.
const maxReply = 16 << 20

// ErrUnavailable: the account's file service cannot be reached. The agent
// can repair it (action open-files).
var ErrUnavailable = errors.New("the file manager of this account does not answer")

// Client reaches the file services.
type Client struct {
	// Dir holds the sockets; "" is DefaultDir.
	Dir string
	// Dial replaces the sockets (tests).
	Dial func(ctx context.Context, account string) (net.Conn, error)

	ops, streams *http.Client
}

var accountRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)

// New returns a client.
func New(dir string, dial func(context.Context, string) (net.Conn, error)) *Client {
	if dir == "" {
		dir = DefaultDir
	}
	c := &Client{Dir: dir, Dial: dial}
	// One connection per request: the service ends when it is idle, and a
	// connection it has just given up must not be used again. Not by
	// DisableKeepAlives, though: it announces "Connection: close", and then
	// Go's server hangs up at once after refusing an upload in its middle,
	// and the reason is lost.
	tr := func() *http.Transport {
		return &http.Transport{DialContext: c.dial, MaxIdleConnsPerHost: -1, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10}
	}
	c.ops = &http.Client{Transport: tr(), Timeout: 70 * time.Second, CheckRedirect: noRedirect}
	c.streams = &http.Client{Transport: tr(), CheckRedirect: noRedirect}
	return c
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// dial connects to the service of the account named in the address.
func (c *Client) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	account, _, _ := net.SplitHostPort(addr)
	account = strings.TrimSuffix(account, hostSuffix)
	if !accountRe.MatchString(account) {
		return nil, errors.New("invalid account name")
	}
	if c.Dial != nil {
		return c.Dial(ctx, account)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", filepath.Join(c.Dir, account+".sock"))
}

const hostSuffix = ".files.invalid"

// unreachable tells a service that is not there from one that failed.
func unreachable(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// Do runs one operation. A refusal is a *filemgr.Error; a job that is still
// running comes back as Reply.Job.
func (c *Client) Do(ctx context.Context, account string, req filemgr.Request) (*Reply, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+account+hostSuffix+"/op", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	res, err := c.ops.Do(r)
	if err != nil {
		if unreachable(err) {
			return nil, ErrUnavailable
		}
		return nil, errors.New("the file manager stopped before it answered; try again")
	}
	defer res.Body.Close()
	return readReply(res)
}

// Reply is an answer with its result still undecoded.
type Reply struct {
	Result json.RawMessage  `json:"result"`
	Job    *filemgr.JobView `json:"job"`
	Error  string           `json:"error"`
	Code   string           `json:"code"`
}

func readReply(res *http.Response) (*Reply, error) {
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil || len(raw) > maxReply {
		return nil, errors.New("the file manager's answer is incomplete")
	}
	var rep Reply
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, errors.New("the file manager's answer cannot be read")
	}
	if rep.Code != "" || rep.Error != "" {
		return &rep, &filemgr.Error{Code: rep.Code, Msg: plain(rep.Error)}
	}
	return &rep, nil
}

func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if len(s) > 500 {
		s = strings.ToValidUTF8(s[:500], "") + "..."
	}
	if s == "" {
		s = "the file manager could not do this"
	}
	return s
}

// Send passes a transfer on: a file's content, an upload or a WebDAV
// request. path is as the service knows it, with its query. The caller
// closes the response's body.
func (c *Client) Send(ctx context.Context, account, method, path string, header http.Header, body io.Reader, length int64) (*http.Response, error) {
	u, err := url.ParseRequestURI(path)
	if err != nil {
		return nil, err
	}
	u.Scheme, u.Host = "http", account+hostSuffix
	r, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if header != nil {
		r.Header = header
		if h := header.Get("Host"); h != "" {
			r.Host = h
			header.Del("Host")
		}
	}
	if body != nil {
		r.ContentLength = length
	}
	res, err := c.streams.Do(r)
	if err != nil {
		if unreachable(err) {
			return nil, ErrUnavailable
		}
		return nil, errors.New("the transfer was interrupted")
	}
	return res, nil
}

// Refusal reads why a transfer was refused, from a response that is not a
// success.
func Refusal(res *http.Response) error {
	if _, err := readReply(res); err != nil {
		return err
	}
	return errors.New("the file manager refused this")
}

// Result decodes the result of a transfer.
func Result(res *http.Response, into any) error {
	rep, err := readReply(res)
	if err != nil {
		if rep != nil && rep.Result != nil {
			_ = json.Unmarshal(rep.Result, into)
		}
		return err
	}
	return json.Unmarshal(rep.Result, into)
}
