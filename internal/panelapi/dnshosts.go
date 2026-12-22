package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DNS hosts outside this server whose API the panel uses for DNS-01 checks,
// with an account's own token: Cloudflare (cloudflare.go), DigitalOcean
// (digitalocean.go), Linode (linode.go) and Hetzner (hetzner.go). Each
// answers the same few questions: which zone holds a name, add a TXT
// record, list the TXT records at a name, remove one. Answers are
// untrusted: IDs and names are checked before they are used.

const (
	// The shortest TTL the check records get; the same as the agent uses for
	// check records on this server.
	dnsAPITTL     = 60
	dnsAPIMaxBody = 1 << 20
	// A zone deeper than this is not looked for.
	dnsAPIMaxLabels = 10
	// How long a host may take to publish a record on its name servers,
	// unless it says otherwise.
	dnsPublishWait = 2 * time.Minute
)

var (
	// Bearer token characters (RFC 6750).
	bearerTokenRe = regexp.MustCompile(`^[A-Za-z0-9._~+/-]{20,400}=*$`)
	acmeValueRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

// dnsZone is a zone at a DNS host.
type dnsZone struct {
	ID   string
	Name string
}

// hostTXT is a TXT record at an outside DNS host.
type hostTXT struct {
	ID      string
	Content string
}

// dnsHost is the part of a DNS host's API that DNS-01 checks need.
type dnsHost interface {
	// zone finds the zone with exactly this name, when the token can see it
	// and public DNS asks this host for it; nil otherwise.
	zone(ctx context.Context, name string) (*dnsZone, error)
	// addTXT adds one TXT record and returns its ID. When the record was
	// made but is not as asked, it returns the ID with the error, so the
	// record can still be removed.
	addTXT(ctx context.Context, zoneID, name, value string) (string, error)
	// txtRecords lists the TXT records with exactly this name in a zone.
	txtRecords(ctx context.Context, zoneID, name string) ([]hostTXT, error)
	// deleteRecord removes one record; one already gone counts as removed.
	deleteRecord(ctx context.Context, zoneID, recordID string) error
}

// dnsProvider is a DNS host an account can save a token for.
type dnsProvider struct {
	// id is used in routes, audit actions and record notes, and is one of
	// panelauth.DNSProviders.
	id, name string
	// checkToken says what is wrong with a pasted token, or "".
	checkToken func(string) string
	// needs says what a token needs, for when it does not help.
	needs string
	host  func(s *Server, token string) dnsHost
	// publish is how long the host may take to publish a record on its
	// name servers; 0 means dnsPublishWait.
	publish time.Duration
}

// publishWait is how long to wait for a record to show at the host's name
// servers.
func (p *dnsProvider) publishWait() time.Duration {
	if p.publish > 0 {
		return p.publish
	}
	return dnsPublishWait
}

// dnsProviders are tried in this order for a domain.
var dnsProviders = []dnsProvider{
	{
		id: "cloudflare", name: "Cloudflare", checkToken: checkCloudflareToken,
		needs: "the token needs the permission Zone > DNS > Edit for the account's zones (and Zone > Zone > Read if that is not enough), and the zones must be active at Cloudflare",
		host:  func(s *Server, token string) dnsHost { return s.cloudflareClient(token) },
	},
	{
		id: "digitalocean", name: "DigitalOcean", checkToken: checkDigitalOceanToken,
		needs: "the token needs the scopes domain:read, domain:create and domain:delete, and the domains' name servers must be DigitalOcean's",
		host:  func(s *Server, token string) dnsHost { return s.digitalOceanClient(token) },
	},
	{
		id: "linode", name: "Linode", checkToken: checkLinodeToken,
		needs:   "the token needs the Domains scope with read/write access, and the domains must be active primary (master) domains at Linode whose name servers are Linode's (ns1 to ns5.linode.com)",
		host:    func(s *Server, token string) dnsHost { return s.linodeClient(token) },
		publish: linodePublish,
	},
	{
		id: "hetzner", name: "Hetzner", checkToken: checkHetznerToken,
		needs: "the token needs Read & Write access to the Hetzner Console project that holds the zones (a token from the old DNS Console does not work), and the domains' name servers must be the ones Hetzner assigned to the zone",
		host:  func(s *Server, token string) dnsHost { return s.hetznerClient(token) },
	},
}

func dnsProviderByID(id string) *dnsProvider {
	for i := range dnsProviders {
		if dnsProviders[i].id == id {
			return &dnsProviders[i]
		}
	}
	return nil
}

// zoneFor finds the zone at h that holds domain: the domain itself or its
// closest parent. cache, when not nil, keeps answers between calls.
func zoneFor(ctx context.Context, h dnsHost, domain string, cache map[string]*dnsZone) (*dnsZone, error) {
	labels := strings.Split(domain, ".")
	for i := max(0, len(labels)-dnsAPIMaxLabels); i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		z, seen := cache[name]
		if !seen {
			var err error
			if z, err = h.zone(ctx, name); err != nil {
				return nil, err
			}
			if cache != nil {
				cache[name] = z
			}
		}
		if z != nil {
			return z, nil
		}
	}
	return nil, nil
}

// dnsAPIError is an error answer from a DNS host's API.
type dnsAPIError struct {
	Status int
	Msg    string
}

func (e *dnsAPIError) Error() string { return e.Msg }

// dnsAPIRefused tells whether a DNS host refused a request, as opposed to
// not answering or being busy.
func dnsAPIRefused(err error) bool {
	var ae *dnsAPIError
	return errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && ae.Status != http.StatusTooManyRequests
}

// dnsAPINotFound tells whether a DNS host answered that the thing asked for
// is not there.
func dnsAPINotFound(err error) bool {
	var ae *dnsAPIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// apiHTTPClient does not follow redirects, so a token goes nowhere else.
func apiHTTPClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// apiClient calls a DNS host's JSON API with a bearer token, which goes
// only in the Authorization header.
type apiClient struct {
	// name is the host's name, for messages.
	name, base, token string
	http              *http.Client
	// errMsg picks the reason out of an error answer: "" when it gives
	// none, and ok false when the answer is not the host's error format.
	errMsg func(raw []byte) (msg string, ok bool)
}

func (c *apiClient) call(ctx context.Context, method, path string, query url.Values, header http.Header, body, result any) error {
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return errors.New("invalid " + c.name + " request")
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cocopanel")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s did not answer: %s", c.name, cleanAnswer(cause(err).Error(), c.token))
	}
	defer resp.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, dnsAPIMaxBody+1))
	readable := rerr == nil && len(raw) <= dnsAPIMaxBody
	if resp.StatusCode/100 == 2 {
		switch {
		case result == nil:
			return nil
		case !readable:
			return fmt.Errorf("%s: unreadable answer (HTTP %d)", c.name, resp.StatusCode)
		case json.Unmarshal(raw, result) != nil:
			return errors.New(c.name + " sent an answer the panel does not understand")
		}
		return nil
	}
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	switch {
	case !readable:
		msg = fmt.Sprintf("unreadable answer (HTTP %d)", resp.StatusCode)
	case len(bytes.TrimSpace(raw)) > 0:
		if text, ok := c.errMsg(raw); !ok {
			msg = fmt.Sprintf("unreadable answer (HTTP %d)", resp.StatusCode)
		} else if strings.TrimSpace(text) != "" {
			msg = text
		}
	}
	return &dnsAPIError{Status: resp.StatusCode, Msg: c.name + ": " + cleanAnswer(msg, c.token)}
}

// servedBy tells whether public DNS names only name servers that ok
// accepts for zone. Hosts such as DigitalOcean keep a zone whatever its
// name servers are, and a record in a zone that public DNS does not ask
// the host for is where no CA looks: the zone on this server may be the
// one that answers.
func servedBy(ctx context.Context, res DNSResolver, zone string, ok func(host string) bool) (bool, error) {
	ns, err := res.LookupNS(ctx, zone)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return false, nil
		}
		return false, fmt.Errorf("could not look up the name servers of %s", zone)
	}
	return len(ns) > 0 && !slices.ContainsFunc(ns, func(n *net.NS) bool { return !ok(n.Host) }), nil
}

// recordNamed tells whether a name in an answer is the record's, for a host
// that takes a name ending in the zone's name for a full one: the answer
// may give the name relative to the zone or in full.
func recordNamed(got, rel, full string) bool {
	return strings.EqualFold(got, rel) || strings.EqualFold(got, full) || strings.EqualFold(got, full+".")
}

// nsHost is a name server's host name as compared: lower case, without the
// final dot.
func nsHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// cleanAnswer makes text from an answer safe to show and keep: printable,
// short, and holding no part of the token, whatever the answer holds.
func cleanAnswer(msg, token string) string {
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return ' '
		}
		return r
	}, msg[:min(len(msg), 1000)])
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[token]")
	}
	// Eight characters of the token in a row are no accident.
	for i := 0; i+8 <= len(token); i++ {
		if strings.Contains(msg, token[i:i+8]) {
			return "(not shown: it held part of the token)"
		}
	}
	return truncate(strings.TrimSpace(msg), 200)
}

// txtValue is a TXT record's text without the quotes a DNS host may keep.
func txtValue(content string) string {
	if len(content) >= 2 && strings.HasPrefix(content, `"`) && strings.HasSuffix(content, `"`) {
		return content[1 : len(content)-1]
	}
	return content
}
