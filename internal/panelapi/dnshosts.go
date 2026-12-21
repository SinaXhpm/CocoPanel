package panelapi

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// DNS hosts outside this server whose API the panel uses for DNS-01 checks,
// with an account's own token: Cloudflare (cloudflare.go) and DigitalOcean
// (digitalocean.go). Each answers the same few questions: which zone holds
// a name, add a TXT record, list the TXT records at a name, remove one.
// Answers are untrusted: IDs and names are checked before they are used.

const (
	// The shortest TTL the check records get; the same as the agent uses for
	// check records on this server.
	dnsAPITTL     = 60
	dnsAPIMaxBody = 1 << 20
	// A zone deeper than this is not looked for.
	dnsAPIMaxLabels = 10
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
