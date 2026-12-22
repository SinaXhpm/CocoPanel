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
	"strconv"
	"strings"
)

// A small client for the parts of DigitalOcean's API (v2) that DNS-01
// checks need (see dnshosts.go), after DigitalOcean's OpenAPI description:
// GET /domains/{name}, GET and POST /domains/{name}/records (the list
// filtered by type and the full name), DELETE /domains/{name}/records/{id}.
// A domain is known by its name, and records by a number. The token goes
// only in the Authorization header.

const digitalOceanAPI = "https://api.digitalocean.com/v2"

var (
	doRecordIDRe = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	// A zone's name, which goes into a URL.
	doZoneRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

type doClient struct {
	base, token string
	http        *http.Client
	dns         DNSResolver
}

type doRecord struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
	Data string `json:"data"`
}

func (s *Server) digitalOceanClient(token string) *doClient {
	base := digitalOceanAPI
	if s.cfg.DigitalOceanAPI != "" {
		base = s.cfg.DigitalOceanAPI
	}
	return &doClient{base: base, token: token, http: apiHTTPClient(), dns: s.cfg.DoctorDNS}
}

// checkDigitalOceanToken says what is wrong with a pasted token, or "".
func checkDigitalOceanToken(t string) string {
	if !bearerTokenRe.MatchString(t) {
		return "this does not look like a DigitalOcean API token"
	}
	return ""
}

func (c *doClient) call(ctx context.Context, method, path string, query url.Values, body, result any) error {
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
		return errors.New("invalid DigitalOcean request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cocopanel")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("DigitalOcean did not answer: %s", cleanAnswer(cause(err).Error(), c.token))
	}
	defer resp.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, dnsAPIMaxBody+1))
	readable := rerr == nil && len(raw) <= dnsAPIMaxBody
	if resp.StatusCode/100 == 2 {
		switch {
		case result == nil:
			return nil
		case !readable:
			return fmt.Errorf("DigitalOcean: unreadable answer (HTTP %d)", resp.StatusCode)
		case json.Unmarshal(raw, result) != nil:
			return errors.New("DigitalOcean sent an answer the panel does not understand")
		}
		return nil
	}
	var e struct {
		Message string `json:"message"`
	}
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	switch {
	case !readable || (len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &e) != nil):
		msg = fmt.Sprintf("unreadable answer (HTTP %d)", resp.StatusCode)
	case strings.TrimSpace(e.Message) != "":
		msg = e.Message
	}
	return &dnsAPIError{Status: resp.StatusCode, Msg: "DigitalOcean: " + cleanAnswer(msg, c.token)}
}

// zone finds the domain with exactly this name at DigitalOcean, when public
// DNS asks DigitalOcean for it. DigitalOcean keeps a domain whatever its
// name servers are, and a record in a domain that public DNS does not ask
// DigitalOcean for is where no CA looks: the zone on this server may be
// the one that answers.
func (c *doClient) zone(ctx context.Context, name string) (*dnsZone, error) {
	if !doZoneRe.MatchString(name) {
		return nil, nil
	}
	var out struct {
		Domain struct {
			Name string `json:"name"`
		} `json:"domain"`
	}
	err := c.call(ctx, http.MethodGet, "/domains/"+name, nil, nil, &out)
	switch {
	case dnsAPINotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	case !strings.EqualFold(out.Domain.Name, name):
		return nil, nil
	}
	ns, err := c.dns.LookupNS(ctx, name)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("could not look up the name servers of %s", name)
	}
	if len(ns) == 0 || slices.ContainsFunc(ns, func(n *net.NS) bool { return !digitalOceanNS(n.Host) }) {
		return nil, nil
	}
	return &dnsZone{ID: name, Name: name}, nil
}

// digitalOceanNS tells whether host is one of DigitalOcean's name servers
// (ns1, ns2 and ns3.digitalocean.com).
func digitalOceanNS(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".digitalocean.com")
}

// relName is name relative to the zone, as DigitalOcean's examples write
// record names ("www", "@"), or "" when name is not inside the zone.
func relName(zoneID, name string) string {
	if !doZoneRe.MatchString(zoneID) {
		return ""
	}
	rel, ok := strings.CutSuffix(name, "."+zoneID)
	if !ok {
		return ""
	}
	return rel
}

// sameRecordName tells whether a name in an answer is the record's.
// DigitalOcean's examples give names relative to the domain; a full name
// counts only with its final dot, as in a zone file. Without it,
// "_acme-challenge.example.com" is a record inside example.com named
// _acme-challenge.example.com.example.com: not the check record.
func sameRecordName(got, rel, full string) bool {
	return strings.EqualFold(got, rel) || strings.EqualFold(got, full+".")
}

func (c *doClient) addTXT(ctx context.Context, zoneID, name, value string) (string, error) {
	rel := relName(zoneID, name)
	if rel == "" || !acmeValueRe.MatchString(value) {
		return "", errors.New("invalid DNS record")
	}
	var out struct {
		Record doRecord `json:"domain_record"`
	}
	if err := c.call(ctx, http.MethodPost, "/domains/"+zoneID+"/records", nil, map[string]any{
		"type": "TXT", "name": rel, "data": value, "ttl": dnsAPITTL, "flags": nil, "tag": nil,
	}, &out); err != nil {
		return "", err
	}
	id := strconv.FormatInt(out.Record.ID, 10)
	if !doRecordIDRe.MatchString(id) {
		return "", errors.New("DigitalOcean sent an invalid record ID")
	}
	// A record put under another name or holding something else is not the
	// check record; it is removed with the others.
	if out.Record.Type != "TXT" || !sameRecordName(out.Record.Name, rel, name) || txtValue(out.Record.Data) != value {
		return id, errors.New("DigitalOcean made the record differently than asked")
	}
	return id, nil
}

func (c *doClient) txtRecords(ctx context.Context, zoneID, name string) ([]hostTXT, error) {
	rel := relName(zoneID, name)
	if rel == "" {
		return nil, errors.New("invalid DigitalOcean record name")
	}
	var out struct {
		Records []doRecord `json:"domain_records"`
	}
	// Check records at one name are few; 200 is the most one page holds.
	q := url.Values{"type": {"TXT"}, "name": {name}, "per_page": {"200"}}
	if err := c.call(ctx, http.MethodGet, "/domains/"+zoneID+"/records", q, nil, &out); err != nil {
		return nil, err
	}
	var recs []hostTXT
	for _, r := range out.Records {
		id := strconv.FormatInt(r.ID, 10)
		if r.Type == "TXT" && sameRecordName(r.Name, rel, name) && doRecordIDRe.MatchString(id) {
			recs = append(recs, hostTXT{ID: id, Content: r.Data})
		}
	}
	return recs, nil
}

func (c *doClient) deleteRecord(ctx context.Context, zoneID, recordID string) error {
	if !doZoneRe.MatchString(zoneID) || !doRecordIDRe.MatchString(recordID) {
		return errors.New("invalid DigitalOcean record ID")
	}
	err := c.call(ctx, http.MethodDelete, "/domains/"+zoneID+"/records/"+recordID, nil, nil, nil)
	if dnsAPINotFound(err) {
		return nil
	}
	return err
}
