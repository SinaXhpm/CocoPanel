package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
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
	api apiClient
	dns DNSResolver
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
	return &doClient{api: apiClient{name: "DigitalOcean", base: base, token: token, http: apiHTTPClient(), errMsg: doErrMsg}, dns: s.cfg.DoctorDNS}
}

// checkDigitalOceanToken says what is wrong with a pasted token, or "".
func checkDigitalOceanToken(t string) string {
	if !bearerTokenRe.MatchString(t) {
		return "this does not look like a DigitalOcean API token"
	}
	return ""
}

// doErrMsg reads DigitalOcean's error answer: {"id", "message"}.
func doErrMsg(raw []byte) (string, bool) {
	var e struct {
		Message string `json:"message"`
	}
	err := json.Unmarshal(raw, &e)
	return e.Message, err == nil
}

func (c *doClient) call(ctx context.Context, method, path string, query url.Values, body, result any) error {
	return c.api.call(ctx, method, path, query, nil, body, result)
}

// zone finds the domain with exactly this name at DigitalOcean, when public
// DNS asks DigitalOcean for it (see servedBy).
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
	if ok, err := servedBy(ctx, c.dns, name, digitalOceanNS); err != nil || !ok {
		return nil, err
	}
	return &dnsZone{ID: name, Name: name}, nil
}

// digitalOceanNS tells whether host is one of DigitalOcean's name servers
// (ns1, ns2 and ns3.digitalocean.com).
func digitalOceanNS(host string) bool {
	return strings.HasSuffix(nsHost(host), ".digitalocean.com")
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
