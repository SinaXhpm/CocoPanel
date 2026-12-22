package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A small client for the parts of Linode's API (v4) that DNS-01 checks
// need (see dnshosts.go), after Linode's API reference: GET /domains (the
// list filtered by the domain's name), GET /domains/{id}, GET and POST
// /domains/{id}/records (the list filtered by type), DELETE
// /domains/{id}/records/{id}. Domains and records are known by numbers.

const linodeAPI = "https://api.linode.com/v4"

const (
	// Linode rounds a TTL to its own steps, of which 300 seconds is the
	// shortest.
	linodeTTL = 300
	// Linode says DNS changes reach its name servers within 30 minutes.
	linodePublish = 30 * time.Minute
	// Pages of 500 TXT records looked through for check records.
	linodeMaxPages = 4
)

type linodeClient struct {
	api apiClient
	dns DNSResolver
	mu  sync.Mutex
	// names holds the names of the domains seen, by ID.
	names map[string]string
}

type linodeDomain struct {
	ID     int64  `json:"id"`
	Domain string `json:"domain"`
	Type   string `json:"type"`
	Status string `json:"status"`
}

type linodeRecord struct {
	ID     int64  `json:"id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Target string `json:"target"`
}

func (s *Server) linodeClient(token string) *linodeClient {
	base := linodeAPI
	if s.cfg.LinodeAPI != "" {
		base = s.cfg.LinodeAPI
	}
	return &linodeClient{api: apiClient{name: "Linode", base: base, token: token, http: apiHTTPClient(), errMsg: linodeErrMsg},
		dns: s.cfg.DoctorDNS, names: map[string]string{}}
}

// checkLinodeToken says what is wrong with a pasted token, or "".
func checkLinodeToken(t string) string {
	if !bearerTokenRe.MatchString(t) {
		return "this does not look like a Linode API token"
	}
	return ""
}

// linodeErrMsg reads Linode's error answer: {"errors": [{"reason", "field"}]}.
func linodeErrMsg(raw []byte) (string, bool) {
	var e struct {
		Errors []struct {
			Reason string `json:"reason"`
			Field  string `json:"field"`
		} `json:"errors"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return "", false
	}
	var parts []string
	for _, x := range e.Errors {
		reason := strings.TrimSpace(x.Reason)
		if reason == "" {
			continue
		}
		if f := strings.TrimSpace(x.Field); f != "" {
			reason = f + ": " + reason
		}
		if parts = append(parts, reason); len(parts) == 3 {
			break
		}
	}
	return strings.Join(parts, "; "), true
}

// linodeFilter is Linode's X-Filter header.
func linodeFilter(f map[string]string) http.Header {
	raw, _ := json.Marshal(f)
	return http.Header{"X-Filter": {string(raw)}}
}

// zone finds the domain with exactly this name at Linode, when Linode
// serves it: an active primary (master) domain that public DNS asks Linode
// for (see servedBy).
func (c *linodeClient) zone(ctx context.Context, name string) (*dnsZone, error) {
	if !doZoneRe.MatchString(name) {
		return nil, nil
	}
	var out struct {
		Data []linodeDomain `json:"data"`
	}
	if err := c.api.call(ctx, http.MethodGet, "/domains", nil, linodeFilter(map[string]string{"domain": name}), nil, &out); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(out.Data, func(d linodeDomain) bool { return strings.EqualFold(d.Domain, name) })
	if i < 0 || out.Data[i].Type != "master" || out.Data[i].Status != "active" {
		return nil, nil
	}
	id := strconv.FormatInt(out.Data[i].ID, 10)
	if !doRecordIDRe.MatchString(id) {
		return nil, errors.New("Linode sent an invalid domain ID")
	}
	if ok, err := servedBy(ctx, c.dns, name, linodeNS); err != nil || !ok {
		return nil, err
	}
	c.remember(id, name)
	return &dnsZone{ID: id, Name: name}, nil
}

// linodeNS tells whether host is one of Linode's name servers (ns1 to
// ns5.linode.com).
func linodeNS(host string) bool {
	return strings.HasSuffix(nsHost(host), ".linode.com")
}

func (c *linodeClient) remember(id, name string) {
	c.mu.Lock()
	c.names[id] = name
	c.mu.Unlock()
}

// domainName is the name of the domain with this ID: as zone found it, or
// as Linode gives it (a sweep starts from saved notes).
func (c *linodeClient) domainName(ctx context.Context, zoneID string) (string, error) {
	if !doRecordIDRe.MatchString(zoneID) {
		return "", errors.New("invalid Linode domain ID")
	}
	c.mu.Lock()
	name, ok := c.names[zoneID]
	c.mu.Unlock()
	if ok {
		return name, nil
	}
	var d linodeDomain
	if err := c.api.call(ctx, http.MethodGet, "/domains/"+zoneID, nil, nil, nil, &d); err != nil {
		return "", err
	}
	name = strings.ToLower(d.Domain)
	if strconv.FormatInt(d.ID, 10) != zoneID || !doZoneRe.MatchString(name) {
		return "", errors.New("Linode sent an invalid domain")
	}
	c.remember(zoneID, name)
	return name, nil
}

func (c *linodeClient) addTXT(ctx context.Context, zoneID, name, value string) (string, error) {
	if !acmeValueRe.MatchString(value) {
		return "", errors.New("invalid DNS record")
	}
	zone, err := c.domainName(ctx, zoneID)
	if err != nil {
		return "", err
	}
	rel := relName(zone, name)
	if rel == "" {
		return "", errors.New("invalid DNS record")
	}
	// The full name, as lego's Linode provider sends it: Linode takes a
	// name that ends in the domain's name for a full one, so a relative
	// name could be misread.
	var rec linodeRecord
	if err := c.api.call(ctx, http.MethodPost, "/domains/"+zoneID+"/records", nil, nil, map[string]any{
		"type": "TXT", "name": name, "target": value, "ttl_sec": linodeTTL,
	}, &rec); err != nil {
		return "", err
	}
	id := strconv.FormatInt(rec.ID, 10)
	if !doRecordIDRe.MatchString(id) {
		return "", errors.New("Linode sent an invalid record ID")
	}
	// A record put under another name or holding something else is not the
	// check record; it is removed with the others.
	if rec.Type != "TXT" || !recordNamed(rec.Name, rel, name) || txtValue(rec.Target) != value {
		return id, errors.New("Linode made the record differently than asked")
	}
	return id, nil
}

func (c *linodeClient) txtRecords(ctx context.Context, zoneID, name string) ([]hostTXT, error) {
	zone, err := c.domainName(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	rel := relName(zone, name)
	if rel == "" {
		return nil, errors.New("invalid Linode record name")
	}
	var recs []hostTXT
	for page := 1; page <= linodeMaxPages; page++ {
		var out struct {
			Data  []linodeRecord `json:"data"`
			Pages int            `json:"pages"`
		}
		q := url.Values{"page": {strconv.Itoa(page)}, "page_size": {"500"}}
		if err := c.api.call(ctx, http.MethodGet, "/domains/"+zoneID+"/records", q, linodeFilter(map[string]string{"type": "TXT"}), nil, &out); err != nil {
			return nil, err
		}
		for _, r := range out.Data {
			id := strconv.FormatInt(r.ID, 10)
			if r.Type == "TXT" && recordNamed(r.Name, rel, name) && doRecordIDRe.MatchString(id) {
				recs = append(recs, hostTXT{ID: id, Content: r.Target})
			}
		}
		if page >= out.Pages {
			break
		}
	}
	return recs, nil
}

func (c *linodeClient) deleteRecord(ctx context.Context, zoneID, recordID string) error {
	if !doRecordIDRe.MatchString(zoneID) || !doRecordIDRe.MatchString(recordID) {
		return errors.New("invalid Linode record ID")
	}
	err := c.api.call(ctx, http.MethodDelete, "/domains/"+zoneID+"/records/"+recordID, nil, nil, nil, nil)
	if dnsAPINotFound(err) {
		return nil
	}
	return err
}
