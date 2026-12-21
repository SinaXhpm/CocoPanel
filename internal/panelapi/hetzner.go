package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A small client for the parts of Hetzner's Cloud API that DNS-01 checks
// need (see dnshosts.go): DNS in Hetzner Console, generally available since
// November 2025. Hetzner's API reference could not be read here; this
// follows Hetzner's Go client (hcloud-go) and lego's hetznerv1 provider:
// GET /zones/{name}, GET /zones/{name}/rrsets/{name}/TXT, POST
// .../actions/add_records and .../actions/remove_records, GET
// /actions/{id}. Hetzner answers a change before carrying it out, as an
// action; the client waits for it. Records have no IDs of their own, so
// the panel knows one by its name in the zone and its value. Zones still
// at the old DNS Console (dns.hetzner.com) are not reached.

const hetznerAPI = "https://api.hetzner.cloud/v1"

// How long Hetzner may take to carry out a change.
const hetznerActionWait = time.Minute

// A record's name relative to the zone, which goes into a URL.
var hetznerNameRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

type hetznerClient struct {
	api apiClient
	dns DNSResolver
	// pause is the first wait between looks at an action.
	pause time.Duration
}

type hetznerAction struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *Server) hetznerClient(token string) *hetznerClient {
	base := hetznerAPI
	if s.cfg.HetznerAPI != "" {
		base = s.cfg.HetznerAPI
	}
	return &hetznerClient{api: apiClient{name: "Hetzner", base: base, token: token, http: apiHTTPClient(), errMsg: hetznerErrMsg},
		dns: s.cfg.DoctorDNS, pause: 500 * time.Millisecond}
}

// checkHetznerToken says what is wrong with a pasted token, or "".
func checkHetznerToken(t string) string {
	if !bearerTokenRe.MatchString(t) {
		return "this does not look like a Hetzner API token"
	}
	return ""
}

// hetznerErrMsg reads Hetzner's error answer: {"error": {"code", "message"}}.
func hetznerErrMsg(raw []byte) (string, bool) {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	err := json.Unmarshal(raw, &e)
	return e.Error.Message, err == nil
}

// zone finds the primary zone with exactly this name at Hetzner, when
// public DNS names only the name servers Hetzner assigned to it.
func (c *hetznerClient) zone(ctx context.Context, name string) (*dnsZone, error) {
	if !doZoneRe.MatchString(name) {
		return nil, nil
	}
	var out struct {
		Zone struct {
			Name string `json:"name"`
			Mode string `json:"mode"`
			NS   struct {
				Assigned []string `json:"assigned"`
			} `json:"authoritative_nameservers"`
		} `json:"zone"`
	}
	err := c.api.call(ctx, http.MethodGet, "/zones/"+name, nil, nil, nil, &out)
	switch {
	case dnsAPINotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	case !strings.EqualFold(out.Zone.Name, name) || out.Zone.Mode != "primary":
		return nil, nil
	}
	var assigned []string
	for _, h := range out.Zone.NS.Assigned {
		if h = nsHost(h); h != "" {
			assigned = append(assigned, h)
		}
	}
	if ok, err := servedBy(ctx, c.dns, name, func(h string) bool { return slices.Contains(assigned, nsHost(h)) }); err != nil || !ok {
		return nil, err
	}
	return &dnsZone{ID: name, Name: name}, nil
}

// hetznerRel is name relative to the zone, or "" when it is not inside the
// zone or cannot go into a URL.
func hetznerRel(zone, name string) string {
	if rel := relName(zone, name); hetznerNameRe.MatchString(rel) {
		return rel
	}
	return ""
}

// hetznerRRSet is the path of the TXT records at rel.
func hetznerRRSet(zone, rel string) string {
	return "/zones/" + zone + "/rrsets/" + rel + "/TXT"
}

func (c *hetznerClient) addTXT(ctx context.Context, zoneID, name, value string) (string, error) {
	rel := hetznerRel(zoneID, name)
	if rel == "" || !acmeValueRe.MatchString(value) {
		return "", errors.New("invalid DNS record")
	}
	var out struct {
		Action hetznerAction `json:"action"`
	}
	if err := c.api.call(ctx, http.MethodPost, hetznerRRSet(zoneID, rel)+"/actions/add_records", nil, nil, map[string]any{
		"records": []map[string]string{{"value": `"` + value + `"`}}, "ttl": dnsAPITTL,
	}, &out); err != nil {
		return "", err
	}
	// Hetzner took the change: from here on the record may be there, so
	// its ID goes back with any error.
	return rel + "/" + value, c.finish(ctx, out.Action)
}

func (c *hetznerClient) txtRecords(ctx context.Context, zoneID, name string) ([]hostTXT, error) {
	rel := hetznerRel(zoneID, name)
	if rel == "" {
		return nil, errors.New("invalid Hetzner record name")
	}
	values, err := c.values(ctx, zoneID, rel)
	if err != nil {
		return nil, err
	}
	recs := []hostTXT{}
	for _, v := range values {
		rec := hostTXT{Content: v}
		if acmeValueRe.MatchString(txtValue(v)) {
			rec.ID = rel + "/" + txtValue(v)
		}
		recs = append(recs, rec)
	}
	return recs, nil
}

// values lists the values of the TXT records at rel as Hetzner keeps them
// (quoted); none when there are none.
func (c *hetznerClient) values(ctx context.Context, zone, rel string) ([]string, error) {
	var out struct {
		RRSet struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			Records []struct {
				Value string `json:"value"`
			} `json:"records"`
		} `json:"rrset"`
	}
	err := c.api.call(ctx, http.MethodGet, hetznerRRSet(zone, rel), nil, nil, nil, &out)
	switch {
	case dnsAPINotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	case out.RRSet.Type != "TXT" || !recordNamed(out.RRSet.Name, rel, rel+"."+zone):
		return nil, errors.New("Hetzner sent other records than asked for")
	}
	values := make([]string, 0, len(out.RRSet.Records))
	for _, r := range out.RRSet.Records {
		values = append(values, r.Value)
	}
	return values, nil
}

func (c *hetznerClient) deleteRecord(ctx context.Context, zoneID, recordID string) error {
	rel, value, _ := strings.Cut(recordID, "/")
	if !doZoneRe.MatchString(zoneID) || !hetznerNameRe.MatchString(rel) || !acmeValueRe.MatchString(value) {
		return errors.New("invalid Hetzner record ID")
	}
	values, err := c.values(ctx, zoneID, rel)
	if err != nil {
		return err
	}
	// Removed as Hetzner keeps it; other values at the name stay.
	var drop []map[string]string
	for _, v := range values {
		if txtValue(v) == value {
			drop = append(drop, map[string]string{"value": v})
		}
	}
	if len(drop) == 0 {
		return nil
	}
	var out struct {
		Action hetznerAction `json:"action"`
	}
	err = c.api.call(ctx, http.MethodPost, hetznerRRSet(zoneID, rel)+"/actions/remove_records", nil, nil, map[string]any{"records": drop}, &out)
	switch {
	case dnsAPINotFound(err):
		return nil
	case err != nil:
		return err
	}
	return c.finish(ctx, out.Action)
}

// finish waits until Hetzner has carried out an action, for at most
// hetznerActionWait.
func (c *hetznerClient) finish(ctx context.Context, a hetznerAction) error {
	ctx, cancel := context.WithTimeout(ctx, hetznerActionWait)
	defer cancel()
	pause := c.pause
	for {
		switch a.Status {
		case "success":
			return nil
		case "error":
			msg := "the change failed"
			if a.Error != nil && strings.TrimSpace(a.Error.Message) != "" {
				msg = a.Error.Message
			}
			return errors.New("Hetzner: " + cleanAnswer(msg, c.api.token))
		}
		id := strconv.FormatInt(a.ID, 10)
		if !doRecordIDRe.MatchString(id) {
			return errors.New("Hetzner sent an invalid action ID")
		}
		select {
		case <-ctx.Done():
			return errors.New("Hetzner has not carried out the change yet")
		case <-time.After(pause):
		}
		pause = min(2*pause, 5*time.Second)
		var out struct {
			Action hetznerAction `json:"action"`
		}
		if err := c.api.call(ctx, http.MethodGet, "/actions/"+id, nil, nil, nil, &out); err != nil {
			return err
		}
		if out.Action.ID != a.ID {
			return errors.New("Hetzner sent another action")
		}
		a = out.Action
	}
}
