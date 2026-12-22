package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// A small client for the parts of Cloudflare's API that DNS-01 checks need
// (see dnshosts.go). The token goes only in the Authorization header.

const cloudflareAPI = "https://api.cloudflare.com/client/v4"

var (
	cfIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// The Global API Key: 37 hex digits, or cfk_ in the newer format.
	cfGlobalKeyRe = regexp.MustCompile(`^([0-9a-f]{37}|cfk_.*)$`)
)

type cfClient struct {
	base, token string
	http        *http.Client
}

type cfZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Type   string `json:"type"`
}

type cfRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

func (s *Server) cloudflareClient(token string) *cfClient {
	base := cloudflareAPI
	if s.cfg.CloudflareAPI != "" {
		base = s.cfg.CloudflareAPI
	}
	return &cfClient{base: base, token: token, http: apiHTTPClient()}
}

// checkCloudflareToken says what is wrong with a pasted token, or "".
func checkCloudflareToken(t string) string {
	switch {
	case cfGlobalKeyRe.MatchString(t):
		return "this is the Global API Key, which can change everything in the Cloudflare account; create an API token with the permission Zone > DNS > Edit instead"
	case !bearerTokenRe.MatchString(t):
		return "this does not look like a Cloudflare API token"
	}
	return ""
}

func (c *cfClient) call(ctx context.Context, method, path string, query url.Values, body, result any) error {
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
		return errors.New("invalid Cloudflare request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cocopanel")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare did not answer: %s", cleanAnswer(cause(err).Error(), c.token))
	}
	defer resp.Body.Close()
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	derr := json.NewDecoder(io.LimitReader(resp.Body, dnsAPIMaxBody)).Decode(&env)
	if derr == nil && env.Success && resp.StatusCode/100 == 2 {
		if result == nil || json.Unmarshal(env.Result, result) == nil {
			return nil
		}
		return errors.New("Cloudflare sent an answer the panel does not understand")
	}
	msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
	switch {
	case len(env.Errors) > 0 && strings.TrimSpace(env.Errors[0].Message) != "":
		msg = env.Errors[0].Message
	case derr != nil:
		msg = fmt.Sprintf("unreadable answer (HTTP %d)", resp.StatusCode)
	}
	return &dnsAPIError{Status: resp.StatusCode, Msg: "Cloudflare: " + cleanAnswer(msg, c.token)}
}

// zone finds the zone with exactly this name, if the token can see it and
// Cloudflare answers for it: a full setup that is active. A partial or
// secondary zone, or one whose name servers were not changed yet, would
// hold the record where no CA looks.
func (c *cfClient) zone(ctx context.Context, name string) (*dnsZone, error) {
	var zones []cfZone
	if err := c.call(ctx, http.MethodGet, "/zones", url.Values{"name": {name}}, nil, &zones); err != nil {
		return nil, err
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, name) && z.Status == "active" && (z.Type == "" || z.Type == "full") && cfIDRe.MatchString(z.ID) {
			return &dnsZone{ID: z.ID, Name: name}, nil
		}
	}
	return nil, nil
}

func (c *cfClient) addTXT(ctx context.Context, zoneID, name, value string) (string, error) {
	if !cfIDRe.MatchString(zoneID) || !acmeValueRe.MatchString(value) {
		return "", errors.New("invalid DNS record")
	}
	var rec cfRecord
	if err := c.call(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, map[string]any{
		"type": "TXT", "name": name, "content": `"` + value + `"`, "ttl": dnsAPITTL,
	}, &rec); err != nil {
		return "", err
	}
	if !cfIDRe.MatchString(rec.ID) {
		return "", errors.New("Cloudflare sent an invalid record ID")
	}
	return rec.ID, nil
}

func (c *cfClient) txtRecords(ctx context.Context, zoneID, name string) ([]hostTXT, error) {
	if !cfIDRe.MatchString(zoneID) {
		return nil, errors.New("invalid Cloudflare zone ID")
	}
	var recs []cfRecord
	if err := c.call(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records", url.Values{"type": {"TXT"}, "name": {name}}, nil, &recs); err != nil {
		return nil, err
	}
	var out []hostTXT
	for _, r := range recs {
		if r.Type == "TXT" && strings.EqualFold(r.Name, name) && cfIDRe.MatchString(r.ID) {
			out = append(out, hostTXT{ID: r.ID, Content: r.Content})
		}
	}
	return out, nil
}

func (c *cfClient) deleteRecord(ctx context.Context, zoneID, recordID string) error {
	if !cfIDRe.MatchString(zoneID) || !cfIDRe.MatchString(recordID) {
		return errors.New("invalid Cloudflare record ID")
	}
	err := c.call(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recordID, nil, nil, nil)
	if dnsAPINotFound(err) {
		return nil
	}
	return err
}
