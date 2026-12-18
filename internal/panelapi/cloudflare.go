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
	"time"
)

// A small client for the parts of Cloudflare's API that DNS-01 checks need:
// find the zone that holds a domain, add a TXT record, list and remove TXT
// records. The token goes only in the Authorization header. Answers are
// untrusted: IDs and names are checked before they are used.

const (
	cloudflareAPI = "https://api.cloudflare.com/client/v4"
	// Cloudflare's shortest TTL outside Enterprise; the same as the agent
	// uses for check records on this server.
	cloudflareTTL     = 60
	cloudflareMaxBody = 1 << 20
	// A zone deeper than this is not looked for.
	cloudflareMaxLabels = 10
)

var (
	cfIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// Bearer token characters (RFC 6750).
	cfTokenRe = regexp.MustCompile(`^[A-Za-z0-9._~+/-]{20,400}=*$`)
	// The Global API Key: 37 hex digits, or cfk_ in the newer format.
	cfGlobalKeyRe = regexp.MustCompile(`^([0-9a-f]{37}|cfk_.*)$`)
	acmeValueRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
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

// cfError is an error answer from Cloudflare.
type cfError struct {
	Status int
	Msg    string
}

func (e *cfError) Error() string { return e.Msg }

func (s *Server) cloudflareClient(token string) *cfClient {
	base := cloudflareAPI
	if s.cfg.CloudflareAPI != "" {
		base = s.cfg.CloudflareAPI
	}
	return &cfClient{base: base, token: token, http: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// checkCloudflareToken says what is wrong with a pasted token, or "".
func checkCloudflareToken(t string) string {
	switch {
	case cfGlobalKeyRe.MatchString(t):
		return "this is the Global API Key, which can change everything in the Cloudflare account; create an API token with the permission Zone > DNS > Edit instead"
	case !cfTokenRe.MatchString(t):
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
	req.Header.Set("User-Agent", "adiospanel")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("Cloudflare did not answer: %s", c.clean(cause(err).Error()))
	}
	defer resp.Body.Close()
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result json.RawMessage `json:"result"`
	}
	derr := json.NewDecoder(io.LimitReader(resp.Body, cloudflareMaxBody)).Decode(&env)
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
	return &cfError{Status: resp.StatusCode, Msg: "Cloudflare: " + c.clean(msg)}
}

// clean makes text from an answer safe to show and keep: printable, short,
// and holding no part of the token, whatever the answer holds.
func (c *cfClient) clean(msg string) string {
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return ' '
		}
		return r
	}, msg[:min(len(msg), 1000)])
	if c.token != "" {
		msg = strings.ReplaceAll(msg, c.token, "[token]")
	}
	// Eight characters of the token in a row are no accident.
	for i := 0; i+8 <= len(c.token); i++ {
		if strings.Contains(msg, c.token[i:i+8]) {
			return "(not shown: it held part of the token)"
		}
	}
	return truncate(strings.TrimSpace(msg), 200)
}

// zone finds the zone with exactly this name, if the token can see it and
// Cloudflare answers for it: a full setup that is active. A partial or
// secondary zone, or one whose name servers were not changed yet, would
// hold the record where no CA looks.
func (c *cfClient) zone(ctx context.Context, name string) (*cfZone, error) {
	var zones []cfZone
	if err := c.call(ctx, http.MethodGet, "/zones", url.Values{"name": {name}}, nil, &zones); err != nil {
		return nil, err
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, name) && z.Status == "active" && (z.Type == "" || z.Type == "full") && cfIDRe.MatchString(z.ID) {
			z.Name = name
			return &z, nil
		}
	}
	return nil, nil
}

// zoneFor finds the zone that holds domain: the domain itself or its
// closest parent. cache, when not nil, keeps answers between calls.
func (c *cfClient) zoneFor(ctx context.Context, domain string, cache map[string]*cfZone) (*cfZone, error) {
	labels := strings.Split(domain, ".")
	for i := max(0, len(labels)-cloudflareMaxLabels); i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		z, seen := cache[name]
		if !seen {
			var err error
			if z, err = c.zone(ctx, name); err != nil {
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

// addTXT adds one TXT record and returns its ID.
func (c *cfClient) addTXT(ctx context.Context, zoneID, name, value string) (string, error) {
	if !cfIDRe.MatchString(zoneID) || !acmeValueRe.MatchString(value) {
		return "", errors.New("invalid DNS record")
	}
	var rec cfRecord
	if err := c.call(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, map[string]any{
		"type": "TXT", "name": name, "content": `"` + value + `"`, "ttl": cloudflareTTL,
	}, &rec); err != nil {
		return "", err
	}
	if !cfIDRe.MatchString(rec.ID) {
		return "", errors.New("Cloudflare sent an invalid record ID")
	}
	return rec.ID, nil
}

// txtRecords lists the TXT records with exactly this name in a zone.
func (c *cfClient) txtRecords(ctx context.Context, zoneID, name string) ([]cfRecord, error) {
	if !cfIDRe.MatchString(zoneID) {
		return nil, errors.New("invalid Cloudflare zone ID")
	}
	var recs []cfRecord
	if err := c.call(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records", url.Values{"type": {"TXT"}, "name": {name}}, nil, &recs); err != nil {
		return nil, err
	}
	var out []cfRecord
	for _, r := range recs {
		if r.Type == "TXT" && strings.EqualFold(r.Name, name) && cfIDRe.MatchString(r.ID) {
			out = append(out, r)
		}
	}
	return out, nil
}

// txtValue is a TXT record's text without the quotes Cloudflare keeps.
func txtValue(content string) string {
	if len(content) >= 2 && strings.HasPrefix(content, `"`) && strings.HasSuffix(content, `"`) {
		return content[1 : len(content)-1]
	}
	return content
}

// deleteRecord removes one record. A record that is already gone counts as
// removed.
func (c *cfClient) deleteRecord(ctx context.Context, zoneID, recordID string) error {
	if !cfIDRe.MatchString(zoneID) || !cfIDRe.MatchString(recordID) {
		return errors.New("invalid Cloudflare record ID")
	}
	err := c.call(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+recordID, nil, nil, nil)
	var ce *cfError
	if errors.As(err, &ce) && ce.Status == http.StatusNotFound {
		return nil
	}
	return err
}
