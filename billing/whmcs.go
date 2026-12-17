package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// WHMCSConfig configures authenticated calls to the official WHMCS External API
// (includes/api.php). Credentials must come from env or stdin, never CLI flags or logs.
type WHMCSConfig struct {
	Endpoint          string
	Identifier        string
	Secret            string
	Timeout           time.Duration
	AllowInsecureHTTP bool
}

// WHMCSServer represents an existing server record returned by WHMCS GetServers.
type WHMCSServer struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Hostname  string `json:"hostname"`
	IPAddress string `json:"ipaddress"`
	Type      string `json:"type"`
	Active    bool   `json:"active"`
	Disabled  bool   `json:"disabled"`
}

// UnmarshalJSON accepts the module field returned by GetServers and the
// type field used by older integrations.
func (s *WHMCSServer) UnmarshalJSON(data []byte) error {
	type server WHMCSServer
	var record struct {
		server
		Module string `json:"module"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return err
	}
	*s = WHMCSServer(record.server)
	if record.Module != "" {
		s.Type = record.Module
	}
	return nil
}

// WHMCSSyncRequest describes the AdiosPanel listener target registered into WHMCS.
type WHMCSSyncRequest struct {
	ServerName string
	Hostname   string
	IPAddress  string
	Protocol   string // "whm" or "directadmin"
	Owner      string
	AccessHash string
	Port       int
	MaxAccts   int
}

// WHMCSSyncResult summarizes whether an existing WHMCS server record was matched & updated
// or a new server record was created.
type WHMCSSyncResult struct {
	Action     string
	ServerID   int
	ServerType string
	Port       int
}

// CompatibilityPlan summarizes recommended listener, grants, and package mappings for WHMCS.
type CompatibilityPlan struct {
	Protocol       string   `json:"protocol"`
	WHMCSModule    string   `json:"whmcs_module"`
	Port           int      `json:"port"`
	Owner          string   `json:"owner"`
	Hostname       string   `json:"hostname"`
	IPAddress      string   `json:"ip_address"`
	RequiredGrants []string `json:"required_grants"`
	Packages       []string `json:"packages"`
}

// WHMCSConnector speaks to the official WHMCS External API safely without scraping PHP files.
type WHMCSConnector struct {
	endpoint *url.URL
	id       string
	secret   string
	client   *http.Client
}

// ValidateWHMCSURL ensures WHMCS endpoints use HTTPS in production and carry no userinfo.
func ValidateWHMCSURL(raw string, allowInsecureHTTP bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("WHMCS endpoint URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid WHMCS endpoint URL")
	}
	if u.User != nil {
		return nil, errors.New("WHMCS URL must not embed credentials")
	}
	if u.Host == "" {
		return nil, errors.New("WHMCS URL missing host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowInsecureHTTP {
			return nil, errors.New("WHMCS API requires https://")
		}
	default:
		return nil, errors.New("unsupported WHMCS URL scheme")
	}
	return u, nil
}

// NewWHMCSConnector constructs a hardened HTTP client pinned to the validated WHMCS API origin.
func NewWHMCSConnector(cfg WHMCSConfig) (*WHMCSConnector, error) {
	u, err := ValidateWHMCSURL(cfg.Endpoint, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.Identifier) == "" || strings.TrimSpace(cfg.Secret) == "" {
		return nil, errors.New("WHMCS API identifier and secret are required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 15 * time.Second
	}
	baseHost := strings.ToLower(u.Host)
	baseScheme := strings.ToLower(u.Scheme)
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || strings.ToLower(req.URL.Host) != baseHost || strings.ToLower(req.URL.Scheme) != baseScheme {
				return errors.New("cross-origin WHMCS API redirect blocked")
			}
			return nil
		},
	}
	return &WHMCSConnector{
		endpoint: u,
		id:       strings.TrimSpace(cfg.Identifier),
		secret:   strings.TrimSpace(cfg.Secret),
		client:   client,
	}, nil
}

func (c *WHMCSConnector) callAPI(ctx context.Context, action string, params url.Values) (map[string]any, error) {
	form := url.Values{}
	for k, vals := range params {
		for _, v := range vals {
			form.Add(k, v)
		}
	}
	form.Set("identifier", c.id)
	form.Set("secret", c.secret)
	form.Set("responsetype", "json")
	form.Set("action", action)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("failed to construct WHMCS request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, errors.New("WHMCS API request failed")
	}
	defer resp.Body.Close()

	const maxReplyBytes = 4 << 20
	body, err := io.ReadAll(&io.LimitedReader{R: resp.Body, N: maxReplyBytes + 1})
	if err != nil || len(body) > maxReplyBytes {
		return nil, errors.New("WHMCS API response unreadable or oversized")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("WHMCS API HTTP %d", resp.StatusCode)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, errors.New("invalid JSON from WHMCS API")
	}
	resStr, _ := decoded["result"].(string)
	if !strings.EqualFold(resStr, "success") {
		msg, _ := decoded["message"].(string)
		if msg == "" {
			msg = "API call rejected"
		}
		return nil, fmt.Errorf("WHMCS API %s error: %s", action, sanitizeErrorText(msg, c.id, c.secret))
	}
	return decoded, nil
}

func sanitizeErrorText(msg, id, secret string) string {
	out := strings.ReplaceAll(msg, id, "[REDACTED]")
	out = strings.ReplaceAll(out, secret, "[REDACTED]")
	if len(out) > 160 {
		out = out[:160]
	}
	return out
}

// GetServers fetches registered provisioning servers via WHMCS GetServers.
func (c *WHMCSConnector) GetServers(ctx context.Context) ([]WHMCSServer, error) {
	decoded, err := c.callAPI(ctx, "GetServers", nil)
	if err != nil {
		return nil, err
	}
	rawServers, ok := decoded["servers"]
	if !ok || rawServers == nil {
		return nil, errors.New("WHMCS GetServers response missing server list")
	}
	bytes, err := json.Marshal(rawServers)
	if err != nil {
		return nil, errors.New("failed to decode WHMCS server list")
	}
	var wrapper struct {
		Server []WHMCSServer `json:"server"`
	}
	if err := json.Unmarshal(bytes, &wrapper); err == nil && wrapper.Server != nil {
		return wrapper.Server, nil
	}
	var list []WHMCSServer
	if err := json.Unmarshal(bytes, &list); err != nil {
		return nil, errors.New("unexpected WHMCS GetServers schema")
	}
	return list, nil
}

// AutoMatchServer finds a server record matching hostname or IP address cleanly.
func AutoMatchServer(servers []WHMCSServer, hostname, ip string) (*WHMCSServer, bool) {
	for i := range servers {
		if servers[i].matchesAddress(hostname, ip) {
			return &servers[i], true
		}
	}
	return nil, false
}

func (s WHMCSServer) matchesAddress(hostname, ip string) bool {
	host := strings.TrimSpace(hostname)
	addr := strings.TrimSpace(ip)
	return (host != "" && strings.EqualFold(strings.TrimSpace(s.Hostname), host)) ||
		(addr != "" && strings.TrimSpace(s.IPAddress) == addr)
}

// SyncServerConnection matches an existing WHMCS server record by hostname/IP (updating it)
// or adds a new WHMCS server configured for WHM (port 2087) or DirectAdmin (port 2222).
func (c *WHMCSConnector) SyncServerConnection(ctx context.Context, req WHMCSSyncRequest) (WHMCSSyncResult, error) {
	var out WHMCSSyncResult
	if strings.TrimSpace(req.Hostname) == "" || strings.TrimSpace(req.Owner) == "" || strings.TrimSpace(req.AccessHash) == "" {
		return out, errors.New("hostname, owner and access hash are required")
	}
	if req.IPAddress != "" {
		if _, err := netip.ParseAddr(req.IPAddress); err != nil {
			return out, errors.New("invalid server IP address")
		}
	}
	serverType, defaultPort := "cpanel", 2087
	switch req.Protocol {
	case "whm":
	case "directadmin":
		serverType, defaultPort = "directadmin", 2222
	default:
		return out, errors.New("protocol must be whm or directadmin")
	}
	port := req.Port
	if port <= 0 {
		port = defaultPort
	}
	name := strings.TrimSpace(req.ServerName)
	if name == "" {
		name = req.Hostname
	}

	servers, err := c.GetServers(ctx)
	if err != nil {
		return out, err
	}
	var matched *WHMCSServer
	for i := range servers {
		candidate := &servers[i]
		if !candidate.matchesAddress(req.Hostname, req.IPAddress) {
			continue
		}
		if candidate.Type == "" || candidate.ID <= 0 {
			return out, errors.New("matching WHMCS server lacks module or ID")
		}
		if !strings.EqualFold(candidate.Type, serverType) {
			continue
		}
		if matched != nil {
			return out, errors.New("multiple WHMCS servers match this module and address")
		}
		matched = candidate
	}

	params := url.Values{}
	params.Set("name", name)
	params.Set("hostname", req.Hostname)
	if req.IPAddress != "" {
		params.Set("ipaddress", req.IPAddress)
	}
	params.Set("type", serverType)
	params.Set("username", req.Owner)
	params.Set("accesshash", req.AccessHash)
	if serverType == "directadmin" {
		// WHMCS's DirectAdmin module signs in with the password field.
		params.Set("password", req.AccessHash)
	}
	params.Set("secure", "on")
	params.Set("port", strconv.Itoa(port))
	if req.MaxAccts > 0 {
		params.Set("maxaccounts", strconv.Itoa(req.MaxAccts))
	}

	if matched != nil {
		params.Set("id", strconv.Itoa(matched.ID))
		if _, err := c.callAPI(ctx, "UpdateServer", params); err != nil {
			return out, err
		}
		return WHMCSSyncResult{Action: "updated", ServerID: matched.ID, ServerType: serverType, Port: port}, nil
	}

	decoded, err := c.callAPI(ctx, "AddServer", params)
	if err != nil {
		return out, err
	}
	newID := 0
	if rawID, ok := decoded["serverid"].(float64); ok {
		newID = int(rawID)
	}
	return WHMCSSyncResult{Action: "added", ServerID: newID, ServerType: serverType, Port: port}, nil
}

// BuildCompatibilityPlan computes the least-privilege WHM/DirectAdmin listener grants and
// package mappings matching migrated panel plans for zero-touch WHMCS pairing.
func BuildCompatibilityPlan(protocol, hostname, ip, owner string, plans []Plan) CompatibilityPlan {
	mod, port := "cpanel", 2087
	grants := []string{
		"version", "listpkgs", "listaccts", "accountsummary", "showbw",
		"resellerstats", "domainuserdata", "listzones", "dumpzone",
		"create_user_session", "changepackage",
	}
	if protocol == "directadmin" {
		mod, port = "directadmin", 2222
		grants = []string{
			"API_LOGIN_TEST", "API_SYSTEM_INFO", "API_SHOW_RESELLER_IPS",
			"API_SHOW_USERS", "API_SHOW_ALL_USERS", "API_SHOW_RESELLERS",
			"API_SHOW_USER_CONFIG", "API_SHOW_USER_USAGE", "API_PACKAGES_USER",
			"API_PACKAGES_RESELLER", "API_DOMAIN", "API_DNS_CONTROL", "API_MODIFY_USER",
		}
	}
	pkgNames := make([]string, 0, len(plans))
	for _, p := range plans {
		if p.Name != "" {
			pkgNames = append(pkgNames, p.Name)
		}
	}
	return CompatibilityPlan{
		Protocol:       protocol,
		WHMCSModule:    mod,
		Port:           port,
		Owner:          owner,
		Hostname:       hostname,
		IPAddress:      ip,
		RequiredGrants: grants,
		Packages:       pkgNames,
	}
}
