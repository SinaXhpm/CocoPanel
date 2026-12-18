package panelapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// scrape asks for a path as Prometheus would, from an address.
func scrape(h http.Handler, method, path, auth, from string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(from), 40000).String()
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// rawPost sends a body as it is, with the client's session.
func (c *testClient) rawPost(path, body string) int {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.5:1"
	r.AddCookie(c.cookie)
	r.Header.Set("X-CSRF-Token", c.csrf)
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w.Code
}

const promSettings = "/api/v1/monitoring/prometheus"

// While off, /metrics answers exactly like a path that does not exist, with
// or without the embedded web files, for every method and any token.
func TestMetricsOffLooksMissing(t *testing.T) {
	static := http.FS(fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}})
	for _, files := range []http.FileSystem{nil, static} {
		e := newCertEnv(t, Config{StaticFS: files})
		h := e.srv.Handler()
		same := func(when, auth string) {
			t.Helper()
			for _, method := range []string{"GET", "HEAD", "POST", "DELETE"} {
				a, b := scrape(h, method, "/metrics", auth, "203.0.113.5"), scrape(h, method, "/no-such-page", auth, "203.0.113.5")
				if a.Code != b.Code || a.Body.String() != b.Body.String() || !reflect.DeepEqual(a.Header(), b.Header()) {
					t.Fatalf("%s, %s (static files %v): /metrics %d %v, a missing page %d %v", when, method, files != nil, a.Code, a.Header(), b.Code, b.Header())
				}
			}
		}
		same("never turned on", "")
		same("never turned on", "Bearer adiosm_guess")
		root := e.root(t)
		_, out := root.do("POST", promSettings, map[string]any{"enabled": true})
		tok, _ := out["token"].(string)
		if w := scrape(h, "GET", "/metrics", "Bearer "+tok, "203.0.113.5"); w.Code != 200 {
			t.Fatalf("on: %d", w.Code)
		}
		if code, _ := root.do("POST", promSettings, map[string]any{"enabled": false}); code != 200 {
			t.Fatalf("off: %d", code)
		}
		same("turned off", "Bearer "+tok)
		same("turned off", "")
	}
}

func TestMetricsSettingsAndToken(t *testing.T) {
	var events bytes.Buffer
	e := newCertEnv(t, Config{AuthEvents: &events})
	h := e.srv.Handler()
	ctx := context.Background()

	// Accounts and resellers cannot see or change the metrics.
	sec, _ := e.auth.CreateUser(ctx, "seller1", panelauth.RoleReseller, "seller1", "Password-1234!", "")
	totp, _ := panelauth.ComputeTOTP(sec, time.Now())
	if err := e.auth.EnableTOTP(ctx, "seller1", totp); err != nil {
		t.Fatal(err)
	}
	next, _ := panelauth.ComputeTOTP(sec, time.Now().Add(30*time.Second))
	seller := login(t, h, "seller1", "Password-1234!", next)
	for _, c := range []*testClient{e.alice, seller} {
		if code, _ := c.do("GET", promSettings, nil); code != 403 {
			t.Fatalf("read by a non-admin: %d", code)
		}
		if code, _ := c.do("POST", promSettings, map[string]any{"enabled": true}); code != 403 {
			t.Fatalf("turned on by a non-admin: %d", code)
		}
	}
	root := e.root(t)
	if code, out := root.do("GET", promSettings, nil); code != 200 || out["enabled"] != false || out["path"] != "/metrics" {
		t.Fatalf("default: %d %v", code, out)
	}

	// Malformed requests change nothing.
	tooMany := make([]string, 21)
	for i := range tooMany {
		tooMany[i] = "198.51.100." + strconv.Itoa(i)
	}
	for _, bad := range []map[string]any{
		{"enabled": true, "allow_cidrs": []string{"not-a-network"}},
		{"enabled": true, "allow_cidrs": []string{"10.0.0.0/33"}},
		{"enabled": true, "allow_cidrs": []string{"fe80::1%eth0"}},
		{"enabled": true, "allow_cidrs": []string{strings.Repeat("1", 65)}},
		{"enabled": true, "allow_cidrs": tooMany},
		{"enabled": true, "allow_cidrs": "10.0.0.0/8"},
		{"enabled": "yes"},
		{"enabled": true, "token": "adiosm_chosen-by-me"},
		{"enabled": false, "new_token": true},
	} {
		if code, out := root.do("POST", promSettings, bad); code != 400 || out["token"] != nil {
			t.Fatalf("accepted %v: %d", bad, code)
		}
	}
	for _, body := range []string{"", "{", `{"enabled":true} {"enabled":true}`, `{"enabled":true,"allow_cidrs":["` + strings.Repeat("a", 5000) + `"]}`} {
		if code := root.rawPost(promSettings, body); code != 400 {
			t.Fatalf("accepted a malformed body of %d bytes: %d", len(body), code)
		}
	}
	if raw, _ := e.auth.GetMeta(ctx, "prometheus"); raw != "" {
		t.Fatal("a refused request was saved")
	}

	// On: the token is shown once and kept only as its SHA-256 digest.
	code, out := root.do("POST", promSettings, map[string]any{"enabled": true,
		"allow_cidrs": []string{" 198.51.100.7 ", "203.0.113.0/24", "203.0.113.9/24", "", "2001:db8::/32"}})
	tok, _ := out["token"].(string)
	if code != 200 || !strings.HasPrefix(tok, "adiosm_") || len(tok) < 40 {
		t.Fatalf("turning on: %d %v", code, out["error"])
	}
	if nets := out["allow_cidrs"].([]any); len(nets) != 3 || nets[0] != "198.51.100.7/32" || nets[1] != "203.0.113.0/24" || nets[2] != "2001:db8::/32" {
		t.Fatalf("networks: %v", nets)
	}
	sum := sha256.Sum256([]byte(tok))
	digest := hex.EncodeToString(sum[:])
	if raw, _ := e.auth.GetMeta(ctx, "prometheus"); strings.Contains(raw, tok) || !strings.Contains(raw, digest) {
		t.Fatal("the token is not stored as its digest only")
	}
	_, out = root.do("GET", promSettings, nil)
	if raw, _ := json.Marshal(out); strings.Contains(string(raw), tok) || strings.Contains(string(raw), digest) || out["enabled"] != true {
		t.Fatal("the settings show the token or its digest")
	}

	// The token, in an Authorization header, from an allowed network.
	if w := scrape(h, "GET", "/metrics", "Bearer "+tok, "203.0.113.5"); w.Code != 200 ||
		w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" || !strings.Contains(w.Body.String(), "# TYPE adios_alerts_open gauge") {
		t.Fatalf("scrape: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if w := scrape(h, "GET", "/metrics", "bearer "+tok, "2001:db8::77"); w.Code != 200 {
		t.Fatalf("scrape over IPv6: %d", w.Code)
	}
	_, out = root.do("POST", "/api/v1/tokens", map[string]any{"name": "ops"})
	apiToken, _ := out["token"].(string)
	for _, auth := range []string{"", "Bearer", "Bearer ", "Bearer adiosm_guess", "Bearer " + tok + "x", "Bearer " + strings.ToUpper(tok),
		tok, "Basic " + base64.StdEncoding.EncodeToString([]byte("prometheus:"+tok)), "Bearer " + apiToken, "Bearer " + strings.Repeat("a", 4000)} {
		w := scrape(h, "GET", "/metrics", auth, "203.0.113.5")
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") == "" || strings.Contains(w.Body.String(), tok) || strings.Contains(w.Body.String(), "adios_") {
			t.Fatalf("a wrong credential (%d characters) got %d", len(auth), w.Code)
		}
	}
	// A panel session is not a scrape token.
	r := httptest.NewRequest("GET", "/metrics", nil)
	r.RemoteAddr = "203.0.113.5:1"
	r.AddCookie(root.cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("a session cookie scraped: %d", w.Code)
	}
	// Outside the allowed networks even the right token is refused.
	if w := scrape(h, "GET", "/metrics", "Bearer "+tok, "192.0.2.50"); w.Code != 403 {
		t.Fatalf("from another network: %d", w.Code)
	}
	if w := scrape(h, "POST", "/metrics", "Bearer "+tok, "203.0.113.5"); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST: %d", w.Code)
	}
	if !strings.Contains(events.String(), "auth-failure ip=203.0.113.5 user=metrics") || strings.Contains(events.String(), tok) {
		t.Fatal("wrong tokens are not reported to the guard, or the token was")
	}

	// Leaving the networks out keeps them, and the token.
	code, out = root.do("POST", promSettings, map[string]any{"enabled": true})
	if nets, _ := out["allow_cidrs"].([]any); code != 200 || out["token"] != nil || len(nets) != 3 {
		t.Fatalf("networks left out: %d %v", code, out)
	}
	if w := scrape(h, "GET", "/metrics", "Bearer "+tok, "192.0.2.50"); w.Code != 403 {
		t.Fatalf("leaving the networks out opened the metrics to all: %d", w.Code)
	}

	// Other networks keep the token; API tokens cannot touch these settings.
	code, out = root.do("POST", promSettings, map[string]any{"enabled": true, "allow_cidrs": []string{}})
	if code != 200 || out["token"] != nil {
		t.Fatalf("networks: %d", code)
	}
	if w := scrape(h, "GET", "/metrics", "Bearer "+tok, "192.0.2.50"); w.Code != 200 {
		t.Fatalf("any network: %d", w.Code)
	}
	for _, method := range []string{"GET", "POST"} {
		if w := scrape(h, method, promSettings, "Bearer "+apiToken, "203.0.113.5"); w.Code != 403 {
			t.Fatalf("%s with an API token: %d", method, w.Code)
		}
	}

	// A new token ends the old one.
	_, out = root.do("POST", promSettings, map[string]any{"enabled": true, "new_token": true})
	tok2, _ := out["token"].(string)
	if tok2 == "" || tok2 == tok {
		t.Fatal("no new token")
	}
	if scrape(h, "GET", "/metrics", "Bearer "+tok, "203.0.113.5").Code != 401 || scrape(h, "GET", "/metrics", "Bearer "+tok2, "203.0.113.5").Code != 200 {
		t.Fatal("the old token still works, or the new one does not")
	}

	// Off ends it too, and turning on again makes another one.
	if code, out := root.do("POST", promSettings, map[string]any{"enabled": false}); code != 200 || out["token"] != nil || out["enabled"] != false {
		t.Fatalf("off: %d", code)
	}
	if w := scrape(h, "GET", "/metrics", "Bearer "+tok2, "203.0.113.5"); w.Code != 404 {
		t.Fatalf("after off: %d", w.Code)
	}
	if raw, _ := e.auth.GetMeta(ctx, "prometheus"); strings.Contains(raw, "digest") {
		t.Fatal("the old token's digest is kept while off")
	}
	_, out = root.do("POST", promSettings, map[string]any{"enabled": true})
	tok3, _ := out["token"].(string)
	if tok3 == "" || scrape(h, "GET", "/metrics", "Bearer "+tok2, "203.0.113.5").Code != 401 || scrape(h, "GET", "/metrics", "Bearer "+tok3, "203.0.113.5").Code != 200 {
		t.Fatal("turning on again")
	}

	// Every change is audited, never with a token.
	for _, action := range []string{"prometheus-on", "prometheus-networks", "prometheus-new-token", "prometheus-off"} {
		if len(e.audits(t, action)) == 0 {
			t.Fatalf("no %s audit entry", action)
		}
	}
	all, _ := e.auth.ListAudit(ctx, 200)
	raw, _ := json.Marshal(all)
	for _, secret := range []string{tok, tok2, tok3, digest} {
		if strings.Contains(string(raw), secret) || strings.Contains(events.String(), secret) {
			t.Fatal("a token reached the audit log or the guard's events")
		}
	}
}

var sampleLine = regexp.MustCompile(`^(adios_[a-z0-9_]+)(\{[a-z_]+="(?:[^"\\\n]|\\.)*"(?:,[a-z_]+="(?:[^"\\\n]|\\.)*")*\})? (\S+)$`)

// parseMetrics checks the text format and returns each series' value.
func parseMetrics(t *testing.T, text string) map[string]string {
	t.Helper()
	series := map[string]string{}
	var families []string
	current := ""
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if name, ok := strings.CutPrefix(line, "# HELP "); ok {
			current, _, _ = strings.Cut(name, " ")
			families = append(families, current)
			continue
		}
		if line == "# TYPE "+current+" gauge" {
			continue
		}
		m := sampleLine.FindStringSubmatch(line)
		if m == nil || m[1] != current {
			t.Fatalf("bad line %q after the HELP of %s", line, current)
		}
		if _, err := strconv.ParseFloat(m[3], 64); err != nil {
			t.Fatalf("bad value in %q", line)
		}
		key := m[1] + m[2]
		if _, dup := series[key]; dup {
			t.Fatalf("%s twice", key)
		}
		series[key] = m[3]
	}
	if !slices.IsSorted(families) || len(families) != len(metricHelp) {
		t.Fatalf("families: %v", families)
	}
	return series
}

func TestMetricsContent(t *testing.T) {
	e := newCertEnv(t, Config{})
	usageReads := 0
	e.srv.cfg.ReadUsage = func(context.Context) ([]byte, error) {
		usageReads++
		return nil, errors.New("not now")
	}
	ctx := context.Background()
	db := e.auth
	now := time.Now()
	t1, t2 := now.Add(-10*time.Minute).Unix(), now.Add(-5*time.Minute).Unix()

	// The server: 3000 of 12000 ticks busy, 300 kB in and 150 kB out in 300 s.
	_ = db.AddHostSample(ctx, panelauth.HostSample{TS: t1, Load1: 0.5, Tasks: 800, CPUs: 4, CPUBusy: 1000, CPUTotal: 10000,
		MemUsed: 5000, MemTotal: 8000, MailQueue: 3, DiskPercent: 40}, now)
	_ = db.AddHostSample(ctx, panelauth.HostSample{TS: t2, Load1: 2.5, Tasks: 900, CPUs: 4, CPUBusy: 4000, CPUTotal: 22000,
		MemUsed: 6000, MemTotal: 8000, SwapUsed: 100, NetRx: 300_000, NetTx: 150_000, MailQueue: 12, DiskPercent: 71}, now)
	// Accounts: alice used 60 CPU seconds in 300 s; bob's counters went down
	// (a restart); carol has one sample; dave is no account of the panel.
	_ = db.UpsertManagedAccount(ctx, panelauth.ManagedAccount{Account: "carol", Owner: "seller1", Domain: "carol.example.test",
		Plan: "starter", Shell: "sftp", Domains: "[]", Gen: 1, Suspended: true})
	_ = db.AddUsageSamples(ctx, []panelauth.UsageSample{
		{Account: "alice", TS: now.Add(-time.Hour).Unix(), CPUUsec: 1},
		{Account: "alice", TS: t1, CPUUsec: 1_000_000, MemBytes: 1 << 20},
		{Account: "bob", TS: t1, CPUUsec: 9_000_000, IORead: 500},
		{Account: "dave", TS: t1, CPUUsec: 1},
	}, now)
	_ = db.AddUsageSamples(ctx, []panelauth.UsageSample{
		{Account: "alice", TS: t2, CPUUsec: 61_000_000, MemBytes: 32 << 20, IORead: 300_000, IOWrite: 30_000, Pids: 4, DiskBytes: 1 << 20, TrafficBytes: 2048},
		{Account: "bob", TS: t2, CPUUsec: 100, IORead: 10, MemBytes: 7},
		{Account: "carol", TS: t2, MemBytes: 9},
		{Account: "dave", TS: t2, CPUUsec: 2},
	}, now)
	// Two critical alerts, one warning and a solved one.
	for i, sev := range []string{"critical", "critical", "warning", "high"} {
		a := panelauth.Alert{Key: "k" + strconv.Itoa(i), Severity: sev, Title: "t", OpenedAt: t1, LastSeen: t1, LastNotified: t1}
		a.ID, _ = db.InsertAlert(ctx, a)
		if sev == "high" {
			a.ResolvedAt = t2
			_ = db.UpdateAlert(ctx, a)
		}
	}
	certAt, hostAt := now.Add(40*24*time.Hour).Unix(), now.Add(60*24*time.Hour).Unix()
	_ = db.SaveTLSCert(ctx, panelauth.TLSCert{Domain: "shop.example", Account: "alice", Source: "acme", State: "ok", NotAfter: certAt})
	_ = db.SaveTLSCert(ctx, panelauth.TLSCert{Domain: "new.example", Account: "bob", Source: "acme", State: "issuing"})
	_ = db.SaveHostCert(ctx, panelauth.HostCert{State: "ok", NotAfter: hostAt})
	// A clean nightly backup counts; a failed newer one and an older clean
	// one do not move the time.
	backup := func(finished int64, state string) {
		raw := `{"settings":{"enabled":true},"last_run":{"finished":` + strconv.FormatInt(finished, 10) + `,"accounts":1,
			"results":[{"account":"alice","state":"` + state + `"}],"server":{"state":"done"},"retention":"done"}}`
		e.srv.backupAlerts(ctx, json.RawMessage(raw), now, func(string, string, string, string) {})
	}
	backup(t1, "done")
	backup(t2, "failed")
	backup(t1-86400, "done")
	// 46.4.10.20 is on Spamhaus ZEN.
	e.srv.cfg.LocalIPs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("46.4.10.20")} }
	e.srv.cfg.BlocklistDNS = fakeDNS{host: map[string][]string{"20.10.4.46.zen.spamhaus.org.": {"127.0.0.2"}}}
	e.srv.blocklistAlerts(ctx, now, func(string, string, string, string) {})

	root := e.root(t)
	_, out := root.do("POST", promSettings, map[string]any{"enabled": true})
	tok, _ := out["token"].(string)
	agentCalls := len(e.agentLog())
	w := scrape(e.srv.Handler(), "GET", "/metrics", "Bearer "+tok, "203.0.113.5")
	if w.Code != 200 {
		t.Fatalf("scrape: %d", w.Code)
	}
	if usageReads != 0 || len(e.agentLog()) != agentCalls {
		t.Fatal("a scrape asked the agent")
	}
	got := parseMetrics(t, w.Body.String())
	for k, v := range map[string]string{
		"adios_server_sample_timestamp_seconds":                                                strconv.FormatInt(t2, 10),
		"adios_server_load1":                                                                   "2.5",
		"adios_server_cpus":                                                                    "4",
		"adios_server_cpu_usage_ratio":                                                         "0.25",
		"adios_server_memory_used_bytes":                                                       "6000",
		"adios_server_memory_total_bytes":                                                      "8000",
		"adios_server_swap_used_bytes":                                                         "100",
		"adios_server_network_receive_bytes_per_second":                                        "1000",
		"adios_server_network_transmit_bytes_per_second":                                       "500",
		"adios_server_processes":                                                               "900",
		"adios_server_mail_queue_messages":                                                     "12",
		"adios_server_fullest_disk_used_ratio":                                                 "0.71",
		`adios_account_cpu_usage_cores{account="alice"}`:                                       "0.2",
		`adios_account_io_read_bytes_per_second{account="alice"}`:                              "1000",
		`adios_account_io_write_bytes_per_second{account="alice"}`:                             "100",
		`adios_account_memory_bytes{account="alice"}`:                                          "33554432",
		`adios_account_processes{account="alice"}`:                                             "4",
		`adios_account_disk_used_bytes{account="alice"}`:                                       "1048576",
		`adios_account_monthly_traffic_bytes{account="alice"}`:                                 "2048",
		`adios_account_memory_bytes{account="bob"}`:                                            "7",
		`adios_account_memory_bytes{account="carol"}`:                                          "9",
		"adios_accounts":                                                                       "3",
		"adios_accounts_suspended":                                                             "1",
		`adios_alerts_open{severity="critical"}`:                                               "2",
		`adios_alerts_open{severity="high"}`:                                                   "0",
		`adios_alerts_open{severity="warning"}`:                                                "1",
		`adios_certificate_expiry_timestamp_seconds{domain="shop.example"}`:                    strconv.FormatInt(certAt, 10),
		"adios_server_certificate_expiry_timestamp_seconds":                                    strconv.FormatInt(hostAt, 10),
		"adios_backup_last_success_timestamp_seconds":                                          strconv.FormatInt(t1, 10),
		"adios_blocklist_last_check_timestamp_seconds":                                         strconv.FormatInt(now.Unix(), 10),
		`adios_blocklist_status{address="46.4.10.20",list="spamhaus-zen",status="listed"}`:     "1",
		`adios_blocklist_status{address="46.4.10.20",list="spamhaus-zen",status="not_listed"}`: "0",
		`adios_blocklist_status{address="46.4.10.20",list="spamhaus-zen",status="unknown"}`:    "0",
		`adios_blocklist_status{address="46.4.10.20",list="spamcop",status="not_listed"}`:      "1",
	} {
		if got[k] != v {
			t.Errorf("%s = %q, want %s", k, got[k], v)
		}
	}
	for k := range got {
		if strings.Contains(k, `"bob"`) && strings.Contains(k, "per_second") || strings.Contains(k, `cores{account="bob"}`) ||
			strings.Contains(k, `cores{account="carol"}`) || strings.Contains(k, "dave") || strings.Contains(k, "new.example") {
			t.Errorf("unexpected series %s", k)
		}
	}
	if strings.Contains(w.Body.String(), tok) {
		t.Fatal("the token is in the metrics")
	}

	// Twenty minutes later the samples are stale: only their time is left.
	got = parseMetrics(t, e.srv.metricsText(ctx, now.Add(20*time.Minute)))
	if got["adios_server_sample_timestamp_seconds"] != strconv.FormatInt(t2, 10) || got["adios_server_load1"] != "" ||
		got["adios_server_cpu_usage_ratio"] != "" || got[`adios_account_memory_bytes{account="alice"}`] != "" {
		t.Fatalf("stale samples: %v", got)
	}
}

func TestMetricsTextFormat(t *testing.T) {
	m := metricSet{}
	m.add("adios_certificate_expiry_timestamp_seconds", 1.5e9, "domain", "a\"b\\c\nd")
	m.add("adios_alerts_open", 1, "severity", "warning")
	m.add("adios_alerts_open", math.NaN(), "severity", "critical")
	text := m.text()
	for _, want := range []string{
		`adios_certificate_expiry_timestamp_seconds{domain="a\"b\\c\nd"} 1500000000` + "\n",
		"# HELP adios_alerts_open Open alerts by severity.\n# TYPE adios_alerts_open gauge\n" +
			`adios_alerts_open{severity="critical"} NaN` + "\n" + `adios_alerts_open{severity="warning"} 1` + "\n",
		"# TYPE adios_server_load1 gauge\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
	parseMetrics(t, text)
	if got := helpEscaper.Replace("a\\b\nc"); got != `a\\b\nc` {
		t.Fatalf("help escaping: %s", got)
	}
	for v, want := range map[float64]string{0.71: "0.71", 1e20: "1e+20", math.Inf(1): "+Inf", math.Inf(-1): "-Inf", -3: "-3", 1797552000: "1797552000"} {
		if got := promValue(v); got != want {
			t.Fatalf("%v: %s", v, got)
		}
	}
}
