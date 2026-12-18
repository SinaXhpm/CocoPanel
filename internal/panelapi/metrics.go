package panelapi

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Prometheus metrics, off by default. An admin turns them on under
// Monitoring; then GET /metrics on the admin port answers to a scrape token
// sent as "Authorization: Bearer <token>". The token is shown once and only
// its SHA-256 digest is kept. The values are what the panel already has:
// the alert checks' samples, open alerts, certificates, the last good
// nightly backup and the blocklist results. A scrape reads a few rows of
// the panel's database and never asks the agent.

const (
	metricsPath        = "/metrics"
	metricsMeta        = "prometheus"
	metricsTokenPrefix = "adiosm_"
	maxMetricsNetworks = 20
	// Samples older than this are left out, so checks that stopped show as
	// missing data rather than as a flat line.
	metricsFresh = 15 * time.Minute
)

// metricsSettings are kept in panel_meta; the digest never leaves it.
type metricsSettings struct {
	Enabled      bool     `json:"enabled"`
	Digest       string   `json:"digest,omitempty"`
	AllowCIDRs   []string `json:"allow_cidrs"`
	TokenCreated int64    `json:"token_created,omitempty"`
}

func (s *Server) metricsSettings(ctx context.Context) (metricsSettings, error) {
	st := metricsSettings{AllowCIDRs: []string{}}
	raw, err := s.cfg.Auth.GetMeta(ctx, metricsMeta)
	if err != nil || raw == "" {
		return st, err
	}
	err = json.Unmarshal([]byte(raw), &st)
	if st.AllowCIDRs == nil {
		st.AllowCIDRs = []string{}
	}
	return st, err
}

// tokenMatches compares the token's digest with the stored one in
// constant time.
func (m metricsSettings) tokenMatches(raw string) bool {
	want, err := hex.DecodeString(m.Digest)
	if err != nil || len(want) != 32 || len(raw) > 128 || !strings.HasPrefix(raw, metricsTokenPrefix) {
		return false
	}
	return subtle.ConstantTimeCompare(panelauth.DigestToken(raw), want) == 1
}

// allows says whether an address may scrape: any, when no networks are set.
func (m metricsSettings) allows(ip netip.Addr) bool {
	if len(m.AllowCIDRs) == 0 {
		return true
	}
	for _, c := range m.AllowCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// handleMetrics serves /metrics. While the metrics are off the request goes
// on to the router, which does not know this path, so the answer is exactly
// that of a path that does not exist. Panel sessions play no part here.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	st, err := s.metricsSettings(r.Context())
	if err != nil || !st.Enabled || st.Digest == "" {
		s.mux.ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeErr(w, http.StatusMethodNotAllowed, "the metrics are read with GET")
		return
	}
	ip := peerIP(r)
	if !st.allows(ip) {
		writeErr(w, http.StatusForbidden, "this address may not read the metrics")
		return
	}
	raw, sent := bearerToken(r)
	if !sent || !st.tokenMatches(raw) {
		if sent {
			s.logAuthEvent(false, ip, "metrics")
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		writeErr(w, http.StatusUnauthorized, "a valid scrape token is required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	body := s.metricsText(ctx, time.Now())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, body)
}

// metricHelp describes every metric. All are gauges: CPU, disk IO and
// network are rates between the last two samples, the rest are levels.
var metricHelp = map[string]string{
	"adios_accounts":                                    "Hosting accounts on this server.",
	"adios_accounts_suspended":                          "Suspended hosting accounts.",
	"adios_account_cpu_usage_cores":                     "CPU an account used between its last two samples, in cores (1 is one core busy all the time).",
	"adios_account_disk_used_bytes":                     "Disk space an account uses.",
	"adios_account_io_read_bytes_per_second":            "Disk reads of an account between its last two samples.",
	"adios_account_io_write_bytes_per_second":           "Disk writes of an account between its last two samples.",
	"adios_account_memory_bytes":                        "Memory an account's processes use.",
	"adios_account_monthly_traffic_bytes":               "Traffic an account used this month, as its plan's limit counts it.",
	"adios_account_processes":                           "Processes and threads an account runs.",
	"adios_alerts_open":                                 "Open alerts by severity.",
	"adios_backup_last_success_timestamp_seconds":       "When the newest nightly backup without problems finished (Unix time).",
	"adios_blocklist_last_check_timestamp_seconds":      "When the server's public addresses were last checked against the blocklists (Unix time).",
	"adios_blocklist_status":                            "Each public address on each blocklist at the last check: 1 for its status, listed, not_listed or unknown (the list could not be asked).",
	"adios_certificate_expiry_timestamp_seconds":        "When a domain's certificate expires (Unix time).",
	"adios_server_certificate_expiry_timestamp_seconds": "When the server's own certificate, for the panel and mail, expires (Unix time).",
	"adios_server_cpu_usage_ratio":                      "Share of all CPU time the server was busy between its last two samples (0 to 1).",
	"adios_server_cpus":                                 "CPU cores of the server.",
	"adios_server_fullest_disk_used_ratio":              "Used share of the server's fullest filesystem (0 to 1).",
	"adios_server_load1":                                "The server's load average over one minute.",
	"adios_server_mail_queue_messages":                  "Messages waiting in the mail queue.",
	"adios_server_memory_total_bytes":                   "The server's memory.",
	"adios_server_memory_used_bytes":                    "Memory in use: the total minus what is available.",
	"adios_server_network_receive_bytes_per_second":     "Bytes received per second on the real network interfaces between the last two samples.",
	"adios_server_network_transmit_bytes_per_second":    "Bytes sent per second on the real network interfaces between the last two samples.",
	"adios_server_processes":                            "Processes and threads on the server.",
	"adios_server_sample_timestamp_seconds":             "When the newest server sample was taken (Unix time). The alert checks take one every 5 minutes; values older than 15 minutes are left out.",
	"adios_server_swap_used_bytes":                      "Swap in use.",
}

type metricSample struct {
	labels string
	value  float64
}

type metricSet map[string][]metricSample

var (
	labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
)

// add records a sample; labels come as name, value pairs.
func (m metricSet) add(name string, v float64, labels ...string) {
	var b strings.Builder
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(labels[i] + `="` + labelEscaper.Replace(labels[i+1]) + `"`)
	}
	l := b.String()
	if l != "" {
		l = "{" + l + "}"
	}
	m[name] = append(m[name], metricSample{l, v})
}

// text writes the Prometheus text format 0.0.4: every metric with its HELP
// and TYPE lines, in name order, and its samples in label order.
func (m metricSet) text() string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(metricHelp)) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, helpEscaper.Replace(metricHelp[name]), name)
		list := m[name]
		slices.SortFunc(list, func(x, y metricSample) int { return strings.Compare(x.labels, y.labels) })
		for _, s := range list {
			b.WriteString(name + s.labels + " " + promValue(s.value) + "\n")
		}
	}
	return b.String()
}

func promValue(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case v == math.Trunc(v) && math.Abs(v) < 1e15:
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// metricsText collects the metrics. Each part reads a few rows; a part
// that cannot be read is left out.
func (s *Server) metricsText(ctx context.Context, now time.Time) string {
	m := metricSet{}
	db := s.cfg.Auth
	if hs, err := db.LatestHostSamples(ctx, 2); err == nil && len(hs) > 0 {
		serverMetrics(m, hs, now)
	}
	if list, err := db.RecentUsageSamples(ctx, now.Add(-metricsFresh)); err == nil {
		for len(list) > 0 {
			n := 1
			for n < len(list) && list[n].Account == list[0].Account {
				n++
			}
			accountMetrics(m, list[:n])
			list = list[n:]
		}
	}
	if total, suspended, err := db.CountManagedAccounts(ctx); err == nil {
		m.add("adios_accounts", float64(total))
		m.add("adios_accounts_suspended", float64(suspended))
	}
	if open, err := db.OpenAlerts(ctx); err == nil {
		bySeverity := map[string]int{"warning": 0, "high": 0, "critical": 0}
		for _, a := range open {
			if _, ok := bySeverity[a.Severity]; ok {
				bySeverity[a.Severity]++
			}
		}
		for sev, n := range bySeverity {
			m.add("adios_alerts_open", float64(n), "severity", sev)
		}
	}
	if certs, err := db.ListTLSCerts(ctx, ""); err == nil {
		for _, c := range certs {
			if c.NotAfter > 0 {
				m.add("adios_certificate_expiry_timestamp_seconds", float64(c.NotAfter), "domain", c.Domain)
			}
		}
	}
	if h, err := db.GetHostCert(ctx); err == nil && h.NotAfter > 0 {
		m.add("adios_server_certificate_expiry_timestamp_seconds", float64(h.NotAfter))
	}
	if v, err := db.GetMeta(ctx, "backup_last_success"); err == nil {
		if t, err := strconv.ParseInt(v, 10, 64); err == nil && t > 0 {
			m.add("adios_backup_last_success_timestamp_seconds", float64(t))
		}
	}
	if st, err := s.blocklistStatus(ctx); err == nil && st.CheckedAt > 0 {
		m.add("adios_blocklist_last_check_timestamp_seconds", float64(st.CheckedAt))
		for _, r := range st.Results {
			if _, ok := blocklistByID(r.List); !ok {
				continue
			}
			if _, err := netip.ParseAddr(r.Address); err != nil {
				continue
			}
			for _, state := range []string{"listed", "not_listed", "unknown"} {
				v := 0.0
				if r.State == state {
					v = 1
				}
				m.add("adios_blocklist_status", v, "address", r.Address, "list", r.List, "status", state)
			}
		}
	}
	return m.text()
}

// serverMetrics adds the newest server sample's levels, and its rates since
// the one before (skipped when a counter went down, after a reboot).
func serverMetrics(m metricSet, hs []panelauth.HostSample, now time.Time) {
	h := hs[len(hs)-1]
	m.add("adios_server_sample_timestamp_seconds", float64(h.TS))
	if now.Unix()-h.TS > int64(metricsFresh/time.Second) {
		return
	}
	m.add("adios_server_load1", h.Load1)
	m.add("adios_server_cpus", float64(h.CPUs))
	m.add("adios_server_memory_used_bytes", float64(h.MemUsed))
	m.add("adios_server_memory_total_bytes", float64(h.MemTotal))
	m.add("adios_server_swap_used_bytes", float64(h.SwapUsed))
	m.add("adios_server_processes", float64(h.Tasks))
	m.add("adios_server_mail_queue_messages", float64(h.MailQueue))
	m.add("adios_server_fullest_disk_used_ratio", float64(h.DiskPercent)/100)
	if len(hs) < 2 {
		return
	}
	p := hs[len(hs)-2]
	dt := float64(h.TS - p.TS)
	if dt <= 0 || dt > metricsFresh.Seconds() || h.CPUBusy < p.CPUBusy || h.CPUTotal < p.CPUTotal || h.NetRx < p.NetRx || h.NetTx < p.NetTx {
		return
	}
	if total := h.CPUTotal - p.CPUTotal; total > 0 {
		m.add("adios_server_cpu_usage_ratio", float64(h.CPUBusy-p.CPUBusy)/float64(total))
	}
	m.add("adios_server_network_receive_bytes_per_second", float64(h.NetRx-p.NetRx)/dt)
	m.add("adios_server_network_transmit_bytes_per_second", float64(h.NetTx-p.NetTx)/dt)
}

// accountMetrics adds one account's levels from its newest sample, and its
// rates since the one before (skipped when a counter went down).
func accountMetrics(m metricSet, samples []panelauth.UsageSample) {
	u := samples[len(samples)-1]
	acct := []string{"account", u.Account}
	m.add("adios_account_memory_bytes", float64(u.MemBytes), acct...)
	m.add("adios_account_processes", float64(u.Pids), acct...)
	m.add("adios_account_disk_used_bytes", float64(u.DiskBytes), acct...)
	m.add("adios_account_monthly_traffic_bytes", float64(u.TrafficBytes), acct...)
	if len(samples) < 2 {
		return
	}
	p := samples[len(samples)-2]
	dt := float64(u.TS - p.TS)
	if dt <= 0 || u.CPUUsec < p.CPUUsec || u.IORead < p.IORead || u.IOWrite < p.IOWrite {
		return
	}
	m.add("adios_account_cpu_usage_cores", float64(u.CPUUsec-p.CPUUsec)/1e6/dt, acct...)
	m.add("adios_account_io_read_bytes_per_second", float64(u.IORead-p.IORead)/dt, acct...)
	m.add("adios_account_io_write_bytes_per_second", float64(u.IOWrite-p.IOWrite)/dt, acct...)
}

func prometheusView(st metricsSettings, token string) map[string]any {
	out := map[string]any{"ok": true, "enabled": st.Enabled, "allow_cidrs": st.AllowCIDRs,
		"token_created": st.TokenCreated, "path": metricsPath}
	if token != "" {
		out["token"] = token
	}
	return out
}

// GET /api/v1/monitoring/prometheus (admin): whether the metrics are on and
// which networks may read them. The token is never shown again.
func (s *Server) handleGetPrometheus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, err := s.metricsSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the metrics settings")
		return
	}
	writeJSON(w, http.StatusOK, prometheusView(st, ""))
}

// POST /api/v1/monitoring/prometheus (admin) {enabled, allow_cidrs,
// new_token}. Turning the metrics on, or new_token, makes a scrape token
// that only this answer shows; the old one stops working, as it does when
// the metrics are turned off. Without allow_cidrs the saved networks stay.
func (s *Server) handleSetPrometheus(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body struct {
		Enabled    bool      `json:"enabled"`
		AllowCIDRs *[]string `json:"allow_cidrs"`
		NewToken   bool      `json:"new_token"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	var networks []string
	msg := ""
	if body.AllowCIDRs != nil {
		networks, msg = metricsNetworks(*body.AllowCIDRs)
	}
	if msg == "" && body.NewToken && !body.Enabled {
		msg = "turn the metrics on to make a token"
	}
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	ctx := r.Context()
	old, err := s.metricsSettings(ctx)
	if err != nil {
		old = metricsSettings{AllowCIDRs: []string{}} // a broken record is replaced
	}
	if body.AllowCIDRs == nil {
		networks = old.AllowCIDRs
	}
	next := metricsSettings{Enabled: body.Enabled, AllowCIDRs: networks}
	token, action := "", "prometheus-off"
	switch {
	case !body.Enabled:
	case body.NewToken || !old.Enabled || old.Digest == "":
		rnd, err := panelauth.RandomToken(32)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not make a token")
			return
		}
		token = metricsTokenPrefix + rnd
		next.Digest, next.TokenCreated = hex.EncodeToString(panelauth.DigestToken(token)), time.Now().Unix()
		action = "prometheus-on"
		if old.Enabled {
			action = "prometheus-new-token"
		}
	default:
		next.Digest, next.TokenCreated = old.Digest, old.TokenCreated
		action = "prometheus-networks"
	}
	raw, err := json.Marshal(next)
	if err == nil {
		err = s.cfg.Auth.SetMeta(ctx, metricsMeta, string(raw))
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the metrics settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, action, metricsPath, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, prometheusView(next, token))
}

// metricsNetworks checks the networks that may scrape: addresses, or
// networks such as 192.0.2.0/24, at most maxMetricsNetworks.
func metricsNetworks(in []string) ([]string, string) {
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if len(v) > 64 {
			return nil, "an address or network is at most 64 characters"
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			a, aerr := netip.ParseAddr(v)
			if aerr != nil || a.Zone() != "" {
				return nil, v + " is not an address or a network such as 192.0.2.0/24"
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if c := p.Masked().String(); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if len(out) > maxMetricsNetworks {
		return nil, fmt.Sprintf("at most %d networks may scrape", maxMetricsNetworks)
	}
	return out, ""
}
