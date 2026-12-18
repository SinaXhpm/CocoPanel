package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Resource history (cPanel/CloudLinux's Resource Usage): every account's
// CPU, memory, disk IO, processes, disk space and traffic, sampled with the
// alert checks and kept for a month.

// usageReport is the part of the agent's usage report the history keeps.
type usageReport struct {
	User                  string `json:"user"`
	DiskUsedBytes         int64  `json:"disk_used_bytes"`
	MonthlyBandwidthBytes int64  `json:"monthly_bandwidth_bytes"`
	Cgroup                *struct {
		CPUUsageUsec       int64 `json:"cpu_usage_usec"`
		MemoryCurrentBytes int64 `json:"memory_current_bytes"`
		IOReadBytes        int64 `json:"io_read_bytes"`
		IOWriteBytes       int64 `json:"io_write_bytes"`
		PidsCurrent        int64 `json:"pids_current"`
	} `json:"cgroup"`
}

// recordUsage stores one sample of every account from the usage report.
func (s *Server) recordUsage(ctx context.Context, raw []byte, now time.Time) error {
	var rows []usageReport
	if err := json.Unmarshal(raw, &rows); err != nil {
		return err
	}
	samples := make([]panelauth.UsageSample, 0, len(rows))
	for _, r := range rows {
		u := panelauth.UsageSample{Account: r.User, TS: now.Unix(), DiskBytes: r.DiskUsedBytes, TrafficBytes: r.MonthlyBandwidthBytes}
		if c := r.Cgroup; c != nil {
			u.CPUUsec, u.MemBytes, u.IORead, u.IOWrite, u.Pids = c.CPUUsageUsec, c.MemoryCurrentBytes, c.IOReadBytes, c.IOWriteBytes, c.PidsCurrent
		}
		samples = append(samples, u)
	}
	return s.cfg.Auth.AddUsageSamples(ctx, samples, now)
}

// resourcePoint is one bucket of the history.
type resourcePoint struct {
	TS           int64   `json:"ts"`
	CPUPercent   float64 `json:"cpu_percent"` // of one core, averaged
	MemBytes     int64   `json:"mem_bytes"`   // highest
	IOReadBps    float64 `json:"io_read_bps"`
	IOWriteBps   float64 `json:"io_write_bps"`
	Pids         int64   `json:"pids"` // highest
	DiskBytes    int64   `json:"disk_bytes"`
	TrafficBytes int64   `json:"traffic_bytes"`
}

// resourceHistory turns samples into buckets of `step`: CPU and IO as rates
// between samples (a counter that went down, after a restart, is skipped),
// memory and processes at their highest, disk and traffic at their last.
func resourceHistory(samples []panelauth.UsageSample, step time.Duration) []resourcePoint {
	out := []resourcePoint{}
	type acc struct {
		p                   resourcePoint
		cpu, ior, iow, secs float64
	}
	var cur *acc
	flush := func() {
		if cur == nil {
			return
		}
		if cur.secs > 0 {
			cur.p.CPUPercent = cur.cpu / cur.secs / 1e6 * 100
			cur.p.IOReadBps = cur.ior / cur.secs
			cur.p.IOWriteBps = cur.iow / cur.secs
		}
		out = append(out, cur.p)
	}
	for i, s := range samples {
		bucket := s.TS - s.TS%int64(step.Seconds())
		if cur == nil || cur.p.TS != bucket {
			flush()
			cur = &acc{p: resourcePoint{TS: bucket}}
		}
		cur.p.MemBytes = max(cur.p.MemBytes, s.MemBytes)
		cur.p.Pids = max(cur.p.Pids, s.Pids)
		cur.p.DiskBytes, cur.p.TrafficBytes = s.DiskBytes, s.TrafficBytes
		if i == 0 {
			continue
		}
		prev := samples[i-1]
		dt := float64(s.TS - prev.TS)
		if dt <= 0 || s.CPUUsec < prev.CPUUsec || s.IORead < prev.IORead || s.IOWrite < prev.IOWrite {
			continue
		}
		cur.cpu += float64(s.CPUUsec - prev.CPUUsec)
		cur.ior += float64(s.IORead - prev.IORead)
		cur.iow += float64(s.IOWrite - prev.IOWrite)
		cur.secs += dt
	}
	flush()
	return out
}

// GET /api/v1/stats/resources?account=&range=day|week|month
func (s *Server) handleResourceHistory(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	span, step := 24*time.Hour, 5*time.Minute
	switch r.URL.Query().Get("range") {
	case "", "day":
	case "week":
		span, step = 7*24*time.Hour, time.Hour
	case "month":
		span, step = 30*24*time.Hour, 6*time.Hour
	default:
		writeErr(w, http.StatusBadRequest, "range must be day, week or month")
		return
	}
	samples, err := s.cfg.Auth.UsageSamplesSince(r.Context(), acct.Account, time.Now().Add(-span))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the history")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "account": acct.Account,
		"step_seconds": int(step.Seconds()), "points": resourceHistory(samples, step)})
}
