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
	span, step, ok := historyRange(r.URL.Query().Get("range"))
	if !ok {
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

// hostReport is the part of the agent's host health the server history keeps.
type hostReport struct {
	Disks []struct {
		UsedPercent int64 `json:"used_percent"`
	} `json:"disks"`
	MailQueue *struct {
		Total int64 `json:"total"`
	} `json:"mail_queue"`
	Stats *struct {
		Load1        float64 `json:"load1"`
		Tasks        int64   `json:"tasks"`
		CPUs         int64   `json:"cpus"`
		CPUBusy      int64   `json:"cpu_busy_ticks"`
		CPUTotal     int64   `json:"cpu_total_ticks"`
		MemTotal     int64   `json:"mem_total_bytes"`
		MemAvailable int64   `json:"mem_available_bytes"`
		SwapTotal    int64   `json:"swap_total_bytes"`
		SwapFree     int64   `json:"swap_free_bytes"`
		NetRx        int64   `json:"net_rx_bytes"`
		NetTx        int64   `json:"net_tx_bytes"`
	} `json:"stats"`
}

// recordHost stores one sample of the server from the agent's host health.
func (s *Server) recordHost(ctx context.Context, raw []byte, now time.Time) error {
	var h hostReport
	if err := json.Unmarshal(raw, &h); err != nil {
		return err
	}
	if h.Stats == nil {
		return nil // an agent from before the server history
	}
	st := h.Stats
	sample := panelauth.HostSample{TS: now.Unix(), Load1: st.Load1, Tasks: st.Tasks, CPUs: st.CPUs,
		CPUBusy: st.CPUBusy, CPUTotal: st.CPUTotal, MemUsed: st.MemTotal - st.MemAvailable, MemTotal: st.MemTotal,
		SwapUsed: st.SwapTotal - st.SwapFree, NetRx: st.NetRx, NetTx: st.NetTx}
	if h.MailQueue != nil {
		sample.MailQueue = h.MailQueue.Total
	}
	for _, d := range h.Disks {
		sample.DiskPercent = max(sample.DiskPercent, d.UsedPercent)
	}
	return s.cfg.Auth.AddHostSample(ctx, sample, now)
}

// hostPoint is one bucket of the server's history.
type hostPoint struct {
	TS          int64   `json:"ts"`
	Load1       float64 `json:"load1"`       // highest
	CPUPercent  float64 `json:"cpu_percent"` // of all cores, averaged
	CPUs        int64   `json:"cpus"`
	MemUsed     int64   `json:"mem_used_bytes"` // highest
	MemTotal    int64   `json:"mem_total_bytes"`
	SwapUsed    int64   `json:"swap_used_bytes"` // highest
	NetRxBps    float64 `json:"net_rx_bps"`
	NetTxBps    float64 `json:"net_tx_bps"`
	Tasks       int64   `json:"tasks"`        // highest
	MailQueue   int64   `json:"mail_queue"`   // highest
	DiskPercent int64   `json:"disk_percent"` // highest
}

// hostHistory turns samples into buckets of `step`, like resourceHistory:
// rates between samples (counters that went down, after a reboot, are
// skipped), levels at their highest.
func hostHistory(samples []panelauth.HostSample, step time.Duration) []hostPoint {
	out := []hostPoint{}
	type acc struct {
		p                         hostPoint
		busy, total, rx, tx, secs float64
	}
	var cur *acc
	flush := func() {
		if cur == nil {
			return
		}
		if cur.total > 0 {
			cur.p.CPUPercent = cur.busy / cur.total * 100
		}
		if cur.secs > 0 {
			cur.p.NetRxBps, cur.p.NetTxBps = cur.rx/cur.secs, cur.tx/cur.secs
		}
		out = append(out, cur.p)
	}
	for i, h := range samples {
		bucket := h.TS - h.TS%int64(step.Seconds())
		if cur == nil || cur.p.TS != bucket {
			flush()
			cur = &acc{p: hostPoint{TS: bucket}}
		}
		p := &cur.p
		p.Load1, p.MemUsed, p.SwapUsed = max(p.Load1, h.Load1), max(p.MemUsed, h.MemUsed), max(p.SwapUsed, h.SwapUsed)
		p.Tasks, p.MailQueue, p.DiskPercent = max(p.Tasks, h.Tasks), max(p.MailQueue, h.MailQueue), max(p.DiskPercent, h.DiskPercent)
		p.MemTotal, p.CPUs = h.MemTotal, h.CPUs
		if i == 0 {
			continue
		}
		prev := samples[i-1]
		dt := float64(h.TS - prev.TS)
		if dt <= 0 || h.CPUBusy < prev.CPUBusy || h.CPUTotal < prev.CPUTotal || h.NetRx < prev.NetRx || h.NetTx < prev.NetTx {
			continue
		}
		cur.busy += float64(h.CPUBusy - prev.CPUBusy)
		cur.total += float64(h.CPUTotal - prev.CPUTotal)
		cur.rx += float64(h.NetRx - prev.NetRx)
		cur.tx += float64(h.NetTx - prev.NetTx)
		cur.secs += dt
	}
	flush()
	return out
}

// GET /api/v1/stats/server?range=day|week|month (admin): the server's load,
// CPU, memory, swap, network, processes, mail queue and fullest disk.
func (s *Server) handleServerHistory(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	span, step, ok := historyRange(r.URL.Query().Get("range"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "range must be day, week or month")
		return
	}
	samples, err := s.cfg.Auth.HostSamplesSince(r.Context(), time.Now().Add(-span))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the history")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "step_seconds": int(step.Seconds()),
		"points": hostHistory(samples, step)})
}

// historyRange is the span and bucket size of day, week and month.
func historyRange(v string) (span, step time.Duration, ok bool) {
	switch v {
	case "", "day":
		return 24 * time.Hour, 5 * time.Minute, true
	case "week":
		return 7 * 24 * time.Hour, time.Hour, true
	case "month":
		return 30 * 24 * time.Hour, 6 * time.Hour, true
	}
	return 0, 0, false
}
