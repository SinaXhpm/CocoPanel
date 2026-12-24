package panelapi

import (
	"context"
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func TestResourceHistoryMath(t *testing.T) {
	base := int64(1_797_552_000) // on a 5-minute boundary
	s := []panelauth.UsageSample{
		{TS: base, CPUUsec: 1_000_000, MemBytes: 100, IORead: 0, Pids: 3},
		{TS: base + 300, CPUUsec: 31_000_000, MemBytes: 300, IORead: 3000, Pids: 5}, // 10% of a core, 10 B/s
		{TS: base + 600, CPUUsec: 61_000_000, MemBytes: 200, IORead: 6000, Pids: 4},
		{TS: base + 900, CPUUsec: 500, MemBytes: 50, IORead: 10, Pids: 1}, // restarted: counters went down
	}
	p := resourceHistory(s, 5*time.Minute)
	if len(p) != 4 {
		t.Fatalf("points: %+v", p)
	}
	if p[0].CPUPercent != 0 || math.Abs(p[1].CPUPercent-10) > 0.001 || math.Abs(p[1].IOReadBps-10) > 0.001 || p[3].CPUPercent != 0 {
		t.Fatalf("rates: %+v", p)
	}
	// An hour bucket averages the rates and keeps the highest memory.
	h := resourceHistory(s, time.Hour)
	if len(h) != 1 || math.Abs(h[0].CPUPercent-10) > 0.001 || h[0].MemBytes != 300 || h[0].Pids != 5 {
		t.Fatalf("hour: %+v", h)
	}
}

// Mail is counted per bucket: a bucket's first sample adds what was sent since
// the one before it, a time without a count stays empty, and a count that
// began again (a new agent database) starts from zero.
func TestResourceHistoryMail(t *testing.T) {
	base := int64(1_797_552_000)
	s := []panelauth.UsageSample{}
	for i, mail := range []int64{-1, 100, 104, 104, 2, -1, 9, 10} {
		s = append(s, panelauth.UsageSample{TS: base + int64(i)*300, MailSent: mail})
	}
	read := func(step time.Duration) []int64 {
		out := []int64{}
		for _, p := range resourceHistory(s, step) {
			if p.MailSent == nil {
				out = append(out, -1)
				continue
			}
			out = append(out, *p.MailSent)
		}
		return out
	}
	if got := read(5 * time.Minute); !slices.Equal(got, []int64{-1, 0, 4, 0, 2, -1, 0, 1}) {
		t.Errorf("5 minutes: %v", got)
	}
	if got := read(10 * time.Minute); !slices.Equal(got, []int64{0, 4, 2, 1}) {
		t.Errorf("10 minutes: %v", got)
	}
}

func TestResourceHistoryAPI(t *testing.T) {
	e := newCertEnv(t, Config{})
	ctx := context.Background()
	now := time.Now().Truncate(5 * time.Minute)
	report := func(cpu int64) []byte {
		return []byte(fmt.Sprintf(`[{"user":"alice","disk_used_bytes":1048576,"monthly_bandwidth_bytes":2048,"cgroup":{"cpu_usage_usec":%d,"memory_current_bytes":33554432,"io_read_bytes":0,"io_write_bytes":0,"pids_current":4}}]`, cpu))
	}
	if err := e.srv.recordUsage(ctx, report(1_000_000), now.Add(-10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.recordUsage(ctx, report(61_000_000), now.Add(-5*time.Minute)); err != nil { // 20%
		t.Fatal(err)
	}
	code, out := e.alice.do("GET", "/api/v1/stats/resources?account=alice&range=day", nil)
	if code != 200 || out["step_seconds"] != float64(300) {
		t.Fatalf("history: %d %v", code, out)
	}
	points := out["points"].([]any)
	last := points[len(points)-1].(map[string]any)
	if len(points) != 2 || math.Abs(last["cpu_percent"].(float64)-20) > 0.001 || last["mem_bytes"] != float64(33554432) {
		t.Fatalf("points: %v", points)
	}
	if code, _ := e.alice.do("GET", "/api/v1/stats/resources?account=bob", nil); code != 403 {
		t.Fatal("another account's history")
	}
	if code, _ := e.alice.do("GET", "/api/v1/stats/resources?account=alice&range=year", nil); code != 400 {
		t.Fatal("an unknown range")
	}
	// Samples older than a month are forgotten.
	if err := e.srv.recordUsage(ctx, report(1), now.Add(45*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if old, _ := e.auth.UsageSamplesSince(ctx, "alice", now.Add(-time.Hour)); len(old) != 1 {
		t.Fatalf("pruning: %d samples left", len(old))
	}
}

func TestServerHistory(t *testing.T) {
	e := newCertEnv(t, Config{})
	ctx := context.Background()
	now := time.Now().Truncate(5 * time.Minute)
	health := func(busy, total, rx int64, load float64) []byte {
		return []byte(fmt.Sprintf(`{"hostname":"web1","disks":[{"path":"/","used_percent":40},{"path":"/home","used_percent":71}],
			"mail_queue":{"total":12,"deferred":3},
			"stats":{"load1":%g,"load5":1,"load15":1,"tasks":900,"cpus":4,"cpu_busy_ticks":%d,"cpu_total_ticks":%d,
			"mem_total_bytes":8000,"mem_available_bytes":2000,"swap_total_bytes":100,"swap_free_bytes":100,
			"net_rx_bytes":%d,"net_tx_bytes":0}}`, load, busy, total, rx))
	}
	if err := e.srv.recordHost(ctx, health(1000, 10000, 0, 0.5), now.Add(-10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// 3000 of 12000 ticks busy: 25% of all cores; 300 kB in 300 s.
	if err := e.srv.recordHost(ctx, health(4000, 22000, 300_000, 2.5), now.Add(-5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// An agent from before the server history sends no stats: nothing is kept.
	if err := e.srv.recordHost(ctx, []byte(`{"hostname":"web1","disks":[]}`), now); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.alice.do("GET", "/api/v1/stats/server", nil); code != 403 {
		t.Fatal("an account login reading the server's history")
	}
	code, out := e.root(t).do("GET", "/api/v1/stats/server?range=day", nil)
	if code != 200 {
		t.Fatalf("history: %d %v", code, out)
	}
	points := out["points"].([]any)
	last := points[len(points)-1].(map[string]any)
	if len(points) != 2 || math.Abs(last["cpu_percent"].(float64)-25) > 0.001 || math.Abs(last["net_rx_bps"].(float64)-1000) > 0.001 {
		t.Fatalf("points: %v", points)
	}
	if last["load1"] != 2.5 || last["mem_used_bytes"] != float64(6000) || last["disk_percent"] != float64(71) || last["mail_queue"] != float64(12) || last["cpus"] != float64(4) {
		t.Fatalf("levels: %v", last)
	}
	// A reboot (counters back near zero) is skipped, not a huge negative rate.
	h := hostHistory([]panelauth.HostSample{{TS: 0, CPUBusy: 100, CPUTotal: 1000, NetRx: 50}, {TS: 300, CPUBusy: 5, CPUTotal: 10, NetRx: 1}}, 5*time.Minute)
	if len(h) != 2 || h[1].CPUPercent != 0 || h[1].NetRxBps != 0 {
		t.Fatalf("after a reboot: %+v", h)
	}
}
