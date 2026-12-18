package panelapi

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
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
