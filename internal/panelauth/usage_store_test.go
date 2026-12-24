package panelauth

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A panel from before the limits and sent mail were counted keeps its history;
// what it did not count is not taken for "never at a limit" or "no mail".
func TestUsageHistoryFromAnOlderPanel(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state")
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertManagedAccount(ctx, ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example.test", Plan: "starter", Shell: "sftp", Gen: 1, Domains: "[]"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, counter := range []string{"limit_cpu", "limit_memory", "limit_killed", "limit_processes", "limit_requests", "mail_sent"} {
		if _, err := st.db.Exec("ALTER TABLE usage_samples DROP COLUMN " + counter); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.db.Exec(`INSERT INTO usage_samples(account, ts, cpu_usec, mem_bytes, io_read, io_write, pids, disk_bytes, traffic_bytes)
		VALUES('alice',?,1,2,3,4,5,6,7)`, now.Add(-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Each counter comes back from its own column.
	fresh := UsageSample{Account: "alice", TS: now.Unix(), CPUUsec: 10, MemBytes: 20, IORead: 30, IOWrite: 40, Pids: 50, DiskBytes: 60, TrafficBytes: 70, MailSent: 80,
		Limits: [LimitKinds]int64{LimitCPU: 1, LimitMemory: 2, LimitKilled: 3, LimitProcesses: 4, LimitRequests: 5}}
	if err := st.AddUsageSamples(ctx, []UsageSample{fresh}, now); err != nil {
		t.Fatal(err)
	}
	old := UsageSample{Account: "alice", TS: now.Add(-time.Hour).Unix(), CPUUsec: 1, MemBytes: 2, IORead: 3, IOWrite: 4, Pids: 5, DiskBytes: 6, TrafficBytes: 7, MailSent: -1,
		Limits: [LimitKinds]int64{-1, -1, -1, -1, -1}}
	for name, read := range map[string]func() ([]UsageSample, error){
		"one account": func() ([]UsageSample, error) { return st.UsageSamplesSince(ctx, "alice", now.Add(-2*time.Hour)) },
		"all":         func() ([]UsageSample, error) { return st.RecentUsageSamples(ctx, now.Add(-2*time.Hour)) },
	} {
		if got, err := read(); err != nil || len(got) != 2 || got[0] != old || got[1] != fresh {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	var cpu, memory, mail int64
	if err := st.db.QueryRow("SELECT limit_cpu, limit_memory, mail_sent FROM usage_samples WHERE ts=?", now.Unix()).Scan(&cpu, &memory, &mail); err != nil || cpu != 1 || memory != 2 || mail != 80 {
		t.Fatalf("columns: %d %d %d %v", cpu, memory, mail, err)
	}
}
