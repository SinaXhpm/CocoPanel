package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// limitSamples are samples 5 minutes apart with these counters.
func limitSamples(counters ...[panelauth.LimitKinds]int64) []panelauth.UsageSample {
	out := make([]panelauth.UsageSample, len(counters))
	for i, c := range counters {
		out[i] = panelauth.UsageSample{Account: "alice", TS: 1_797_552_000 + int64(i)*300, Limits: c}
	}
	return out
}

func TestLimitHitsMath(t *testing.T) {
	samples := limitSamples(
		// The counters of a slice that has run for weeks: not hits of today.
		[5]int64{90_000, 900_000_000, 7, 70, 700},
		// 290 of 3000 periods and 29 of 300 seconds are under a tenth.
		[5]int64{90_290, 929_000_000, 7, 70, 700},
		// Exactly a tenth counts, and one of the others is enough.
		[5]int64{90_590, 959_000_000, 8, 71, 701},
		// The slice began again: its new counters are what happened since.
		// The answers are counted elsewhere and went on.
		[5]int64{1_000, 60_000_000, 2, 0, 711},
		// More than the time there was: a sample came late.
		[5]int64{9_000, 60_000_000, 2, 0, 711},
	)
	var got []map[string]float64
	for _, p := range resourceHistory(samples, 5*time.Minute) {
		got = append(got, p.Limits)
	}
	want := []map[string]float64{nil, nil,
		{"cpu": 30, "memory": 30, "killed": 1, "processes": 1, "requests": 1},
		{"cpu": 100, "memory": 60, "killed": 2, "requests": 10},
		{"cpu": 300}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("points:\n%v\nwant\n%v", got, want)
	}
	// Wider points add them up.
	day := resourceHistory(samples, 24*time.Hour)
	if len(day) != 1 || !maps.Equal(day[0].Limits, map[string]float64{"cpu": 430, "memory": 90, "killed": 3, "processes": 1, "requests": 11}) {
		t.Fatalf("a day: %+v", day)
	}
}

func TestLimitsNobodyCounts(t *testing.T) {
	// An older release or kernel (-1) and then one that counts: the first
	// counter seen is from before, so it is no hit.
	samples := limitSamples([5]int64{-1, -1, -1, -1, -1}, [5]int64{5000, 200_000_000, 3, -1, 9}, [5]int64{-1, -1, -1, -1, -1}, [5]int64{0, 0, 3, -1, 9})
	for _, p := range resourceHistory(samples, 5*time.Minute) {
		if p.Limits != nil {
			t.Fatalf("made up: %+v", p)
		}
	}
	e := newCertEnv(t, Config{})
	hits, uncounted := e.srv.limitReport(context.Background(), panelauth.Session{Role: panelauth.RoleUser}, "starter", samples)
	if len(hits) != 0 || !slices.Equal(uncounted, []string{"processes"}) {
		t.Fatalf("hits %v, not counted %v", hits, uncounted)
	}
	if n := len(e.actions("list-plans")); n != 0 {
		t.Fatal("asked the agent for plans without a hit to explain")
	}
	// An agent from before the limits, whose report does not have them.
	now := time.Now()
	for i := range 2 {
		raw := usageOf(t, map[string]map[string]int64{"alice": {"cpu_usage_usec": int64(i), "pids_current": 4}})
		if err := e.srv.recordUsage(context.Background(), raw, now.Add(time.Duration(i-2)*5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	code, out := e.alice.do("GET", "/api/v1/stats/resources?account=alice", nil)
	if code != 200 || len(out["limit_hits"].([]any)) != 0 || !reflect.DeepEqual(out["limits_not_counted"], []any{"cpu", "memory", "killed", "processes", "requests"}) {
		t.Fatalf("an older agent: %d %v", code, out)
	}
	if hits, uncounted := e.srv.limitReport(context.Background(), panelauth.Session{}, "starter", nil); hits == nil || uncounted == nil {
		t.Fatal("no samples: lists, not null")
	}
}

// usageOf is an agent's usage report of accounts and their counters.
func usageOf(t *testing.T, accounts map[string]map[string]int64) []byte {
	t.Helper()
	rows := []map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(accounts)) {
		row := map[string]any{"user": name, "disk_used_bytes": 0, "monthly_bandwidth_bytes": 0}
		cgroup := map[string]int64{}
		for k, v := range accounts[name] {
			switch k {
			case "disk_used_bytes", "monthly_bandwidth_bytes", "limited_requests", "mail_sent":
				row[k] = v
			default:
				cgroup[k] = v
			}
		}
		if len(cgroup) > 0 {
			row["cgroup"] = cgroup
		}
		rows = append(rows, row)
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLimitHitsAPI(t *testing.T) {
	e := newCertEnv(t, Config{})
	ctx := context.Background()
	e.hook = func(req map[string]any) (agentclient.Response, error) {
		if req["Action"] == "list-plans" {
			return agentclient.Response{OK: true, Details: json.RawMessage(`{"plans":{"starter":{"CPUQuotaPercent":200,"MemoryMaxMiB":1024,
				"MemoryHighMiB":900,"TasksMax":120,"MaxEntryProcesses":0,"PhpConcurrencyCap":10}}}`)}, nil
		}
		return agentclient.Response{OK: true}, nil
	}
	now := time.Now().Truncate(5 * time.Minute)
	for i, c := range []map[string]int64{
		{"cpu_nr_throttled": 100, "memory_stalled_usec": 0, "oom_kill_count": 1, "pids_max_count": 0, "limited_requests": 5},
		{"cpu_nr_throttled": 1300, "memory_stalled_usec": 45_500_000, "oom_kill_count": 3, "pids_max_count": 12, "limited_requests": 5},
		{"cpu_nr_throttled": 1900, "memory_stalled_usec": 45_500_000, "oom_kill_count": 3, "pids_max_count": 12, "limited_requests": 30},
	} {
		if err := e.srv.recordUsage(ctx, usageOf(t, map[string]map[string]int64{"alice": c}), now.Add(time.Duration(i-3)*5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *testClient) (map[string]map[string]any, map[string]any) {
		t.Helper()
		code, out := c.do("GET", "/api/v1/stats/resources?account=alice", nil)
		if code != 200 {
			t.Fatalf("history: %d %v", code, out)
		}
		hits := map[string]map[string]any{}
		for _, h := range out["limit_hits"].([]any) {
			hit := h.(map[string]any)
			hits[hit["kind"].(string)] = hit
		}
		return hits, out
	}
	hits, out := read(e.alice)
	if len(out["limits_not_counted"].([]any)) != 0 {
		t.Fatalf("not counted: %v", out["limits_not_counted"])
	}
	second, third := float64(now.Add(-10*time.Minute).Unix()), float64(now.Add(-5*time.Minute).Unix())
	for kind, want := range map[string][]any{
		"cpu":       {2.0, 180.0, "seconds", second, third, "2 processor cores"},
		"memory":    {1.0, 45.5, "seconds", second, second, "(the plan allows 1024 MiB, and programs are slowed down from 900 MiB on)"},
		"killed":    {1.0, 2.0, "programs", second, second, "(1024 MiB)"},
		"processes": {1.0, 12.0, "processes", second, second, "120 for the account"},
		"requests":  {1.0, 25.0, "requests", third, third, "(20)"},
	} {
		h := hits[kind]
		if h == nil || !reflect.DeepEqual([]any{h["times"], h["amount"], h["unit"], h["first"], h["last"]}, want[:5]) {
			t.Errorf("%s: %v, want %v", kind, h, want)
			continue
		}
		if !strings.Contains(h["meaning"].(string), want[5].(string)) || h["title"] == "" {
			t.Errorf("%s says %q", kind, h["meaning"])
		}
	}
	points := out["points"].([]any)
	if last := points[len(points)-1].(map[string]any)["limits"]; !reflect.DeepEqual(last, map[string]any{"cpu": 60.0, "requests": 25.0}) {
		t.Fatalf("the last point: %v", last)
	}
	// An owner cannot change the plan and is not told how; an admin is.
	adminHits, _ := read(e.root(t))
	for kind, h := range hits {
		owner, admin := fmt.Sprint(h["fixes"]), fmt.Sprint(adminHits[kind]["fixes"])
		if !strings.Contains(owner, "Ask your hosting provider") || strings.Contains(owner, "Give the account") {
			t.Errorf("%s, to its owner: %s", kind, owner)
		}
		if strings.Contains(admin, "Ask your hosting provider") || !strings.Contains(admin, "Give the account a plan with") {
			t.Errorf("%s, to an admin: %s", kind, admin)
		}
	}
}

// Without the plan the words still make sentences: no zeros, no gaps.
func TestLimitWordsWithoutThePlan(t *testing.T) {
	for kind, number := range []string{"(50% of one processor core)", "512 MiB, and programs are slowed down from 400 MiB", "(512 MiB)", "(60 for the account)", "(15)"} {
		for _, p := range []planLimits{{}, {MemoryMaxMiB: 512}, {CPUQuotaPercent: 50, MemoryMaxMiB: 512, MemoryHighMiB: 400, TasksMax: 60, MaxEntryProcesses: 15, PhpConcurrencyCap: 40}} {
			hit := explainLimit(kind, p, true)
			all := strings.Join(append([]string{hit.Title, hit.Unit, hit.Meaning}, hit.Fixes...), "\n")
			for _, bad := range []string{"%", "  ", " .", " ,", "()", " 0 ", "(0"} {
				if strings.Contains(strings.ReplaceAll(all, "50% of one", ""), bad) {
					t.Errorf("%s has %q: %s", limitNames[kind], bad, all)
				}
			}
			if strings.Count(all, "(") != strings.Count(all, ")") {
				t.Errorf("%s: %s", limitNames[kind], all)
			}
			if p.TasksMax > 0 && !strings.Contains(hit.Meaning, number) {
				t.Errorf("%s without %q: %s", limitNames[kind], number, hit.Meaning)
			}
		}
	}
	// As PlanPolicy::entry_processes: at least 4 workers count.
	if hit := explainLimit(panelauth.LimitRequests, planLimits{PhpConcurrencyCap: 2}, true); !strings.Contains(hit.Meaning, "(8)") {
		t.Fatal(hit.Meaning)
	}
}

func TestTopAccounts(t *testing.T) {
	e := newCertEnv(t, Config{})
	ctx := context.Background()
	secret, err := e.auth.CreateUser(ctx, "seller1", panelauth.RoleReseller, "seller1", "Password-1234!", "")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := panelauth.ComputeTOTP(secret, time.Now())
	if err := e.auth.EnableTOTP(ctx, "seller1", code); err != nil {
		t.Fatal(err)
	}
	next, _ := panelauth.ComputeTOTP(secret, time.Now().Add(30*time.Second))
	for _, name := range []string{"carol", "dave"} {
		if err := e.auth.UpsertManagedAccount(ctx, panelauth.ManagedAccount{Account: name, Owner: "seller1", Domain: name + ".example.test",
			Plan: "starter", Shell: "sftp", Gen: 4, Domains: "[]"}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Truncate(5 * time.Minute)
	at := func(ago time.Duration, accounts map[string]map[string]int64) {
		t.Helper()
		if err := e.srv.recordUsage(ctx, usageOf(t, accounts), now.Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}
	at(3*time.Hour, map[string]map[string]int64{
		"alice": {"cpu_usage_usec": 0, "memory_current_bytes": 900, "monthly_bandwidth_bytes": 100, "limited_requests": 0, "mail_sent": 10},
	})
	at(10*time.Minute, map[string]map[string]int64{
		"alice": {"cpu_usage_usec": 0, "memory_current_bytes": 300, "io_read_bytes": 0, "disk_used_bytes": 10, "monthly_bandwidth_bytes": 5000, "limited_requests": 0, "mail_sent": 60},
		"bob":   {"cpu_usage_usec": 0, "memory_current_bytes": 100, "io_read_bytes": 0, "disk_used_bytes": 30, "monthly_bandwidth_bytes": 90_000, "limited_requests": 0, "mail_sent": 5000},
		"carol": {"cpu_usage_usec": 0, "memory_current_bytes": 200, "io_read_bytes": 0, "disk_used_bytes": 20, "monthly_bandwidth_bytes": 7, "limited_requests": 0},
	})
	at(5*time.Minute, map[string]map[string]int64{
		"alice": {"cpu_usage_usec": 30_000_000, "memory_current_bytes": 1, "io_read_bytes": 300, "io_write_bytes": 300, "disk_used_bytes": 10, "monthly_bandwidth_bytes": 5100, "limited_requests": 0, "mail_sent": 63},
		"bob":   {"cpu_usage_usec": 90_000_000, "memory_current_bytes": 1, "io_read_bytes": 900, "disk_used_bytes": 30, "monthly_bandwidth_bytes": 90_001, "limited_requests": 4, "mail_sent": 5040},
		"carol": {"cpu_usage_usec": 60_000_000, "memory_current_bytes": 1, "io_read_bytes": 0, "disk_used_bytes": 20, "monthly_bandwidth_bytes": 7, "limited_requests": 0},
	})
	// Dave has one sample, newer than the last of the account before.
	at(0, map[string]map[string]int64{
		"dave": {"cpu_usage_usec": 600_000_000, "io_read_bytes": 9000, "monthly_bandwidth_bytes": 9000, "limited_requests": 50, "mail_sent": 700},
	})
	root, seller := e.root(t), login(t, e.srv.Handler(), "seller1", "Password-1234!", next)
	top := func(c *testClient, query string) ([]string, map[string]any) {
		t.Helper()
		code, out := c.do("GET", "/api/v1/stats/top?"+query, nil)
		if code != 200 {
			t.Fatalf("%s: %d %v", query, code, out)
		}
		names := []string{}
		for _, a := range out["accounts"].([]any) {
			names = append(names, a.(map[string]any)["account"].(string))
		}
		return names, out
	}
	for query, want := range map[string]string{
		"range=hour":                    "bob carol alice dave",
		"by=cpu&range=hour":             "bob carol alice dave",
		"by=memory&range=hour":          "alice carol bob dave",
		"by=io&range=hour":              "bob alice carol dave",
		"by=disk&range=hour":            "bob carol alice dave",
		"by=traffic&range=hour":         "alice bob carol dave",
		"by=limits&range=hour":          "bob",
		"by=mail&range=hour":            "bob alice dave", // Carol's is not counted
		"by=mail&range=day":             "alice bob dave",
		"by=cpu&range=hour&count=1":     "bob",
		"by=memory&range=day&count=200": "alice carol bob dave",
	} {
		if names, _ := top(root, query); strings.Join(names, " ") != want {
			t.Errorf("%s: %v, want %s", query, names, want)
		}
	}
	// The numbers: the hour leaves out what is older; the day has it.
	_, out := top(root, "by=traffic&range=hour")
	if a := out["accounts"].([]any)[0].(map[string]any); a["cpu_percent"] != 10.0 || a["io_bps"] != 2.0 || a["mem_bytes"] != 300.0 || a["traffic_bytes"] != 100.0 {
		t.Errorf("alice in an hour: %v", a)
	}
	_, out = top(root, "by=traffic")
	if a := out["accounts"].([]any)[0].(map[string]any); a["mem_bytes"] != 900.0 || a["traffic_bytes"] != 5000.0 {
		t.Errorf("alice in a day: %v", a)
	}
	if _, out := top(root, "range=hour&count=1"); out["total"] != 4.0 {
		t.Errorf("total: %v", out["total"])
	}
	if _, out := top(root, "by=limits"); !reflect.DeepEqual(out["accounts"].([]any)[0].(map[string]any)["limits"], map[string]any{"requests": 4.0}) {
		t.Errorf("limits: %v", out)
	}
	// Sent mail is what was sent in this time, and missing when not counted.
	sent := func(query string) map[string]any {
		_, out := top(root, query)
		mail := map[string]any{}
		for _, a := range out["accounts"].([]any) {
			mail[a.(map[string]any)["account"].(string)] = a.(map[string]any)["mail_sent"]
		}
		return mail
	}
	if got := sent("range=hour"); !reflect.DeepEqual(got, map[string]any{"alice": 3.0, "bob": 40.0, "carol": nil, "dave": 0.0}) {
		t.Errorf("mail in an hour: %v", got)
	}
	if got := sent("range=day"); got["alice"] != 53.0 {
		t.Errorf("mail in a day: %v", got)
	}
	// A reseller sees its own accounts only; bob is another's.
	if names, out := top(seller, "range=hour"); strings.Join(names, " ") != "carol alice dave" || out["total"] != 3.0 {
		t.Errorf("the reseller's list: %v", out)
	}
	if names, _ := top(seller, "by=limits"); len(names) != 0 {
		t.Errorf("another reseller's account at a limit: %v", names)
	}
	if code, _ := e.alice.do("GET", "/api/v1/stats/top", nil); code != 403 {
		t.Errorf("an account's own login: %d", code)
	}
	for _, bad := range []string{"by=name", "range=month", "count=0", "count=201", "count=x"} {
		if code, _ := root.do("GET", "/api/v1/stats/top?"+bad, nil); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
}
