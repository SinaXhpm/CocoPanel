package panelauth

import (
	"context"
	"slices"
	"time"
)

// UsageSample is one account's counters at one moment. CPU and IO are
// running totals; the rest are levels.
type UsageSample struct {
	Account      string
	TS           int64
	CPUUsec      int64
	MemBytes     int64
	IORead       int64
	IOWrite      int64
	Pids         int64
	DiskBytes    int64
	TrafficBytes int64
	MailSent     int64 // messages so far, a running total; -1 when they were not counted
	// Limits are running totals of how often, or how long, the account was
	// at each of its plan's limits; -1 when it was not counted.
	Limits [LimitKinds]int64
}

// The plan's limits that are counted, in the order of UsageSample.Limits.
const (
	LimitCPU       = iota // 100 ms periods in which its CPU time ran out
	LimitMemory           // microseconds spent waiting for memory
	LimitKilled           // programs ended because memory ran out
	LimitProcesses        // new processes refused
	LimitRequests         // requests answered with the 508 page
	LimitKinds
)

const usageSampleColumns = `account, ts, cpu_usec, mem_bytes, io_read, io_write, pids, disk_bytes, traffic_bytes,
	mail_sent, limit_cpu, limit_memory, limit_killed, limit_processes, limit_requests`

// usageKeep is how long samples are kept.
const usageKeep = 31 * 24 * time.Hour

// AddUsageSamples stores samples and forgets those older than a month. A
// report made just before an account was deleted still has it: such samples
// are left out, or a later account of the same name would get them.
func (s *Store) AddUsageSamples(ctx context.Context, samples []UsageSample, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, u := range samples {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO usage_samples
			(`+usageSampleColumns+`)
			SELECT account,?,?,?,?,?,?,?,?,?,?,?,?,?,? FROM managed_accounts WHERE account=?`,
			u.TS, u.CPUUsec, u.MemBytes, u.IORead, u.IOWrite, u.Pids, u.DiskBytes, u.TrafficBytes, u.MailSent,
			u.Limits[LimitCPU], u.Limits[LimitMemory], u.Limits[LimitKilled], u.Limits[LimitProcesses], u.Limits[LimitRequests],
			u.Account); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM usage_samples WHERE ts < ?", now.Add(-usageKeep).Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// UsageSamplesSince returns an account's samples from a moment on, oldest first.
func (s *Store) UsageSamplesSince(ctx context.Context, account string, since time.Time) ([]UsageSample, error) {
	return s.queryUsageSamples(ctx, "SELECT "+usageSampleColumns+" FROM usage_samples WHERE account=? AND ts>=? ORDER BY ts",
		account, since.Unix())
}

// RecentUsageSamples returns the samples of every panel account from a
// moment on, by account and oldest first.
func (s *Store) RecentUsageSamples(ctx context.Context, since time.Time) ([]UsageSample, error) {
	var out []UsageSample
	err := s.EachUsageSample(ctx, RoleAdmin, "", since, func(u UsageSample) { out = append(out, u) })
	return out, err
}

// EachUsageSample hands over the samples of the accounts a login manages
// from a moment on, by account and oldest first, without keeping them all.
// CROSS JOIN keeps the accounts as the outer loop, so each account's samples
// are read through the (account, ts) key instead of scanning the whole table.
func (s *Store) EachUsageSample(ctx context.Context, role, filter string, since time.Time, each func(UsageSample)) error {
	where, args := scopeFilterClause(role, filter)
	return s.eachUsageSample(ctx, each, `SELECT u.* FROM (SELECT account AS name FROM managed_accounts WHERE `+where+`) m
		CROSS JOIN (SELECT `+usageSampleColumns+` FROM usage_samples) u ON u.account = m.name
		WHERE u.ts>=? ORDER BY u.account, u.ts`, append(args, since.Unix())...)
}

func (s *Store) queryUsageSamples(ctx context.Context, query string, args ...any) ([]UsageSample, error) {
	var out []UsageSample
	err := s.eachUsageSample(ctx, func(u UsageSample) { out = append(out, u) }, query, args...)
	return out, err
}

func (s *Store) eachUsageSample(ctx context.Context, each func(UsageSample), query string, args ...any) error {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var u UsageSample
		if err := rows.Scan(&u.Account, &u.TS, &u.CPUUsec, &u.MemBytes, &u.IORead, &u.IOWrite, &u.Pids, &u.DiskBytes, &u.TrafficBytes, &u.MailSent,
			&u.Limits[LimitCPU], &u.Limits[LimitMemory], &u.Limits[LimitKilled], &u.Limits[LimitProcesses], &u.Limits[LimitRequests]); err != nil {
			return err
		}
		each(u)
	}
	return rows.Err()
}

// HostSample is the server's state at one moment. CPU ticks and network
// bytes are running totals; the rest are levels.
type HostSample struct {
	TS          int64
	Load1       float64
	Tasks       int64
	CPUs        int64
	CPUBusy     int64
	CPUTotal    int64
	MemUsed     int64
	MemTotal    int64
	SwapUsed    int64
	NetRx       int64
	NetTx       int64
	MailQueue   int64
	DiskPercent int64 // the fullest filesystem
}

// AddHostSample stores a sample and forgets those older than a month.
func (s *Store) AddHostSample(ctx context.Context, h HostSample, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO host_samples
		(ts, load1, tasks, cpus, cpu_busy, cpu_total, mem_used, mem_total, swap_used, net_rx, net_tx, mail_queue, disk_percent)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		h.TS, h.Load1, h.Tasks, h.CPUs, h.CPUBusy, h.CPUTotal, h.MemUsed, h.MemTotal, h.SwapUsed, h.NetRx, h.NetTx, h.MailQueue, h.DiskPercent); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM host_samples WHERE ts < ?", now.Add(-usageKeep).Unix())
	return err
}

const hostSampleColumns = `ts, load1, tasks, cpus, cpu_busy, cpu_total, mem_used, mem_total,
	swap_used, net_rx, net_tx, mail_queue, disk_percent`

// HostSamplesSince returns the server's samples from a moment on, oldest first.
func (s *Store) HostSamplesSince(ctx context.Context, since time.Time) ([]HostSample, error) {
	return s.queryHostSamples(ctx, "SELECT "+hostSampleColumns+" FROM host_samples WHERE ts>=? ORDER BY ts", since.Unix())
}

// LatestHostSamples returns the server's newest n samples, oldest first.
func (s *Store) LatestHostSamples(ctx context.Context, n int) ([]HostSample, error) {
	out, err := s.queryHostSamples(ctx, "SELECT "+hostSampleColumns+" FROM host_samples ORDER BY ts DESC LIMIT ?", n)
	slices.Reverse(out)
	return out, err
}

func (s *Store) queryHostSamples(ctx context.Context, query string, args ...any) ([]HostSample, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostSample
	for rows.Next() {
		var h HostSample
		if err := rows.Scan(&h.TS, &h.Load1, &h.Tasks, &h.CPUs, &h.CPUBusy, &h.CPUTotal, &h.MemUsed, &h.MemTotal,
			&h.SwapUsed, &h.NetRx, &h.NetTx, &h.MailQueue, &h.DiskPercent); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
