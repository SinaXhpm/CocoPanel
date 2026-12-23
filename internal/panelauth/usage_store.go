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
}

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
			(account, ts, cpu_usec, mem_bytes, io_read, io_write, pids, disk_bytes, traffic_bytes)
			SELECT account,?,?,?,?,?,?,?,? FROM managed_accounts WHERE account=?`,
			u.TS, u.CPUUsec, u.MemBytes, u.IORead, u.IOWrite, u.Pids, u.DiskBytes, u.TrafficBytes, u.Account); err != nil {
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
	return s.queryUsageSamples(ctx, `SELECT account, ts, cpu_usec, mem_bytes, io_read, io_write, pids, disk_bytes, traffic_bytes
		FROM usage_samples WHERE account=? AND ts>=? ORDER BY ts`, account, since.Unix())
}

// RecentUsageSamples returns the samples of every panel account from a
// moment on, by account and oldest first. CROSS JOIN keeps the accounts as
// the outer loop, so each account's samples are read through the (account,
// ts) key instead of scanning the whole table.
func (s *Store) RecentUsageSamples(ctx context.Context, since time.Time) ([]UsageSample, error) {
	return s.queryUsageSamples(ctx, `SELECT u.account, u.ts, u.cpu_usec, u.mem_bytes, u.io_read, u.io_write, u.pids, u.disk_bytes, u.traffic_bytes
		FROM managed_accounts m CROSS JOIN usage_samples u ON u.account = m.account
		WHERE u.ts>=? ORDER BY u.account, u.ts`, since.Unix())
}

func (s *Store) queryUsageSamples(ctx context.Context, query string, args ...any) ([]UsageSample, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageSample
	for rows.Next() {
		var u UsageSample
		if err := rows.Scan(&u.Account, &u.TS, &u.CPUUsec, &u.MemBytes, &u.IORead, &u.IOWrite, &u.Pids, &u.DiskBytes, &u.TrafficBytes); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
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
