package panelauth

import (
	"context"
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

// AddUsageSamples stores samples and forgets those older than a month.
func (s *Store) AddUsageSamples(ctx context.Context, samples []UsageSample, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, u := range samples {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO usage_samples
			(account, ts, cpu_usec, mem_bytes, io_read, io_write, pids, disk_bytes, traffic_bytes) VALUES(?,?,?,?,?,?,?,?,?)`,
			u.Account, u.TS, u.CPUUsec, u.MemBytes, u.IORead, u.IOWrite, u.Pids, u.DiskBytes, u.TrafficBytes); err != nil {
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
	rows, err := s.db.QueryContext(ctx, `SELECT account, ts, cpu_usec, mem_bytes, io_read, io_write, pids, disk_bytes, traffic_bytes
		FROM usage_samples WHERE account=? AND ts>=? ORDER BY ts`, account, since.Unix())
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

// HostSamplesSince returns the server's samples from a moment on, oldest first.
func (s *Store) HostSamplesSince(ctx context.Context, since time.Time) ([]HostSample, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ts, load1, tasks, cpus, cpu_busy, cpu_total, mem_used, mem_total,
		swap_used, net_rx, net_tx, mail_queue, disk_percent FROM host_samples WHERE ts>=? ORDER BY ts`, since.Unix())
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
