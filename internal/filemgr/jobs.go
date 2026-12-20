package filemgr

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"
)

// Work that can take long (copying a site, unpacking a backup) runs as a
// job. A caller waits a moment for it: most jobs are done by then, and the
// answer looks like that of any other request. Otherwise the caller gets
// the job's ID and asks again.

const (
	maxRunning   = 3
	maxFinished  = 50
	keepFinished = 10 * time.Minute
	// jobTime ends a job that does not end by itself.
	jobTime = 6 * time.Hour
)

type job struct {
	id, op, path string
	started      time.Time
	prog         Progress
	cancel       context.CancelFunc
	done         chan struct{}
	// Written once, before done is closed.
	finished time.Time
	result   any
	err      error
}

// JobView is a job as the API shows it.
type JobView struct {
	ID         string `json:"id"`
	Op         string `json:"op"`
	Path       string `json:"path,omitempty"`
	State      string `json:"state"` // running, done, failed or cancelled
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at,omitempty"`
	Files      int64  `json:"files"`
	Bytes      int64  `json:"bytes"`
	TotalFiles int64  `json:"total_files,omitempty"`
	TotalBytes int64  `json:"total_bytes,omitempty"`
	// Percent is -1 while the size of the work is not known.
	Percent int    `json:"percent"`
	Result  any    `json:"result,omitempty"`
	Error   string `json:"error,omitempty"`
	Code    string `json:"code,omitempty"`
}

func (j *job) running() bool {
	select {
	case <-j.done:
		return false
	default:
		return true
	}
}

func (j *job) view() JobView {
	v := JobView{ID: j.id, Op: j.op, Path: j.path, State: "running", StartedAt: j.started.Unix(),
		Files: j.prog.files.Load(), Bytes: j.prog.bytes.Load(), TotalFiles: j.prog.totalFiles.Load(), TotalBytes: j.prog.totalBytes.Load(), Percent: -1}
	switch {
	case v.TotalBytes > 0:
		v.Percent = int(min(v.Bytes*100/v.TotalBytes, 99))
	case v.TotalFiles > 0:
		v.Percent = int(min(v.Files*100/v.TotalFiles, 99))
	}
	if j.running() {
		return v
	}
	v.FinishedAt = j.finished.Unix()
	if j.err != nil {
		v.State, v.Error, v.Code = "failed", j.err.Error(), ErrorCode(j.err)
		if v.Code == CodeCancelled {
			v.State = "cancelled"
		}
		return v
	}
	v.State, v.Percent, v.Result = "done", 100, j.result
	return v
}

type jobs struct {
	mu sync.Mutex
	m  map[string]*job
}

// start runs f in the background, unless too much is running already.
func (js *jobs) start(op, path string, limit time.Duration, f func(context.Context, *Progress) (any, error)) (*job, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	js.mu.Lock()
	defer js.mu.Unlock()
	js.sweep()
	running := 0
	for _, j := range js.m {
		if j.running() {
			running++
		}
	}
	if running >= maxRunning {
		return nil, fail(CodeBusy, "%d file jobs are already running; wait for one to finish, or stop one", running)
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	j := &job{id: hex.EncodeToString(raw[:]), op: op, path: path, started: time.Now(), cancel: cancel, done: make(chan struct{})}
	if js.m == nil {
		js.m = map[string]*job{}
	}
	js.m[j.id] = j
	go func() {
		defer cancel()
		defer close(j.done)
		defer func() {
			if r := recover(); r != nil {
				j.err, j.finished = fail(CodeFailed, "an internal error stopped this job"), time.Now()
			}
		}()
		j.result, j.err = f(ctx, &j.prog)
		j.finished = time.Now()
	}()
	return j, nil
}

// wait gives a job some time to finish.
func (j *job) wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-j.done:
		return true
	case <-ctx.Done():
	case <-t.C:
	}
	return !j.running()
}

// sweep forgets jobs that finished a while ago. The lock is held.
func (js *jobs) sweep() {
	var finished []*job
	for id, j := range js.m {
		if j.running() {
			continue
		}
		if time.Since(j.finished) > keepFinished {
			delete(js.m, id)
			continue
		}
		finished = append(finished, j)
	}
	if len(finished) > maxFinished {
		slices.SortFunc(finished, func(a, b *job) int { return a.finished.Compare(b.finished) })
		for _, j := range finished[:len(finished)-maxFinished] {
			delete(js.m, j.id)
		}
	}
}

// forget drops a finished job whose result its caller already has.
func (js *jobs) forget(id string) {
	js.mu.Lock()
	defer js.mu.Unlock()
	delete(js.m, id)
}

func (js *jobs) get(id string) (*job, error) {
	js.mu.Lock()
	defer js.mu.Unlock()
	if j, ok := js.m[id]; ok {
		return j, nil
	}
	return nil, fail(CodeNotFound, "this job is not known (any more)")
}

// list shows every job, the newest first.
func (js *jobs) list() []JobView {
	js.mu.Lock()
	defer js.mu.Unlock()
	js.sweep()
	out := []JobView{}
	for _, j := range js.m {
		out = append(out, j.view())
	}
	slices.SortFunc(out, func(a, b JobView) int {
		if c := cmpInt(b.StartedAt, a.StartedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// active tells whether a job runs, or finished so recently that somebody
// may still ask for its result.
func (js *jobs) active() bool {
	js.mu.Lock()
	defer js.mu.Unlock()
	js.sweep()
	return len(js.m) > 0
}

// stopAll ends every job and waits for them, for at most d.
func (js *jobs) stopAll(d time.Duration) {
	js.mu.Lock()
	all := make([]*job, 0, len(js.m))
	for _, j := range js.m {
		j.cancel()
		all = append(all, j)
	}
	js.mu.Unlock()
	end := time.After(d)
	for _, j := range all {
		select {
		case <-j.done:
		case <-end:
			return
		}
	}
}

// drain waits until no job runs any more.
func (js *jobs) drain() {
	for {
		js.mu.Lock()
		var next *job
		for _, j := range js.m {
			if j.running() {
				next = j
				break
			}
		}
		js.mu.Unlock()
		if next == nil {
			return
		}
		<-next.done
	}
}
