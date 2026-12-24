package panelapi

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// When an account was at one of its plan's limits, what that means, and
// what helps (CloudLinux's "faults"). The kernel and the front web server
// count; the samples of the resource history keep the counters.

// limitShare is the part of the time between two samples an account has to
// be out of CPU time or waiting for memory before it counts: a tenth of a
// second at the limit now and then is how a busy site normally runs.
const limitShare = 0.1

// limitNames name the limits in answers, in the order of the samples.
var limitNames = [panelauth.LimitKinds]string{"cpu", "memory", "killed", "processes", "requests"}

// limitHits is how often an account was at one limit.
type limitHits struct {
	times       int     // samples that show it
	amount      float64 // seconds for cpu and memory, else how many
	first, last int64
}

// add counts what a counter grew by in the dt seconds up to ts.
func (h *limitHits) add(kind int, grown int64, dt float64, ts int64) {
	amount := float64(grown)
	switch kind {
	case panelauth.LimitCPU, panelauth.LimitMemory:
		if amount /= 1e6; kind == panelauth.LimitCPU {
			amount = float64(grown) / 10
		}
		if amount = min(amount, dt); amount < dt*limitShare {
			return
		}
	}
	if amount <= 0 {
		return
	}
	if h.times == 0 {
		h.first = ts
	}
	h.times, h.amount, h.last = h.times+1, h.amount+amount, ts
}

// limitAmounts names the limits that were reached, nil for none.
func limitAmounts(limits [panelauth.LimitKinds]limitHits) map[string]float64 {
	var out map[string]float64
	for kind, h := range limits {
		if h.times > 0 {
			if out == nil {
				out = map[string]float64{}
			}
			out[limitNames[kind]] = round1(h.amount)
		}
	}
	return out
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// limitHit is one limit an account was at, in words.
type limitHit struct {
	Kind   string  `json:"kind"`
	Title  string  `json:"title"`
	Times  int     `json:"times"`  // checks, 5 minutes apart, that found it
	Amount float64 `json:"amount"` // in Unit
	Unit   string  `json:"unit"`   // seconds, programs, processes or requests
	First  int64   `json:"first"`
	Last   int64   `json:"last"`
	// Meaning and Fixes are for the one who asks: an account's owner cannot
	// change the plan.
	Meaning string   `json:"meaning"`
	Fixes   []string `json:"fixes"`
}

// limitReport lists the limits an account was at, and the ones nobody
// counts here.
func (s *Server) limitReport(ctx context.Context, sess panelauth.Session, plan string, samples []panelauth.UsageSample) ([]limitHit, []string) {
	hits, uncounted := []limitHit{}, []string{}
	var all usageSpan
	for i := range samples {
		if i == 0 {
			all.add(nil, samples[i])
			continue
		}
		all.add(&samples[i-1], samples[i])
	}
	if len(samples) > 0 {
		for kind, v := range samples[len(samples)-1].Limits {
			if v < 0 {
				uncounted = append(uncounted, limitNames[kind])
			}
		}
	}
	var p planLimits
	for kind, h := range all.limits {
		if h.times == 0 {
			continue
		}
		if len(hits) == 0 {
			p = s.knownPlans(ctx)[plan]
		}
		hit := explainLimit(kind, p, sess.Role == panelauth.RoleUser)
		hit.Kind, hit.Times, hit.Amount, hit.First, hit.Last = limitNames[kind], h.times, round1(h.amount), h.first, h.last
		hits = append(hits, hit)
	}
	return hits, uncounted
}

// explainLimit says what being at a limit means and what helps. The plan's
// own numbers are left out when the plan is not known.
func explainLimit(kind int, p planLimits, owner bool) limitHit {
	num := func(format string, v uint32) string {
		if v == 0 {
			return ""
		}
		return fmt.Sprintf(format, v)
	}
	morePlan := func(what, field string) string {
		if owner {
			return "Ask your hosting provider for a plan with " + what + "."
		}
		return "Give the account a plan with " + what + " (" + field + ")."
	}
	const busy = "Look for one address that asks for very many pages in the access log. Block it, or turn on under-attack mode for the site."
	const cache = "Let the site keep finished pages in a cache. For WordPress, a cache plugin does that."
	switch kind {
	case panelauth.LimitCPU:
		cores := ""
		switch q := p.CPUQuotaPercent; {
		case q == 100:
			cores = " (one processor core)"
		case q > 0 && q%100 == 0:
			cores = " (" + strconv.Itoa(int(q/100)) + " processor cores)"
		case q > 0:
			cores = fmt.Sprintf(" (%d%% of one processor core)", q)
		}
		return limitHit{Title: "CPU time used up", Unit: "seconds",
			Meaning: "The account used all the CPU time its plan allows" + cores + ". Its sites and jobs ran more slowly, but nothing was stopped.",
			Fixes: []string{"Open the process list while the site is slow. It shows what uses the CPU time.", cache, busy,
				"Move heavy cron jobs to quiet hours.", morePlan("more CPU time", "CPUQuotaPercent")}}
	case panelauth.LimitMemory:
		memory := num(" (the plan allows %d MiB)", p.MemoryMaxMiB)
		if p.MemoryMaxMiB > 0 && p.MemoryHighMiB > 0 {
			memory = fmt.Sprintf(" (the plan allows %d MiB, and programs are slowed down from %d MiB on)", p.MemoryMaxMiB, p.MemoryHighMiB)
		}
		return limitHit{Title: "Slowed down by too little memory", Unit: "seconds",
			Meaning: "The account, or one of its apps, had almost no memory left" + memory + ". Programs had to wait for free memory.",
			Fixes: []string{"Open the process list while the site is slow. It shows what uses the memory.",
				"Stop apps and workers you do not need, or give an app a lower limit of its own.",
				"Do large imports in smaller parts.", morePlan("more memory", "MemoryMaxMiB and MemoryHighMiB")}}
	case panelauth.LimitKilled:
		return limitHit{Title: "Programs ended because memory ran out", Unit: "programs",
			Meaning: "The account" + num(" (%d MiB)", p.MemoryMaxMiB) + " or one of its apps had used all its memory, so the server ended a program. " +
				"A page made at that moment fails, often with error 502. Apps start again by themselves.",
			Fixes: []string{"Look in the site's error log and the app's log for what ran at that time.",
				"Lower the PHP memory limit in the site's settings, so that one page cannot use all of it.",
				"Do large imports and backups by plugins in smaller parts.", morePlan("more memory", "MemoryMaxMiB")}}
	case panelauth.LimitProcesses:
		return limitHit{Title: "Too many processes", Unit: "processes",
			Meaning: "The account, or one of its apps, had as many processes as it may have" + num(" (%d for the account)", p.TasksMax) +
				", so new ones could not start. Cron jobs, commands and apps then fail, for example with \"Cannot fork\" or \"Resource temporarily unavailable\".",
			Fixes: []string{"Look in the process list for programs that hang, or run many times.",
				"Run a cron job less often when it takes longer than the time between two runs.",
				"Stop apps and workers you do not need.", morePlan("more processes", "TasksMax")}}
	}
	requests := p.MaxEntryProcesses
	if requests == 0 && p.PhpConcurrencyCap > 0 {
		requests = 2 * max(p.PhpConcurrencyCap, 4) // as PlanPolicy::entry_processes
	}
	return limitHit{Title: "Too many requests at once", Unit: "requests",
		Meaning: "The account was already answering as many requests at once as its plan allows" + num(" (%d)", requests) +
			". These visitors saw the page \"Resource limit reached\" (error 508).",
		Fixes: []string{"Slow pages are the usual cause, because each keeps its place until it is done. Look in the error log for slow or failing scripts.",
			cache, busy, morePlan("more requests at once", "MaxEntryProcesses")}}
}

// topAccount is one account in the list of the busiest.
type topAccount struct {
	Account      string             `json:"account"`
	CPUPercent   float64            `json:"cpu_percent"` // of one core, averaged
	MemBytes     int64              `json:"mem_bytes"`   // highest
	IOBps        float64            `json:"io_bps"`      // read and written, averaged
	Pids         int64              `json:"pids"`        // highest
	DiskBytes    int64              `json:"disk_bytes"`
	TrafficBytes int64              `json:"traffic_bytes"`       // in this time
	MailSent     *int64             `json:"mail_sent,omitempty"` // in this time; none when it is not counted
	Limits       map[string]float64 `json:"limits,omitempty"`
	hits         int
}

// topOrders sort the list; the name of each is what `by` takes.
var topOrders = map[string]func(a, b topAccount) int{
	"cpu":     func(a, b topAccount) int { return cmp.Compare(b.CPUPercent, a.CPUPercent) },
	"memory":  func(a, b topAccount) int { return cmp.Compare(b.MemBytes, a.MemBytes) },
	"io":      func(a, b topAccount) int { return cmp.Compare(b.IOBps, a.IOBps) },
	"disk":    func(a, b topAccount) int { return cmp.Compare(b.DiskBytes, a.DiskBytes) },
	"traffic": func(a, b topAccount) int { return cmp.Compare(b.TrafficBytes, a.TrafficBytes) },
	"mail":    func(a, b topAccount) int { return cmp.Compare(*b.MailSent, *a.MailSent) },
	"limits":  func(a, b topAccount) int { return cmp.Compare(b.hits, a.hits) },
}

// GET /api/v1/stats/top?by=cpu|memory|io|disk|traffic|mail|limits&range=hour|day&count=
// (admins and resellers): the busiest of the accounts the caller manages.
// by=limits lists only those that were at a limit, by=mail only those whose
// mail is counted.
func (s *Server) handleTopAccounts(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusForbidden, "reseller or admin role required")
		return
	}
	q := r.URL.Query()
	by := cmp.Or(q.Get("by"), "cpu")
	order, ok := topOrders[by]
	if !ok {
		writeErr(w, http.StatusBadRequest, "by must be cpu, memory, io, disk, traffic, mail or limits")
		return
	}
	spans := map[string]time.Duration{"": 24 * time.Hour, "day": 24 * time.Hour, "hour": time.Hour}
	span, ok := spans[q.Get("range")]
	if !ok {
		writeErr(w, http.StatusBadRequest, "range must be hour or day")
		return
	}
	count, err := strconv.Atoi(cmp.Or(q.Get("count"), "20"))
	if err != nil || count < 1 || count > 200 {
		writeErr(w, http.StatusBadRequest, "count must be 1 to 200")
		return
	}
	top := []topAccount{}
	var cur usageSpan
	var prev *panelauth.UsageSample
	flush := func() {
		if prev == nil {
			return
		}
		t := topAccount{Account: prev.Account, MemBytes: cur.mem, Pids: cur.pids, DiskBytes: cur.disk, TrafficBytes: cur.traffic,
			MailSent: cur.mail, Limits: limitAmounts(cur.limits)}
		cpu, read, write := cur.rates()
		t.CPUPercent, t.IOBps = round1(cpu), math.Round(read+write)
		for _, h := range cur.limits {
			t.hits += h.times
		}
		if by == "limits" && t.hits == 0 || by == "mail" && t.MailSent == nil {
			return
		}
		top = append(top, t)
	}
	err = s.cfg.Auth.EachUsageSample(r.Context(), sess.Role, scopeFilterForSession(sess), time.Now().Add(-span), func(u panelauth.UsageSample) {
		if prev != nil && prev.Account != u.Account {
			flush()
			cur, prev = usageSpan{}, nil
		}
		cur.add(prev, u)
		prev = &u
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the history")
		return
	}
	flush()
	slices.SortStableFunc(top, order) // equal ones by name
	total := len(top)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "by": by, "accounts": top[:min(count, total)], "total": total})
}
