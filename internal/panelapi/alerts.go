package panelapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Alerts. Every few minutes the panel checks the server: disks, failed
// services, the mail queue, the nightly backup, certificates, and the
// attacks the security guard saw. Each problem has a key and is reported
// when it starts, when it gets worse, once a day while it lasts, and when
// it ends; the same problem is never reported twice in a row. Reports go by
// email, Telegram or webhook, and the panel lists them.

const (
	alertInterval = 5 * time.Minute
	// A problem counts as solved only after it was missing this long, so a
	// check that fails once does not report a problem and its end.
	alertResolveGrace = 9 * time.Minute
	alertKeep         = 30 * 24 * time.Hour
)

var severityRank = map[string]int{"warning": 1, "high": 2, "critical": 3}

type alertCondition struct {
	Key, Severity, Title, Detail string
	// Account is the account the problem belongs to, "" for the server's
	// own; OwnerTitle and OwnerDetail say it to the account's owner.
	Account, OwnerTitle, OwnerDetail string
}

type alertState struct {
	run    sync.Mutex
	mu     sync.Mutex
	server string
}

func (a *alertState) serverName() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.server != "" {
		return a.server
	}
	h, _ := os.Hostname()
	return h
}

func (a *alertState) setServer(name string) {
	a.mu.Lock()
	a.server = name
	a.mu.Unlock()
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MiB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KiB", n>>10)
	}
}

func diskSeverity(used int, st panelauth.AlertSettings) string {
	switch {
	case used >= st.DiskCritical:
		return "critical"
	case used >= st.DiskHigh:
		return "high"
	case used >= st.DiskWarn:
		return "warning"
	}
	return ""
}

// collectAlerts finds what is wrong now. It also returns what it could not
// check this time, as key prefixes ending in ":" (such as "disk:") or as
// single keys: their alerts stay as they are, rather than look solved.
func (s *Server) collectAlerts(ctx context.Context, st panelauth.AlertSettings, now time.Time) ([]alertCondition, []string) {
	var out []alertCondition
	var unknown []string
	put := func(c alertCondition) {
		if c.Account == "" {
			c.OwnerTitle, c.OwnerDetail = "", ""
		}
		out = append(out, c)
	}
	add := func(key, sev, title, detail string) {
		put(alertCondition{Key: key, Severity: sev, Title: title, Detail: detail})
	}
	if apply := s.agentApply(); apply != nil {
		health := func() (agentclient.Response, error) {
			return apply(ctx, agentclient.HostRequest{Action: "host-health", Owner: "root", Generation: 1})
		}
		resp, err := health()
		if err != nil {
			resp, err = health() // once more before calling it a problem
		}
		if err != nil {
			add("agent", "critical", "The root agent does not answer", "Nothing can be changed on the server until it answers again: "+err.Error())
			unknown = append(unknown, "disk:", "inodes:", "service:", "mail-queue")
		} else {
			s.healthAlerts(resp.Details, st, add)
			_ = s.recordHost(ctx, resp.Details, now)
		}
		if resp, err := apply(ctx, agentclient.HostRequest{Action: "offsite-status", Owner: "root", Generation: 1}); err == nil {
			s.backupAlerts(ctx, resp.Details, now, add)
		} else {
			unknown = append(unknown, "backup:")
		}
		if resp, err := apply(ctx, agentclient.HostRequest{Action: "firewall-status", Owner: "root", Generation: 1}); err == nil {
			s.firewallAlerts(ctx, resp.Details, add)
		} else {
			unknown = append(unknown, "firewall:")
		}
	} else {
		unknown = append(unknown, "agent", "disk:", "inodes:", "service:", "mail-queue", "backup:", "firewall:")
	}
	// Whose a problem is comes from the accounts. Without them the
	// accounts' problems wait for the next round, as they are.
	ix, ixErr := s.loadAccountIndex(ctx)
	if ixErr != nil {
		unknown = append(unknown, "dnssec:", "traffic:", "quota:", "cert:", "token:")
	} else if s.dnssecAlerts(ctx, now, ix, put) {
		unknown = append(unknown, "dnssec:")
	}
	unknown = append(unknown, s.blocklistAlerts(ctx, now, add)...)
	if s.cfg.GuardSocket == "" || !s.guardAlerts(ctx, now, add) {
		unknown = append(unknown, "guard", "guard:")
	}
	s.nullRouteAlert(ctx, now, add)
	if raw, err := s.cfg.ReadUsage(ctx); err == nil {
		if ixErr == nil {
			s.usageAlerts(raw, ix, put)
		}
		_ = s.recordUsage(ctx, raw, now)
	} else {
		unknown = append(unknown, "traffic:", "quota:")
	}
	if ixErr == nil {
		s.accountCertAlerts(ctx, ix, now, put)
	}
	if h, err := s.cfg.Auth.GetHostCert(ctx); err == nil && h.NotAfter > 0 {
		why := "Automatic renewal has not worked yet."
		if h.LastError != "" {
			why += " Last error: " + cleanLine(h.LastError)
		}
		certAlert(put, alertCondition{Key: "cert:server"}, "The server's certificate (panel and mail)", "", time.Unix(h.NotAfter, 0).Sub(now), why, "")
	}
	return out, unknown
}

// accountCertAlerts raises the expiry of the domains' certificates and of
// API tokens. A certificate's problem is its account's when the account
// lists the domain and no other account does; a token's when it belongs
// to an account's own login.
func (s *Server) accountCertAlerts(ctx context.Context, ix accountIndex, now time.Time, put func(alertCondition)) {
	certs, _ := s.cfg.Auth.ListTLSCerts(ctx, "")
	for _, c := range certs {
		if c.NotAfter == 0 {
			continue
		}
		why := "It was uploaded by hand: upload a new one, or get a free certificate for the domain."
		if c.Source == "acme" {
			why = "Automatic renewal has not worked yet."
			if c.LastError != "" {
				why += " Last error: " + cleanLine(c.LastError)
			}
		}
		cond := alertCondition{Key: "cert:" + c.Domain}
		if ix.owns(c.Account, c.Domain) {
			cond.Account = c.Account
		}
		dom := cleanName(c.Domain)
		certAlert(put, cond, "The certificate for "+dom, "Your site "+dom+"'s certificate", time.Unix(c.NotAfter, 0).Sub(now), why, why)
	}
	// API tokens: billing systems stop working when theirs expires.
	toks, err := s.cfg.Auth.ListAllAPITokens(ctx)
	if err != nil {
		return
	}
	for _, tk := range toks {
		left := time.Unix(tk.ExpiresAt, 0).Sub(now)
		if left <= 0 {
			continue // expired tokens are removed when the login makes a new one
		}
		cond := alertCondition{Key: "token:" + tk.Username + ":" + tk.Name}
		if ix.owns(tk.Username, "") {
			if u, err := s.cfg.Auth.GetUser(ctx, tk.Username); err == nil && u.Role == panelauth.RoleUser {
				cond.Account = tk.Username
			}
		}
		certAlert(put, cond, "The API token "+tk.Name+" of "+cleanName(tk.Username), "Your API token "+tk.Name, left,
			"Whatever uses it, such as WHMCS, stops working when it expires. Make a new token and put it there; \"Connect WHMCS\" does both.",
			"Whatever uses it stops working when it expires. Make a new token and put it there.")
	}
}

// certAlert raises a certificate's expiry: a warning two weeks ahead,
// critical in the last three days. what names it for the staff, mine for
// the account's owner.
func certAlert(put func(alertCondition), c alertCondition, what, mine string, left time.Duration, why, mineWhy string) {
	var when string
	switch {
	case left <= 0:
		c.Severity, when = "critical", "has expired"
	case left < 72*time.Hour:
		c.Severity, when = "critical", "expires in "+daysLeft(left)
	case left < 14*24*time.Hour:
		c.Severity, when = "warning", "expires in "+daysLeft(left)
	default:
		return
	}
	c.Title, c.Detail = what+" "+when, why
	c.OwnerTitle, c.OwnerDetail = mine+" "+when, mineWhy
	put(c)
}

// daysLeft is "1 day", "5 days" or "less than a day".
func daysLeft(left time.Duration) string {
	if d := int(left.Hours() / 24); d > 0 {
		return plural(d, "day", "days")
	}
	return "less than a day"
}

// usageAlerts warns about accounts near or over their monthly traffic and
// disk space.
func (s *Server) usageAlerts(raw []byte, ix accountIndex, put func(alertCondition)) {
	var rows []usageRow
	if json.Unmarshal(raw, &rows) != nil {
		return
	}
	for _, u := range rows {
		name, account := cleanName(u.User), ""
		if ix.owns(u.User, "") {
			account = u.User
		}
		say := func(key, sev, title, detail, mine, mineDetail string) {
			put(alertCondition{Key: key + u.User, Severity: sev, Title: title, Detail: detail,
				Account: account, OwnerTitle: mine, OwnerDetail: mineDetail})
		}
		if u.TrafficLimitMiB > 0 {
			used := humanBytes(int64(u.MonthlyBandwidthBytes)) + " of " + humanBytes(int64(u.TrafficLimitMiB)<<20)
			switch {
			case u.TrafficExceeded:
				say("traffic:", "high", "Account "+name+" has used all of its monthly traffic",
					used+". Its plan decides what happens: a warning only, a slower site, or a \"bandwidth limit exceeded\" page until next month. A bigger plan lifts it at once.",
					"Your account has used all of its monthly traffic",
					used+". Your plan decides what happens now: only this warning, a slower site, or a \"bandwidth limit exceeded\" page until next month. A bigger plan lifts it at once.")
			case u.TrafficPercent >= 80:
				say("traffic:", "warning", fmt.Sprintf("Account %s has used %d%% of its monthly traffic", name, u.TrafficPercent), used+" this month.",
					fmt.Sprintf("Your account has used %d%% of its monthly traffic", u.TrafficPercent), used+" this month.")
			}
		}
		switch {
		case u.Exceeded:
			say("quota:", "high", "Account "+name+" is out of disk space",
				"New files, mail and database writes fail until it deletes something or gets a bigger plan.",
				"Your account is out of disk space",
				"New files, mail and database writes fail until you delete something or get a bigger plan.")
		case u.QuotaPercent >= 90:
			say("quota:", "warning", fmt.Sprintf("Account %s has used %d%% of its disk space", name, u.QuotaPercent),
				"Old backups, mail and logs are the usual space users.",
				fmt.Sprintf("Your account has used %d%% of its disk space", u.QuotaPercent),
				"Old backups, mail and logs usually take the most space.")
		}
	}
}

func (s *Server) healthAlerts(raw json.RawMessage, st panelauth.AlertSettings, add func(key, sev, title, detail string)) {
	var h struct {
		Hostname string `json:"hostname"`
		Disks    []struct {
			Path       string `json:"path"`
			Used       int    `json:"used_percent"`
			InodesUsed int    `json:"inodes_used_percent"`
			Free       int64  `json:"free_bytes"`
		} `json:"disks"`
		FailedUnits []string `json:"failed_units"`
		MailQueue   *struct {
			Total    int `json:"total"`
			Deferred int `json:"deferred"`
		} `json:"mail_queue"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return
	}
	if h.Hostname != "" {
		s.alerts.setServer(h.Hostname)
	}
	for _, d := range h.Disks {
		if sev := diskSeverity(d.Used, st); sev != "" {
			add("disk:"+d.Path, sev, fmt.Sprintf("Disk %s is %d%% full", d.Path, d.Used), humanBytes(d.Free)+" free. Delete old backups or logs, or add space.")
		}
		if sev := diskSeverity(d.InodesUsed, st); sev != "" {
			add("inodes:"+d.Path, sev, fmt.Sprintf("Disk %s has used %d%% of its file slots (inodes)", d.Path, d.InodesUsed), "Usually many small files: mail, cache or session folders.")
		}
	}
	for _, u := range h.FailedUnits {
		add("service:"+u, "critical", "Service "+u+" has failed", "See its log in Services, or run: systemctl status "+u)
	}
	if q := h.MailQueue; q != nil && st.MailQueueMax > 0 && q.Total >= st.MailQueueMax {
		add("mail-queue", "warning", fmt.Sprintf("%d messages are waiting in the mail queue", q.Total),
			fmt.Sprintf("%d of them could not be delivered yet. The Mail Doctor shows why.", q.Deferred))
	}
}

func (s *Server) backupAlerts(ctx context.Context, raw json.RawMessage, now time.Time, add func(key, sev, title, detail string)) {
	var o struct {
		Unavailable string `json:"unavailable"`
		Settings    *struct {
			Enabled bool `json:"enabled"`
		} `json:"settings"`
		LastRun *struct {
			Finished int64 `json:"finished"`
			Accounts int   `json:"accounts"`
			Results  []struct {
				Account string `json:"account"`
				State   string `json:"state"`
				Error   string `json:"error"`
			} `json:"results"`
			Server *struct {
				State string `json:"state"`
				Error string `json:"error"`
			} `json:"server"`
			Retention string `json:"retention"`
		} `json:"last_run"`
	}
	if json.Unmarshal(raw, &o) != nil || o.Settings == nil || !o.Settings.Enabled {
		return
	}
	if o.Unavailable != "" {
		add("backup:restic", "critical", "Nightly backups cannot run", o.Unavailable+" Until it is installed, no account is copied off this server.")
	}
	lr := o.LastRun
	since := int64(0)
	if lr != nil {
		since = lr.Finished
	} else if saved, err := s.cfg.Auth.GetOffsite(ctx); err == nil {
		since = saved.UpdatedAt // turned on, never ran
	}
	if since > 0 && now.Unix()-since > 36*3600 {
		add("backup:missing", "high", "No nightly backup in the last 36 hours",
			"The last one finished "+time.Unix(since, 0).Format("2006-01-02 15:04")+". Check the coco-offsite-backup timer.")
	}
	if lr == nil {
		return
	}
	var problems []string
	for _, r := range lr.Results {
		if r.State != "done" {
			problems = append(problems, r.Account+": "+r.Error)
		}
	}
	if lr.Server != nil && lr.Server.State == "failed" {
		problems = append(problems, "server settings: "+lr.Server.Error)
	}
	if lr.Retention != "" && lr.Retention != "done" {
		problems = append(problems, "removing old backups: "+lr.Retention)
	}
	if len(problems) > 0 {
		add("backup:nightly", "critical", fmt.Sprintf("The last nightly backup had %d problem(s)", len(problems)), strings.Join(problems, "\n"))
	} else if lr.Finished > 0 {
		s.noteBackupSuccess(ctx, lr.Finished)
	}
}

// noteBackupSuccess keeps when the newest nightly backup without problems
// finished, for the metrics; the time only moves forward.
func (s *Server) noteBackupSuccess(ctx context.Context, finished int64) {
	old, err := s.cfg.Auth.GetMeta(ctx, "backup_last_success")
	if err != nil {
		return
	}
	if n, err := strconv.ParseInt(old, 10, 64); err == nil && n >= finished {
		return
	}
	_ = s.cfg.Auth.SetMeta(ctx, "backup_last_success", strconv.FormatInt(finished, 10))
}

type alertReport struct {
	Opened, Worse, Reminders, Resolved []panelauth.Alert
	Open                               []panelauth.Alert
}

func (r alertReport) empty() bool {
	return len(r.Opened)+len(r.Worse)+len(r.Reminders)+len(r.Resolved) == 0
}

// reconcileAlerts stores what is wrong now and returns what to report.
func (s *Server) reconcileAlerts(ctx context.Context, conds []alertCondition, unknown []string, now time.Time, st panelauth.AlertSettings) (alertReport, error) {
	var rep alertReport
	open, err := s.cfg.Auth.OpenAlerts(ctx)
	if err != nil {
		return rep, err
	}
	byKey := map[string]panelauth.Alert{}
	for _, a := range open {
		byKey[a.Key] = a
	}
	seen := map[string]bool{}
	t := now.Unix()
	for _, c := range conds {
		if seen[c.Key] {
			continue
		}
		seen[c.Key] = true
		a, ok := byKey[c.Key]
		if !ok {
			a = panelauth.Alert{Key: c.Key, Severity: c.Severity, Title: c.Title, Detail: c.Detail, OpenedAt: t, LastSeen: t, LastNotified: t,
				Account: c.Account, OwnerTitle: c.OwnerTitle, OwnerDetail: c.OwnerDetail}
			if a.ID, err = s.cfg.Auth.InsertAlert(ctx, a); err != nil {
				return rep, err
			}
			rep.Opened = append(rep.Opened, a)
			continue
		}
		worse := severityRank[c.Severity] > severityRank[a.Severity]
		a.Severity, a.Title, a.Detail, a.LastSeen = c.Severity, c.Title, c.Detail, t
		a.Account, a.OwnerTitle, a.OwnerDetail = c.Account, c.OwnerTitle, c.OwnerDetail
		switch {
		case worse:
			a.LastNotified = t
			rep.Worse = append(rep.Worse, a)
		case st.ReminderHours > 0 && t-a.LastNotified >= int64(st.ReminderHours)*3600:
			a.LastNotified = t
			rep.Reminders = append(rep.Reminders, a)
		}
		if err := s.cfg.Auth.UpdateAlert(ctx, a); err != nil {
			return rep, err
		}
	}
	for _, a := range open {
		if seen[a.Key] || t-a.LastSeen < int64(alertResolveGrace/time.Second) {
			continue
		}
		unchecked := false
		for _, p := range unknown {
			unchecked = unchecked || a.Key == p || (strings.HasSuffix(p, ":") && strings.HasPrefix(a.Key, p))
		}
		if unchecked {
			continue
		}
		a.ResolvedAt = t
		if err := s.cfg.Auth.UpdateAlert(ctx, a); err != nil {
			return rep, err
		}
		rep.Resolved = append(rep.Resolved, a)
	}
	_ = s.cfg.Auth.PruneAlerts(ctx, t-int64(alertKeep/time.Second))
	rep.Open, err = s.cfg.Auth.OpenAlerts(ctx)
	return rep, err
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// alertMessage is the subject and plain text of a report, the most serious
// problems of each section first.
func alertMessage(server string, rep alertReport, summary bool) (string, string) {
	var b strings.Builder
	section := func(title string, list []panelauth.Alert) {
		if len(list) == 0 {
			return
		}
		list = slices.Clone(list)
		slices.SortStableFunc(list, func(a, b panelauth.Alert) int { return severityRank[b.Severity] - severityRank[a.Severity] })
		b.WriteString(title + ":\n")
		for _, a := range list {
			fmt.Fprintf(&b, "  [%s] %s\n", strings.ToUpper(a.Severity), a.Title)
			for _, line := range strings.Split(a.Detail, "\n") {
				if line != "" {
					b.WriteString("      " + line + "\n")
				}
			}
		}
		b.WriteString("\n")
	}
	var headline string
	if summary {
		headline = "daily summary, " + plural(len(rep.Open), "open problem", "open problems")
		if len(rep.Open) == 0 {
			b.WriteString("Nothing is wrong right now.\n\n")
		}
		section("Open", rep.Open)
		section("Solved in the last day", rep.Resolved)
	} else {
		news := len(rep.Opened) + len(rep.Worse)
		switch {
		case news > 0:
			headline = plural(news, "new problem", "new problems")
		case len(rep.Resolved) > 0 && len(rep.Open) == 0:
			headline = "all problems solved"
		case len(rep.Resolved) > 0:
			headline = plural(len(rep.Resolved), "problem solved", "problems solved")
		default:
			headline = plural(len(rep.Reminders), "problem still open", "problems still open")
		}
		section("New", rep.Opened)
		section("Worse", rep.Worse)
		section("Still open", rep.Reminders)
		section("Solved", rep.Resolved)
		fmt.Fprintf(&b, "Open now: %d. Details are in the panel under Monitoring.\n", len(rep.Open))
	}
	return "CocoPanel " + server + ": " + headline, b.String()
}

// checkAlerts runs one round: checks, records, reports, and the daily
// summary when it is due.
func (s *Server) checkAlerts(ctx context.Context, now time.Time) (alertReport, error) {
	s.alerts.run.Lock()
	defer s.alerts.run.Unlock()
	st, err := s.cfg.Auth.GetAlertSettings(ctx)
	if err != nil || !st.Enabled {
		return alertReport{}, err
	}
	conds, unknown := s.collectAlerts(ctx, st, now)
	rep, err := s.reconcileAlerts(ctx, conds, unknown, now, st)
	if err != nil {
		return rep, err
	}
	server := s.alerts.serverName()
	telegram := func(text string) error { return s.reportTelegram(ctx, st, text, now) }
	if rep.empty() {
		s.retryTelegram(ctx, st, now)
	} else {
		subject, text := alertMessage(server, rep, false)
		s.deliver(ctx, st, subject, text, alertPayload(server, "alerts", rep), telegram)
	}
	s.sendAccountAlerts(ctx, st, now)
	s.sendGuardNotices(ctx, now)
	if st.DailySummary && now.Hour() == st.SummaryHour {
		day := now.Format("2006-01-02")
		if last, _ := s.cfg.Auth.GetMeta(ctx, "alert_summary_day"); last != day {
			_ = s.cfg.Auth.SetMeta(ctx, "alert_summary_day", day)
			sum := alertReport{Open: rep.Open}
			sum.Resolved, _ = s.cfg.Auth.ResolvedAlertsSince(ctx, now.Add(-24*time.Hour).Unix())
			subject, text := alertMessage(server, sum, true)
			s.deliver(ctx, st, subject, text, alertPayload(server, "summary", sum), telegram)
		}
	}
	return rep, nil
}

func alertPayload(server, kind string, rep alertReport) map[string]any {
	list := func(a []panelauth.Alert) []panelauth.Alert {
		if a == nil {
			return []panelauth.Alert{}
		}
		return a
	}
	return map[string]any{"server": server, "kind": kind, "opened": list(rep.Opened), "worse": list(rep.Worse),
		"reminders": list(rep.Reminders), "resolved": list(rep.Resolved), "open": list(rep.Open)}
}

// RunAlerts checks the server every few minutes until ctx ends.
func (s *Server) RunAlerts(ctx context.Context) {
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := s.checkAlerts(ctx, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "alerts:", err)
		}
		s.fileChores(ctx, time.Now())
		t.Reset(alertInterval)
	}
}

// GET /api/v1/alerts[?account=NAME]: for admins, open problems, those
// solved in the last week, and how the last report was delivered.
// Resellers and users (and admins with ?account=) get their accounts'
// problems only.
func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin || r.URL.Query().Has("account") {
		s.listAccountAlerts(w, r, sess)
		return
	}
	open, err := s.cfg.Auth.OpenAlerts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read alerts")
		return
	}
	resolved, _ := s.cfg.Auth.ResolvedAlertsSince(r.Context(), time.Now().Add(-7*24*time.Hour).Unix())
	sort.SliceStable(open, func(i, j int) bool { return severityRank[open[i].Severity] > severityRank[open[j].Severity] })
	delivery, _ := s.cfg.Auth.GetMeta(r.Context(), "alert_delivery")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "open": open, "resolved": resolved,
		"delivery": json.RawMessage(orNull(delivery)), "server": s.alerts.serverName()})
}

func orNull(s string) string {
	if s == "" {
		return "null"
	}
	return s
}

// POST /api/v1/alerts/check (admin): checks now instead of waiting.
func (s *Server) handleCheckAlerts(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	rep, err := s.checkAlerts(ctx, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the check did not finish: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "open": len(rep.Open), "new": len(rep.Opened) + len(rep.Worse), "solved": len(rep.Resolved)})
}
