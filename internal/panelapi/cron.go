package panelapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Cron jobs, as in cPanel: a schedule as crontab writes it and a command
// line. The agent runs each job as a systemd timer inside the account's
// limits. "php" is the account's PHP, "~" the home, and what would only hide
// the output (> /dev/null 2>&1) is dropped, because the output is kept for
// the owner. A line that needs a shell (pipes, &&, $HOME) runs in one.

type cronJob struct {
	Name     string `json:"name"`
	Schedule string `json:"schedule"`
	When     string `json:"when,omitempty"` // the schedule in words
	Command  string `json:"command"`
	// What the server knows about it; times are Unix seconds.
	Running  bool  `json:"running"`
	LastRun  int64 `json:"last_run,omitempty"`
	LastOK   *bool `json:"last_ok,omitempty"`
	ExitCode *int  `json:"exit_code,omitempty"`
	NextRun  int64 `json:"next_run,omitempty"`
}

// cronExamples are schedules to choose from.
var cronExamples = []settingChoice{
	{"*/5 * * * *", "Every 5 minutes"}, {"*/15 * * * *", "Every 15 minutes"}, {"0 * * * *", "Every hour"},
	{"0 3 * * *", "Every day at 03:00"}, {"0 3 * * 0", "Every Sunday at 03:00"}, {"0 3 1 * *", "On the first of every month at 03:00"},
}

// quoteArg writes an argument as it would be typed.
func quoteArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"'\\|&;<>()$`*?[]#~") {
		return a
	}
	return `"` + a + `"`
}

const shellProgram = "/usr/bin/bash"

func cronLine(j agentclient.CronJobSpec) string {
	if j.Command == shellProgram && len(j.Args) == 2 && j.Args[0] == "-c" {
		return j.Args[1]
	}
	parts := []string{quoteArg(j.Command)}
	for _, a := range j.Args {
		parts = append(parts, quoteArg(a))
	}
	return strings.Join(parts, " ")
}

var weekdayNames = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}

// scheduleText puts the common schedules into words; "" for the others.
func scheduleText(s string) string {
	for _, e := range cronExamples {
		if e.Value == s {
			return e.Title
		}
	}
	f := strings.Fields(s)
	if len(f) != 5 || f[3] != "*" {
		return ""
	}
	minute, errM := strconv.Atoi(f[0])
	hour, errH := strconv.Atoi(f[1])
	every := strings.TrimPrefix(f[0], "*/")
	switch {
	case f[0] == "*" && f[1] == "*" && f[2] == "*" && f[4] == "*":
		return "Every minute"
	case every != f[0] && f[1] == "*" && f[2] == "*" && f[4] == "*":
		return "Every " + every + " minutes"
	case errM == nil && f[1] == "*" && f[2] == "*" && f[4] == "*":
		return fmt.Sprintf("Every hour at minute %d", minute)
	case errM != nil || errH != nil:
		return ""
	}
	at := fmt.Sprintf(" at %02d:%02d", hour, minute)
	switch {
	case f[2] == "*" && f[4] == "*":
		return "Every day" + at
	case f[2] == "*":
		if d, err := strconv.Atoi(f[4]); err == nil && d >= 0 && d < len(weekdayNames) {
			return "Every " + weekdayNames[d] + at
		}
	case f[4] == "*":
		if d, err := strconv.Atoi(f[2]); err == nil {
			return fmt.Sprintf("On day %d of every month%s", d, at)
		}
	}
	return ""
}

// quiet matches what crontab lines end with to send no mail.
var quiet = regexp.MustCompile(`\s*(?:(?:[12&]?>>?\s*/dev/null|[12]>&[12])\s*)+$`)

var errNeedsShell = errors.New("the line needs a shell")

// phpInLine finds PHP where a shell line starts a program.
var phpInLine = regexp.MustCompile(`((?:^|&&|[;|&(])\s*)((?:/[a-z0-9/._-]*/)?(?:ea-|alt-)?php-?(?:cli)?([0-9.]*))(\s)`)

// splitCommand takes a command line apart the way a shell does.
func splitCommand(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	open, quote := false, byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == '\'':
			word.WriteByte(c)
		case c == '\\' && i+1 < len(line) && (quote == 0 || strings.IndexByte("\"\\", line[i+1]) >= 0):
			i++
			word.WriteByte(line[i])
			open = true
		case c == '$' || c == '`':
			return nil, errNeedsShell
		case quote != 0:
			word.WriteByte(c)
		case c == '"' || c == '\'':
			quote, open = c, true
		case c == ' ' || c == '\t':
			if open || word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
				open = false
			}
		case strings.IndexByte("|&;<>()", c) >= 0:
			return nil, errNeedsShell
		default:
			word.WriteByte(c)
		}
	}
	if quote != 0 {
		return nil, errors.New("a quotation mark in the command is not closed")
	}
	if open || word.Len() > 0 {
		words = append(words, word.String())
	}
	return words, nil
}

// phpProgram matches PHP under the names other panels use, such as
// /usr/local/bin/ea-php81 and /opt/cpanel/ea-php81/root/usr/bin/php.
var phpProgram = regexp.MustCompile(`^(?:/[a-z0-9/._-]*/)?(?:ea-|lsphp|alt-)?php-?(?:cli)?([0-9.]*)(?:-cli)?$`)

// findProgram looks a program up where they are; tests replace it.
var findProgram = func(name string) string {
	for _, dir := range []string{"/usr/local/bin/", "/usr/bin/", "/bin/"} {
		if info, err := os.Stat(dir + name); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return dir + name
		}
	}
	return ""
}

// cronCommand turns a command line into a program and its arguments.
func cronCommand(line, home, php string, versions []string) (string, []string, error) {
	line = strings.TrimSpace(quiet.ReplaceAllString(line, ""))
	words, err := splitCommand(line)
	if errors.Is(err, errNeedsShell) {
		line = phpInLine.ReplaceAllStringFunc(line, func(m string) string {
			p := phpInLine.FindStringSubmatch(m)
			if slices.Contains(versions, p[3]) {
				return p[1] + "/usr/bin/php" + p[3] + p[4]
			}
			return p[1] + "/usr/bin/php" + php + p[4]
		})
		return shellProgram, []string{"-c", strings.ReplaceAll(line, `\%`, "%")}, nil
	}
	if err != nil {
		return "", nil, err
	}
	if len(words) == 0 {
		return "", nil, errors.New("give the command the job runs, such as: php public_html/cron.php")
	}
	for i, w := range words {
		if w == "~" || strings.HasPrefix(w, "~/") {
			words[i] = home + strings.TrimPrefix(w, "~")
		}
	}
	name, args := words[0], words[1:]
	if strings.HasSuffix(name, ".php") {
		name, args = "php", words // a script on its own
	}
	if m := phpProgram.FindStringSubmatch(name); m != nil {
		version := php
		if slices.Contains(versions, m[1]) {
			version = m[1]
		}
		if version == "" {
			return "", nil, errors.New("this server has no PHP")
		}
		return "/usr/bin/php" + version, args, nil
	}
	if !strings.Contains(name, "/") {
		found := findProgram(name)
		if found == "" {
			return "", nil, fmt.Errorf("there is no program %q on this server; give its whole path if it is in your home", name)
		}
		return found, args, nil
	}
	if !strings.HasPrefix(name, "/") {
		name = path.Join(home, name)
	}
	return path.Clean(name), args, nil
}

var notName = regexp.MustCompile(`[^a-z0-9]+`)

// cronName names a job after what it runs.
func cronName(command string, args []string, taken func(string) bool) string {
	base := path.Base(command)
	if len(args) > 0 && strings.Contains(args[0], ".") && !strings.HasPrefix(args[0], "-") {
		base = path.Base(args[0])
	}
	base = strings.TrimSuffix(base, path.Ext(base))
	base = strings.Trim(notName.ReplaceAllString(strings.ToLower(base), "-"), "-")
	if base == "" {
		base = "job"
	}
	base = strings.Trim(base[:min(len(base), 24)], "-")
	name := base
	for i := 2; taken(name); i++ {
		name = base + "-" + strconv.Itoa(i)
	}
	return name
}

func (s *Server) cronAction(r *http.Request, acct panelauth.ManagedAccount, verb, name string) (json.RawMessage, error) {
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.CronActionRequest{Action: "cron-action", Account: acct.Account, Owner: acct.Owner, Verb: verb, Name: name, Generation: acct.Gen})
	return resp.Details, err
}

func (s *Server) writeCron(w http.ResponseWriter, r *http.Request, acct panelauth.ManagedAccount, d *accountDetails, extra map[string]any) {
	state := map[string]cronJob{}
	if len(d.Cron) > 0 {
		var st struct {
			Jobs []cronJob `json:"jobs"`
		}
		// Without it the jobs are still worth showing.
		if raw, err := s.cronAction(r, acct, "status", ""); err == nil && json.Unmarshal(raw, &st) == nil {
			for _, j := range st.Jobs {
				state[j.Name] = j
			}
		}
	}
	jobs := []cronJob{}
	for _, j := range d.Cron {
		view := state[j.Name]
		view.Name, view.Schedule, view.When, view.Command = j.Name, j.Schedule, scheduleText(j.Schedule), cronLine(j)
		jobs = append(jobs, view)
	}
	out := map[string]any{"ok": true, "jobs": jobs, "max": d.Limits.MaxCronJobs, "home": d.home(acct.Account), "php": "/usr/bin/php" + d.phpVersion(), "examples": cronExamples}
	for k, v := range extra {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/cron?account=: the jobs, when each last ran and runs next.
func (s *Server) handleListCron(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, d, ok := s.ownAccount(w, r, sess, r.URL.Query().Get("account"))
	if ok {
		s.writeCron(w, r, acct, &d, nil)
	}
}

// GET /api/v1/cron/log?account=&name=: what a job printed lately.
func (s *Server) handleCronLog(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	raw, err := s.cronAction(r, acct, "log", r.URL.Query().Get("name"))
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	var out struct {
		Lines []string `json:"lines"`
	}
	_ = json.Unmarshal(raw, &out)
	if out.Lines == nil {
		out.Lines = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "lines": out.Lines})
}

// POST /api/v1/cron {account, op, name, schedule, command, rename}. op is
// add, change, delete or run (now). The name may be left out when adding.
func (s *Server) handleCronAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string  `json:"account"`
		Op       string  `json:"op"`
		Name     string  `json:"name"`
		Schedule *string `json:"schedule"`
		Command  *string `json:"command"`
		Rename   string  `json:"rename"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	if !slices.Contains([]string{"add", "change", "delete", "run"}, body.Op) {
		writeErr(w, http.StatusBadRequest, "op must be add, change, delete or run")
		return
	}
	// One change at a time: each sends the whole list.
	defer s.lists.lock("cron:" + body.Account)()
	acct, d, ok := s.ownAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	at := slices.IndexFunc(d.Cron, func(j agentclient.CronJobSpec) bool { return j.Name == body.Name })
	if body.Op != "add" && at < 0 {
		writeErr(w, http.StatusNotFound, "there is no cron job with this name")
		return
	}
	if body.Op == "run" {
		_, err := s.cronAction(r, acct, "run", body.Name)
		s.auditResult(r, sess, "cron-run", acct.Account+": "+body.Name, err)
		if err != nil {
			writeAgentErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note": "the job is running; its output is at GET /api/v1/cron/log"})
		return
	}

	jobs := slices.Clone(d.Cron)
	name := body.Name
	if body.Op == "delete" {
		jobs = slices.Delete(jobs, at, at+1)
	} else {
		job := agentclient.CronJobSpec{Name: name}
		if at >= 0 && body.Op == "change" {
			job = jobs[at]
		}
		if body.Op == "add" && (body.Schedule == nil || body.Command == nil) {
			writeErr(w, http.StatusBadRequest, "give a schedule, such as */15 * * * *, and a command, such as php public_html/cron.php")
			return
		}
		if body.Schedule != nil {
			job.Schedule = strings.Join(strings.Fields(*body.Schedule), " ")
		}
		if body.Command != nil {
			var err error
			if job.Command, job.Args, err = cronCommand(*body.Command, d.home(acct.Account), d.phpVersion(), d.PHPVersions); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if body.Op == "change" && body.Rename != "" {
			job.Name = body.Rename
		}
		taken := func(n string) bool {
			return slices.ContainsFunc(jobs, func(j agentclient.CronJobSpec) bool { return j.Name == n && (at < 0 || j.Name != jobs[at].Name) })
		}
		if job.Name == "" {
			job.Name = cronName(job.Command, job.Args, taken)
		} else if taken(job.Name) || body.Op == "add" && at >= 0 {
			writeErr(w, http.StatusConflict, "there is already a cron job with this name")
			return
		}
		name = job.Name
		if body.Op == "add" {
			jobs = append(jobs, job)
		} else {
			jobs[at] = job
		}
	}
	err := s.applyAccountChange(r.Context(), acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ConfigureCronRequest{Action: "configure-cron", Account: a.Account, Owner: a.Owner, Jobs: jobs, Generation: gen}
	})
	s.auditResult(r, sess, "cron-"+body.Op, acct.Account+": "+name, err)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	d.Cron = jobs
	s.writeCron(w, r, acct, &d, map[string]any{"name": name})
}
