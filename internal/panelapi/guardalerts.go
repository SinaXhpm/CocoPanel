package panelapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Alerts from coco-guard. Each round reads the guard's incidents since the
// last round (a cursor in panel_meta survives restarts) and keeps the
// serious ones of the last hour: distributed attacks, credential stuffing,
// and bans that cover the panel. Such a problem lasts until an hour after
// its newest incident. Account owners hear of attacks on their own account
// by mail, at most once a day for each kind.

const (
	guardWindow = time.Hour
	// Events kept per alert; an alert with this many says "or more".
	maxKeyEvents   = 100
	guardNoticeGap = 24 * time.Hour
	// Owner notices per round; the rest wait for the next round.
	maxGuardNotices = 20
)

// guardWatch is panel_meta "guard_watch".
type guardWatch struct {
	// At is the second of the newest incident read and Read how many of
	// that second were read: the guard counts time in whole seconds.
	At     int64        `json:"at"`
	Read   int          `json:"read"`
	Events []guardEvent `json:"events"`
	// Told is when each "account/kind" last got a notice; Pending waits
	// for one.
	Told    map[string]int64        `json:"told"`
	Pending map[string]*guardNotice `json:"pending"`
}

// guardEvent is one serious incident of the last hour.
type guardEvent struct {
	At      int64  `json:"at"`
	Key     string `json:"key"`
	Family  string `json:"family"`
	Source  string `json:"source,omitempty"`
	Target  string `json:"target,omitempty"` // as alerts show it; "" when not shown
	Account string `json:"account,omitempty"`
	Login   bool   `json:"login,omitempty"` // the panel login tried exists
}

// guardNotice is what an owner will be told about attacks on their account.
type guardNotice struct {
	First   int64    `json:"first"`
	Sources []string `json:"sources,omitempty"`
	Targets []string `json:"targets,omitempty"`
}

func (s *Server) readGuardWatch(ctx context.Context) (guardWatch, error) {
	var w guardWatch
	raw, err := s.cfg.Auth.GetMeta(ctx, "guard_watch")
	if err != nil {
		return w, err
	}
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &w)
	}
	if w.Told == nil {
		w.Told = map[string]int64{}
	}
	if w.Pending == nil {
		w.Pending = map[string]*guardNotice{}
	}
	return w, nil
}

func (s *Server) saveGuardWatch(ctx context.Context, w guardWatch) error {
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return s.cfg.Auth.SetMeta(ctx, "guard_watch", string(raw))
}

// guardAlerts reads the guard's new incidents and raises the serious
// problems of the last hour. It returns false when it could not look; the
// guard's alerts then stay as they are.
func (s *Server) guardAlerts(ctx context.Context, now time.Time, add func(key, sev, title, detail string)) bool {
	w, err := s.readGuardWatch(ctx)
	if err != nil {
		return false
	}
	ix, err := s.loadAccountIndex(ctx)
	if err != nil {
		return false
	}
	// The first round, one after a long pause, or one after the clock went
	// back starts an hour back.
	if floor := now.Add(-guardWindow).Unix(); w.At < floor || w.At > now.Unix() {
		w.At, w.Read = max(floor, 0), 0
	}
	read := func() ([]guardIncident, error) {
		raw, err := s.guardIncidents(ctx, uint64(w.At), maxGuardIncidents)
		if err != nil {
			return nil, err
		}
		list, err := decodeList(raw)
		if err != nil {
			return nil, errors.New("malformed guard reply")
		}
		recs := make([]guardIncident, 0, len(list))
		for _, one := range list {
			var in guardIncident
			if json.Unmarshal(one, &in) == nil {
				recs = append(recs, in)
			}
		}
		return recs, nil
	}
	recs, err := read()
	if err != nil {
		recs, err = read() // once more before calling it a problem
	}
	if err != nil {
		sev, title, detail := "high", "The security guard does not answer", ""
		// Sites in under-attack mode stay closed while it does not.
		if closed := s.closedSitesTitle(ctx, ix); closed != "" {
			sev, title = "critical", title+": "+closed
			detail = "Sites in under-attack mode show every visitor \"temporarily unavailable\" until the guard answers again or the mode is turned off under Security. "
		}
		add("guard", sev, title, detail+
			"Until it answers, new password guessing is not blocked and attacks are not reported. See: systemctl status coco-guard\n"+err.Error())
		return false
	}
	var fresh []guardIncident
	fresh, w.At, w.Read = newIncidents(recs, w.At, w.Read)
	logins := map[string]bool{}
	for _, in := range fresh {
		if in.Kind != "auth" {
			continue
		}
		acct := ix.accountFor(in)
		shown := shownTarget(in, acct)
		for _, key := range guardKeys(in, acct) {
			e := guardEvent{At: in.At, Key: key, Family: in.Family, Source: in.Source, Target: shown, Account: acct}
			if key == "guard:panel-bans" && panelauth.ValidLoginName(in.Target) {
				known, seen := logins[in.Target]
				if !seen {
					_, err := s.cfg.Auth.GetUser(ctx, in.Target)
					known = err == nil
					logins[in.Target] = known
				}
				e.Login = known
			}
			w.Events = append(w.Events, e)
		}
		if acct != "" {
			w.queueNotice(acct, in, shown, now)
		}
	}
	w.prune(now)
	guardConditions(w.Events, add)
	_ = s.saveGuardWatch(ctx, w)
	return true
}

// newIncidents drops what an earlier round read: incidents before the
// cursor's second, and the first ones of that second it read. It returns
// the rest and the new cursor.
func newIncidents(recs []guardIncident, at int64, read int) ([]guardIncident, int64, int) {
	var fresh []guardIncident
	skip, newAt := read, at
	for _, in := range recs {
		newAt = max(newAt, in.At)
		switch {
		case in.At < at:
		case in.At == at && skip > 0:
			skip--
		default:
			fresh = append(fresh, in)
		}
	}
	n := 0
	for _, in := range recs {
		if in.At == newAt {
			n++
		}
	}
	if newAt == at {
		n = max(n, read)
	}
	return fresh, newAt, n
}

// guardKeys names the alerts an incident counts toward.
func guardKeys(in guardIncident, account string) []string {
	var keys []string
	switch {
	case in.Reason == "distributed-attack" && in.Family == "panel":
		keys = append(keys, "guard:attack:panel")
	case in.Reason == "distributed-attack" && account != "":
		keys = append(keys, "guard:attack:accounts")
	case in.Reason == "distributed-attack":
		keys = append(keys, "guard:attack:other")
	case in.Reason == "credential-stuffing":
		keys = append(keys, "guard:stuffing")
	}
	// Panel login offences block every port, the panel included.
	if in.Family == "panel" && in.Response != nil && in.Response.Step == "ban" {
		keys = append(keys, "guard:panel-bans")
	}
	return keys
}

// queueNotice keeps an attack on an account for its owner, unless the owner
// heard of this kind in the last day.
func (w *guardWatch) queueNotice(account string, in guardIncident, shown string, now time.Time) {
	switch in.Reason {
	case "brute-force", "credential-stuffing", "distributed-attack":
	default:
		return
	}
	key := account + "/" + in.Reason
	if now.Unix()-w.Told[key] < int64(guardNoticeGap/time.Second) {
		return
	}
	p := w.Pending[key]
	if p == nil {
		p = &guardNotice{First: in.At}
		w.Pending[key] = p
	}
	// Five of each are shown; one more means "and others".
	source := in.Source
	if in.Via == "edge" {
		source += " (Cloudflare)"
	}
	if source != "" && len(p.Sources) < 6 && !slices.Contains(p.Sources, source) {
		p.Sources = append(p.Sources, source)
	}
	if shown != "" && len(p.Targets) < 6 && !slices.Contains(p.Targets, shown) {
		p.Targets = append(p.Targets, shown)
	}
}

// prune keeps the last hour's events, the newest maxKeyEvents of each
// alert, and forgets notices older than a day.
func (w *guardWatch) prune(now time.Time) {
	cut := now.Add(-guardWindow).Unix()
	per := map[string]int{}
	var kept []guardEvent
	for i := len(w.Events) - 1; i >= 0; i-- {
		if e := w.Events[i]; e.At > cut && per[e.Key] < maxKeyEvents {
			per[e.Key]++
			kept = append(kept, e)
		}
	}
	slices.Reverse(kept)
	w.Events = kept
	day := now.Add(-guardNoticeGap).Unix()
	maps.DeleteFunc(w.Told, func(_ string, t int64) bool { return t <= day })
	maps.DeleteFunc(w.Pending, func(_ string, p *guardNotice) bool { return p.First <= day })
}

var (
	plainName  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	plainLocal = regexp.MustCompile(`^[A-Za-z0-9_+-]{1,64}$`)
)

// shownTarget is how alerts and notices show an incident's target, or "".
// Login names come from attackers, and mail apps turn text that looks like
// a web address into a link, so only an account's own names and short
// plain names are shown.
func shownTarget(in guardIncident, account string) string {
	t, name := in.Target, ""
	switch {
	case t == "" || t == "-" || len(t) >= 64:
	case in.Family == "cms-login" || in.Family == "xmlrpc":
		if account != "" {
			name = normDomain(t)
		}
	case strings.Contains(t, "@"):
		if account != "" {
			at := strings.LastIndexByte(t, '@')
			if local, dom := t[:at], normDomain(t[at+1:]); plainLocal.MatchString(local) {
				name = local + "@" + dom
			} else {
				name = "an address at " + dom
			}
		}
	case plainName.MatchString(t):
		name = t
	}
	if name == "" {
		return ""
	}
	return name + " (" + familyTitle(in.Family) + ")"
}

func familyTitle(f string) string {
	switch f {
	case "ssh", "ftp":
		return strings.ToUpper(f)
	case "cms-login":
		return "website login"
	case "xmlrpc":
		return "WordPress XML-RPC"
	}
	return f
}

// sourcesOf lists the attacking addresses of events, newest first.
func sourcesOf(ev []guardEvent) []string {
	var out []string
	for i := len(ev) - 1; i >= 0; i-- {
		if s := ev[i].Source; s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// addressCount counts the addresses of an alert's events; when the oldest
// events may have been dropped, it says "or more".
func addressCount(ev []guardEvent) string {
	n := len(sourcesOf(ev))
	if len(ev) >= maxKeyEvents {
		return fmt.Sprintf("%d or more addresses", n)
	}
	return plural(n, "address", "addresses")
}

// targetText lists the targets of events, newest first, at most five.
func targetText(ev []guardEvent) string {
	var names []string
	more := false
	for i := len(ev) - 1; i >= 0; i-- {
		switch t := ev[i].Target; {
		case t == "":
			more = true
		case slices.Contains(names, t):
		case len(names) == 5:
			more = true
		default:
			names = append(names, t)
		}
	}
	switch {
	case len(names) == 0:
		return "names shown only under Security"
	case more:
		return strings.Join(names, ", ") + " and others"
	}
	return strings.Join(names, ", ")
}

func stoppedText(ev []guardEvent) string {
	if len(sourcesOf(ev)) > 0 {
		return "The guard stopped " + addressCount(ev) + " in the last hour."
	}
	return "The guard is stricter with these logins while the attack lasts."
}

func eventsWhere(ev []guardEvent, keep func(guardEvent) bool) []guardEvent {
	return slices.DeleteFunc(slices.Clone(ev), func(e guardEvent) bool { return !keep(e) })
}

// guardConditions turns the last hour's serious incidents into alerts.
func guardConditions(events []guardEvent, add func(key, sev, title, detail string)) {
	by := map[string][]guardEvent{}
	for _, e := range events {
		by[e.Key] = append(by[e.Key], e)
	}
	if ev := by["guard:attack:panel"]; len(ev) > 0 {
		add("guard:attack:panel", "critical", "The panel's logins are under a distributed attack",
			"Logins tried: "+targetText(ev)+".\n"+stoppedText(ev)+"\n"+
				"Blocks for panel logins cover every port, the panel included, and the guard blocks sooner during an attack: "+
				"a customer who mistypes a password now may be locked out. Lift such blocks under Security.")
	}
	if ev := by["guard:attack:accounts"]; len(ev) > 0 {
		var accounts []string
		for i := len(ev) - 1; i >= 0; i-- {
			if !slices.Contains(accounts, ev[i].Account) {
				accounts = append(accounts, ev[i].Account)
			}
		}
		title := "Account " + accounts[0] + " is under a distributed attack"
		switch {
		case len(ev) >= maxKeyEvents:
			title = fmt.Sprintf("%d or more accounts are under a distributed attack", len(accounts))
		case len(accounts) > 1:
			title = fmt.Sprintf("%d accounts are under a distributed attack", len(accounts))
		}
		var lines []string
		for i, a := range accounts {
			if i == 10 {
				lines = append(lines, fmt.Sprintf("and %d more accounts", len(accounts)-i))
				break
			}
			lines = append(lines, a+": "+targetText(eventsWhere(ev, func(e guardEvent) bool { return e.Account == a })))
		}
		add("guard:attack:accounts", "high", title, strings.Join(lines, "\n")+"\n"+stoppedText(ev)+
			" Owners with a contact address get a notice, at most once a day.")
	}
	if ev := by["guard:attack:other"]; len(ev) > 0 {
		add("guard:attack:other", "warning", "Distributed login attacks on names that belong to no account",
			"Tried: "+targetText(ev)+".\n"+stoppedText(ev))
	}
	if ev := by["guard:stuffing"]; len(ev) > 0 {
		var services []string
		sev, panel := "warning", ""
		for _, e := range ev {
			if t := familyTitle(e.Family); !slices.Contains(services, t) {
				services = append(services, t)
			}
			if e.Family == "panel" {
				sev, panel = "high", " Some tried panel logins."
			}
		}
		slices.Sort(services)
		add("guard:stuffing", sev, addressCount(ev)+" tried many login names in the last hour",
			"Services: "+strings.Join(services, ", ")+". The guard stopped them."+panel+
				" Such addresses try leaked passwords on many names; logins whose password is also used elsewhere are at risk.")
	}
	if ev := by["guard:panel-bans"]; len(ev) > 0 {
		srcs := sourcesOf(ev)
		sev := "warning"
		if slices.ContainsFunc(ev, func(e guardEvent) bool { return e.Login }) {
			sev = "high"
		}
		var lines []string
		for i, src := range srcs {
			if i == 10 {
				lines = append(lines, fmt.Sprintf("and %d more", len(srcs)-i))
				break
			}
			mine := eventsWhere(ev, func(e guardEvent) bool { return e.Source == src })
			line := src + " tried " + targetText(mine)
			if slices.ContainsFunc(mine, func(e guardEvent) bool { return e.Login }) {
				line += ", a login that exists here"
			}
			lines = append(lines, line)
		}
		add("guard:panel-bans", sev, "The guard blocked "+addressCount(ev)+" from the panel and every other service in the last hour",
			strings.Join(lines, "\n")+"\nIf one of them is a customer who mistyped a password, lift the block under Security.")
	}
}

// sendGuardNotices mails owners about attacks on their accounts, oldest
// first, at most maxGuardNotices a round.
func (s *Server) sendGuardNotices(ctx context.Context, now time.Time) {
	w, err := s.readGuardWatch(ctx)
	if err != nil || len(w.Pending) == 0 {
		return
	}
	keys := slices.SortedFunc(maps.Keys(w.Pending), func(a, b string) int {
		return cmp.Or(cmp.Compare(w.Pending[a].First, w.Pending[b].First), strings.Compare(a, b))
	})
	type notice struct {
		to            panelauth.UserInfo
		subject, text string
	}
	var batch []notice
	for _, key := range keys {
		if len(batch) == maxGuardNotices {
			break
		}
		p := w.Pending[key]
		delete(w.Pending, key)
		w.Told[key] = now.Unix()
		account, kind, _ := strings.Cut(key, "/")
		u, err := s.cfg.Auth.GetUser(ctx, account)
		if err != nil || u.Email == "" {
			continue
		}
		title, text := guardNoticeText(account, kind, p)
		batch = append(batch, notice{u, "Your hosting account " + account + ": " + title, text})
	}
	// Saved first: a notice may get lost, but none goes out twice.
	if s.saveGuardWatch(ctx, w) != nil {
		return
	}
	for _, n := range batch {
		_ = s.sendMailTo(ctx, n.to, n.subject, n.text)
	}
}

// firstFive joins a list, with "and others" after the fifth.
func firstFive(list []string) string {
	if len(list) > 5 {
		return strings.Join(list[:5], ", ") + " and others"
	}
	return strings.Join(list, ", ")
}

// guardNoticeText is the notice to an account's owner.
func guardNoticeText(account, kind string, p *guardNotice) (string, string) {
	title := "Password guessing on its logins was stopped"
	what := "Someone tried to guess passwords of your account's logins, and this server's security guard stopped them."
	switch kind {
	case "credential-stuffing":
		title = "An address trying many login names was stopped"
		what = "An address tried many different login names on your account, as is done with lists of stolen passwords, and this server's security guard stopped it."
	case "distributed-attack":
		title = "Many addresses attacked its logins at once"
		what = "Many addresses at once tried to guess passwords of your account's logins. This server's security guard is stricter with them while the attack lasts."
	}
	var b strings.Builder
	b.WriteString(title + ".\n\n" + what + "\n\n")
	if len(p.Targets) > 0 {
		b.WriteString("Attacked: " + firstFive(p.Targets) + "\n")
	}
	if len(p.Sources) > 0 {
		b.WriteString("From: " + firstFive(p.Sources) + "\n")
	}
	b.WriteString("First seen: " + time.Unix(p.First, 0).UTC().Format("2006-01-02 15:04") + " UTC\n\n" +
		"Nothing needs to be done about the attack itself. Keep these passwords long and used nowhere else, " +
		"and turn on two-factor authentication where you can. If one of the addresses is yours, for example " +
		"a mail app with an old password, sign in to the panel and lift the block on your address under Security, " +
		"or ask your hosting provider.\n\n" +
		"You get at most one message like this a day.\n\n" +
		"This is about your hosting account " + account + ".")
	return title, b.String()
}
