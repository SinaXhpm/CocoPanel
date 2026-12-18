package panelapi

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Alerts for account owners and resellers. A problem of one account (its
// disk space and monthly traffic, its domains' certificates and DS
// records, its own login's API tokens) carries the account's name; the
// server's own problems carry none and stay with the admins. Who sees an
// account's problems is worked out each time from the accounts as they are
// then: the account's own login, and the reseller that owns the account.
// An account moved to another reseller is the new reseller's at once; a
// terminated account's problems go back to the admins alone.
//
// Each round, every such login with a contact address that did not turn
// these mails off gets at most one mail: what is new to it, worse, still
// open after the reminder time, or solved since it was told. What it was
// told is saved before the mail goes, so a mail may get lost (the next
// reminder repeats it) but none goes twice. A login gets at most
// alertMailsPerHour mails; what does not fit waits for a later round.

const (
	alertMailsPerHour = 3
	// Logins mailed per round; the others wait for the next round.
	maxAlertMailsPerRound = 20
	// Problems one mail shows; more are only counted.
	maxAlertMailItems = 20
	// alertNoticesMeta is when owners and resellers were first told about
	// alerts. Problems open before then are not news to them: they hear of
	// them with the next reminder.
	alertNoticesMeta = "alert_notices_from"
)

// owns tells whether a problem may be an account's own: the account
// exists, and a domain's problem is about one of its domains that no other
// account lists.
func (ix accountIndex) owns(account, domain string) bool {
	if _, ok := ix.accounts[account]; !ok || account == "" {
		return false
	}
	return domain == "" || ix.domains[normDomain(domain)] == account
}

// alertSees tells whether login u hears of account acct's problems: the
// account's own login and its reseller do. Admins have every alert anyway.
func alertSees(u panelauth.UserInfo, acct panelauth.ManagedAccount) bool {
	if u.Role != panelauth.RoleUser && u.Role != panelauth.RoleReseller {
		return false
	}
	return canManageAccount(panelauth.Session{Username: u.Username, Role: u.Role, Owner: u.Owner}, acct)
}

// hiddenRune: control, format (bidi and zero-width) and line or paragraph
// separator characters, which can hide or reorder text in a mail or page.
func hiddenRune(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
}

// cleanName drops hidden characters from a domain or account name.
func cleanName(s string) string {
	return strings.Map(func(r rune) rune {
		if hiddenRune(r) {
			return -1
		}
		return r
	}, s)
}

// cleanLine makes one line of text from elsewhere, such as a CA's error:
// tabs and line breaks become spaces, other hidden characters go.
func cleanLine(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029':
			return ' '
		case hiddenRune(r):
			return -1
		}
		return r
	}, s)
}

// mailSubject is a subject the agent takes: one line of printable ASCII,
// 1 to 200 bytes. Hidden characters go; others outside ASCII become '?'.
func mailSubject(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, cleanLine(s)))
	if len(s) > 200 {
		s = s[:197] + "..."
	}
	if s == "" {
		s = "A problem in your hosting account"
	}
	return s
}

// cutText shortens s to at most n bytes, on a character boundary.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// alertItem is one thing to tell a login about an alert: new, worse,
// still open or solved.
type alertItem struct {
	kind string
	a    panelauth.Alert
}

var (
	itemOrder = map[string]int{"new": 0, "worse": 1, "open": 2, "solved": 3}
	itemHead  = map[string]string{"new": "New", "worse": "Worse", "open": "Still open", "solved": "Solved"}
)

// alertLetter is a login's mail of one round, and what it tells.
type alertLetter struct {
	u      panelauth.UserInfo
	items  []alertItem
	set    []panelauth.AlertNotice // told now
	solved []int64                 // told solved, then forgotten
	open   int                     // the open problems the login sees
}

func (l *alertLetter) tell(kind string, a panelauth.Alert, now int64) {
	l.items = append(l.items, alertItem{kind, a})
	l.set = append(l.set, panelauth.AlertNotice{AlertID: a.ID, Severity: a.Severity, ToldAt: now})
}

// since is when the oldest thing in the letter happened.
func (l alertLetter) since() int64 {
	var first int64
	for i, it := range l.items {
		at := it.a.OpenedAt
		if it.kind == "solved" {
			at = it.a.ResolvedAt
		}
		if i == 0 || at < first {
			first = at
		}
	}
	return first
}

// sendAccountAlerts mails owners and resellers what changed in their
// accounts' problems since they were last told, oldest news first.
func (s *Server) sendAccountAlerts(ctx context.Context, st panelauth.AlertSettings, now time.Time) {
	auth := s.cfg.Auth
	open, err := auth.OpenAlerts(ctx)
	if err != nil {
		return
	}
	solved, err := auth.NoticedSolvedAlerts(ctx)
	if err != nil {
		return
	}
	notices, err := auth.AlertNotices(ctx)
	if err != nil {
		return
	}
	accts, err := auth.ListManagedAccounts(ctx, panelauth.RoleAdmin, "")
	if err != nil {
		return
	}
	users, err := auth.ListUsers(ctx, "")
	if err != nil {
		return
	}
	from, err := auth.GetMeta(ctx, alertNoticesMeta)
	if err != nil {
		return
	}
	t, seeding := now.Unix(), from == ""
	byAcct := make(map[string]panelauth.ManagedAccount, len(accts))
	for _, a := range accts {
		byAcct[a.Account] = a
	}
	byID := map[int64]panelauth.Alert{}
	for _, a := range slices.Concat(open, solved) {
		byID[a.ID] = a
	}
	told := map[string]map[int64]panelauth.AlertNotice{}
	for _, n := range notices {
		if told[n.Username] == nil {
			told[n.Username] = map[int64]panelauth.AlertNotice{}
		}
		told[n.Username][n.AlertID] = n
	}
	sees := func(u panelauth.UserInfo, a panelauth.Alert) bool {
		acct, ok := byAcct[a.Account]
		return a.Account != "" && ok && alertSees(u, acct)
	}
	var letters []alertLetter
	for _, u := range users {
		mine := told[u.Username]
		// A login that gets no mail keeps no notices: once it gets mail
		// again, its first one lists what is open then.
		mailable := u.Email != "" && u.AlertMail
		l := alertLetter{u: u}
		var quiet []panelauth.AlertNotice
		var drop []int64
		for _, a := range open {
			if !sees(u, a) {
				continue
			}
			l.open++
			n, had := mine[a.ID]
			switch {
			case !mailable:
			case !had && seeding && a.OpenedAt < t:
				quiet = append(quiet, panelauth.AlertNotice{AlertID: a.ID, Severity: a.Severity, ToldAt: a.LastNotified})
			case !had:
				l.tell("new", a, t)
			case severityRank[a.Severity] > severityRank[n.Severity]:
				l.tell("worse", a, t)
			case st.ReminderHours > 0 && t-n.ToldAt >= int64(st.ReminderHours)*3600:
				l.tell("open", a, t)
			case severityRank[a.Severity] < severityRank[n.Severity]:
				// Kept as it is now, so rising again counts as worse.
				n.Severity = a.Severity
				quiet = append(quiet, n)
			}
		}
		for _, id := range slices.Sorted(maps.Keys(mine)) {
			a, ok := byID[id]
			switch {
			case !mailable || !ok || !sees(u, a):
				drop = append(drop, id)
			case a.ResolvedAt > 0:
				l.items = append(l.items, alertItem{"solved", a})
				l.solved = append(l.solved, id)
			}
		}
		if len(quiet)+len(drop) > 0 {
			_ = auth.SaveAlertNotices(ctx, u.Username, quiet, drop, 0)
		}
		if len(l.items) > 0 {
			letters = append(letters, l)
		}
	}
	if seeding {
		_ = auth.SetMeta(ctx, alertNoticesMeta, strconv.FormatInt(t, 10))
	}
	slices.SortStableFunc(letters, func(a, b alertLetter) int {
		return cmp.Or(cmp.Compare(a.since(), b.since()), strings.Compare(a.u.Username, b.u.Username))
	})
	sent := 0
	for _, l := range letters {
		if sent == maxAlertMailsPerRound {
			break
		}
		if n, err := auth.AlertMailsSince(ctx, l.u.Username, t-3600); err != nil || n >= alertMailsPerHour {
			continue
		}
		subject, text := s.alertLetterText(l)
		// Saved first: a mail may get lost, but none goes out twice.
		if auth.SaveAlertNotices(ctx, l.u.Username, l.set, l.solved, t) != nil {
			continue
		}
		sent++
		result := "sent"
		if err := s.sendMailTo(ctx, []string{l.u.Email}, subject, text); err != nil {
			result = "failed"
		}
		_ = auth.AppendAudit(ctx, "system", "system", "alert-mail", l.u.Username, "", result)
	}
}

// alertLetterText is the subject and text of a login's mail: an account's
// owner reads its own words, a reseller the staff's with the account.
func (s *Server) alertLetterText(l alertLetter) (string, string) {
	owner := l.u.Role == panelauth.RoleUser
	words := func(a panelauth.Alert) (string, string) {
		if owner && a.OwnerTitle != "" {
			return a.OwnerTitle, a.OwnerDetail
		}
		return a.Title, a.Detail
	}
	items := slices.Clone(l.items)
	slices.SortStableFunc(items, func(x, y alertItem) int {
		return cmp.Or(cmp.Compare(itemOrder[x.kind], itemOrder[y.kind]),
			cmp.Compare(severityRank[y.a.Severity], severityRank[x.a.Severity]),
			cmp.Compare(x.a.OpenedAt, y.a.OpenedAt), cmp.Compare(x.a.ID, y.a.ID))
	})
	var b strings.Builder
	kind := ""
	for i, it := range items {
		if i == maxAlertMailItems {
			fmt.Fprintf(&b, "\nAnd %d more; the panel shows them all under Monitoring.\n", len(items)-i)
			break
		}
		if it.kind != kind {
			if kind != "" {
				b.WriteString("\n")
			}
			kind = it.kind
			b.WriteString(itemHead[kind] + ":\n")
		}
		title, detail := words(it.a)
		fmt.Fprintf(&b, "  [%s] %s\n", strings.ToUpper(it.a.Severity), cutText(cleanLine(title), 300))
		if it.kind != "solved" {
			for _, line := range strings.Split(detail, "\n") {
				if line = strings.TrimSpace(cleanLine(line)); line != "" {
					b.WriteString("      " + cutText(line, 600) + "\n")
				}
			}
		}
		if !owner {
			b.WriteString("      Account: " + cleanName(it.a.Account) + "\n")
		}
	}
	b.WriteString("\n")
	if l.open == 0 {
		b.WriteString("Nothing is open now.\n")
	} else {
		fmt.Fprintf(&b, "Open now: %d. Sign in to the panel and open Monitoring for the details.\n", l.open)
	}
	b.WriteString("To stop these mails, sign in and turn off \"Email me about these problems\" under Monitoring.\n\n")
	if owner {
		b.WriteString("This is about your hosting account " + cleanName(l.u.Username) + ".")
	} else {
		b.WriteString("This is about the hosting accounts you manage on " + cleanName(s.alerts.serverName()) + ".")
	}

	var subject string
	if len(items) == 1 {
		subject, _ = words(items[0].a)
		switch items[0].kind {
		case "open":
			subject = "Still open: " + subject
		case "solved":
			subject = "Solved: " + subject
		}
	} else {
		news, fixed := 0, 0
		for _, it := range items {
			switch it.kind {
			case "new", "worse":
				news++
			case "solved":
				fixed++
			}
		}
		var head string
		switch {
		case news > 0:
			head = plural(news, "new problem", "new problems")
		case fixed > 0 && l.open == 0:
			head = "all problems solved"
		case fixed > 0:
			head = plural(fixed, "problem solved", "problems solved")
		default:
			head = plural(len(items), "problem still open", "problems still open")
		}
		subject = "Your hosting accounts: " + head
		if owner {
			subject = "Your hosting account " + cleanName(l.u.Username) + ": " + head
		}
	}
	return mailSubject(subject), cutText(b.String(), 60<<10)
}

// alertView is an alert as a reseller or an account's owner sees it.
type alertView struct {
	ID         int64  `json:"id"`
	Key        string `json:"key"`
	Account    string `json:"account"`
	Severity   string `json:"severity"`
	Title      string `json:"title"`
	Detail     string `json:"detail,omitempty"`
	OpenedAt   int64  `json:"opened_at"`
	ResolvedAt int64  `json:"resolved_at,omitempty"`
}

// listAccountAlerts answers GET /api/v1/alerts for resellers and users,
// and for admins with ?account=: the problems of the caller's accounts,
// open and solved in the last week, in the owner's own words for an
// account's login, and whether the caller gets mail about them.
func (s *Server) listAccountAlerts(w http.ResponseWriter, r *http.Request, sess panelauth.Session) {
	ctx := r.Context()
	only := ""
	if q := r.URL.Query(); q.Has("account") {
		name := q.Get("account")
		if !panelauth.ValidLoginName(name) {
			writeErr(w, http.StatusBadRequest, "invalid account name")
			return
		}
		acct, ok := s.managedAccountFor(w, r, sess, name)
		if !ok {
			return
		}
		only = acct.Account
	}
	accts, err := s.cfg.Auth.ListManagedAccounts(ctx, sess.Role, scopeFilterForSession(sess))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read accounts")
		return
	}
	mine := map[string]bool{}
	var names []string
	for _, a := range accts {
		if (only == "" || a.Account == only) && canManageAccount(sess, a) {
			mine[a.Account] = true
			names = append(names, a.Account)
		}
	}
	open, err := s.cfg.Auth.OpenAlerts(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read alerts")
		return
	}
	resolved, err := s.cfg.Auth.ResolvedAccountAlertsSince(ctx, time.Now().Add(-7*24*time.Hour).Unix(), names)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read alerts")
		return
	}
	owner := sess.Role == panelauth.RoleUser
	view := func(list []panelauth.Alert) []alertView {
		out := []alertView{}
		for _, a := range list {
			// The server's own problems have no account: they are the
			// admins' alone.
			if a.Account == "" || !mine[a.Account] {
				continue
			}
			v := alertView{ID: a.ID, Key: a.Key, Account: a.Account, Severity: a.Severity, Title: a.Title, Detail: a.Detail,
				OpenedAt: a.OpenedAt, ResolvedAt: a.ResolvedAt}
			if owner && a.OwnerTitle != "" {
				v.Title, v.Detail = a.OwnerTitle, a.OwnerDetail
			}
			out = append(out, v)
		}
		return out
	}
	openView := view(open)
	slices.SortStableFunc(openView, func(x, y alertView) int { return cmp.Compare(severityRank[y.Severity], severityRank[x.Severity]) })
	out := map[string]any{"ok": true, "open": openView, "resolved": view(resolved)}
	if sess.Role != panelauth.RoleAdmin {
		if u, err := s.cfg.Auth.GetUser(ctx, sess.Username); err == nil {
			out["mail"] = map[string]any{"enabled": u.AlertMail, "email": u.Email}
		}
		// While the admins have alerts off, nothing is checked or mailed;
		// reminders come at the admins' interval.
		if st, err := s.cfg.Auth.GetAlertSettings(ctx); err == nil {
			out["checking"], out["reminder_hours"] = st.Enabled, st.ReminderHours
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/alerts/mail {enabled} (resellers and users): whether your
// own login gets mail about its accounts' problems. Admins get alerts
// where the alert settings say.
func (s *Server) handleSetAlertMail(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role == panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admins get alerts where the alert settings say")
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, 1<<10, &body); err != nil || body.Enabled == nil {
		writeErr(w, http.StatusBadRequest, `send {"enabled": true} or {"enabled": false}`)
		return
	}
	if err := s.cfg.Auth.SetAlertMail(r.Context(), sess.Username, *body.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the setting")
		return
	}
	state := "off"
	if *body.Enabled {
		state = "on"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "alert-mail-setting", sess.Username, peerIP(r).String(), state)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": *body.Enabled})
}
