package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Alerts from the security guard, and who an alert belongs to.
//
// A single address trying one password after another is stopped by a ban and
// is not worth an alert. The guard also recognises the case a ban does not
// stop: many addresses at once against one login or one site. It then tightens
// its own threshold for that target, and the panel turns that into a problem
// the admin and the account's owner hear about, because whoever holds the
// login is the only one who can change the password behind it.
//
// Most problems are the server's own and belong to the admin. The rest belong
// to one account, which is read out of the alert's key here, so the mail and
// the panel's own list agree on whose a problem is.

// guardFamily says, in the words of the account, which login is being tried.
var guardFamily = map[string]string{
	"ssh":       "the SSH and SFTP login",
	"mail":      "the mailbox login",
	"ftp":       "the FTP login",
	"webmail":   "the webmail login",
	"panel":     "the panel login",
	"cms-login": "the website login",
	"xmlrpc":    "the website's XML-RPC interface",
}

// safeLabel keeps a name the guard printed to printable ASCII of at most 64
// characters. The guard already does this, and does it again here, because
// the name reaches an alert key, a panel listing and a mail subject.
func safeLabel(s string) string { return safeCut(s, 64) }

// safeCut keeps text another program printed to printable ASCII of at most
// n bytes, so no control character or line break reaches an alert key, a
// panel listing or a mail header.
func safeCut(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
}

// guardAlerts raises what the guard is seeing now. It reports whether the
// guard could not be asked, so its alerts are then left as they are rather
// than looking solved.
func (s *Server) guardAlerts(ctx context.Context, now time.Time, add func(key, sev, title, detail string)) bool {
	if s.cfg.GuardSocket == "" {
		return false
	}
	out, err := s.guard(ctx, map[string]any{"op": "attacked"})
	if err != nil {
		add("guard", "high", "The security guard does not answer",
			"Attacks on logins and websites are not being blocked while it is down. "+errText(err))
		return true
	}
	var list []struct {
		Family string `json:"family"`
		Target string `json:"target"`
		Until  int64  `json:"until"`
	}
	if err := json.Unmarshal(out["attacked"], &list); err != nil {
		return true
	}
	for _, a := range list {
		target := safeLabel(a.Target)
		if target == "" {
			continue
		}
		what, ok := guardFamily[safeLabel(a.Family)]
		if !ok {
			what = "the login"
		}
		sev := "high"
		if a.Family == "cms-login" || a.Family == "xmlrpc" {
			sev = "warning"
		}
		left := ""
		if mins := int((time.Unix(a.Until, 0).Sub(now) + 30*time.Second) / time.Minute); mins > 0 {
			left = " The guard stays strict about it for another " + plural(mins, "minute", "minutes") + "."
		}
		add("guard:attacked:"+safeLabel(a.Family)+":"+target, sev,
			"Many addresses are trying "+what+" of "+target,
			"Single addresses are blocked as they appear, but the attempts come from so many at once that blocking "+
				"them one by one is not enough, so the guard now blocks sooner for this one target."+left+
				" Give this login a long password it has nowhere else, and turn on two-factor where it is offered.")
	}
	return false
}

// alertAccount names the account an alert is about, or "" when the problem is
// the server's own. The index is the one `securityIndex` builds; a zero one
// simply leaves the guard's alerts with nobody, which shows them to no tenant.
func (s *Server) alertAccount(ctx context.Context, key string, idx securityIndex) string {
	switch {
	case strings.HasPrefix(key, "traffic:"):
		return strings.TrimPrefix(key, "traffic:")
	case strings.HasPrefix(key, "quota:"):
		return strings.TrimPrefix(key, "quota:")
	case strings.HasPrefix(key, "dnssec:"):
		return s.dnssecAccount(ctx, strings.TrimPrefix(key, "dnssec:"))
	case key == "cert:server":
		return "" // the panel's and the mail system's own certificate
	case strings.HasPrefix(key, "cert:"):
		if c, ok, _ := s.cfg.Auth.GetTLSCert(ctx, strings.TrimPrefix(key, "cert:")); ok {
			return c.Account
		}
	case strings.HasPrefix(key, "guard:attacked:"):
		// `guard:attacked:<family>:<target>`, and the target is whatever the
		// guard printed, so it is read back whole rather than split again.
		if parts := strings.SplitN(key, ":", 4); len(parts) == 4 {
			return accountForTarget(parts[3], idx)
		}
	}
	return ""
}

// accountAlerts answers `GET /api/v1/alerts?account=` with the problems of one
// account: its traffic, its disk quota, its certificates, its DNSSEC and the
// attacks on its logins. The server's own problems — its disks, its services,
// its mail queue, the agent — are the admin's, and so is the record of where
// the last report was delivered, which names the admin's own channels.
func (s *Server) accountAlerts(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) {
	if account == "" {
		if sess.Role != panelauth.RoleUser {
			writeErr(w, http.StatusBadRequest, "name an account")
			return
		}
		account = sess.Username
	}
	acct, ok := s.resolveScopedAccount(w, r, sess, account)
	if !ok {
		return
	}
	ctx := r.Context()
	open, err := s.cfg.Auth.OpenAlerts(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read alerts")
		return
	}
	resolved, _ := s.cfg.Auth.ResolvedAlertsSince(ctx, time.Now().Add(-7*24*time.Hour).Unix())
	idx, err := s.securityIndex(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load accounts")
		return
	}
	name, _ := accountNames(acct)
	mine := func(in []panelauth.Alert) []panelauth.Alert {
		out := make([]panelauth.Alert, 0, len(in))
		for _, a := range in {
			if s.alertAccount(ctx, a.Key, idx) == name {
				out = append(out, a)
			}
		}
		return out
	}
	openMine := mine(open)
	sort.SliceStable(openMine, func(i, j int) bool {
		return severityRank[openMine[i].Severity] > severityRank[openMine[j].Severity]
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scope": "account", "account": name,
		"open": openMine, "resolved": mine(resolved)})
}

// alertRecipients are the addresses to tell about one account's own problem:
// the account's own login, and the reseller who owns it. An admin owner is
// left out, because admins already get every alert through the server's own
// channels, and each address is written to on its own so neither party sees
// the other's.
func (s *Server) alertRecipients(ctx context.Context, account string) []string {
	var to []string
	seen := map[string]bool{}
	want := func(username string) {
		if username == "" {
			return
		}
		u, err := s.cfg.Auth.GetUser(ctx, username)
		if err != nil || u.Email == "" || u.Role == panelauth.RoleAdmin || seen[u.Email] {
			return
		}
		seen[u.Email] = true
		to = append(to, u.Email)
	}
	want(account)
	if acct, err := s.cfg.Auth.GetManagedAccount(ctx, account); err == nil {
		want(acct.Owner)
	}
	return to
}
