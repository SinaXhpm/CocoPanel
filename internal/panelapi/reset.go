package panelapi

import (
	"context"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Contact addresses, password resets by email, and notices to account
// owners. A reset link works once, within half an hour; asking for one
// answers the same whether the login exists or not; 2FA still applies.

// validEmail accepts a plain address such as owner@example.com.
func validEmail(e string) bool {
	if e == "" || len(e) > 254 || strings.ContainsAny(e, " <>\"\r\n") {
		return false
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e {
		return false
	}
	at := strings.LastIndexByte(e, '@')
	return at > 0 && strings.Contains(e[at+1:], ".")
}

// sendMailTo sends a message through the alert mail settings (this
// server's mail system or the admin's SMTP server) to other recipients.
func (s *Server) sendMailTo(ctx context.Context, to []string, subject, text string) error {
	st, err := s.cfg.Auth.GetAlertSettings(ctx)
	if err != nil {
		return err
	}
	st.Emails = to
	return s.sendAlertEmail(ctx, st, subject, text)
}

// POST /api/v1/users/email {username, email, current_password}: your own
// address needs your current password (it controls password resets);
// admins and resellers set those of logins they manage.
func (s *Server) handleSetUserEmail(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Username        string `json:"username"`
		Email           string `json:"email"`
		CurrentPassword string `json:"current_password"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx := r.Context()
	name := strings.TrimSpace(body.Username)
	if name == "" {
		name = sess.Username
	}
	u, err := s.cfg.Auth.GetUser(ctx, name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown login")
		return
	}
	if name == sess.Username {
		if !s.cfg.Auth.CheckUserPassword(ctx, name, body.CurrentPassword) {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "password-check", name, peerIP(r).String(), "denied")
			writeErr(w, http.StatusForbidden, "the current password is wrong")
			return
		}
	} else if !canManageLogin(sess, u) {
		writeErr(w, http.StatusForbidden, "login outside caller scope")
		return
	}
	email := strings.TrimSpace(body.Email)
	if email != "" && !validEmail(email) {
		writeErr(w, http.StatusBadRequest, "not an email address such as owner@example.com")
		return
	}
	if err := s.cfg.Auth.SetUserEmail(ctx, name, email); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the address")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "login-email", name, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "email": email})
}

// resetLimiter allows a few reset requests per address.
type resetLimiter struct {
	mu   sync.Mutex
	seen map[string][]time.Time
}

func (l *resetLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string][]time.Time{}
	}
	keep := l.seen[ip][:0]
	for _, t := range l.seen[ip] {
		if now.Sub(t) < 15*time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= 5 {
		l.seen[ip] = keep
		return false
	}
	l.seen[ip] = append(keep, now)
	return true
}

// POST /api/v1/auth/reset/request {username}: mails a reset link when the
// login has an address. The answer never says whether it does.
func (s *Server) handleResetRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ip := peerIP(r)
	if !s.resets.allow(ip.String(), time.Now()) {
		writeErr(w, http.StatusTooManyRequests, "too many requests; try again later")
		return
	}
	ok := map[string]any{"ok": true, "message": "If the login has an email address, a reset link is on its way."}
	ctx := r.Context()
	u, err := s.cfg.Auth.GetUser(ctx, strings.TrimSpace(body.Username))
	if err != nil || u.Email == "" {
		_ = s.cfg.Auth.AppendAudit(ctx, body.Username, "unknown", "password-reset-request", body.Username, ip.String(), "no-address")
		writeJSON(w, http.StatusOK, ok)
		return
	}
	raw, err := s.cfg.Auth.CreatePasswordReset(ctx, u.Username, time.Now())
	if err != nil {
		writeJSON(w, http.StatusOK, ok)
		return
	}
	host := s.alerts.serverName()
	if fqdn, err := s.serverFQDN(ctx); err == nil {
		host = fqdn
	}
	text := "Someone asked to reset the password of the panel login " + u.Username + ".\n\n" +
		"To choose a new password, open this link within 30 minutes:\n\n" +
		"https://" + host + ":2083/?reset=" + raw + "\n\n" +
		"If you did not ask for this, ignore this message: the password stays as it is."
	result := "sent"
	if err := s.sendMailTo(ctx, []string{u.Email}, "Reset your panel password", text); err != nil {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(ctx, u.Username, u.Role, "password-reset-request", u.Username, ip.String(), result)
	writeJSON(w, http.StatusOK, ok)
}

// POST /api/v1/auth/reset {token, new_password}: sets the password (also
// the account's SSH and FTP password for account logins) and ends every
// session. 2FA is unchanged.
func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if len(body.NewPassword) < 8 || len(body.NewPassword) > 512 {
		writeErr(w, http.StatusBadRequest, "the password must be 8 to 512 characters")
		return
	}
	ctx := r.Context()
	ip := peerIP(r)
	name, err := s.cfg.Auth.UsePasswordReset(ctx, body.Token, time.Now())
	if err != nil {
		s.logAuthEvent(false, ip, "password-reset")
		writeErr(w, http.StatusUnauthorized, "this reset link is not valid; links work once, within 30 minutes")
		return
	}
	u, err := s.cfg.Auth.GetUser(ctx, name)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "this reset link is not valid")
		return
	}
	if u.Role == panelauth.RoleUser {
		if _, err := s.cfg.Auth.GetManagedAccount(ctx, name); err == nil && s.agentReady() == nil {
			if err := s.setSystemPassword(ctx, name, body.NewPassword); err != nil {
				writeErr(w, http.StatusBadGateway, "the server refused the password: "+err.Error())
				return
			}
		}
	}
	if err := s.cfg.Auth.SetUserPassword(ctx, name, body.NewPassword, ""); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, name, u.Role, "password-reset", name, ip.String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// notifyOwners mails each account's owner about new or worse problems of
// that account: its disk space, its monthly traffic and its domains'
// certificates. The admin's own channels get every problem anyway.
func (s *Server) notifyOwners(ctx context.Context, rep alertReport) {
	for _, list := range [][]panelauth.Alert{rep.Opened, rep.Worse} {
		for _, a := range list {
			account := ""
			switch {
			case strings.HasPrefix(a.Key, "traffic:"):
				account = strings.TrimPrefix(a.Key, "traffic:")
			case strings.HasPrefix(a.Key, "quota:"):
				account = strings.TrimPrefix(a.Key, "quota:")
			case strings.HasPrefix(a.Key, "dnssec:"):
				account = s.dnssecAccount(ctx, strings.TrimPrefix(a.Key, "dnssec:"))
			case strings.HasPrefix(a.Key, "cert:") && a.Key != "cert:server":
				if c, ok, _ := s.cfg.Auth.GetTLSCert(ctx, strings.TrimPrefix(a.Key, "cert:")); ok {
					account = c.Account
				}
			}
			if account == "" {
				continue
			}
			u, err := s.cfg.Auth.GetUser(ctx, account)
			if err != nil || u.Email == "" {
				continue
			}
			text := a.Title + ".\n\n" + a.Detail + "\n\nThis is about your hosting account " + account + "."
			_ = s.sendMailTo(ctx, []string{u.Email}, "Your hosting account "+account+": "+a.Title, text)
		}
	}
}
