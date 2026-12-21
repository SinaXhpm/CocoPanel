package panelapi

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Logins, as on cPanel: every account is a login with the account's name
// and password, resellers and admins are made by admins, and the account's
// password is also its SSH, SFTP and FTP password. API tokens and one-time
// login links act as a login without its password.

// canManageLogin tells whether sess may manage login u: admins manage every
// login; resellers manage the logins of their own accounts.
func canManageLogin(sess panelauth.Session, u panelauth.UserInfo) bool {
	switch sess.Role {
	case panelauth.RoleAdmin:
		return true
	case panelauth.RoleReseller:
		return u.Role == panelauth.RoleUser && u.Owner == sess.Owner
	}
	return false
}

// GET /api/v1/users
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var users []panelauth.UserInfo
	var err error
	switch sess.Role {
	case panelauth.RoleAdmin:
		users, err = s.cfg.Auth.ListUsers(r.Context(), r.URL.Query().Get("owner"))
	case panelauth.RoleReseller:
		users, err = s.cfg.Auth.ListUsers(r.Context(), sess.Owner)
	default:
		var u panelauth.UserInfo
		u, err = s.cfg.Auth.GetUser(r.Context(), sess.Username)
		users = []panelauth.UserInfo{u}
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the logins")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "users": users})
}

// setSystemPassword sets an account's Linux password (SSH, SFTP, FTP). A
// user action may take the account's next generation at the same moment,
// so one conflict is retried with fresh state.
func (s *Server) setSystemPassword(ctx context.Context, account, password string) error {
	hash, err := agentclient.HashPasswordSHA512(password)
	if err != nil {
		return err
	}
	for range 2 {
		var acct panelauth.ManagedAccount
		if acct, err = s.cfg.Auth.GetManagedAccount(ctx, account); err != nil {
			return err
		}
		gen := acct.Gen + 1
		_, err = s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.SetPasswordRequest{
			Action: "set-password", Account: acct.Account, Owner: acct.Owner, PasswordHash: hash, Generation: gen,
		})
		if err == nil {
			acct.Gen = gen
			return s.cfg.Auth.UpsertManagedAccount(ctx, acct)
		}
	}
	return err
}

// POST /api/v1/users {username, role, password, allow_cidr}
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Username  string `json:"username"`
		Role      string `json:"role"`
		Password  string `json:"password"`
		AllowCIDR string `json:"allow_cidr"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx := r.Context()
	name := strings.TrimSpace(body.Username)
	if !panelauth.ValidLoginName(name) {
		writeErr(w, http.StatusBadRequest, "a login name is a lowercase letter, then lowercase letters, digits or underscores (at most 32)")
		return
	}
	if _, err := s.cfg.Auth.GetUser(ctx, name); err == nil {
		writeErr(w, http.StatusConflict, panelauth.ErrUserExists.Error())
		return
	}
	var owner string
	acct, acctErr := s.cfg.Auth.GetManagedAccount(ctx, name)
	switch body.Role {
	case panelauth.RoleUser:
		// An account's login: the account must exist and be the caller's.
		if acctErr != nil {
			writeErr(w, http.StatusNotFound, "a user login needs an account with the same name")
			return
		}
		if sess.Role == panelauth.RoleUser || !canManageAccount(sess, acct) {
			writeErr(w, http.StatusForbidden, "account outside caller scope")
			return
		}
		owner = acct.Owner
	case panelauth.RoleReseller, panelauth.RoleAdmin:
		if !requireAdmin(w, sess) {
			return
		}
		if acctErr == nil {
			writeErr(w, http.StatusConflict, "an account has this name")
			return
		}
		// A reseller owns the accounts whose owner is its name; "root" owns
		// the admins' accounts.
		owner = name
		if body.Role == panelauth.RoleAdmin {
			owner = "root"
		} else if name == "root" {
			writeErr(w, http.StatusBadRequest, "a reseller cannot be named root")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "role must be user, reseller or admin")
		return
	}
	if len(body.Password) < 8 || len(body.Password) > 512 {
		writeErr(w, http.StatusBadRequest, "the password must be 8 to 512 characters")
		return
	}
	if body.AllowCIDR != "" {
		if _, err := netip.ParsePrefix(body.AllowCIDR); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid allow CIDR")
			return
		}
	}
	ip := peerIP(r).String()
	// An account login has the account's password everywhere.
	if body.Role == panelauth.RoleUser {
		if err := s.agentReady(); err != nil {
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if err := s.setSystemPassword(ctx, name, body.Password); err != nil {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "create-login", name, ip, "failed")
			writeErr(w, http.StatusBadGateway, "the server refused the password: "+err.Error())
			return
		}
	}
	if _, err := s.cfg.Auth.CreateUser(ctx, name, body.Role, owner, body.Password, body.AllowCIDR); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "create-login", name, ip, "ok "+body.Role)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "username": name, "role": body.Role, "owner": owner})
}

// Wrong current passwords allowed per login in passwordWindow.
const (
	passwordTries  = 5
	passwordWindow = 15 * time.Minute
)

// POST /api/v1/users/password {username, current_password, new_password}
func (s *Server) handleSetUserPassword(w http.ResponseWriter, r *http.Request, sess panelauth.Session, token string) {
	var body struct {
		Username        string `json:"username"`
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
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
	ip := peerIP(r).String()
	self := name == sess.Username
	if self {
		// A stolen session must not be enough to take the login over.
		n, _ := s.cfg.Auth.CountRecentDenied(ctx, sess.Username, "password-check", time.Now().Add(-passwordWindow))
		if n >= passwordTries {
			writeErr(w, http.StatusTooManyRequests, "too many wrong passwords; try again later")
			return
		}
		if !s.cfg.Auth.CheckUserPassword(ctx, name, body.CurrentPassword) {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "password-check", name, ip, "denied")
			writeErr(w, http.StatusForbidden, "the current password is wrong")
			return
		}
	} else if !canManageLogin(sess, u) {
		writeErr(w, http.StatusForbidden, "login outside caller scope")
		return
	}
	if len(body.NewPassword) < 8 || len(body.NewPassword) > 512 {
		writeErr(w, http.StatusBadRequest, "the password must be 8 to 512 characters")
		return
	}
	if u.Role == panelauth.RoleUser {
		if _, err := s.cfg.Auth.GetManagedAccount(ctx, name); err == nil {
			if err := s.agentReady(); err != nil {
				writeErr(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			if err := s.setSystemPassword(ctx, name, body.NewPassword); err != nil {
				_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "change-password", name, ip, "failed")
				writeErr(w, http.StatusBadGateway, "the server refused the password: "+err.Error())
				return
			}
		}
	}
	keep := ""
	if self {
		keep = token
	}
	if err := s.cfg.Auth.SetUserPassword(ctx, name, body.NewPassword, keep); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "change-password", name, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/v1/users/action {username, action, allow_cidr}
// Actions: delete, reset-2fa, unlock, logout (end its sessions),
// revoke-tokens (all its API tokens), allow-cidr.
func (s *Server) handleUserAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, token string) {
	var body struct {
		Username  string `json:"username"`
		Action    string `json:"action"`
		AllowCIDR string `json:"allow_cidr"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx := r.Context()
	u, err := s.cfg.Auth.GetUser(ctx, body.Username)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown login")
		return
	}
	self := u.Username == sess.Username
	// Anyone may end their own other sessions.
	if !(self && body.Action == "logout") && !canManageLogin(sess, u) {
		writeErr(w, http.StatusForbidden, "login outside caller scope")
		return
	}
	switch body.Action {
	case "delete":
		if self {
			writeErr(w, http.StatusBadRequest, "you cannot delete your own login")
			return
		}
		if u.Role == panelauth.RoleAdmin {
			if n, err := s.cfg.Auth.CountAdmins(ctx); err != nil || n <= 1 {
				writeErr(w, http.StatusConflict, "the last admin login cannot be deleted")
				return
			}
		}
		err = s.cfg.Auth.DeleteUser(ctx, u.Username)
	case "reset-2fa":
		if self {
			writeErr(w, http.StatusBadRequest, "ask another admin to reset your 2FA")
			return
		}
		err = s.cfg.Auth.ResetTOTP(ctx, u.Username)
	case "unlock":
		err = s.cfg.Auth.UnlockUser(ctx, u.Username)
	case "logout":
		keep := ""
		if self {
			keep = token
		}
		err = s.cfg.Auth.RevokeSessions(ctx, u.Username, keep)
	case "revoke-tokens":
		err = s.cfg.Auth.RevokeAllAPITokens(ctx, u.Username)
	case "allow-cidr":
		err = s.cfg.Auth.SetAllowCIDR(ctx, u.Username, strings.TrimSpace(body.AllowCIDR))
	default:
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "login-"+body.Action, u.Username, ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "login-"+body.Action, u.Username, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/v1/users/login-link {username}: a one-time link that opens the
// login's panel ("log in as"). Admin logins always need their own password
// and 2FA, except for the server's root on its command line (whmlogin).
func (s *Server) handleLoginLink(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Username string `json:"username"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx := r.Context()
	u, err := s.cfg.Auth.GetUser(ctx, body.Username)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown login")
		return
	}
	if !isLocalRoot(ctx) && (u.Role == panelauth.RoleAdmin || u.Username == sess.Username || !canManageLogin(sess, u)) {
		writeErr(w, http.StatusForbidden, "login outside caller scope")
		return
	}
	raw, err := s.cfg.Auth.CreateLoginLink(ctx, u.Username, sess.Username, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not make the link")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "login-link-create", u.Username, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": "/api/v1/auth/link?t=" + raw, "expires_in": 60})
}

// GET /api/v1/auth/link?t=TOKEN spends a login link, signs the browser in
// and opens the panel.
func (s *Server) handleUseLoginLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	ip := peerIP(r)
	tok, sess, err := s.cfg.Auth.UseLoginLink(r.Context(), r.URL.Query().Get("t"), ip, time.Now())
	if err != nil {
		s.logAuthEvent(false, ip, "login-link")
		code := http.StatusUnauthorized
		if errors.Is(err, panelauth.ErrAccountSuspended) {
			code = http.StatusForbidden
		} else {
			err = errors.New("this login link is not valid; links work once, within a minute")
		}
		writeErr(w, code, err.Error())
		return
	}
	s.logAuthEvent(true, ip, sess.Username)
	setSessionCookie(w, tok)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "coco_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   8 * 3600,
	})
}

// GET /api/v1/tokens
func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	toks, err := s.cfg.Auth.ListAPITokens(r.Context(), sess.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the API tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tokens": toks})
}

// POST /api/v1/tokens {name, read_only, allow_cidr, expires_days}: the token
// is shown once.
func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Name        string `json:"name"`
		ReadOnly    bool   `json:"read_only"`
		AllowCIDR   string `json:"allow_cidr"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if body.ExpiresDays == 0 {
		body.ExpiresDays = 90
	}
	if body.ExpiresDays < 1 || body.ExpiresDays > 365 {
		writeErr(w, http.StatusBadRequest, "a token lasts 1 to 365 days")
		return
	}
	expires := time.Now().Add(time.Duration(body.ExpiresDays) * 24 * time.Hour)
	raw, err := s.cfg.Auth.CreateAPIToken(r.Context(), sess.Username, strings.TrimSpace(body.Name), body.ReadOnly, strings.TrimSpace(body.AllowCIDR), expires)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "api-token-create", body.Name, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "name": body.Name, "token": raw, "expires_at": expires.Unix()})
}

// POST /api/v1/tokens/revoke {name}
func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.cfg.Auth.RevokeAPIToken(r.Context(), sess.Username, body.Name); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "api-token-revoke", body.Name, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// tokenBlocked lists what an API token may never do: sign-in matters,
// passwords, where the login's mail goes (and whether its alerts do), and
// tokens themselves, the metrics' scrape token included.
func tokenBlocked(path string) bool {
	return strings.HasPrefix(path, "/api/v1/auth/") || strings.HasPrefix(path, "/api/v1/tokens") ||
		path == "/api/v1/users/password" || path == "/api/v1/users/email" || path == "/api/v1/alerts/mail" || path == "/api/v1/whmcs/connect" ||
		strings.HasPrefix(path, "/api/v1/terminal") || path == "/api/v1/monitoring/prometheus" ||
		strings.HasPrefix(path, "/api/v1/firewall")
}

// bearerToken returns the API token in an Authorization header.
func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:]), true
	}
	return "", false
}
