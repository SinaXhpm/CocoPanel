package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/billing"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "panel": "coco"})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSON(r, 8192, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid login payload")
		return
	}
	ip := peerIP(r)
	// A name with @ may be a mailbox's or FTP account's own login; when it
	// is not one, it is tried as an ordinary login.
	tok, sess, err := "", panelauth.Session{}, panelauth.ErrNoSubLogin
	if strings.Contains(body.Username, "@") {
		tok, sess, err = s.subLogin(r.Context(), body.Username, body.Password, ip)
	}
	if errors.Is(err, panelauth.ErrNoSubLogin) {
		tok, sess, err = s.cfg.Auth.Login(r.Context(), body.Username, body.Password, body.TOTPCode, ip, time.Now())
	}
	if err != nil {
		code := http.StatusUnauthorized
		switch err {
		case panelauth.ErrRateLimited:
			code = http.StatusTooManyRequests
		case panelauth.ErrAccountSuspended:
			code = http.StatusForbidden
		}
		s.logAuthEvent(false, ip, body.Username)
		writeErr(w, code, err.Error())
		return
	}
	s.logAuthEvent(true, ip, body.Username)
	if !panelauth.IsSubRole(sess.Role) {
		s.noteSignIn(r.Context(), sess.Username, withPassword, ip, time.Now())
	}
	s.answerSignIn(w, tok, sess)
}

// answerSignIn gives the browser its new session.
func (s *Server) answerSignIn(w http.ResponseWriter, tok string, sess panelauth.Session) {
	setSessionCookie(w, tok)
	writeJSON(w, http.StatusOK, s.withDefaultPHP(map[string]any{
		"ok":                 true,
		"username":           sess.Username,
		"role":               sess.Role,
		"owner":              sessionOwner(sess),
		"csrf_token":         sess.CSRFToken,
		"mfa_setup_required": sess.MFASetupRequired,
	}))
}

// withDefaultPHP adds the PHP version the forms suggest, when the server
// has one other than the built-in 8.4.
func (s *Server) withDefaultPHP(resp map[string]any) map[string]any {
	if s.cfg.DefaultPHP != "" {
		resp["default_php"] = s.cfg.DefaultPHP
	}
	return resp
}

var phpVersionRe = regexp.MustCompile(`^[0-9]\.[0-9]{1,2}$`)

// ValidDefaultPHP reports whether v can be Config.DefaultPHP, such as 8.3.
func ValidDefaultPHP(v string) bool {
	return phpVersionRe.MatchString(v)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, _ panelauth.Session, token string) {
	_ = s.cfg.Auth.Logout(r.Context(), token)
	http.SetCookie(w, &http.Cookie{Name: "coco_session", Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	off := []string{}
	if sess.Role == panelauth.RoleUser {
		off = append(off, s.disabledFeatures(r.Context(), sess.Username)...)
	}
	writeJSON(w, http.StatusOK, s.withDefaultPHP(map[string]any{
		"ok":                 true,
		"username":           sess.Username,
		"role":               sess.Role,
		"owner":              sessionOwner(sess),
		"csrf_token":         sess.CSRFToken,
		"mfa_setup_required": sess.MFASetupRequired,
		"via":                sess.Via,
		// The parts of the panel this login's plan leaves out.
		"disabled_features": off,
		"branding":          brandView(s.sessionBrand(r.Context(), sess)),
	}))
}

func (s *Server) handleSetupTOTP(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	uri, err := s.cfg.Auth.SetupTOTP(r.Context(), sess.Username, s.sessionBrand(r.Context(), sess).Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "otpauth_uri": uri})
}

func (s *Server) handleEnableTOTP(w http.ResponseWriter, r *http.Request, sess panelauth.Session, token string) {
	var body struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid TOTP code payload")
		return
	}
	if err := s.cfg.Auth.EnableTOTP(r.Context(), sess.Username, body.Code); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// The code just proved possession of the second factor.
	if err := s.cfg.Auth.MarkSessionVerified(r.Context(), token); err != nil {
		writeErr(w, http.StatusInternalServerError, "cannot update session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func canManageAccount(sess panelauth.Session, acct panelauth.ManagedAccount) bool {
	if sess.Role == panelauth.RoleAdmin {
		return true
	}
	if sess.Role == panelauth.RoleReseller && acct.Owner == sess.Owner {
		return true
	}
	return sess.Role == panelauth.RoleUser && acct.Account == sess.Username
}

func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	filter := sess.Owner
	if sess.Role == panelauth.RoleUser {
		filter = sess.Username
	}
	rows, err := s.cfg.Auth.ListManagedAccounts(r.Context(), sess.Role, filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to load accounts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": rows})
}

// apiError carries the HTTP status an API caller should get.
type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

func errCode(code int, msg string) error { return &apiError{code: code, msg: msg} }

// writeAPIError answers with an apiError's status, or 500.
func writeAPIError(w http.ResponseWriter, err error) {
	var ae *apiError
	if errors.As(err, &ae) {
		writeErr(w, ae.code, ae.msg)
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}

type createAccountInput struct {
	Account    string   `json:"account"`
	Owner      string   `json:"owner"`
	Domain     string   `json:"domain"`
	Plan       string   `json:"plan"`
	Shell      string   `json:"shell"`
	PhpVersion string   `json:"php_version"`
	Password   string   `json:"password"`
	SSHKeys    []string `json:"ssh_keys"`
	// Email is the owner's contact address, for password resets and notices.
	Email string `json:"email"`
}

// createAccount makes an account through the agent, records it, and gives
// its owner a login with the account's name and password, as on cPanel.
// Without a password (keys only) an admin or reseller can add the login
// later. It returns the agent's summary and whether a login was made.
func (s *Server) createAccount(ctx context.Context, sess panelauth.Session, in createAccountInput, ip string) (*agentclient.AccountSummary, bool, error) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		return nil, false, errCode(http.StatusForbidden, "reseller or admin role required")
	}
	if err := s.agentReady(); err != nil {
		return nil, false, errCode(http.StatusServiceUnavailable, err.Error())
	}
	owner := sess.Owner
	if sess.Role == panelauth.RoleAdmin && in.Owner != "" {
		owner = in.Owner
	}
	// The account's login gets its name; a reseller or admin may hold it.
	if u, err := s.cfg.Auth.GetUser(ctx, in.Account); err == nil && u.Role != panelauth.RoleUser {
		return nil, false, errCode(http.StatusConflict, "a reseller or admin login has this name")
	}
	if err := s.checkResellerLimits(ctx, sess, in.Plan, ""); err != nil {
		return nil, false, err
	}
	uid, proj, err := s.cfg.ReserveID(ctx, s.cfg.IdentityDir, owner, in.Account)
	if err != nil {
		return nil, false, errCode(http.StatusBadRequest, "failed to allocate tenant identity")
	}
	var pwHash string
	if in.Password != "" {
		if pwHash, err = agentclient.HashPasswordSHA512(in.Password); err != nil {
			return nil, false, errCode(http.StatusBadRequest, "invalid password")
		}
	}
	shell := in.Shell
	if shell == "" {
		shell = agentclient.ShellSFTP
	}
	create := agentclient.CreateAccountRequest{
		Action:       "create-account",
		Account:      in.Account,
		Owner:        owner,
		UID:          uid,
		Project:      proj,
		Domain:       in.Domain,
		Plan:         in.Plan,
		Shell:        shell,
		PhpVersion:   in.PhpVersion,
		SSHKeys:      in.SSHKeys,
		PasswordHash: pwHash,
		Generation:   1,
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, create)
	if agentclient.IsRetiredIdentity(err) {
		// The registry still had the IDs of a deleted account of this name,
		// as for one deleted before names could be used again.
		if create.UID, create.Project, err = s.newIdentity(ctx, owner, in.Account); err == nil {
			resp, err = s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, create)
		}
	}
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "create-account", in.Account, ip, "failed")
		return nil, false, errCode(http.StatusBadRequest, agentReason(err, "agent rejected account creation"))
	}
	gen := int64(1)
	if resp.Account != nil && resp.Account.Generation > gen {
		// Numbered on from a deleted account of the same name.
		gen = resp.Account.Generation
	}
	_ = s.cfg.Auth.UpsertManagedAccount(ctx, panelauth.ManagedAccount{
		Account:   in.Account,
		Owner:     owner,
		Domain:    in.Domain,
		Plan:      in.Plan,
		Shell:     shell,
		Domains:   "[]",
		Databases: "[]",
		DNSZones:  "[]",
		Gen:       gen,
	})
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "create-account", in.Account, ip, "ok")
	login := false
	if in.Password != "" {
		if err := s.cfg.Auth.UpsertAccountLogin(ctx, in.Account, owner, in.Password); err == nil {
			login = true
			if e := strings.TrimSpace(in.Email); validEmail(e) {
				_ = s.cfg.Auth.SetUserEmail(ctx, in.Account, e)
			}
		} else {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "create-login", in.Account, ip, "failed")
		}
	}
	// The domain's DNS zone, from the template, when name servers are set.
	if _, err := s.ensureZone(ctx, in.Account, in.Domain); err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "dns-default-zone", in.Domain, ip, "failed")
	}
	if s.acmeOn(ctx) {
		_ = s.requestIssue(ctx, sess, ip, in.Account, in.Domain, false)
	}
	return resp.Account, login, nil
}

// newIdentity retires the registry's IDs for the name and reserves new ones.
func (s *Server) newIdentity(ctx context.Context, owner, account string) (uint32, uint32, error) {
	if err := s.cfg.RetireID(ctx, s.cfg.IdentityDir, owner, account); err != nil {
		return 0, 0, err
	}
	return s.cfg.ReserveID(ctx, s.cfg.IdentityDir, owner, account)
}

func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body createAccountInput
	if err := decodeJSON(r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid create account payload")
		return
	}
	summary, login, err := s.createAccount(r.Context(), sess, body, peerIP(r).String())
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "account": summary, "login": login})
}

type accountActionInput struct {
	Action   string `json:"action"`
	Account  string `json:"account"`
	Plan     string `json:"plan"`
	Reason   string `json:"reason"`
	Password string `json:"password"`
	// CurrentPassword: users changing their own password must give it.
	CurrentPassword string `json:"current_password"`
	KeepDNS         bool   `json:"keep_dns"`
}

// accountAction suspends, resumes, terminates, re-plans an account or sets
// its password, and keeps its login in step. token is the caller's session,
// kept when users change their own password. It returns the new generation.
func (s *Server) accountAction(ctx context.Context, sess panelauth.Session, in accountActionInput, token, ip string) (int64, error) {
	if err := s.agentReady(); err != nil {
		return 0, errCode(http.StatusServiceUnavailable, err.Error())
	}
	acct, err := s.cfg.Auth.GetManagedAccount(ctx, in.Account)
	if err != nil {
		return 0, errCode(http.StatusNotFound, "unknown account")
	}
	if !canManageAccount(sess, acct) {
		return 0, errCode(http.StatusForbidden, "account outside caller scope")
	}
	nextGen := acct.Gen + 1
	var req any
	switch in.Action {
	case "suspend":
		if sess.Role == panelauth.RoleUser {
			return 0, errCode(http.StatusForbidden, "reseller or admin role required")
		}
		req = agentclient.SuspendAccountRequest{Action: "suspend-account", Account: acct.Account, Owner: acct.Owner, Reason: in.Reason, Generation: nextGen}
		acct.Suspended = true
	case "resume":
		if sess.Role == panelauth.RoleUser {
			return 0, errCode(http.StatusForbidden, "reseller or admin role required")
		}
		req = agentclient.ResumeAccountRequest{Action: "resume-account", Account: acct.Account, Owner: acct.Owner, Generation: nextGen}
		acct.Suspended = false
	case "terminate":
		if sess.Role == panelauth.RoleUser {
			return 0, errCode(http.StatusForbidden, "reseller or admin role required")
		}
		req = agentclient.TerminateAccountRequest{Action: "terminate-account", Account: acct.Account, Owner: acct.Owner, KeepDNS: in.KeepDNS, Generation: nextGen}
	case "change-plan":
		if sess.Role == panelauth.RoleUser || in.Plan == "" {
			return 0, errCode(http.StatusForbidden, "valid plan and reseller/admin role required")
		}
		if err := s.checkResellerLimits(ctx, sess, in.Plan, acct.Account); err != nil {
			return 0, err
		}
		req = agentclient.ChangePlanRequest{Action: "change-plan", Account: acct.Account, Owner: acct.Owner, Plan: in.Plan, Generation: nextGen}
		acct.Plan = in.Plan
	case "set-password":
		if sess.Role == panelauth.RoleUser && !s.cfg.Auth.CheckUserPassword(ctx, sess.Username, in.CurrentPassword) {
			return 0, errCode(http.StatusForbidden, "the current password is wrong")
		}
		hash, err := agentclient.HashPasswordSHA512(in.Password)
		if err != nil {
			return 0, errCode(http.StatusBadRequest, "invalid password")
		}
		req = agentclient.SetPasswordRequest{Action: "set-password", Account: acct.Account, Owner: acct.Owner, PasswordHash: hash, Generation: nextGen}
	default:
		return 0, errCode(http.StatusBadRequest, "unsupported account action")
	}
	if _, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, in.Action, acct.Account, ip, "failed")
		return 0, errCode(http.StatusBadRequest, agentReason(err, "agent rejected operation"))
	}
	if in.Action == "terminate" {
		// The name is free again; the next account of it gets new IDs.
		if err := s.cfg.RetireID(ctx, s.cfg.IdentityDir, acct.Owner, acct.Account); err != nil {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "retire-identity", acct.Account, ip, "failed")
		}
		// Before the account itself: a later account of the same name must
		// never find this token.
		s.forgetDNSTokens(ctx, acct.Account)
		// With its mailbox list, mail log, certificates and usage history.
		_ = s.cfg.Auth.DeleteManagedAccount(ctx, acct.Account)
		s.dropUsage()
		s.forgetUploads(ctx, acct.Account)
		_ = s.cfg.Auth.DeleteAccountAddress(ctx, acct.Account) // free for the next
		// Its mailbox and FTP logins go with it: a later account of the
		// same name starts without them.
		_ = s.cfg.Auth.DeleteSubLogins(ctx, acct.Account, "")
		// After the account itself: an alert round running now cannot
		// give an alert back to an account that is gone. The account's
		// alerts stay the admins', and a later account of the same name
		// never sees them.
		_ = s.cfg.Auth.DetachAccountAlerts(ctx, acct.Account)
		// A later account of the same name starts without its repositories
		// and webhooks.
		_ = s.cfg.Auth.DeleteMeta(ctx, gitMetaKey(acct.Account))
		_ = s.cfg.Auth.DeleteMeta(ctx, appsMetaKey(acct.Account))
		_ = s.cfg.Auth.DeleteMeta(ctx, wordpressDBKey(acct.Account))
		s.forgetFiles(ctx, acct.Account)
		// Its domains' web settings too, under-attack mode included.
		s.webSettingsMu.Lock()
		for _, d := range accountDomainList(acct) {
			_ = s.cfg.Auth.DeleteMeta(ctx, webSettingsKey(normDomain(d)))
		}
		s.webSettingsMu.Unlock()
	} else {
		acct.Gen = nextGen
		_ = s.cfg.Auth.UpsertManagedAccount(ctx, acct)
	}
	if in.Action == "suspend" {
		_ = s.cfg.Auth.RevokeAccountSubSessions(ctx, acct.Account)
	}
	// The account's login follows the account.
	if u, err := s.cfg.Auth.GetUser(ctx, acct.Account); err == nil && u.Role == panelauth.RoleUser {
		switch in.Action {
		case "terminate":
			_ = s.cfg.Auth.DeleteUser(ctx, acct.Account)
		case "suspend":
			_ = s.cfg.Auth.RevokeSessions(ctx, acct.Account, "")
		case "set-password":
			keep := ""
			if sess.Username == acct.Account {
				keep = token
			}
			_ = s.cfg.Auth.SetUserPassword(ctx, acct.Account, in.Password, keep)
		}
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, in.Action, acct.Account, ip, "ok")
	return nextGen, nil
}

func (s *Server) handleAccountAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, token string) {
	var body accountActionInput
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid account action payload")
		return
	}
	gen, err := s.accountAction(r.Context(), sess, body, token, peerIP(r).String())
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": gen})
}

func (s *Server) handleDomainAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Action         string `json:"action"` // add, remove, tls
		Account        string `json:"account"`
		Domain         string `json:"domain"`
		Kind           string `json:"kind"`
		DocrootRel     string `json:"docroot_rel"`
		PhpVersion     string `json:"php_version"`
		ForceHTTPS     bool   `json:"force_https"`
		RedirectTarget string `json:"redirect_target"`
		RedirectStatus uint16 `json:"redirect_status"`
		CertPEM        string `json:"cert_pem"`
		KeyPEM         string `json:"key_pem"`
	}
	if err := decodeJSON(r, 256<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid domain payload")
		return
	}
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), body.Account)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown account")
		return
	}
	if !canManageAccount(sess, acct) {
		writeErr(w, http.StatusForbidden, "account outside caller scope")
		return
	}
	nextGen := acct.Gen + 1
	var req any
	switch body.Action {
	case "add":
		req = agentclient.AddDomainRequest{
			Action:         "add-domain",
			Account:        acct.Account,
			Owner:          acct.Owner,
			Domain:         body.Domain,
			Kind:           body.Kind,
			DocrootRel:     body.DocrootRel,
			PhpVersion:     body.PhpVersion,
			ForceHTTPS:     body.ForceHTTPS,
			RedirectTarget: body.RedirectTarget,
			RedirectStatus: body.RedirectStatus,
			Generation:     nextGen,
		}
	case "remove":
		req = agentclient.RemoveDomainRequest{
			Action:     "remove-domain",
			Account:    acct.Account,
			Owner:      acct.Owner,
			Domain:     body.Domain,
			Generation: nextGen,
		}
	case "tls":
		req = agentclient.InstallTLSRequest{
			Action:     "install-tls-certificate",
			Account:    acct.Account,
			Owner:      acct.Owner,
			Domain:     body.Domain,
			CertPEM:    body.CertPEM,
			KeyPEM:     body.KeyPEM,
			ForceHTTPS: new(body.ForceHTTPS),
			Generation: nextGen,
		}
	default:
		writeErr(w, http.StatusBadRequest, "unsupported domain action")
		return
	}
	ip := peerIP(r).String()
	if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "domain-"+body.Action, body.Domain, ip, "failed")
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected domain operation"))
		return
	}
	acct.Gen = nextGen
	var domList []string
	_ = json.Unmarshal([]byte(acct.Domains), &domList)
	if body.Action == "add" {
		domList = append(domList, body.Domain)
	} else if body.Action == "remove" {
		filtered := domList[:0]
		for _, d := range domList {
			if !strings.EqualFold(d, body.Domain) {
				filtered = append(filtered, d)
			}
		}
		domList = filtered
	}
	if b, err := json.Marshal(domList); err == nil {
		acct.Domains = string(b)
	}
	_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "domain-"+body.Action, body.Domain, ip, "ok")
	switch body.Action {
	case "add":
		// Subdomains live in their parent's zone; other domains get their own.
		if body.Kind != "subdomain" && body.Kind != "redirect" {
			if _, err := s.ensureZone(r.Context(), acct.Account, strings.ToLower(body.Domain)); err != nil {
				_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "dns-default-zone", body.Domain, ip, "failed")
			}
		}
		if s.acmeOn(r.Context()) {
			_ = s.requestIssue(r.Context(), sess, ip, acct.Account, body.Domain, false)
		}
	case "remove":
		_ = s.cfg.Auth.DeleteTLSCert(r.Context(), body.Domain)
		s.unwatchDNSSEC(r.Context(), strings.ToLower(body.Domain))
		// The agent's record drops them too; the domain added again
		// starts without them (and without under-attack mode).
		s.webSettingsMu.Lock()
		_ = s.cfg.Auth.DeleteMeta(r.Context(), webSettingsKey(normDomain(body.Domain)))
		s.webSettingsMu.Unlock()
	case "tls":
		s.recordCustomCert(r.Context(), acct.Account, strings.ToLower(body.Domain), body.CertPEM)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": nextGen})
}

func (s *Server) handleDNSZone(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account   string                     `json:"account"`
		Domain    string                     `json:"domain"`
		ZoneText  string                     `json:"zone_text"`
		IPRewrite *agentclient.IPRewritePlan `json:"ip_rewrite"`
	}
	if err := decodeJSON(r, 256<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid DNS zone payload")
		return
	}
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), body.Account)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown account")
		return
	}
	if !canManageAccount(sess, acct) {
		writeErr(w, http.StatusForbidden, "account outside caller scope")
		return
	}
	nextGen := acct.Gen + 1
	req := agentclient.ConfigureDNSZoneRequest{
		Action:     "configure-dns-zone",
		Account:    acct.Account,
		Owner:      acct.Owner,
		Domain:     body.Domain,
		ZoneText:   body.ZoneText,
		IPRewrite:  body.IPRewrite,
		Generation: nextGen,
	}
	ip := peerIP(r).String()
	if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "configure-dns", body.Domain, ip, "failed")
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected DNS zone"))
		return
	}
	acct.Gen = nextGen
	_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "configure-dns", body.Domain, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": nextGen})
}

// The ports of the server's public services, besides those the firewall
// knows by name (SSH, the panel, webmail, calendars and the Web Disk): FTP,
// mail, DNS, sites, and DirectAdmin's API for billing systems.
var (
	serviceTCPPorts = []uint16{21, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 2222, 4190}
	serviceUDPPorts = []uint16{53}
)

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Kind       string                              `json:"kind"` // db-provision, db-lock, ftp, mail, cron, ssh, firewall, containers
		Account    string                              `json:"account"`
		Engine     string                              `json:"engine"`
		DbName     string                              `json:"db_name"`
		DbUser     string                              `json:"db_user"`
		Host       string                              `json:"host"`
		Secret     string                              `json:"secret"`
		DbHash     string                              `json:"db_hash"`
		ReadOnly   bool                                `json:"read_only"`
		FTP        []agentclient.FTPAccountSpec        `json:"ftp"`
		Mailboxes  []agentclient.MailboxSpec           `json:"mailboxes"`
		Forwarders []agentclient.MailForwarderSpec     `json:"forwarders"`
		Jobs       []agentclient.CronJobSpec           `json:"jobs"`
		Containers []agentclient.ContainerWorkloadSpec `json:"containers"`
		Shell      string                              `json:"shell"`
		SSHKeys    []string                            `json:"ssh_keys"`
		KeysOnly   bool                                `json:"keys_only"`
		Firewall   *agentclient.FirewallSpec           `json:"firewall"`
		Generation int64                               `json:"generation"`
	}
	if err := decodeJSON(r, 256<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid service configuration payload")
		return
	}
	ip := peerIP(r).String()
	if body.Kind == "firewall" {
		if sess.Role != panelauth.RoleAdmin || body.Firewall == nil {
			writeErr(w, http.StatusForbidden, "admin role and firewall spec required")
			return
		}
		if _, bearer := bearerToken(r); bearer {
			writeErr(w, http.StatusForbidden, "API tokens cannot change the firewall; sign in to the panel")
			return
		}
		// The older way in: the change goes on trial like any other, and is
		// checked against the admin panel port (POST /api/v1/firewall).
		port := body.Firewall.AdminPanelPort
		if port == 0 {
			port = 2087
		}
		s.applyFirewall(w, r, sess, *body.Firewall, "", port, false, false)
		return
	}
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), body.Account)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown account")
		return
	}
	if !canManageAccount(sess, acct) {
		writeErr(w, http.StatusForbidden, "account outside caller scope")
		return
	}
	nextGen := acct.Gen + 1
	var req any
	switch body.Kind {
	case "db-provision":
		req = agentclient.ProvisionDatabaseRequest{
			Action:       "provision-database",
			Account:      acct.Account,
			Owner:        acct.Owner,
			Engine:       body.Engine,
			DbName:       body.DbName,
			DbUser:       body.DbUser,
			Host:         body.Host,
			Secret:       body.Secret,
			PasswordHash: body.DbHash,
			Generation:   nextGen,
		}
	case "ftp":
		req = agentclient.ConfigureFTPRequest{Action: "configure-ftp", Account: acct.Account, Owner: acct.Owner, Accounts: body.FTP, Generation: nextGen}
	case "mail":
		req = agentclient.ConfigureMailRequest{Action: "configure-mail", Account: acct.Account, Owner: acct.Owner, Mailboxes: body.Mailboxes, Forwarders: body.Forwarders, Generation: nextGen}
	case "cron":
		req = agentclient.ConfigureCronRequest{Action: "configure-cron", Account: acct.Account, Owner: acct.Owner, Jobs: body.Jobs, Generation: nextGen}
	case "ssh":
		req = agentclient.ConfigureSSHRequest{Action: "configure-ssh", Account: acct.Account, Owner: acct.Owner, Shell: body.Shell, SSHKeys: body.SSHKeys, KeysOnly: body.KeysOnly, Generation: nextGen}
	case "containers":
		// The same apps as on /api/v1/apps, so the same plans have them.
		if s.leftOut(w, r, sess, "apps") {
			return
		}
		result := "ok"
		err := s.deployContainers(r.Context(), acct, body.Containers)
		if err != nil {
			result = "failed"
		}
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "service-"+body.Kind, acct.Account, ip, result)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	case "db-lock":
		if sess.Role == panelauth.RoleUser {
			writeErr(w, http.StatusForbidden, "reseller or admin role required")
			return
		}
		req = agentclient.EnforceDbQuotaRequest{Action: "enforce-db-quota", Account: acct.Account, Owner: acct.Owner, ReadOnly: body.ReadOnly, Generation: nextGen}
	default:
		writeErr(w, http.StatusBadRequest, "unsupported service kind")
		return
	}
	if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "service-"+body.Kind, acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected service operation"))
		return
	}
	acct.Gen = nextGen
	_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), acct)
	// A whole new list of FTP accounts or mailboxes brings its own
	// passwords, so the panel's copies of the old ones go, with their logins.
	switch body.Kind {
	case "ftp":
		_ = s.cfg.Auth.DeleteSubLogins(r.Context(), acct.Account, panelauth.RoleFTP)
	case "mail":
		_ = s.cfg.Auth.DeleteSubLogins(r.Context(), acct.Account, panelauth.RoleMailbox)
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "service-"+body.Kind, acct.Account, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": nextGen})
}

func (s *Server) handleHostTuning(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Profile        agentclient.HostHardwareProfile `json:"profile"`
		Pins           *agentclient.PinnedOverrides    `json:"pins"`
		SystemMemMin   *uint32                         `json:"system_mem_min_mib"`
		ApplyDatabases bool                            `json:"apply_databases"`
		ApplySysctl    bool                            `json:"apply_sysctl"`
		Generation     int64                           `json:"generation"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid host tuning payload")
		return
	}
	if body.Generation < 1 {
		body.Generation = time.Now().Unix()
	}
	req := agentclient.ApplyHostTuningRequest{
		Action:          "apply-host-tuning",
		Owner:           sess.Owner,
		Profile:         body.Profile,
		Pins:            body.Pins,
		SystemMemMinMiB: body.SystemMemMin,
		ApplyDatabases:  body.ApplyDatabases,
		ApplySysctl:     body.ApplySysctl,
		Generation:      body.Generation,
	}
	ip := peerIP(r).String()
	if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "apply-host-tuning", "host", ip, "failed")
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent rejected host tuning"))
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "apply-host-tuning", "host", ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": body.Generation})
}

func (s *Server) handleCreateSnapshot(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account          string `json:"account"`
		SnapshotID       string `json:"snapshot_id"`
		Reason           string `json:"reason"`
		IncludeDatabases bool   `json:"include_databases"`
		IncludeDNS       bool   `json:"include_dns"`
		Generation       int64  `json:"generation"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid snapshot payload")
		return
	}
	if body.Account == "" && sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "system snapshot requires admin role")
		return
	}
	owner := sess.Owner
	if body.Account != "" {
		acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), body.Account)
		if err != nil {
			writeErr(w, http.StatusNotFound, "unknown account")
			return
		}
		if !canManageAccount(sess, acct) {
			writeErr(w, http.StatusForbidden, "account outside caller scope")
			return
		}
		owner = acct.Owner
	}
	if body.Generation < 1 {
		body.Generation = time.Now().Unix()
	}
	req := agentclient.CreateSnapshotRequest{
		Action:           "create-snapshot",
		Account:          body.Account,
		Owner:            owner,
		SnapshotID:       body.SnapshotID,
		Reason:           body.Reason,
		IncludeDatabases: body.IncludeDatabases,
		IncludeDNS:       body.IncludeDNS,
		Generation:       body.Generation,
	}
	if _, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req); err != nil {
		writeErr(w, http.StatusBadRequest, agentReason(err, "agent failed to create pre-migration snapshot"))
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "create-snapshot", body.SnapshotID, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot_id": body.SnapshotID})
}

func (s *Server) handleExecuteMigration(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusForbidden, "reseller or admin role required for migration")
		return
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		RunID         string            `json:"run_id"`
		SourceProduct string            `json:"source_product"`
		SnapshotID    string            `json:"snapshot_id"`
		Account       string            `json:"account"`
		Owner         string            `json:"owner"`
		PrimaryDomain string            `json:"primary_domain"`
		Plan          string            `json:"plan"`
		Operations    []json.RawMessage `json:"operations"`
	}
	if err := decodeJSON(r, 2<<20, &body); err != nil || body.RunID == "" || body.Account == "" || len(body.Operations) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid migration execution payload")
		return
	}
	owner := sess.Owner
	if sess.Role == panelauth.RoleAdmin && body.Owner != "" {
		owner = body.Owner
	}
	ip := peerIP(r).String()

	// Validate the full plan before making changes. The server owns the
	// snapshot flags and generation even when a planner supplied step one.
	domains, zones, signed := []string{}, []string{}, []string{}
	var gen int64
	start := 0
	for i, op := range body.Operations {
		var step struct {
			Action, Account, Owner, Domain, Plan, SnapshotID string
			Generation                                       int64
		}
		if json.Unmarshal(op, &step) != nil || step.Owner != owner {
			writeErr(w, http.StatusBadRequest, "invalid migration step or owner")
			return
		}
		if i == 0 && step.Action == "create-snapshot" {
			if step.Account != "" || (body.SnapshotID != "" && step.SnapshotID != "" && body.SnapshotID != step.SnapshotID) {
				writeErr(w, http.StatusBadRequest, "inconsistent migration snapshot")
				return
			}
			if body.SnapshotID == "" {
				body.SnapshotID = step.SnapshotID
			}
			start = 1
			continue
		}
		if step.Account != body.Account || (i == start) != (step.Action == "create-account") {
			writeErr(w, http.StatusBadRequest, "migration must create the specified account first")
			return
		}
		switch step.Action {
		case "create-account":
			if step.Domain == "" || (body.PrimaryDomain != "" && body.PrimaryDomain != step.Domain) {
				writeErr(w, http.StatusBadRequest, "inconsistent primary domain")
				return
			}
			body.PrimaryDomain = step.Domain
			if body.Plan != "" && body.Plan != step.Plan {
				writeErr(w, http.StatusBadRequest, "inconsistent plan")
				return
			}
			body.Plan = step.Plan
		case "add-domain":
			domains = append(domains, step.Domain)
		case "configure-dns-zone":
			zones = append(zones, step.Domain)
		case "import-dnssec-keys":
			// Keys only for a zone the plan restored before.
			if !slices.Contains(zones, step.Domain) || slices.Contains(signed, step.Domain) {
				writeErr(w, http.StatusBadRequest, "DNSSEC keys must follow their zone")
				return
			}
			signed = append(signed, step.Domain)
		case "provision-database", "install-tls-certificate", "configure-ftp", "configure-mail", "configure-cron", "suspend-account":
		default:
			writeErr(w, http.StatusBadRequest, "unsupported migration step")
			return
		}
		gen = max(gen, step.Generation)
	}
	if start == len(body.Operations) {
		writeErr(w, http.StatusBadRequest, "missing account creation step")
		return
	}
	// A migrated account follows the rules of any new account: no reseller's
	// or admin's login name, and its reseller's limits. Running the same
	// migration again does not count the account twice.
	if u, err := s.cfg.Auth.GetUser(r.Context(), body.Account); err == nil && u.Role != panelauth.RoleUser {
		writeErr(w, http.StatusConflict, "a reseller or admin login has this name")
		return
	}
	changing := ""
	if a, err := s.cfg.Auth.GetManagedAccount(r.Context(), body.Account); err == nil && a.Owner == owner {
		changing = body.Account
	}
	if err := s.checkResellerLimits(r.Context(), sess, body.Plan, changing); err != nil {
		writeAPIError(w, err)
		return
	}
	if body.SnapshotID == "" {
		body.SnapshotID = fmt.Sprintf("pre-mig-%d", time.Now().UnixNano())
	}
	snapReq := agentclient.CreateSnapshotRequest{
		Action:           "create-snapshot",
		Owner:            owner,
		SnapshotID:       body.SnapshotID,
		Reason:           "automated pre-migration snapshot (" + body.SourceProduct + ")",
		IncludeDatabases: true,
		IncludeDNS:       true,
		Generation:       time.Now().UnixNano(),
	}
	if resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, snapReq); err != nil || !resp.OK {
		_ = s.cfg.Auth.SaveMigrationRun(r.Context(), body.RunID, sess.Username, body.Account, body.SourceProduct, "snapshot-failed", body.SnapshotID, "{}")
		writeErr(w, http.StatusBadRequest, "pre-migration snapshot failed; aborting cleanly")
		return
	}
	applied := start
	for _, rawOp := range body.Operations[start:] {
		if resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, rawOp); err != nil || !resp.OK {
			_ = s.cfg.Auth.SaveMigrationRun(r.Context(), body.RunID, sess.Username, body.Account, body.SourceProduct, "failed", body.SnapshotID, "{}")
			_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "migration-execute", body.Account, ip, "failed")
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": agentReason(err, "migration step rejected by agent"), "applied_steps": applied})
			return
		}
		if applied == start {
			// The agent took the account for this owner. Migrated mailboxes
			// and FTP accounts bring their own passwords, so the panel's
			// copies of any earlier ones go, with their logins.
			_ = s.cfg.Auth.DeleteSubLogins(r.Context(), body.Account, "")
		}
		applied++
	}
	dj, _ := json.Marshal(domains)
	zj, _ := json.Marshal(zones)
	if err := s.cfg.Auth.UpsertManagedAccount(r.Context(), panelauth.ManagedAccount{
		Account:   body.Account,
		Owner:     owner,
		Domain:    body.PrimaryDomain,
		Plan:      body.Plan,
		Shell:     "sftp",
		Domains:   string(dj),
		Databases: "[]",
		DNSZones:  string(zj),
		Gen:       gen,
	}); err != nil {
		_ = s.cfg.Auth.SaveMigrationRun(r.Context(), body.RunID, sess.Username, body.Account, body.SourceProduct, "registration-failed", body.SnapshotID, "{}")
		writeErr(w, http.StatusInternalServerError, "migration applied but account registration failed")
		return
	}
	now := s.rollClock()
	for _, d := range signed {
		_ = s.cfg.Auth.EnsureDNSSECRollover(r.Context(), d, body.Account, now)
		s.watchDNSSEC(r.Context(), body.Account, d, true, now)
	}
	_ = s.cfg.Auth.SaveMigrationRun(r.Context(), body.RunID, sess.Username, body.Account, body.SourceProduct, "completed", body.SnapshotID, "{}")
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "migration-execute", body.Account, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applied_steps": applied, "snapshot_id": body.SnapshotID})
}

func (s *Server) handleWHMCSConnect(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		writeErr(w, http.StatusForbidden, "reseller or admin role required")
		return
	}
	var body struct {
		Endpoint          string `json:"endpoint"`
		Identifier        string `json:"identifier"`
		Secret            string `json:"secret"`
		ServerName        string `json:"server_name"`
		Hostname          string `json:"hostname"`
		IPAddress         string `json:"ip_address"`
		Protocol          string `json:"protocol"`
		AccessHash        string `json:"access_hash"`
		AllowInsecureHTTP bool   `json:"allow_insecure_http"`
		// BillingIP limits the API token made for WHMCS to its address.
		BillingIP string `json:"billing_ip"`
	}
	if err := decodeJSON(r, 8192, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid WHMCS connect payload")
		return
	}
	// Without an access hash, WHMCS gets a new API token of this login
	// (named "whmcs", replacing the previous one), valid for a year.
	accessHash, madeToken := strings.TrimSpace(body.AccessHash), false
	if accessHash == "" {
		cidr := ""
		if body.BillingIP != "" {
			ip, err := netip.ParseAddr(strings.TrimSpace(body.BillingIP))
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid billing IP address")
				return
			}
			cidr = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		_ = s.cfg.Auth.RevokeAPIToken(r.Context(), sess.Username, "whmcs")
		tok, err := s.cfg.Auth.CreateAPIToken(r.Context(), sess.Username, "whmcs", false, cidr, time.Now().AddDate(1, 0, 0))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		accessHash, madeToken = tok, true
	}
	conn, err := billing.NewWHMCSConnector(billing.WHMCSConfig{
		Endpoint:          body.Endpoint,
		Identifier:        body.Identifier,
		Secret:            body.Secret,
		AllowInsecureHTTP: body.AllowInsecureHTTP,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := conn.SyncServerConnection(r.Context(), billing.WHMCSSyncRequest{
		ServerName: body.ServerName,
		Hostname:   body.Hostname,
		IPAddress:  body.IPAddress,
		Protocol:   body.Protocol,
		Owner:      sess.Username, // WHMCS signs in as this login
		AccessHash: accessHash,
	})
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "whmcs-connect", body.Hostname, ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "whmcs-connect", body.Hostname, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res, "token_created": madeToken})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if sess.Role != panelauth.RoleAdmin {
		writeErr(w, http.StatusForbidden, "admin role required")
		return
	}
	verifiedCount, err := s.cfg.Auth.VerifyAuditChain(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	entries, err := s.cfg.Auth.ListAudit(r.Context(), 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to read audit log")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"chain_verified": true,
		"verified_count": verifiedCount,
		"entries":        entries,
	})
}

type usageCgroupReport struct {
	CPUUsageUSec       uint64 `json:"cpu_usage_usec"`
	CPUNrThrottled     uint64 `json:"cpu_nr_throttled"`
	MemoryCurrentBytes uint64 `json:"memory_current_bytes"`
	MemoryPeakBytes    uint64 `json:"memory_peak_bytes"`
	OOMKillCount       uint64 `json:"oom_kill_count"`
	IOReadBytes        uint64 `json:"io_read_bytes"`
	IOWriteBytes       uint64 `json:"io_write_bytes"`
	PIDsCurrent        uint64 `json:"pids_current"`
}

type usageAccountReport struct {
	User                  string             `json:"user"`
	Owner                 string             `json:"owner"`
	Domain                string             `json:"domain"`
	Plan                  string             `json:"plan"`
	Project               uint32             `json:"project"`
	DiskUsedBytes         uint64             `json:"disk_used_bytes"`
	DiskLimitMiB          uint64             `json:"disk_limit_mib"`
	DBUsedBytes           uint64             `json:"db_used_bytes"`
	DBLimitMiB            uint64             `json:"db_limit_mib"`
	DBExceeded            bool               `json:"db_exceeded"`
	InodesUsed            uint64             `json:"inodes_used"`
	InodesLimit           uint64             `json:"inodes_limit"`
	QuotaPercent          uint8              `json:"quota_percent"`
	Warning80             bool               `json:"warning_80"`
	Warning95             bool               `json:"warning_95"`
	Exceeded100           bool               `json:"exceeded_100"`
	MonthlyBandwidthBytes uint64             `json:"monthly_bandwidth_bytes"`
	Cgroup                *usageCgroupReport `json:"cgroup,omitempty"`
	ContainerCount        uint32             `json:"container_count"`
	ContainerStorageBytes uint64             `json:"container_storage_bytes"`
}

func (s *Server) handleMonitoring(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	filter := scopeFilterForSession(sess)
	accts, err := s.cfg.Auth.ListManagedAccounts(r.Context(), sess.Role, filter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to list managed accounts")
		return
	}
	allowed := make(map[string]panelauth.ManagedAccount, len(accts))
	for _, a := range accts {
		allowed[a.Account] = a
	}

	var usageRows []usageAccountReport
	liveTelemetry := false
	if s.cfg.ReadUsage != nil {
		if raw, uerr := s.cfg.ReadUsage(r.Context()); uerr == nil && len(raw) > 0 {
			var parsed []usageAccountReport
			if json.Unmarshal(raw, &parsed) == nil {
				liveTelemetry = true
				for _, u := range parsed {
					if acct, ok := allowed[u.User]; ok && canManageAccount(sess, acct) {
						usageRows = append(usageRows, u)
					}
				}
			}
		}
	}
	if !liveTelemetry {
		usageRows = make([]usageAccountReport, 0, len(accts))
		for _, a := range accts {
			usageRows = append(usageRows, usageAccountReport{
				User: a.Account, Owner: a.Owner, Domain: a.Domain, Plan: a.Plan,
			})
		}
	}
	if usageRows == nil {
		usageRows = []usageAccountReport{}
	}

	policies, _ := s.cfg.Auth.ListMailPolicies(r.Context(), sess.Role, filter)
	events, _ := s.cfg.Auth.ListMailEvents(r.Context(), sess.Role, filter, "", "", "", "", "", 100)
	heldAccounts := 0
	for _, p := range policies {
		if p.OutboundHold {
			heldAccounts++
		}
	}
	quarantined, badDelivery := 0, 0
	for _, ev := range events {
		if ev.Status == "quarantined" || ev.Status == "held" {
			quarantined++
		} else if ev.Status == "deferred" || ev.Status == "bounced" || ev.Status == "rejected" {
			badDelivery++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"live_telemetry": liveTelemetry,
		"accounts_count": len(accts),
		"usage":          usageRows,
		"mail_health": map[string]int{
			"held_accounts":    heldAccounts,
			"quarantined_mail": quarantined,
			"delivery_issues":  badDelivery,
		},
	})
}
