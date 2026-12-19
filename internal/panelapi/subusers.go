package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Mailbox and FTP logins (cPanel's webmail and FTP sub-accounts). When the
// account's owner turns it on, a mailbox signs in with its address and
// password and manages its own password, forwarding and filters, sees its
// quota use and the account's spam settings, and opens webmail; an FTP
// account signs in with its login and password and gets the file manager
// inside its folder. Everything else answers 403: subLoginRoutes is the
// whole list, checked before any handler runs. Each request also checks
// that the login, its mailbox or FTP account, and its account still allow
// it, and ends the login's sessions when they do not.

// subLoginRoutes are the only endpoints mailbox and FTP logins may use.
var subLoginRoutes = map[string][]string{
	"GET /api/v1/auth/me":                 {panelauth.RoleMailbox, panelauth.RoleFTP},
	"POST /api/v1/auth/logout":            {panelauth.RoleMailbox, panelauth.RoleFTP},
	"POST /api/v1/sub/password":           {panelauth.RoleMailbox, panelauth.RoleFTP},
	"GET /api/v1/sub/mailbox":             {panelauth.RoleMailbox},
	"GET /api/v1/sub/mailbox/usage":       {panelauth.RoleMailbox},
	"POST /api/v1/sub/mailbox/forwarders": {panelauth.RoleMailbox},
	"POST /api/v1/sub/mailbox/filters":    {panelauth.RoleMailbox},
	"GET /api/v1/sub/ftp":                 {panelauth.RoleFTP},
	"GET /api/v1/files":                   {panelauth.RoleFTP},
	"GET /api/v1/files/read":              {panelauth.RoleFTP},
	"GET /api/v1/files/download":          {panelauth.RoleFTP},
	"POST /api/v1/files/write":            {panelauth.RoleFTP},
	"POST /api/v1/files/action":           {panelauth.RoleFTP},
}

const errSubRoute = "a mailbox or FTP login cannot do this"

func subRouteAllowed(role, pattern string) bool {
	return slices.Contains(subLoginRoutes[pattern], role)
}

// subLoginGate lets ordinary logins through, and a mailbox or FTP login
// only to its endpoints while it may still sign in.
func (s *Server) subLoginGate(w http.ResponseWriter, r *http.Request, sess panelauth.Session) bool {
	if !panelauth.IsSubRole(sess.Role) {
		return true
	}
	if !subRouteAllowed(sess.Role, r.Pattern) {
		writeErr(w, http.StatusForbidden, errSubRoute)
		return false
	}
	if !s.subLoginActive(r.Context(), sess) {
		_ = s.cfg.Auth.RevokeSubLoginSessions(r.Context(), sess.Role, sess.Username)
		writeErr(w, http.StatusUnauthorized, "session expired or invalid")
		return false
	}
	return true
}

// subLoginActive tells whether a mailbox or FTP login may still use the
// panel: see ActiveSubLoginAccount; besides, the domain of its name must
// still be its account's, and an FTP login's plan must keep the file
// manager.
func (s *Server) subLoginActive(ctx context.Context, sess panelauth.Session) bool {
	acct, err := s.cfg.Auth.ActiveSubLoginAccount(ctx, sess.Role, sess.Username, sess.Owner)
	if err != nil {
		return false
	}
	at := strings.LastIndexByte(sess.Username, '@')
	if at <= 0 || !domainBelongsToAccount(acct, sess.Username[at+1:]) {
		return false
	}
	if sess.Role == panelauth.RoleFTP {
		return !slices.Contains(s.disabledFeatures(ctx, acct.Account), "files")
	}
	return true
}

// subLogin signs in a mailbox or FTP login; ErrNoSubLogin means the name is
// not one.
func (s *Server) subLogin(ctx context.Context, name, password string, ip netip.Addr) (string, panelauth.Session, error) {
	tok, sess, err := s.cfg.Auth.SubLogin(ctx, name, password, ip, time.Now())
	if err == nil && !s.subLoginActive(ctx, sess) {
		_ = s.cfg.Auth.Logout(ctx, tok)
		return "", panelauth.Session{}, panelauth.ErrUnauthorized
	}
	return tok, sess, err
}

// sessionOwner is the owner a session shows: a mailbox or FTP login has
// none of its own.
func sessionOwner(sess panelauth.Session) string {
	if panelauth.IsSubRole(sess.Role) {
		return ""
	}
	return sess.Owner
}

// subAccount is the account of a mailbox or FTP login.
func (s *Server) subAccount(w http.ResponseWriter, r *http.Request, sess panelauth.Session) (panelauth.ManagedAccount, bool) {
	acct, err := s.cfg.Auth.GetManagedAccount(r.Context(), sess.Owner)
	if err != nil {
		writeErr(w, http.StatusNotFound, "unknown account")
		return acct, false
	}
	return acct, true
}

// subMailbox is the mailbox of a mailbox login.
func (s *Server) subMailbox(ctx context.Context, sess panelauth.Session) (panelauth.MailboxRecord, bool) {
	boxes, _ := s.cfg.Auth.ListMailboxes(ctx, panelauth.RoleUser, sess.Owner, sess.Owner)
	i := slices.IndexFunc(boxes, func(m panelauth.MailboxRecord) bool { return m.Email == sess.Username })
	if i < 0 {
		return panelauth.MailboxRecord{}, false
	}
	return boxes[i], true
}

// GET /api/v1/sub/mailbox: the mailbox login's own mailbox.
func (s *Server) handleSubMailbox(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	ctx := r.Context()
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return
	}
	box, ok := s.subMailbox(ctx, sess)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such mailbox")
		return
	}
	forwardTo, keepCopy := []string{}, false
	fwds, _ := s.cfg.Auth.ListMailForwarders(ctx, panelauth.RoleAdmin, "", acct.Account)
	for _, f := range fwds {
		if f.Source != sess.Username {
			continue
		}
		for _, d := range f.Destinations {
			if strings.EqualFold(d, sess.Username) {
				keepCopy = true
			} else {
				forwardTo = append(forwardTo, d)
			}
		}
	}
	filters := agentclient.MailFilters{Rules: []agentclient.FilterRule{}}
	if raw, _ := s.cfg.Auth.GetMailFilters(ctx, sess.Username); raw != "" {
		_ = json.Unmarshal([]byte(raw), &filters)
	}
	pol, _ := s.cfg.Auth.GetMailPolicy(ctx, acct.Account, acct.Owner)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "email": sess.Username, "quota_mib": box.QuotaMiB,
		"forward_to": forwardTo, "keep_copy": keepCopy, "filters": filters,
		// The account's spam settings, which its owner chooses.
		"spam": map[string]any{
			"preset": pol.SpamPreset, "greylist": pol.Greylist,
			"quarantine_tenths": pol.QuarantineTenths, "reject_tenths": pol.RejectTenths,
		},
	})
}

// GET /api/v1/sub/mailbox/usage: how much mail the mailbox holds.
func (s *Server) handleSubMailboxUsage(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return
	}
	box, ok := s.subMailbox(r.Context(), sess)
	local, dom, _ := strings.Cut(sess.Username, "@")
	if !ok || local == "" || strings.HasPrefix(local, ".") || strings.ContainsAny(sess.Username, "/\\") {
		writeErr(w, http.StatusNotFound, "no such mailbox")
		return
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.FileOpRequest{
		Action: "file-op", Account: acct.Account, Owner: acct.Owner, Op: "usage",
		Path: "mail/" + dom + "/" + local, Generation: acct.Gen,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not count the mailbox's mail")
		return
	}
	var out struct {
		Bytes     int64 `json:"bytes"`
		Files     int64 `json:"files"`
		Truncated bool  `json:"truncated"`
	}
	_ = json.Unmarshal(resp.Details, &out)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bytes": out.Bytes, "messages": out.Files,
		"truncated": out.Truncated, "quota_mib": box.QuotaMiB})
}

// maxSubForwards is how many addresses a mailbox login may forward to.
const maxSubForwards = 10

// POST /api/v1/sub/mailbox/forwarders {forward_to, keep_copy}: where the
// mailbox's mail goes besides (or instead of) the mailbox. An empty list
// stops forwarding.
func (s *Server) handleSubForwarders(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		ForwardTo []string `json:"forward_to"`
		KeepCopy  bool     `json:"keep_copy"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if len(body.ForwardTo) > maxSubForwards {
		writeErr(w, http.StatusBadRequest, "forward to at most 10 addresses")
		return
	}
	self := sess.Username
	dests := []string{}
	for _, d := range body.ForwardTo {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || d == self || slices.Contains(dests, d) {
			continue
		}
		if !validEmail(d) {
			writeErr(w, http.StatusBadRequest, "not an email address such as name@example.com: "+d)
			return
		}
		dests = append(dests, d)
	}
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return
	}
	ctx := r.Context()
	if len(dests) == 0 {
		_ = s.cfg.Auth.DeleteMailForwarder(ctx, acct.Account, self)
	} else {
		if body.KeepCopy {
			dests = append(dests, self)
		}
		if err := s.cfg.Auth.UpsertMailForwarder(ctx, panelauth.MailForwarderRecord{
			Account: acct.Account, Owner: acct.Owner, Source: self, Destinations: dests,
		}); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not save the forwarding")
			return
		}
	}
	ip := peerIP(r).String()
	if err := s.syncForwardersToAgent(r, &acct); err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "mail-save-forwarder", self, ip, "failed")
		writeErr(w, http.StatusBadGateway, "the mail server refused the forwarding")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "mail-save-forwarder", self, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/v1/sub/mailbox/filters {filters}: the mailbox's own filters and
// autoreply.
func (s *Server) handleSubFilters(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Filters agentclient.MailFilters `json:"filters"`
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid filters")
		return
	}
	if acct, ok := s.subAccount(w, r, sess); ok {
		s.saveMailFilters(w, r, sess, acct, sess.Username, body.Filters)
	}
}

// GET /api/v1/sub/ftp: the FTP login's own FTP account.
func (s *Server) handleSubFTP(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return
	}
	entries, err := s.listFTP(r.Context(), acct)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the FTP accounts")
		return
	}
	i := slices.IndexFunc(entries, func(e agentclient.FTPEntry) bool { return e.Login == sess.Username })
	if i < 0 || entries[i].Folder == "" {
		writeErr(w, http.StatusNotFound, "no such FTP account")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "login": entries[i].Login,
		"folder": entries[i].Folder, "quota_mib": entries[i].QuotaMiB})
}

// POST /api/v1/sub/password {current_password, new_password}: a mailbox or
// FTP login's new password, for mail or FTP too. The caller's session stays;
// the login's others end.
func (s *Server) handleSubPassword(w http.ResponseWriter, r *http.Request, sess panelauth.Session, token string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !validSubPassword(body.NewPassword) {
		writeErr(w, http.StatusBadRequest, "the new password must be 8 to 512 characters")
		return
	}
	ctx := r.Context()
	ip := peerIP(r).String()
	// A stolen session must not be enough to take the login over.
	if n, _ := s.cfg.Auth.CountRecentDenied(ctx, sess.Username, "password-check", time.Now().Add(-passwordWindow)); n >= passwordTries {
		writeErr(w, http.StatusTooManyRequests, "too many wrong passwords; try again later")
		return
	}
	if !s.cfg.Auth.CheckSubLoginPassword(ctx, sess.Role, sess.Username, body.CurrentPassword) {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "password-check", sess.Username, ip, "denied")
		writeErr(w, http.StatusForbidden, "the current password is wrong")
		return
	}
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return
	}
	box, isBox := s.subMailbox(ctx, sess)
	if sess.Role == panelauth.RoleMailbox && !isBox {
		writeErr(w, http.StatusNotFound, "no such mailbox")
		return
	}
	hash, err := agentclient.HashPasswordSHA512(body.NewPassword)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid password")
		return
	}
	_, err = s.applyNextGen(r, &acct, func(gen int64) any {
		if sess.Role == panelauth.RoleFTP {
			return agentclient.ManageFTPEntryRequest{Action: "manage-ftp-entry", Account: acct.Account, Owner: acct.Owner,
				EntryAction: "set-password", Login: sess.Username, PasswordHash: hash, Generation: gen}
		}
		return agentclient.ManageMailEntryRequest{Action: "manage-mail-entry", Account: acct.Account, Owner: acct.Owner,
			EntryAction: "upsert-mailbox", Email: sess.Username, PasswordHash: hash, QuotaMiB: box.QuotaMiB, Generation: gen}
	})
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "sub-password", sess.Username, ip, "failed")
		writeErr(w, http.StatusBadGateway, "the server refused the new password")
		return
	}
	if err := s.cfg.Auth.SetSubLoginPassword(ctx, sess.Role, sess.Username, acct.Account, body.NewPassword, token); err != nil {
		writeErr(w, http.StatusInternalServerError, "the password changed, but the panel could not keep it; sign in again")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "sub-password", sess.Username, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// validSubPassword accepts what panel logins accept: 8 to 512 bytes, no NUL.
func validSubPassword(p string) bool {
	return len(p) >= 8 && len(p) <= 512 && !strings.ContainsRune(p, 0)
}

// listFTP reads an account's FTP accounts from the agent.
func (s *Server) listFTP(ctx context.Context, acct panelauth.ManagedAccount) ([]agentclient.FTPEntry, error) {
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.ListFTPRequest{
		Action: "list-ftp", Account: acct.Account, Owner: acct.Owner, Generation: acct.Gen,
	})
	if err != nil {
		return nil, err
	}
	var d struct {
		FTP []agentclient.FTPEntry `json:"ftp"`
	}
	if err := json.Unmarshal(resp.Details, &d); err != nil {
		return nil, err
	}
	if d.FTP == nil {
		d.FTP = []agentclient.FTPEntry{}
	}
	return d.FTP, nil
}

// ftpFolderRe matches a folder of the home: plain names joined by "/".
var ftpFolderRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

// ftpLocalRe matches the name before @ of a new FTP login, as the agent
// checks it.
var ftpLocalRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9._-]*[a-z0-9_-])?$`)

// ftpFolder cleans the folder an FTP account gets: "" or "/" is the whole
// home, "." for the agent.
func ftpFolder(f string) (string, bool) {
	f = strings.Trim(strings.TrimSpace(f), "/")
	if f == "" {
		return ".", true
	}
	if len(f) > 512 || !ftpFolderRe.MatchString(f) {
		return "", false
	}
	for _, seg := range strings.Split(f, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	return f, true
}

// GET /api/v1/ftp?account=NAME: the account's FTP accounts, without their
// passwords, and how many its plan allows.
func (s *Server) handleListFTP(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	entries, err := s.listFTP(r.Context(), acct)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the FTP accounts")
		return
	}
	out := map[string]any{"ok": true, "account": acct.Account, "ftp": entries}
	if plans, err := s.listPlans(r.Context()); err == nil {
		if p, ok := plans[acct.Plan]; ok {
			out["max"] = p.MaxFtpAccounts
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/ftp {account, action, login, password, folder, quota_mib}:
// add (login is name@domain on one of the account's domains), delete, or
// password. Other FTP accounts stay as they are.
func (s *Server) handleFTPAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account  string `json:"account"`
		Action   string `json:"action"`
		Login    string `json:"login"`
		Password string `json:"password"`
		Folder   string `json:"folder"`
		QuotaMiB uint32 `json:"quota_mib"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ctx := r.Context()
	login := strings.ToLower(strings.TrimSpace(body.Login))
	have, err := s.listFTP(ctx, acct)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the FTP accounts")
		return
	}
	exists := slices.ContainsFunc(have, func(e agentclient.FTPEntry) bool { return e.Login == login })
	req := agentclient.ManageFTPEntryRequest{Action: "manage-ftp-entry", Account: acct.Account, Owner: acct.Owner, Login: login}
	switch body.Action {
	case "add":
		at := strings.LastIndexByte(login, '@')
		if len(login) > 64 || at <= 0 || strings.HasSuffix(login, ".") || !domainBelongsToAccount(acct, login[at+1:]) {
			writeErr(w, http.StatusBadRequest, "an FTP login is name@domain on one of the account's domains, at most 64 characters")
			return
		}
		if local := login[:at]; !ftpLocalRe.MatchString(local) || strings.Contains(local, "..") {
			writeErr(w, http.StatusBadRequest, "the name before @ may have lowercase letters, digits, dots, dashes and underscores")
			return
		}
		folder, ok := ftpFolder(body.Folder)
		if !ok {
			writeErr(w, http.StatusBadRequest, "the folder is a path in the home such as public_html/shop")
			return
		}
		if exists {
			writeErr(w, http.StatusConflict, "this FTP account already exists")
			return
		}
		if plans, err := s.listPlans(ctx); err == nil {
			if p, ok := plans[acct.Plan]; ok && len(have) >= int(p.MaxFtpAccounts) {
				writeErr(w, http.StatusConflict, "the account's plan allows no more FTP accounts")
				return
			}
		}
		req.EntryAction, req.RelHome, req.QuotaMiB = "add", folder, body.QuotaMiB
	case "password":
		req.EntryAction = "set-password"
	case "delete":
		req.EntryAction = "delete"
	default:
		writeErr(w, http.StatusBadRequest, "action is add, delete or password")
		return
	}
	if body.Action != "add" && !exists {
		writeErr(w, http.StatusNotFound, "no such FTP account")
		return
	}
	if body.Action != "delete" {
		if !validSubPassword(body.Password) {
			writeErr(w, http.StatusBadRequest, "the password must be 8 to 512 characters")
			return
		}
		if req.PasswordHash, err = agentclient.HashPasswordSHA512(body.Password); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid password")
			return
		}
	}
	ip := peerIP(r).String()
	if _, err := s.applyNextGen(r, &acct, func(gen int64) any {
		req.Generation = gen
		return req
	}); err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ftp-"+body.Action, acct.Account+":"+login, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the server refused the FTP change")
		return
	}
	switch body.Action {
	case "delete":
		_ = s.cfg.Auth.DeleteSubLogin(ctx, panelauth.RoleFTP, login)
	default:
		_ = s.cfg.Auth.SetSubLoginPassword(ctx, panelauth.RoleFTP, login, acct.Account, body.Password, "")
	}
	if body.Action == "add" && req.RelHome != "." {
		// Pure-FTPd needs the folder; a failure here shows at the first sign-in.
		_, _ = s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.FileOpRequest{
			Action: "file-op", Account: acct.Account, Owner: acct.Owner, Op: "mkdir", Path: req.RelHome, Generation: acct.Gen,
		})
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "ftp-"+body.Action, acct.Account+":"+login, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /api/v1/sublogins[?account=NAME]: the mailbox and FTP logins of one
// account, or of every account the caller manages.
func (s *Server) handleListSubLogins(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	ctx := r.Context()
	var logins []panelauth.SubLogin
	var err error
	if name := r.URL.Query().Get("account"); name != "" {
		acct, ok := s.managedAccountFor(w, r, sess, name)
		if !ok {
			return
		}
		logins, err = s.cfg.Auth.ListSubLogins(ctx, acct.Account)
	} else {
		var accts []panelauth.ManagedAccount
		if accts, err = s.cfg.Auth.ListManagedAccounts(ctx, sess.Role, scopeFilterForSession(sess)); err == nil {
			var all []panelauth.SubLogin
			all, err = s.cfg.Auth.ListSubLogins(ctx, "")
			logins = slices.DeleteFunc(all, func(l panelauth.SubLogin) bool {
				return !slices.ContainsFunc(accts, func(a panelauth.ManagedAccount) bool { return a.Account == l.Account })
			})
		}
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the logins")
		return
	}
	if logins == nil {
		logins = []panelauth.SubLogin{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logins": logins})
}

// POST /api/v1/sublogins {account, kind, name, enabled}: turns a mailbox's
// or FTP account's panel login on or off.
func (s *Server) handleSetSubLogin(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Kind    string `json:"kind"`
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil || !panelauth.IsSubRole(body.Kind) {
		writeErr(w, http.StatusBadRequest, "need an account, a kind (mailbox or ftp), a name and enabled")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ctx := r.Context()
	name := strings.ToLower(strings.TrimSpace(body.Name))
	if body.Enabled {
		at := strings.LastIndexByte(name, '@')
		if at <= 0 || !domainBelongsToAccount(acct, name[at+1:]) {
			writeErr(w, http.StatusBadRequest, "only names like name@domain, on one of the account's domains, can sign in")
			return
		}
		switch body.Kind {
		case panelauth.RoleMailbox:
			boxes, _ := s.cfg.Auth.ListMailboxes(ctx, panelauth.RoleUser, acct.Account, acct.Account)
			if !slices.ContainsFunc(boxes, func(m panelauth.MailboxRecord) bool { return m.Email == name }) {
				writeErr(w, http.StatusNotFound, "no such mailbox in the account")
				return
			}
		case panelauth.RoleFTP:
			if slices.Contains(s.disabledFeatures(ctx, acct.Account), "files") {
				writeErr(w, http.StatusConflict, "the account's plan leaves out the file manager, which FTP logins use")
				return
			}
		}
	}
	err := s.cfg.Auth.SetSubLoginEnabled(ctx, body.Kind, name, acct.Account, body.Enabled)
	switch {
	case errors.Is(err, panelauth.ErrSubLoginTaken), errors.Is(err, panelauth.ErrSubLoginNoPassword):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	action := "sublogin-off"
	if body.Enabled {
		action = "sublogin-on"
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, action, body.Kind+":"+name, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
