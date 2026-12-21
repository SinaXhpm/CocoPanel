package panelapi

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/filemgr"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// FTP logins (cPanel's FTP Accounts). The account's own name and password
// open its home; every further login has a password of its own and is
// limited to one folder. Changing one leaves the others alone. The panel
// keeps no passwords; the server's password file has their hashes.

var ftpNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

// minOwnPassword is the shortest password people may choose for a login
// that the whole Internet can try.
const minOwnPassword = 10

// GET /api/v1/ftp?account=
func (s *Server) handleListFTP(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	_, d, ok := s.ownAccount(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	if d.FTP == nil {
		d.FTP = []ftpLogin{}
	}
	for i := range d.FTP {
		if d.FTP[i].Folder == "." {
			d.FTP[i].Folder = ""
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "logins": d.FTP, "max": d.Limits.MaxFtpAccounts, "connect": s.ftpConnect(r), "available": d.has("ftp")})
}

func (s *Server) ftpConnect(r *http.Request) map[string]any {
	return map[string]any{"server": s.publicHost(r), "port": 21, "encryption": "FTP over TLS, explicit (FTPES)",
		"note": "Programs such as FileZilla, WinSCP and Cyberduck connect with these values. Connections without TLS are refused, because they would send the password readable."}
}

// POST /api/v1/ftp {account, op, login, folder, quota_mib, password}. op is
// add, change, password or delete ("action" is read as "op" too). A login
// without @ gets the account's main domain. Without a password one is made
// and shown once. A login that may sign in to the panel (see subusers.go)
// gets the same new password there, and is removed with its FTP account.
func (s *Server) handleFTPAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account  string  `json:"account"`
		Op       string  `json:"op"`
		Action   string  `json:"action"`
		Login    string  `json:"login"`
		Folder   *string `json:"folder"`
		QuotaMiB *int    `json:"quota_mib"`
		Password string  `json:"password"`
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	if body.Op == "" {
		body.Op = body.Action
	}
	acct, d, ok := s.ownAccount(w, r, sess, body.Account)
	if !ok {
		return
	}
	if !d.has("ftp") {
		writeErr(w, http.StatusBadRequest, "this server has no FTP; SFTP works with the account's login or an SSH key")
		return
	}
	login := strings.ToLower(strings.TrimSpace(body.Login))
	if strings.EqualFold(login, acct.Account) {
		writeErr(w, http.StatusConflict, "this is the account's own login; it has the account's password, and changes with it")
		return
	}
	if i := slices.IndexFunc(d.FTP, func(f ftpLogin) bool { return f.Login == login || f.Login == strings.TrimSpace(body.Login) }); i >= 0 {
		login = d.FTP[i].Login // also one an import brought, without a domain
	} else {
		name, domain, given := strings.Cut(login, "@")
		if !given {
			domain = strings.ToLower(acct.Domain)
		}
		if !ftpNameRe.MatchString(name) {
			writeErr(w, http.StatusBadRequest, "name the login: up to 32 letters, digits, dots, - and _, such as designer")
			return
		}
		if d.domainOf(domain) == nil || domain == "" {
			writeErr(w, http.StatusBadRequest, "the login's domain does not belong to this account")
			return
		}
		login = name + "@" + domain
	}
	exists := slices.ContainsFunc(d.FTP, func(f ftpLogin) bool { return f.Login == login })
	if exists && body.Op == "add" {
		writeErr(w, http.StatusConflict, "there is already a login "+login)
		return
	}
	if !exists && body.Op != "add" {
		writeErr(w, http.StatusNotFound, "there is no login "+login)
		return
	}
	if body.QuotaMiB != nil && (*body.QuotaMiB < 0 || *body.QuotaMiB > 1<<30) {
		writeErr(w, http.StatusBadRequest, "quota_mib is the space of this login in MiB; 0 is no limit of its own")
		return
	}

	change := agentclient.FTPChange{Username: login}
	out := map[string]any{"ok": true, "login": login}
	password := ""
	var err error
	switch body.Op {
	case "add":
		folder := "public_html"
		if body.Folder != nil {
			folder = *body.Folder
		}
		if change.RelHome, err = s.ftpFolder(r.Context(), acct, folder); err == nil {
			change.QuotaMiB = body.QuotaMiB
			password, change.PasswordHash, err = loginPassword(body.Password)
		}
	case "change":
		if body.Folder != nil {
			change.RelHome, err = s.ftpFolder(r.Context(), acct, *body.Folder)
		}
		change.QuotaMiB = body.QuotaMiB
	case "password":
		password, change.PasswordHash, err = loginPassword(body.Password)
	case "delete":
		change.Delete = true
	default:
		writeErr(w, http.StatusBadRequest, "op must be add, change, password or delete")
		return
	}
	if err != nil {
		writeFileErr(w, err)
		return
	}
	err = s.applyAccountChange(r.Context(), acct.Account, func(a panelauth.ManagedAccount, gen int64) any {
		return agentclient.ManageFTPRequest{Action: "manage-ftp", Account: a.Account, Owner: a.Owner, Change: change, Generation: gen}
	})
	s.auditResult(r, sess, "ftp-"+body.Op, login, err)
	if err != nil {
		writeAgentErr(w, err)
		return
	}
	switch {
	case change.Delete:
		_ = s.cfg.Auth.DeleteSubLogin(r.Context(), panelauth.RoleFTP, login)
	case password != "":
		_ = s.cfg.Auth.SetSubLoginPassword(r.Context(), panelauth.RoleFTP, login, acct.Account, password, "")
	}
	if password != "" {
		out["password"], out["connect"] = password, s.ftpConnect(r)
		out["note"] = "the password is shown only now"
	}
	writeJSON(w, http.StatusOK, out)
}

// loginPassword hashes the password somebody chose, or a random one.
func loginPassword(chosen string) (password, hash string, err error) {
	if chosen == "" {
		chosen = newPassword()
	}
	if len(chosen) < minOwnPassword || len(chosen) > 128 {
		return "", "", errCode(http.StatusBadRequest, "choose a password of 10 to 128 characters, or leave it out to get a random one")
	}
	hash, err = agentclient.HashPasswordSHA512(chosen)
	if err != nil {
		err = errCode(http.StatusBadRequest, "this password cannot be used")
	}
	return chosen, hash, err
}

// ftpFolder checks the folder a login is limited to and makes it when it
// does not exist yet. "" is the whole home, which the server calls ".".
func (s *Server) ftpFolder(ctx context.Context, acct panelauth.ManagedAccount, folder string) (string, error) {
	p, err := s.loginFolder(ctx, acct, folder)
	if err == nil && p == "" {
		p = "."
	}
	return p, err
}

// cleanLoginFolder checks the name of a folder a login is limited to; ""
// is the whole home.
func cleanLoginFolder(folder string) (string, error) {
	p, err := filemgr.Clean(folder)
	if err != nil {
		return "", err
	}
	if p == "." {
		return "", nil
	}
	if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ':' }) {
		return "", errCode(http.StatusBadRequest, "a folder with such a name cannot be used for a login")
	}
	return p, nil
}

// loginFolder checks the folder a login is limited to, and makes it when
// it does not exist yet. "" is the whole home.
func (s *Server) loginFolder(ctx context.Context, acct panelauth.ManagedAccount, folder string) (string, error) {
	p, err := cleanLoginFolder(folder)
	if err != nil || p == "" {
		return "", err
	}
	rep, err := s.fileDo(ctx, acct, filemgr.Request{Op: "info", Path: p})
	var fe *filemgr.Error
	if errors.As(err, &fe) && fe.Code == filemgr.CodeNotFound {
		_, err = s.fileDo(ctx, acct, filemgr.Request{Op: "mkdir", Path: p})
		return p, err
	}
	if err != nil {
		return "", err
	}
	if !isFolder(rep) {
		return "", errCode(http.StatusBadRequest, p+" is not a folder")
	}
	return p, nil
}
