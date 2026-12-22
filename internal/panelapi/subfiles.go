package panelapi

import (
	"encoding/base64"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/coco-panel/cocopanel/internal/filemgr"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The file manager of an FTP login: what the login reaches over FTP, in the
// browser. Each request looks the login up in the FTP server's own list, so
// a folder or quota its owner changed counts at once, and goes to the
// account's file service with that folder as its root (see filemgr's
// folder.go): neither ".." nor a link leads out of it. The login can list,
// download, upload, make files and folders, rename, edit small files and
// delete. Deleting is for good, as over FTP, and the login's FTP quota
// counts for what it writes. The general file routes stay closed to it.

// fileScope is what a file request works on: the account's whole home, or
// the folder of an FTP login.
type fileScope struct {
	acct panelauth.ManagedAccount
	// folder is the FTP login's ("." is the whole home); "" is no limit.
	folder string
	// quota is the FTP login's own, in bytes; 0 is none.
	quota int64
	// public: for someone outside the account, such as a shared link's
	// visitor. Refusals then say nothing about the home.
	public bool
}

// header is what limits a transfer to the scope.
func (f fileScope) header() http.Header {
	h := http.Header{}
	if f.folder != "" {
		h.Set(filemgr.FolderHeader, f.folder)
		if f.quota > 0 {
			h.Set(filemgr.FolderQuotaHeader, strconv.FormatInt(f.quota, 10))
		}
	}
	return h
}

// audited is a request as the audit log shows it: paths from the home.
func (f fileScope) audited(req filemgr.Request) filemgr.Request {
	if f.folder == "" {
		return req
	}
	from := func(p string) string {
		if p == "" {
			return ""
		}
		return path.Join(f.folder, path.Clean("/"+p))
	}
	req.Path, req.To = from(req.Path), from(req.To)
	req.Paths = slices.Clone(req.Paths)
	for i, p := range req.Paths {
		req.Paths[i] = from(p)
	}
	return req
}

// subFTPLogin is the FTP login of a session as the FTP server has it now.
func (s *Server) subFTPLogin(w http.ResponseWriter, r *http.Request, sess panelauth.Session) (panelauth.ManagedAccount, ftpLogin, bool) {
	acct, ok := s.subAccount(w, r, sess)
	if !ok {
		return acct, ftpLogin{}, false
	}
	d, err := s.accountDetails(r.Context(), acct)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the FTP accounts")
		return acct, ftpLogin{}, false
	}
	// The account's own login is no sub-login: it has the account's password.
	i := slices.IndexFunc(d.FTP, func(f ftpLogin) bool { return f.Login == sess.Username && !f.Own })
	if i < 0 {
		writeErr(w, http.StatusNotFound, "no such FTP account")
		return acct, ftpLogin{}, false
	}
	return acct, d.FTP[i], true
}

// subScope is the folder an FTP login's file manager works in.
func (s *Server) subScope(w http.ResponseWriter, r *http.Request, sess panelauth.Session) (fileScope, bool) {
	acct, login, ok := s.subFTPLogin(w, r, sess)
	if !ok {
		return fileScope{}, false
	}
	if slices.Contains(s.disabledFeatures(r.Context(), acct.Account), "files") {
		writeErr(w, http.StatusForbidden, "the hosting plan of this account does not include the file manager")
		return fileScope{}, false
	}
	// Never "", which would be no limit at all.
	folder := login.Folder
	if folder == "" {
		folder = "."
	}
	return fileScope{acct: acct, folder: folder, quota: int64(login.QuotaMiB) << 20}, true
}

// subTransfer is subScope for a request that moves a file, which takes one
// of the login's places for transfers.
func (s *Server) subTransfer(w http.ResponseWriter, r *http.Request, sess panelauth.Session) (fileScope, func(), bool) {
	f, ok := s.subScope(w, r, sess)
	if !ok {
		return f, nil, false
	}
	leave, ok := s.fileSt.enter(sess.Username)
	if !ok {
		writeErr(w, http.StatusTooManyRequests, "too many files are being sent at once; wait for one to finish")
		return f, nil, false
	}
	return f, leave, true
}

// GET /api/v1/sub/files?path=&hidden=&offset=&limit=: a folder of the FTP
// login's.
func (s *Server) handleSubListFiles(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	f, ok := s.subScope(w, r, sess)
	if !ok {
		return
	}
	q := r.URL.Query()
	rep, err := s.fileDo(r.Context(), f.acct, filemgr.Request{Op: "list", Path: q.Get("path"), PathB64: q.Get("path_b64"),
		Hidden: boolParam(q, "hidden", false), Offset: intParam(q, "offset"), Limit: int(intParam(q, "limit")), Folder: f.folder})
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeFileReply(w, rep)
}

// GET /api/v1/sub/files/download?path=: a file of the FTP login's, or a
// folder (or several path=) as one zip.
func (s *Server) handleSubDownload(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	f, leave, ok := s.subTransfer(w, r, sess)
	if !ok {
		return
	}
	defer leave()
	s.download(w, r, f)
}

// PUT /api/v1/sub/files/content?path=&conflict=&parents=1: saves the body
// as a file, of any size the login's quota and the account have room for.
func (s *Server) handleSubPutContent(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	f, leave, ok := s.subTransfer(w, r, sess)
	if !ok {
		return
	}
	defer leave()
	s.putContent(w, r, sess, f)
}

// subFileActions are the changes an FTP login can make.
var subFileActions = []string{"mkdir", "new-file", "rename", "write", "delete"}

// POST /api/v1/sub/files/action {op, path or paths, name, to, content_b64,
// append, if_match, conflict}: op is mkdir, new-file, rename, write (at
// most 1 MiB; larger files go to PUT /api/v1/sub/files/content) or delete.
func (s *Server) handleSubFileAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Op         string   `json:"op"`
		Path       string   `json:"path"`
		PathB64    string   `json:"path_b64"`
		Paths      []string `json:"paths"`
		PathsB64   []string `json:"paths_b64"`
		Name       string   `json:"name"`
		To         string   `json:"to"`
		ToB64      string   `json:"to_b64"`
		ContentB64 string   `json:"content_b64"`
		Append     bool     `json:"append"`
		IfMatch    string   `json:"if_match"`
		Conflict   string   `json:"conflict"`
	}
	if err := decodeJSON(r, 1400<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request (at most 1 MiB at a time; larger files go to PUT /api/v1/sub/files/content)")
		return
	}
	if !slices.Contains(subFileActions, body.Op) {
		writeErr(w, http.StatusBadRequest, "op must be one of "+strings.Join(subFileActions, ", "))
		return
	}
	if _, err := base64.StdEncoding.DecodeString(body.ContentB64); err != nil {
		writeErr(w, http.StatusBadRequest, "content_b64 is not base64")
		return
	}
	if len(body.Paths)+len(body.PathsB64) > 1000 {
		writeErr(w, http.StatusBadRequest, "at most 1000 paths at a time")
		return
	}
	f, ok := s.subScope(w, r, sess)
	if !ok {
		return
	}
	if body.Conflict == "ask" {
		body.Conflict = filemgr.ConflictFail
	}
	req := filemgr.Request{Op: body.Op, Path: body.Path, PathB64: body.PathB64, Paths: body.Paths, PathsB64: body.PathsB64,
		Name: body.Name, To: body.To, ToB64: body.ToB64, ContentB64: body.ContentB64, Append: body.Append, IfMatch: body.IfMatch,
		Conflict: body.Conflict, Folder: f.folder, QuotaBytes: f.quota}
	// New files and folders get the permissions the account's owner chose.
	switch st := s.fileSettings(r.Context(), f.acct.Account); req.Op {
	case "mkdir":
		req.Mode = st.FolderMode
	case "new-file":
		req.Mode = st.FileMode
	}
	rep, err := s.fileDo(r.Context(), f.acct, req)
	if !req.Append {
		s.auditFiles(r, sess, f.acct.Account, f.audited(req), err)
	}
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeFileReply(w, rep)
}
