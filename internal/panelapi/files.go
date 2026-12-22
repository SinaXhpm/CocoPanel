package panelapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/fileclient"
	"github.com/coco-panel/cocopanel/internal/filemgr"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The file manager (cPanel's File Manager, Disk Usage and Web Disk). Every
// account has a file service of its own, run as its user; the panel checks
// who is asking and passes the request on. Anything that may take long is a
// job: the request waits a moment for it, and after that answers 202 with
// the job, to ask for again.

// fileState limits how many files move at once.
type fileState struct {
	mu     sync.Mutex
	moving map[string]int
	total  int
	chores string // the day the trash was last looked after
	// shares guards changes of shared links (fileshares.go).
	shares sync.Mutex
}

const (
	maxTransfersPerLogin = 10
	maxTransfers         = 200
	// transferIdle ends a transfer in which nothing moves any more.
	transferIdle = 2 * time.Minute
)

func (f *fileState) enter(who string) (func(), bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.moving[who] >= maxTransfersPerLogin || f.total >= maxTransfers {
		return nil, false
	}
	if f.moving == nil {
		f.moving = map[string]int{}
	}
	f.moving[who]++
	f.total++
	return func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.total--
		if f.moving[who]--; f.moving[who] <= 0 {
			delete(f.moving, who)
		}
	}, true
}

// openFiles has the agent make an account's file service answer again.
func (s *Server) openFiles(ctx context.Context, acct panelauth.ManagedAccount) error {
	if err := s.agentReady(); err != nil {
		return err
	}
	_, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.AccountRequest{Action: "open-files", Account: acct.Account, Owner: acct.Owner, Generation: acct.Gen})
	return err
}

var errSuspended = errCode(http.StatusForbidden, "the account is suspended")

// fileDo runs one operation in an account's home. A service that does not
// answer is repaired once: after an upgrade, or when it crashed too often.
func (s *Server) fileDo(ctx context.Context, acct panelauth.ManagedAccount, req filemgr.Request) (*fileclient.Reply, error) {
	if acct.Suspended {
		return nil, errSuspended
	}
	rep, err := s.files.Do(ctx, acct.Account, req)
	if errors.Is(err, fileclient.ErrUnavailable) && s.openFiles(ctx, acct) == nil {
		rep, err = s.files.Do(ctx, acct.Account, req)
	}
	return rep, err
}

// fileSend is fileDo for transfers. The body is only sent once, so an
// unreachable service is repaired before the transfer starts.
func (s *Server) fileSend(ctx context.Context, acct panelauth.ManagedAccount, method, target string, header http.Header, body io.Reader, length int64) (*http.Response, error) {
	if acct.Suspended {
		return nil, errSuspended
	}
	res, err := s.files.Send(ctx, acct.Account, method, target, header, body, length)
	if errors.Is(err, fileclient.ErrUnavailable) && s.openFiles(ctx, acct) == nil {
		// Nothing of the body was read: there was nobody to send it to.
		res, err = s.files.Send(ctx, acct.Account, method, target, header, body, length)
	}
	return res, err
}

// writeFileErr answers with the reason and its code (not-found, exists,
// no-space, changed, ...), which programs can act on.
func writeFileErr(w http.ResponseWriter, err error) {
	var fe *filemgr.Error
	var ae *apiError
	switch {
	case errors.As(err, &fe):
		writeJSON(w, filemgr.StatusOf(fe.Code), map[string]any{"ok": false, "error": fe.Msg, "code": fe.Code})
	case errors.As(err, &ae):
		writeErr(w, ae.code, ae.msg)
	default:
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	}
}

// writeFileReply answers with the result's fields, or with the job that is
// still running.
func writeFileReply(w http.ResponseWriter, rep *fileclient.Reply) {
	if rep.Job != nil {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "job": rep.Job})
		return
	}
	out := map[string]any{}
	_ = json.Unmarshal(rep.Result, &out)
	if out == nil {
		out = map[string]any{}
	}
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}

// isFolder says whether an info answer is about a folder, or a link to one.
func isFolder(rep *fileclient.Reply) bool {
	var info filemgr.Info
	_ = json.Unmarshal(rep.Result, &info)
	return info.Type == "dir" || info.Type == "link" && info.TargetType == "dir"
}

// fileSettings are an account's own preferences for its file manager.
type fileSettings struct {
	// StartFolder is where a file manager opens; "" is the home.
	StartFolder string `json:"start_folder"`
	ShowHidden  bool   `json:"show_hidden"`
	Sort        string `json:"sort"` // name, size, mtime or type
	SortDesc    bool   `json:"sort_desc"`
	// UseTrash moves deleted files to the trash; TrashDays empties it after
	// that many days (0 never does).
	UseTrash  bool `json:"use_trash"`
	TrashDays int  `json:"trash_days"`
	// OnConflict is what happens when something is in the way and the
	// request does not say: ask (refuse, so one can ask), overwrite, skip
	// or rename.
	OnConflict string `json:"on_conflict"`
	FileMode   string `json:"file_mode"`
	FolderMode string `json:"folder_mode"`
	// SkipInSearch leaves out folders with these names.
	SkipInSearch []string `json:"skip_in_search"`
}

func defaultFileSettings() fileSettings {
	return fileSettings{StartFolder: "public_html", Sort: "name", UseTrash: true, TrashDays: 30, OnConflict: "ask",
		FileMode: "0644", FolderMode: "0755", SkipInSearch: []string{"node_modules", ".git"}}
}

var modeRe = regexp.MustCompile(`^0?[0-7]{3}$`)

func (f *fileSettings) check() error {
	folder, err := filemgr.Clean(f.StartFolder)
	if err != nil {
		return err
	}
	if f.StartFolder = folder; folder == "." {
		f.StartFolder = ""
	}
	switch {
	case !slices.Contains([]string{"name", "size", "mtime", "type"}, f.Sort):
		return errors.New("sort must be name, size, mtime or type")
	case f.TrashDays < 0 || f.TrashDays > 365:
		return errors.New("the trash can be emptied after 1 to 365 days, or never (0)")
	case !slices.Contains([]string{"ask", "overwrite", "skip", "rename"}, f.OnConflict):
		return errors.New("on_conflict must be ask, overwrite, skip or rename")
	case !modeRe.MatchString(f.FileMode) || !modeRe.MatchString(f.FolderMode):
		return errors.New("permissions are octal, such as 0644 or 0755")
	case len(f.SkipInSearch) > 50:
		return errors.New("leave out at most 50 folder names")
	}
	if f.SkipInSearch == nil {
		f.SkipInSearch = []string{}
	}
	for _, n := range f.SkipInSearch {
		if n == "" || len(n) > 100 || strings.ContainsAny(n, "/\x00\n") {
			return errors.New("folders to leave out are given by their names")
		}
	}
	return nil
}

func fileSettingsKey(account string) string { return "files_settings:" + account }
func fileTrashKey(account string) string    { return "files_trash:" + account }

func (s *Server) fileSettings(ctx context.Context, account string) fileSettings {
	st := defaultFileSettings()
	if raw, err := s.cfg.Auth.GetMeta(ctx, fileSettingsKey(account)); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &st)
	}
	return st
}

func (s *Server) saveFileSettings(ctx context.Context, account string, st fileSettings) error {
	raw, _ := json.Marshal(st)
	if err := s.cfg.Auth.SetMeta(ctx, fileSettingsKey(account), string(raw)); err != nil {
		return errCode(http.StatusInternalServerError, "could not save the settings")
	}
	return nil
}

// conflict is what the engine calls the preference.
func (f fileSettings) conflict() string {
	if f.OnConflict == "ask" {
		return filemgr.ConflictFail
	}
	return f.OnConflict
}

// GET /api/v1/files/settings?account=
func (s *Server) handleGetFileSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.fileSettings(r.Context(), acct.Account), "defaults": defaultFileSettings()})
}

// POST /api/v1/files/settings {account, ...}: changes the settings that are
// given and keeps the others.
func (s *Server) handleSetFileSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	var who struct {
		Account string `json:"account"`
	}
	if err != nil || json.Unmarshal(raw, &who) != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, who.Account)
	if !ok {
		return
	}
	body := struct {
		Account string `json:"account"`
		fileSettings
	}{fileSettings: s.fileSettings(r.Context(), acct.Account)}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "unknown or invalid setting: "+err.Error())
		return
	}
	st := body.fileSettings
	if err := st.check(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.saveFileSettings(r.Context(), acct.Account, st); err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": st})
}

// boolParam reads an optional on/off value of a query.
func boolParam(q url.Values, name string, def bool) bool {
	switch q.Get(name) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func intParam(q url.Values, name string) int64 {
	n, _ := strconv.ParseInt(q.Get(name), 10, 64)
	return n
}

// GET /api/v1/files?account=&path=&hidden=&folders=&sort=&desc=&offset=&limit=
func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	acct, ok := s.managedAccountFor(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	st := s.fileSettings(r.Context(), acct.Account)
	sort := q.Get("sort")
	if sort == "" {
		sort = st.Sort
	}
	rep, err := s.fileDo(r.Context(), acct, filemgr.Request{Op: "list", Path: q.Get("path"), PathB64: q.Get("path_b64"),
		Hidden: boolParam(q, "hidden", st.ShowHidden), Folders: boolParam(q, "folders", false), Sort: sort,
		Desc: boolParam(q, "desc", st.SortDesc), Offset: intParam(q, "offset"), Limit: int(intParam(q, "limit"))})
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeFileReply(w, rep)
}

// fileQueries are the reading operations behind GET /api/v1/files/<name>.
var fileQueries = map[string]func(q url.Values, st fileSettings) filemgr.Request{
	// What one entry is: size, permissions, type, links, and its ETag.
	"info": func(url.Values, fileSettings) filemgr.Request { return filemgr.Request{Op: "info"} },
	// 512 KiB of a file, base64.
	"read": func(q url.Values, _ fileSettings) filemgr.Request {
		return filemgr.Request{Op: "read", Offset: intParam(q, "offset")}
	},
	// Looks for names and, with content=, for text inside files.
	"search": func(q url.Values, st fileSettings) filemgr.Request {
		req := filemgr.Request{Op: "search", Name: q.Get("name"), Content: q.Get("content"), Type: q.Get("type"),
			CaseSensitive: boolParam(q, "case_sensitive", false), Hidden: boolParam(q, "hidden", st.ShowHidden),
			MinSize: intParam(q, "min_size"), MaxSize: intParam(q, "max_size"), After: intParam(q, "after"), Before: intParam(q, "before"),
			Skip: st.SkipInSearch, Limit: int(intParam(q, "limit"))}
		if q.Has("skip") {
			req.Skip = slices.DeleteFunc(strings.Split(q.Get("skip"), ","), func(s string) bool { return s == "" })
		}
		return req
	},
	// What takes the space in a folder (cPanel's Disk Usage).
	"usage": func(url.Values, fileSettings) filemgr.Request { return filemgr.Request{Op: "usage"} },
	// The account's disk space and file count, and what is left.
	"space": func(url.Values, fileSettings) filemgr.Request { return filemgr.Request{Op: "space"} },
	// What an archive holds, without unpacking it.
	"archive": func(url.Values, fileSettings) filemgr.Request { return filemgr.Request{Op: "archive"} },
	"checksum": func(q url.Values, _ fileSettings) filemgr.Request {
		return filemgr.Request{Op: "checksum", Algorithm: q.Get("algorithm")}
	},
	"trash": func(url.Values, fileSettings) filemgr.Request { return filemgr.Request{Op: "trash"} },
	"jobs":  func(url.Values, fileSettings) filemgr.Request { return filemgr.Request{Op: "jobs"} },
}

// GET /api/v1/files/{info,read,search,usage,space,archive,checksum,trash,jobs}?account=&path=
func (s *Server) handleFileQuery(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	build, ok := fileQueries[path.Base(r.URL.Path)]
	if !ok {
		writeErr(w, http.StatusNotFound, "no such file operation")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	req := build(q, s.fileSettings(r.Context(), acct.Account))
	req.Path, req.PathB64, req.Wait = q.Get("path"), q.Get("path_b64"), int(intParam(q, "wait"))
	rep, err := s.fileDo(r.Context(), acct, req)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeFileReply(w, rep)
}

// GET /api/v1/files/jobs/{id}?account=&wait=: how a job is doing, and its
// result once it is done. DELETE stops it.
func (s *Server) handleFileJob(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	req := filemgr.Request{Op: "job", ID: r.PathValue("id"), Wait: int(intParam(q, "wait"))}
	if r.Method == http.MethodDelete {
		req.Op = "job-stop"
	}
	acct, ok := s.managedAccountFor(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	rep, err := s.fileDo(r.Context(), acct, req)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": rep.Result})
}

// auditFiles records who changed which files.
func (s *Server) auditFiles(r *http.Request, sess panelauth.Session, account string, req filemgr.Request, err error) {
	what := req.Path
	if what == "" && len(req.Paths) > 0 {
		what = req.Paths[0]
	}
	if n := len(req.Paths); n > 1 {
		what += " (+" + strconv.Itoa(n-1) + ")"
	}
	if req.To != "" {
		what += " -> " + req.To
	}
	if len(req.IDs) > 0 {
		what = strings.Join(req.IDs[:min(len(req.IDs), 3)], ", ")
	}
	if len(what) > 300 {
		what = what[:300]
	}
	result := "ok"
	if err != nil {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "file-"+req.Op, account+":"+strings.ToValidUTF8(what, "?"), peerIP(r).String(), result)
}

// POST /api/v1/files/write {account, path, content_b64, append, mode,
// if_match}: small files as base64. PUT /api/v1/files/content takes a file
// of any size as it is.
func (s *Server) handleWriteFile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account    string `json:"account"`
		Path       string `json:"path"`
		PathB64    string `json:"path_b64"`
		ContentB64 string `json:"content_b64"`
		Append     bool   `json:"append"`
		Mode       string `json:"mode"`
		IfMatch    string `json:"if_match"`
		Conflict   string `json:"conflict"`
		Parents    bool   `json:"parents"`
	}
	if err := decodeJSON(r, 1400<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request (at most 1 MiB at a time; larger files go to PUT /api/v1/files/content)")
		return
	}
	if _, err := base64.StdEncoding.DecodeString(body.ContentB64); err != nil {
		writeErr(w, http.StatusBadRequest, "content_b64 is not base64")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	req := filemgr.Request{Op: "write", Path: body.Path, PathB64: body.PathB64, ContentB64: body.ContentB64, Append: body.Append,
		Mode: body.Mode, IfMatch: body.IfMatch, Conflict: body.Conflict, Parents: body.Parents}
	rep, err := s.fileDo(r.Context(), acct, req)
	if !body.Append {
		s.auditFiles(r, sess, acct.Account, req, err)
	}
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeFileReply(w, rep)
}

// fileActions are what POST /api/v1/files/action does, and whether a
// conflict is settled by the account's preference.
var fileActions = map[string]bool{
	"mkdir": false, "new-file": false, "rename": false, "link": false, "chmod": false, "fix-permissions": false,
	"copy": true, "move": true, "delete": false, "restore": false, "empty-trash": false, "compress": true, "extract": false,
}

// POST /api/v1/files/action {account, op, path or paths, to, ...}: every
// change of files and folders. The fields are those of filemgr.Request.
func (s *Server) handleFileAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		// Permanent left out follows the account's use of the trash.
		Permanent *bool `json:"permanent"`
		filemgr.Request
	}
	if err := decodeJSON(r, 2<<20, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	byPreference, ok := fileActions[body.Op]
	if !ok {
		names := make([]string, 0, len(fileActions))
		for n := range fileActions {
			names = append(names, n)
		}
		slices.Sort(names)
		writeErr(w, http.StatusBadRequest, "op must be one of "+strings.Join(names, ", "))
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	st := s.fileSettings(r.Context(), acct.Account)
	req := body.Request
	// A folder is for the requests of FTP logins (subfiles.go) only.
	req.Folder, req.QuotaBytes = "", 0
	if req.Conflict == "ask" {
		req.Conflict = filemgr.ConflictFail
	}
	if byPreference && req.Conflict == "" {
		req.Conflict = st.conflict()
	}
	switch req.Op {
	case "delete":
		req.Permanent = !st.UseTrash
		if body.Permanent != nil {
			req.Permanent = *body.Permanent
		}
	case "mkdir":
		if req.Mode == "" {
			req.Mode = st.FolderMode
		}
	case "new-file":
		if req.Mode == "" {
			req.Mode = st.FileMode
		}
	}
	rep, err := s.fileDo(r.Context(), acct, req)
	s.auditFiles(r, sess, acct.Account, req, err)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	if req.Op == "delete" && !req.Permanent && st.TrashDays > 0 {
		// The trash of this account is looked after from now on.
		if v, _ := s.cfg.Auth.GetMeta(r.Context(), fileTrashKey(acct.Account)); v == "" {
			_ = s.cfg.Auth.SetMeta(r.Context(), fileTrashKey(acct.Account), time.Now().Format("2006-01-02"))
		}
	}
	writeFileReply(w, rep)
}

// patient gives a transfer as much time as it needs, as long as something
// moves. The server's own limits are meant for small requests.
type patient struct {
	rc *http.ResponseController
	r  io.Reader
	w  io.Writer
}

func (p *patient) Read(b []byte) (int, error) {
	t := time.Now().Add(transferIdle)
	_ = p.rc.SetReadDeadline(t)
	_ = p.rc.SetWriteDeadline(t.Add(time.Minute)) // for the answer afterwards
	return p.r.Read(b)
}

func (p *patient) Write(b []byte) (int, error) {
	_ = p.rc.SetWriteDeadline(time.Now().Add(transferIdle))
	return p.w.Write(b)
}

// transfer checks a request that moves a file and reserves a place for it.
func (s *Server) transfer(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) (panelauth.ManagedAccount, func(), bool) {
	acct, ok := s.managedAccountFor(w, r, sess, account)
	if !ok {
		return acct, nil, false
	}
	leave, ok := s.fileSt.enter(sess.Username)
	if !ok {
		writeErr(w, http.StatusTooManyRequests, "too many files are being sent at once; wait for one to finish")
		return acct, nil, false
	}
	return acct, leave, true
}

var etagRe = regexp.MustCompile(`^"[0-9a-z-]{1,60}"$`)

// sendFile passes a file on, with ranges, so downloads can be continued.
// Only lengths, dates and tags are taken over from the service.
func (s *Server) sendFile(w http.ResponseWriter, r *http.Request, f fileScope, name, pathB64, contentType, disposition string) {
	h := f.header()
	for _, k := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
		if v := r.Header.Get(k); v != "" {
			h.Set(k, v)
		}
	}
	q := url.Values{"path": {name}}
	if pathB64 != "" {
		q.Set("path_b64", pathB64)
	}
	method := http.MethodGet
	if r.Method == http.MethodHead {
		method = http.MethodHead
	}
	res, err := s.fileSend(r.Context(), f.acct, method, "/content?"+q.Encode(), h, nil, 0)
	if err != nil {
		if f.public {
			writeErr(w, http.StatusServiceUnavailable, "this file cannot be sent now; try again later")
			return
		}
		writeFileErr(w, err)
		return
	}
	defer res.Body.Close()
	out := w.Header()
	switch res.StatusCode {
	case http.StatusOK, http.StatusPartialContent, http.StatusNotModified, http.StatusRequestedRangeNotSatisfiable:
	default:
		if method == http.MethodHead {
			w.WriteHeader(res.StatusCode)
			return
		}
		if f.public {
			writeErr(w, http.StatusNotFound, "this file is not there any more")
			return
		}
		writeFileErr(w, fileclient.Refusal(res))
		return
	}
	if v := res.Header.Get("ETag"); etagRe.MatchString(v) {
		out.Set("ETag", v)
	}
	if t, err := http.ParseTime(res.Header.Get("Last-Modified")); err == nil {
		out.Set("Last-Modified", t.UTC().Format(http.TimeFormat))
	}
	if v := res.Header.Get("Content-Range"); strings.HasPrefix(v, "bytes ") && len(v) < 100 {
		out.Set("Content-Range", v)
	}
	out.Set("Accept-Ranges", "bytes")
	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusPartialContent {
		out.Set("Content-Type", contentType)
		out.Set("Content-Disposition", disposition)
		// Whatever a customer's file is, it runs nothing here.
		out.Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		if res.ContentLength >= 0 {
			out.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
		}
	}
	out.Set("Cache-Control", "private, no-cache")
	w.WriteHeader(res.StatusCode)
	if method == http.MethodGet && res.StatusCode != http.StatusNotModified {
		_, _ = io.Copy(&patient{rc: http.NewResponseController(w), w: w}, res.Body)
	}
}

func attachment(name string) string {
	if d := mime.FormatMediaType("attachment", map[string]string{"filename": name}); d != "" {
		return d
	}
	return "attachment"
}

// GET /api/v1/files/download?account=&path=: a file to save, of any size;
// interrupted downloads continue. A folder, or several path=, comes as one
// zip, made while it is sent.
func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	acct, leave, ok := s.transfer(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	defer leave()
	s.download(w, r, fileScope{acct: acct})
}

// download sends one file, or folders and several files as one zip.
func (s *Server) download(w http.ResponseWriter, r *http.Request, f fileScope) {
	q := r.URL.Query()
	if len(q["path"])+len(q["path_b64"]) == 1 {
		rep, err := s.fileDo(r.Context(), f.acct, filemgr.Request{Op: "info", Path: q.Get("path"), PathB64: q.Get("path_b64"), Folder: f.folder})
		if err != nil {
			writeFileErr(w, err)
			return
		}
		if !isFolder(rep) {
			var info filemgr.Info
			_ = json.Unmarshal(rep.Result, &info)
			s.sendFile(w, r, f, q.Get("path"), q.Get("path_b64"), "application/octet-stream", attachment(info.Name))
			return
		}
	}
	res, err := s.fileSend(r.Context(), f.acct, http.MethodGet, "/zip?"+url.Values{"path": q["path"], "path_b64": q["path_b64"]}.Encode(), f.header(), nil, 0)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		writeFileErr(w, fileclient.Refusal(res))
		return
	}
	name := f.acct.Account + "-files.zip"
	if all := q["path"]; len(all) == 1 && strings.Trim(all[0], "/.") != "" {
		name = path.Base(all[0]) + ".zip"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", attachment(name))
	if _, err := io.Copy(&patient{rc: http.NewResponseController(w), w: w}, res.Body); err != nil {
		panic(http.ErrAbortHandler) // the browser must not take half a zip for a whole one
	}
}

// inlineTypes may be shown in the browser; everything else, HTML and SVG
// included, is shown as plain text.
var inlineTypes = []string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "image/x-icon", "image/bmp",
	"video/mp4", "video/webm", "audio/mpeg", "audio/wav", "audio/ogg", "audio/flac"}

// GET /api/v1/files/content?account=&path=: a file as it is, for an editor
// or a preview. Its ETag goes back as If-Match when it is saved.
func (s *Server) handleFileContent(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	acct, leave, ok := s.transfer(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	defer leave()
	t := filemgr.TypeByName(path.Base(q.Get("path")))
	if !slices.Contains(inlineTypes, t) {
		t = "text/plain; charset=utf-8"
	}
	s.sendFile(w, r, fileScope{acct: acct}, q.Get("path"), q.Get("path_b64"), t, "inline")
}

// PUT /api/v1/files/content?account=&path=&conflict=&mode=&mtime=&parents=1:
// saves the request's body as a file, of any size the account has room for.
// With If-Match, only over the version it names.
func (s *Server) handlePutContent(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	acct, leave, ok := s.transfer(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	defer leave()
	s.putContent(w, r, sess, fileScope{acct: acct})
}

// putContent saves a request's body as a file.
func (s *Server) putContent(w http.ResponseWriter, r *http.Request, sess panelauth.Session, f fileScope) {
	q := r.URL.Query()
	to := url.Values{}
	for _, k := range []string{"path", "path_b64", "conflict", "mode", "mtime", "parents"} {
		// Permissions stay with the account's own login.
		if v := q.Get(k); v != "" && (k != "mode" || f.folder == "") {
			to.Set(k, v)
		}
	}
	h := f.header()
	if v := r.Header.Get("If-Match"); v != "" {
		h.Set("If-Match", v)
	}
	res, err := s.fileSend(r.Context(), f.acct, http.MethodPut, "/content?"+to.Encode(), h, &patient{rc: http.NewResponseController(w), r: r.Body}, r.ContentLength)
	var saved map[string]any
	if err == nil {
		err = fileclient.Result(res, &saved)
		res.Body.Close()
	}
	s.auditFiles(r, sess, f.acct.Account, f.audited(filemgr.Request{Op: "save", Path: q.Get("path")}), err)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	saved["ok"] = true
	writeJSON(w, http.StatusOK, saved)
}

// fileChores empties old trash once a day, for accounts that use it.
func (s *Server) fileChores(ctx context.Context, now time.Time) {
	day := now.Format("2006-01-02")
	s.fileSt.mu.Lock()
	done := s.fileSt.chores == day
	s.fileSt.chores = day
	s.fileSt.mu.Unlock()
	if done {
		return
	}
	s.pruneShares(ctx, now)
	using, err := s.cfg.Auth.MetaWithPrefix(ctx, "files_trash:")
	if err != nil {
		return
	}
	for account, last := range using {
		if last == day {
			continue
		}
		acct, err := s.cfg.Auth.GetManagedAccount(ctx, account)
		if err != nil {
			_ = s.cfg.Auth.DeleteMeta(ctx, fileTrashKey(account))
			continue
		}
		st := s.fileSettings(ctx, account)
		if acct.Suspended || st.TrashDays == 0 {
			continue
		}
		before := now.Add(-time.Duration(st.TrashDays) * 24 * time.Hour).Unix()
		if _, err := s.fileDo(ctx, acct, filemgr.Request{Op: "empty-trash", OlderThan: before, Wait: -1}); err == nil {
			_ = s.cfg.Auth.SetMeta(ctx, fileTrashKey(account), day)
		}
	}
}

// forgetFiles drops what the panel keeps about a deleted account's files.
func (s *Server) forgetFiles(ctx context.Context, account string) {
	_ = s.cfg.Auth.DeleteMeta(ctx, fileSettingsKey(account))
	_ = s.cfg.Auth.DeleteMeta(ctx, fileTrashKey(account))
	_ = s.cfg.Auth.DeleteWebDisk(ctx, account, "")
	s.dropShares(ctx, account)
}
