package filemgr

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Server is one account's file service. It listens on a private socket
// only the panel can connect to; the panel has checked who is asking and
// whether they may.
//
//	POST /op                          one operation (Request), answered with Reply
//	GET  /content?path=               a file's content, with ranges
//	PUT  /content?path=&conflict=...  saves the request body as a file
//	PUT  /part?id=&offset=            one piece of an upload
//	GET  /zip?path=&path=...          files and folders as one zip
//
// Requests with the X-Coco-Dav header are WebDAV (see dav.go). One with a
// folder (Request.Folder, or the X-Coco-Folder header) is limited to it
// (see folder.go).
type Server struct {
	m       *Manager
	jobs    jobs
	dav     davServer
	busy    atomic.Int64
	last    atomic.Int64
	streams chan struct{}
}

const (
	// maxStreams is how many files move at once.
	maxStreams = 16
	// defaultWait is how long a request waits for a job.
	defaultWait = 20 * time.Second
	maxWait     = 50 * time.Second
	maxRequest  = 2 << 20
)

// NewServer serves the files of one home.
func NewServer(m *Manager) *Server {
	s := &Server{m: m, streams: make(chan struct{}, maxStreams)}
	s.last.Store(time.Now().UnixNano())
	s.dav.init(m)
	return s
}

// Idle is how long nobody has needed the service; 0 while it works.
func (s *Server) Idle() time.Duration {
	if s.busy.Load() > 0 || s.jobs.active() || s.dav.locked() {
		return 0
	}
	return time.Since(time.Unix(0, s.last.Load()))
}

// Close stops running jobs; unfinished copies and archives are removed.
func (s *Server) Close() { s.jobs.stopAll(10 * time.Second) }

// Drain waits for running jobs to finish by themselves.
func (s *Server) Drain() { s.jobs.drain() }

// Run does one operation and waits until it is finished, however long it
// takes.
func (s *Server) Run(ctx context.Context, r Request) (any, error) {
	if err := r.decodeNames(); err != nil {
		return nil, err
	}
	if r.Folder != "" {
		rep, err := s.folderOp(ctx, &r, false)
		if err != nil {
			return nil, err
		}
		return rep.Result, nil
	}
	if w, ok := s.slow(&r); ok {
		return w.run(ctx, nil)
	}
	return s.quick(ctx, s.m, &r)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.busy.Add(1)
	defer func() {
		s.last.Store(time.Now().UnixNano())
		s.busy.Add(-1)
	}()
	switch p := r.URL.Path; {
	case r.Header.Get(DavHeader) != "":
		s.stream(w, func() { s.dav.ServeHTTP(w, r) })
	case p == "/op" && r.Method == http.MethodPost:
		s.serveOp(w, r)
	case p == "/content" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.stream(w, func() { s.serveContent(w, r) })
	case p == "/content" && r.Method == http.MethodPut:
		s.stream(w, func() { s.saveContent(w, r) })
	case p == "/part" && r.Method == http.MethodPut:
		s.stream(w, func() { s.savePart(w, r) })
	case p == "/zip" && r.Method == http.MethodGet:
		s.stream(w, func() { s.serveZip(w, r) })
	default:
		writeReply(w, nil, fail(CodeInvalid, "no such request"))
	}
}

func (s *Server) stream(w http.ResponseWriter, f func()) {
	select {
	case s.streams <- struct{}{}:
		defer func() { <-s.streams }()
		f()
	default:
		writeReply(w, nil, fail(CodeBusy, "too many files are being sent at once; try again in a moment"))
	}
}

// Request is one operation. Which fields count depends on Op; paths are
// relative to the home. The *_b64 forms carry names that are not valid
// UTF-8 (see Entry.RawB64) and win over the plain ones.
type Request struct {
	Op       string   `json:"op"`
	Path     string   `json:"path,omitempty"`
	PathB64  string   `json:"path_b64,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	PathsB64 []string `json:"paths_b64,omitempty"`
	To       string   `json:"to,omitempty"`
	ToB64    string   `json:"to_b64,omitempty"`
	// Into: To is a folder the sources go into.
	Into     bool   `json:"into,omitempty"`
	Conflict string `json:"conflict,omitempty"`
	// Wait is how many seconds to wait for a job (default 20, at most 50);
	// -1 does not wait.
	Wait int `json:"wait,omitempty"`

	// list
	Hidden  bool   `json:"hidden,omitempty"`
	Folders bool   `json:"folders,omitempty"`
	Sort    string `json:"sort,omitempty"`
	Desc    bool   `json:"desc,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
	Limit   int    `json:"limit,omitempty"`

	// write
	ContentB64 string `json:"content_b64,omitempty"`
	Append     bool   `json:"append,omitempty"`
	IfMatch    string `json:"if_match,omitempty"`
	Parents    bool   `json:"parents,omitempty"`
	MTime      int64  `json:"mtime,omitempty"`

	// chmod, and new files and folders
	Mode      string `json:"mode,omitempty"`
	FileMode  string `json:"file_mode,omitempty"`
	DirMode   string `json:"dir_mode,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`

	// delete and the trash
	Permanent bool     `json:"permanent,omitempty"`
	IDs       []string `json:"ids,omitempty"`
	// OlderThan empties only what was deleted before it (Unix seconds).
	OlderThan int64 `json:"older_than,omitempty"`

	// compress
	Format  string   `json:"format,omitempty"`
	Exclude []string `json:"exclude,omitempty"`

	// search; Name is also the new name for rename
	Name          string   `json:"name,omitempty"`
	Content       string   `json:"content,omitempty"`
	CaseSensitive bool     `json:"case_sensitive,omitempty"`
	Type          string   `json:"type,omitempty"`
	MinSize       int64    `json:"min_size,omitempty"`
	MaxSize       int64    `json:"max_size,omitempty"`
	After         int64    `json:"after,omitempty"`
	Before        int64    `json:"before,omitempty"`
	Skip          []string `json:"skip,omitempty"`

	// checksum
	Algorithm string `json:"algorithm,omitempty"`

	// jobs and uploads
	ID   string `json:"id,omitempty"`
	Size int64  `json:"size,omitempty"`

	// Folder limits the request to one folder of the home, for an FTP
	// login (see folder.go): paths are then inside it, and "." is the
	// whole home. QuotaBytes is that login's own quota, 0 for none.
	Folder     string `json:"folder,omitempty"`
	QuotaBytes int64  `json:"quota_bytes,omitempty"`
}

// Reply answers a Request: a result, a job that is still running, or an
// error with its code.
type Reply struct {
	Result any      `json:"result,omitempty"`
	Job    *JobView `json:"job,omitempty"`
	Error  string   `json:"error,omitempty"`
	Code   string   `json:"code,omitempty"`
}

// StatusOf is the HTTP status for an error code.
func StatusOf(code string) int {
	switch code {
	case "":
		return http.StatusOK
	case CodeNotFound:
		return http.StatusNotFound
	case CodeExists, CodeChanged, CodeCancelled:
		return http.StatusConflict
	case CodeDenied:
		return http.StatusForbidden
	case CodeTooLarge:
		return http.StatusRequestEntityTooLarge
	case CodeNoSpace:
		return http.StatusInsufficientStorage
	case CodeBusy:
		return http.StatusTooManyRequests
	case CodeUnsupported:
		return http.StatusUnsupportedMediaType
	}
	return http.StatusBadRequest
}

func writeReply(w http.ResponseWriter, rep *Reply, err error) {
	if err != nil {
		if rep == nil {
			rep = &Reply{}
		}
		rep.Error, rep.Code = err.Error(), ErrorCode(err)
	}
	status := StatusOf(rep.Code)
	if rep.Job != nil && rep.Code == "" {
		status = http.StatusAccepted
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rep)
}

func (s *Server) serveOp(w http.ResponseWriter, r *http.Request) {
	var req Request
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeReply(w, nil, fail(CodeInvalid, "this request is not valid: %v", err))
		return
	}
	if err := req.decodeNames(); err != nil {
		writeReply(w, nil, err)
		return
	}
	if req.Folder != "" {
		rep, err := s.folderOp(r.Context(), &req, true)
		writeReply(w, rep, err)
		return
	}
	if slow, ok := s.slow(&req); ok {
		rep, err := s.runJob(r.Context(), &req, slow)
		writeReply(w, rep, err)
		return
	}
	res, err := s.quick(r.Context(), s.m, &req)
	writeReply(w, &Reply{Result: res}, err)
}

func (r *Request) decodeNames() error {
	raw := func(s string, into *string) error {
		if s == "" {
			return nil
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return fail(CodeInvalid, "a name in base64 is not valid")
		}
		*into = string(b)
		return nil
	}
	if err := errors.Join(raw(r.PathB64, &r.Path), raw(r.ToB64, &r.To)); err != nil {
		return fail(CodeInvalid, "a name in base64 is not valid")
	}
	for _, p := range r.PathsB64 {
		var s string
		if err := raw(p, &s); err != nil {
			return err
		}
		r.Paths = append(r.Paths, s)
	}
	return nil
}

// sources are the items an operation works on: Paths, or else Path.
func (r *Request) sources() []string {
	if len(r.Paths) > 0 {
		return r.Paths
	}
	if r.Path != "" {
		return []string{r.Path}
	}
	return nil
}

// quick answers what is done at once, in the home or in one folder (m).
func (s *Server) quick(ctx context.Context, m *Manager, r *Request) (any, error) {
	switch r.Op {
	case "list":
		return m.List(r.Path, ListOptions{Hidden: r.Hidden, OnlyDir: r.Folders, Sort: r.Sort, Desc: r.Desc, Offset: int(min(max(r.Offset, 0), 1<<31-1)), Limit: r.Limit})
	case "info":
		return m.Info(r.Path)
	case "read":
		return m.Read(r.Path, r.Offset)
	case "write":
		data, err := base64.StdEncoding.DecodeString(r.ContentB64)
		if err != nil {
			return nil, fail(CodeInvalid, "content_b64 is not base64")
		}
		if r.Append {
			return m.Append(r.Path, data, r.Mode)
		}
		return m.Save(ctx, r.Path, bytes.NewReader(data), r.saveOptions())
	case "new-file":
		return m.NewFile(ctx, r.Path, r.Mode)
	case "mkdir":
		mode, err := ParseMode(r.Mode, 0o755)
		if err != nil {
			return nil, err
		}
		p, err := m.Mkdir(r.Path, mode, r.Conflict == ConflictFail)
		return map[string]string{"path": p}, err
	case "rename":
		return m.rename(ctx, r)
	case "link":
		target, err := m.Link(r.Path, r.To)
		return map[string]string{"path": r.Path, "target": target}, err
	case "trash":
		items, err := m.Trash(ctx)
		var total int64
		for _, it := range items {
			total += max(it.Size, 0)
		}
		return map[string]any{"items": items, "bytes": total}, err
	case "space":
		sp, ok := m.Space()
		if !ok {
			return nil, fail(CodeUnsupported, "the account's space is not known")
		}
		return sp, nil
	case "jobs":
		return map[string]any{"jobs": s.jobs.list()}, nil
	case "job", "job-stop":
		j, err := s.jobs.get(r.ID)
		if err != nil {
			return nil, err
		}
		if r.Op == "job-stop" {
			j.cancel()
			j.wait(ctx, 5*time.Second)
		} else if r.Wait > 0 {
			j.wait(ctx, waitTime(r.Wait))
		}
		return j.view(), nil
	case "upload-start":
		return m.StartPart(r.ID, r.Path, r.Size, r.saveOptions())
	case "upload-finish":
		return m.FinishPart(r.ID, r.Path, r.Size, r.saveOptions())
	case "upload-stop":
		return &Part{ID: r.ID, Received: -1}, m.DropPart(r.ID)
	case "upload-status":
		parts := make([]*Part, 0, len(r.IDs))
		for _, id := range r.IDs {
			parts = append(parts, m.PartSize(id))
		}
		return map[string]any{"uploads": parts}, nil
	}
	return nil, fail(CodeInvalid, "unknown file operation %q", r.Op)
}

func (r *Request) saveOptions() SaveOptions {
	return SaveOptions{Mode: r.Mode, Conflict: r.Conflict, IfMatch: r.IfMatch, Parents: r.Parents, MTime: r.MTime}
}

// rename gives one item a new name, or a new path.
func (m *Manager) rename(ctx context.Context, r *Request) (any, error) {
	from, err := Clean(r.Path)
	if err != nil {
		return nil, err
	}
	to := r.To
	if to == "" {
		if r.Name == "" || strings.Contains(r.Name, "/") {
			return nil, fail(CodeInvalid, "give the new name, without a slash")
		}
		to = path.Join(path.Dir(from), r.Name)
	}
	if to, err = Clean(to); err != nil {
		return nil, err
	}
	conflict, err := checkConflict(r.Conflict, ConflictFail)
	if err != nil {
		return nil, err
	}
	// Renaming never means "into that folder".
	if info, err := m.root.Lstat(to); err == nil && info.IsDir() && conflict != ConflictRename && to != from && !strings.EqualFold(to, from) {
		return nil, fail(CodeExists, "%s already exists", shown(to))
	}
	if conflict == ConflictRename {
		if to, err = m.freeName(to); err != nil {
			return nil, err
		}
	}
	res, err := m.Move(ctx, TransferOptions{Sources: []string{from}, To: to, Conflict: conflict}, nil)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": from, "to": res.To[0], "skipped": res.Skipped}, nil
}

// work is an operation that may take long.
type work struct {
	limit time.Duration
	run   func(context.Context, *Progress) (any, error)
}

func (s *Server) slow(r *Request) (work, bool) {
	m := s.m
	w := work{limit: jobTime}
	switch r.Op {
	case "copy":
		o := TransferOptions{Sources: r.sources(), To: r.To, Into: r.Into, Conflict: r.Conflict}
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Copy(ctx, o, p) }
	case "move":
		o := TransferOptions{Sources: r.sources(), To: r.To, Into: r.Into, Conflict: r.Conflict}
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Move(ctx, o, p) }
	case "delete":
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Delete(ctx, r.sources(), r.Permanent, p) }
	case "restore":
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Restore(ctx, r.IDs, r.Conflict, p) }
	case "empty-trash":
		var before time.Time
		if r.OlderThan > 0 {
			before = time.Unix(r.OlderThan, 0)
		}
		w.run = func(ctx context.Context, p *Progress) (any, error) {
			n, err := m.EmptyTrash(ctx, r.IDs, before, p)
			return map[string]int64{"removed": n}, err
		}
	case "chmod", "fix-permissions":
		o := ChmodOptions{Mode: r.Mode, FileMode: r.FileMode, DirMode: r.DirMode, Recursive: r.Recursive}
		if r.Op == "fix-permissions" {
			o = ChmodOptions{FileMode: "0644", DirMode: "0755", Recursive: true}
		}
		w.run = func(ctx context.Context, p *Progress) (any, error) {
			n, err := m.Chmod(ctx, r.sources(), o, p)
			return map[string]int64{"changed": n}, err
		}
	case "compress":
		o := PackOptions{Sources: r.sources(), To: r.To, Format: r.Format, Conflict: r.Conflict, Exclude: r.Exclude}
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Compress(ctx, o, p) }
	case "extract":
		to := r.To
		if to == "" { // next to the archive
			to = path.Dir("/" + r.Path)
		}
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Extract(ctx, r.Path, to, r.Conflict, p) }
	case "archive":
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.ListArchive(ctx, r.Path, p) }
	case "search":
		w.limit = searchTime
		o := SearchOptions{Name: r.Name, Content: r.Content, CaseSensitive: r.CaseSensitive, Type: r.Type, MinSize: r.MinSize,
			MaxSize: r.MaxSize, After: r.After, Before: r.Before, Hidden: r.Hidden, Skip: r.Skip, Limit: r.Limit}
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Search(ctx, r.Path, o, p) }
	case "usage":
		w.limit = searchTime
		w.run = func(ctx context.Context, p *Progress) (any, error) { return m.Usage(ctx, r.Path, p) }
	case "checksum":
		w.run = func(ctx context.Context, p *Progress) (any, error) {
			sum, err := m.Checksum(ctx, r.Path, r.Algorithm, p)
			algorithm := r.Algorithm
			if algorithm == "" {
				algorithm = "sha256"
			}
			return map[string]string{"path": r.Path, "algorithm": algorithm, "checksum": sum}, err
		}
	default:
		return work{}, false
	}
	return w, true
}

func waitTime(seconds int) time.Duration {
	switch {
	case seconds < 0:
		return 0
	case seconds == 0:
		return defaultWait
	}
	return min(time.Duration(seconds)*time.Second, maxWait)
}

// runJob starts a job and waits for it as long as the caller wants to.
func (s *Server) runJob(ctx context.Context, r *Request, w work) (*Reply, error) {
	shownPath := r.Path
	if src := r.sources(); shownPath == "" && len(src) > 0 {
		shownPath = src[0]
	}
	j, err := s.jobs.start(r.Op, strings.ToValidUTF8(shownPath, "\uFFFD"), w.limit, w.run)
	if err != nil {
		return nil, err
	}
	if !j.wait(ctx, waitTime(r.Wait)) {
		v := j.view()
		return &Reply{Job: &v}, nil
	}
	if ctx.Err() == nil {
		s.jobs.forget(j.id) // the caller has the result now
	}
	if j.err != nil {
		return nil, j.err
	}
	return &Reply{Result: j.result}, nil
}

// queryPath reads path (or path_b64) from a query.
func queryPath(r *http.Request) (string, error) {
	q := r.URL.Query()
	req := Request{Path: q.Get("path"), PathB64: q.Get("path_b64")}
	err := req.decodeNames()
	return req.Path, err
}

func (s *Server) serveContent(w http.ResponseWriter, r *http.Request) {
	p, err := queryPath(r)
	if err != nil {
		writeReply(w, nil, err)
		return
	}
	m, done, _, err := s.transferRoot(r)
	if err != nil {
		writeReply(w, nil, err)
		return
	}
	defer done()
	f, info, tag, err := m.OpenContent(p)
	if err != nil {
		writeReply(w, nil, err)
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("ETag", tag)
	h.Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "", info.ModTime(), f)
}

func (s *Server) saveContent(w http.ResponseWriter, r *http.Request) {
	p, err := queryPath(r)
	if err != nil {
		writeReply(w, nil, err)
		return
	}
	q := r.URL.Query()
	mtime, _ := strconv.ParseInt(q.Get("mtime"), 10, 64)
	o := SaveOptions{Mode: q.Get("mode"), Conflict: q.Get("conflict"), Parents: q.Get("parents") == "1", MTime: mtime,
		IfMatch: r.Header.Get("If-Match"), Size: max(r.ContentLength, 0)}
	m, done, limited, err := s.transferRoot(r)
	if err != nil {
		writeReply(w, nil, err)
		return
	}
	defer done()
	var body io.Reader = r.Body
	if limited {
		left, err := m.quotaRoom(r.Context(), folderQuota(r), o.Size)
		if err != nil {
			writeReply(w, nil, err)
			return
		}
		if left >= 0 {
			body = &quotaReader{r: body, left: left}
		}
	}
	res, err := m.Save(r.Context(), p, body, o)
	writeReply(w, &Reply{Result: res}, err)
}

func (s *Server) savePart(w http.ResponseWriter, r *http.Request) {
	if _, ok := r.Header[FolderHeader]; ok {
		writeReply(w, nil, fail(CodeDenied, "a login limited to a folder sends files whole"))
		return
	}
	q := r.URL.Query()
	offset, err := strconv.ParseInt(q.Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		writeReply(w, nil, fail(CodeInvalid, "offset must be the number of bytes already received"))
		return
	}
	part, err := s.m.WritePart(r.Context(), q.Get("id"), offset, r.Body)
	writeReply(w, &Reply{Result: part}, err)
}

func (s *Server) serveZip(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := Request{Paths: slices.Clone(q["path"]), PathsB64: q["path_b64"]}
	err := req.decodeNames()
	m, done, _, rerr := s.transferRoot(r)
	if rerr != nil {
		writeReply(w, nil, rerr)
		return
	}
	defer done()
	var paths []string
	if err == nil {
		paths, err = m.CheckSources(req.Paths)
	}
	if err != nil {
		writeReply(w, nil, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	if err := m.SendZip(r.Context(), paths, w); err != nil {
		// The zip is cut short, which every program notices; ending the
		// connection early says so too.
		panic(http.ErrAbortHandler)
	}
}

// CleanUp removes what is left of uploads nobody continued for three days.
func (s *Server) CleanUp() {
	entries, err := s.m.readDir(uploadDir)
	if err != nil {
		return
	}
	for _, de := range entries {
		if info, err := de.Info(); err == nil && time.Since(info.ModTime()) > 72*time.Hour {
			_ = s.m.root.Remove(uploadDir + "/" + de.Name())
		}
	}
	_ = s.m.root.Remove(uploadDir)
}
