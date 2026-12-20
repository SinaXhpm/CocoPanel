package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/adios-panel/adiospanel/internal/fileclient"
	"github.com/adios-panel/adiospanel/internal/filemgr"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The file manager's resumable uploads: the same requests as for backups
// (uploads.go), but the file grows in a private folder of the account's
// home, through its own file service. So it counts against the account's
// space from the start, needs no space on the server besides, and is put
// in its place in one step when it is complete.

// maxFileUploads is how many uploads one login may have open.
const maxFileUploads = 20

// uploadOptions are what a file does where it lands. They may be given at
// the start, where they are checked, and at the end, where they count.
type uploadOptions struct {
	Conflict string `json:"conflict"`
	Mode     string `json:"mode"`
	Parents  bool   `json:"parents"`
	MTime    int64  `json:"mtime"`
}

func (o uploadOptions) request(op string, u panelauth.BackupUpload, st fileSettings) filemgr.Request {
	if o.Conflict == "" {
		o.Conflict = st.conflict()
	} else if o.Conflict == "ask" {
		o.Conflict = filemgr.ConflictFail
	}
	return filemgr.Request{Op: op, ID: u.ID, Path: u.Dest, Size: u.Size, Conflict: o.Conflict, Mode: o.Mode, Parents: o.Parents, MTime: o.MTime}
}

// fileUploadSizes asks how much of some uploads has arrived; -1 when one
// is gone.
func (s *Server) fileUploadSizes(ctx context.Context, acct panelauth.ManagedAccount, list []panelauth.BackupUpload) map[string]int64 {
	out := map[string]int64{}
	var ids []string
	for _, u := range list {
		if u.Dest != "" {
			out[u.ID] = -1
			ids = append(ids, u.ID)
		}
	}
	if len(ids) == 0 {
		return out
	}
	rep, err := s.fileDo(ctx, acct, filemgr.Request{Op: "upload-status", IDs: ids})
	if err != nil {
		return out
	}
	var st struct {
		Uploads []filemgr.Part `json:"uploads"`
	}
	_ = json.Unmarshal(rep.Result, &st)
	for _, p := range st.Uploads {
		if _, asked := out[p.ID]; asked {
			out[p.ID] = p.Received
		}
	}
	return out
}

func (s *Server) dropFileUpload(ctx context.Context, u panelauth.BackupUpload) {
	if acct, err := s.cfg.Auth.GetManagedAccount(ctx, u.Account); err == nil && !acct.Suspended {
		_, _ = s.fileDo(ctx, acct, filemgr.Request{Op: "upload-stop", ID: u.ID})
	}
}

// POST /api/v1/files/uploads {account, dest, size, conflict, mode,
// parents, mtime}: starts an upload, or continues the caller's unfinished
// one of the same file.
func (s *Server) startFileUpload(w http.ResponseWriter, r *http.Request, sess panelauth.Session) {
	var body struct {
		Account string `json:"account"`
		Dest    string `json:"dest"`
		Size    int64  `json:"size"`
		uploadOptions
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid upload request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	dest := strings.TrimPrefix(body.Dest, "/")
	if !validDest(dest) {
		writeErr(w, http.StatusBadRequest, "dest must be a file path in the home, such as public_html/video.mp4")
		return
	}
	if body.Size < 0 {
		writeErr(w, http.StatusBadRequest, "size must be the file's size in bytes")
		return
	}
	ctx := r.Context()
	s.sweepUploads(ctx)
	all, err := s.cfg.Auth.ListBackupUploads(ctx, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read uploads")
		return
	}
	mine := 0
	for _, u := range all {
		if u.Username != sess.Username || u.Dest == "" {
			continue
		}
		if u.Account == acct.Account && u.Size == body.Size && u.Dest == dest {
			if got := s.fileUploadSizes(ctx, acct, []panelauth.BackupUpload{u})[u.ID]; got >= 0 {
				v := uploadView(u, got)
				v["ok"], v["resumed"], v["dest"] = true, true, dest
				writeJSON(w, http.StatusOK, v)
				return
			}
			s.removeUpload(ctx, u)
			continue
		}
		mine++
	}
	if mine >= maxFileUploads {
		writeErr(w, http.StatusTooManyRequests, "finish or cancel your other uploads first")
		return
	}
	u := panelauth.BackupUpload{ID: randomHex(16), Account: acct.Account, Username: sess.Username, Name: path.Base(dest), Size: body.Size, Dest: dest}
	if _, err := s.fileDo(ctx, acct, body.request("upload-start", u, s.fileSettings(ctx, acct.Account))); err != nil {
		writeFileErr(w, err)
		return
	}
	if err := s.cfg.Auth.CreateBackupUpload(ctx, u); err != nil {
		s.dropFileUpload(ctx, u)
		writeErr(w, http.StatusInternalServerError, "could not start the upload")
		return
	}
	v := uploadView(u, 0)
	v["ok"], v["dest"] = true, dest
	writeJSON(w, http.StatusCreated, v)
}

// fileUploadChunk stores the next piece; the upload's lock is held.
func (s *Server) fileUploadChunk(w http.ResponseWriter, r *http.Request, sess panelauth.Session, u panelauth.BackupUpload) {
	acct, leave, ok := s.transfer(w, r, sess, u.Account)
	if !ok {
		return
	}
	defer leave()
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset < 0 || offset > u.Size {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "continue from the bytes already received",
			"received": s.fileUploadSizes(r.Context(), acct, []panelauth.BackupUpload{u})[u.ID]})
		return
	}
	room := min(int64(uploadChunk), u.Size-offset)
	if room == 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "the file is complete; finish the upload", "received": offset})
		return
	}
	body := http.MaxBytesReader(w, r.Body, room)
	target := "/part?" + url.Values{"id": {u.ID}, "offset": {strconv.FormatInt(offset, 10)}}.Encode()
	res, err := s.fileSend(r.Context(), acct, http.MethodPut, target, nil, &patient{rc: http.NewResponseController(w), r: body}, r.ContentLength)
	var part filemgr.Part
	if err == nil {
		err = fileclient.Result(res, &part)
		res.Body.Close()
	}
	if r.ContentLength > room {
		writeErr(w, http.StatusRequestEntityTooLarge, "a chunk is larger than allowed or goes past the end of the file")
		return
	}
	if err != nil {
		var fe *filemgr.Error
		if errors.As(err, &fe) && fe.Code != filemgr.CodeNoSpace {
			writeJSON(w, filemgr.StatusOf(fe.Code), map[string]any{"ok": false, "error": fe.Msg, "code": fe.Code,
				"received": s.fileUploadSizes(r.Context(), acct, []panelauth.BackupUpload{u})[u.ID]})
			return
		}
		writeFileErr(w, err)
		return
	}
	_ = s.cfg.Auth.TouchBackupUpload(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "received": part.Received})
}

// finishFileUpload puts the complete file in its place; the upload's lock
// is held. POST .../finish {conflict, mode, parents, mtime}, all optional.
func (s *Server) finishFileUpload(w http.ResponseWriter, r *http.Request, sess panelauth.Session, u panelauth.BackupUpload) {
	acct, ok := s.managedAccountFor(w, r, sess, u.Account)
	if !ok {
		return
	}
	var o uploadOptions
	if r.ContentLength != 0 {
		if err := decodeJSON(r, 8<<10, &o); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid upload request")
			return
		}
	}
	rep, err := s.fileDo(r.Context(), acct, o.request("upload-finish", u, s.fileSettings(r.Context(), acct.Account)))
	s.auditFiles(r, sess, acct.Account, filemgr.Request{Op: "upload", Path: u.Dest}, err)
	if err != nil {
		// What arrived stays: another name or another answer to the conflict
		// finishes it without sending it again.
		writeFileErr(w, err)
		return
	}
	_ = s.cfg.Auth.DeleteBackupUpload(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file": rep.Result})
}
