package panelapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Backup uploads. A browser sends a backup file (AdiosPanel, cPanel,
// DirectAdmin and the other formats adios-backup reads) in chunks, so a
// large file survives a dropped connection: the next attempt continues where
// the last one stopped. The file grows in the agent's incoming folder; when
// it is complete the agent takes it over as a new backup of the account, and
// the owner checks and restores it like any other backup. Nothing here reads
// the archive.
//
// The file manager uploads the same way under /api/v1/files/uploads, with
// a destination in the account's home: up to 1 GiB, which the agent copies
// in as the account's user once complete.

const (
	uploadChunk = 16 << 20
	uploadStale = 48 * time.Hour
	// Disk space left free after every running upload is complete.
	uploadMargin      = 2 << 30
	maxUploadsPerUser = 3
)

var uploadIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// uploadSuffixes are the archive endings the agent takes
// (adios_agent_core::account_backup::ARCHIVE_SUFFIXES).
var uploadSuffixes = []string{".tar.zst", ".tar.gz", ".tgz", ".tar.bz2", ".tar", ".zst"}

func uploadSuffix(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, s := range uploadSuffixes {
		if strings.HasSuffix(lower, s) && len(lower) > len(s) {
			return s, true
		}
	}
	return "", false
}

type uploadLocks struct {
	mu sync.Mutex
	m  map[string]*sync.Mutex
}

// lock serializes requests for one upload.
func (l *uploadLocks) lock(id string) func() {
	l.mu.Lock()
	if l.m == nil {
		l.m = map[string]*sync.Mutex{}
	}
	m, ok := l.m[id]
	if !ok {
		m = &sync.Mutex{}
		l.m[id] = m
	}
	l.mu.Unlock()
	m.Lock()
	return m.Unlock
}

func (s *Server) uploadPart(id string) string {
	return filepath.Join(s.cfg.IncomingDir, ".up-"+id+".part")
}

func (s *Server) uploadFinal(u panelauth.BackupUpload) string {
	if u.Dest != "" {
		return filepath.Join(s.cfg.IncomingDir, "up-"+u.ID+".file")
	}
	suffix, _ := uploadSuffix(u.Name)
	return filepath.Join(s.cfg.IncomingDir, "up-"+u.ID+suffix)
}

// maxFileUpload is the largest file manager upload: the agent copies it
// within its 50 seconds.
const maxFileUpload = 1 << 30

// fileUploads says whether a request is for the file manager's uploads.
func fileUploads(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/v1/files/")
}

// validDest is a file path in the home as the file manager takes it.
func validDest(p string) bool {
	p = strings.TrimPrefix(p, "/")
	return p != "" && len(p) <= 4096 && !strings.HasPrefix(p, "-") && !strings.HasSuffix(p, "/") &&
		!strings.ContainsAny(p, "\x00\r\n")
}

// fileSize is the size of a regular file, or -1.
func fileSize(path string) int64 {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return -1
	}
	return fi.Size()
}

// received is how much of an upload has arrived; a finished upload counts
// in full.
func (s *Server) received(u panelauth.BackupUpload) int64 {
	if n := fileSize(s.uploadPart(u.ID)); n >= 0 {
		return n
	}
	if fileSize(s.uploadFinal(u)) >= 0 {
		return u.Size
	}
	return -1
}

func (s *Server) freeBytes() int64 {
	if s.cfg.FreeBytes != nil {
		return s.cfg.FreeBytes(s.cfg.IncomingDir)
	}
	return diskFree(s.cfg.IncomingDir)
}

func (s *Server) removeUpload(ctx context.Context, u panelauth.BackupUpload) {
	_ = os.Remove(s.uploadPart(u.ID))
	_ = os.Remove(s.uploadFinal(u))
	_ = s.cfg.Auth.DeleteBackupUpload(ctx, u.ID)
}

// sweepUploads removes uploads nobody touched for two days.
func (s *Server) sweepUploads(ctx context.Context) {
	list, err := s.cfg.Auth.ListBackupUploads(ctx, "")
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-uploadStale).Unix()
	for _, u := range list {
		if u.UpdatedAt < cutoff {
			s.removeUpload(ctx, u)
		}
	}
}

// uploadLimit is the largest file the caller may upload. Account owners
// need the admin's permission.
func (s *Server) uploadLimit(ctx context.Context, sess panelauth.Session) (int64, error) {
	st, err := s.cfg.Auth.GetUploadSettings(ctx)
	if err != nil {
		return 0, err
	}
	if sess.Role == panelauth.RoleUser {
		if !st.UsersMayUpload {
			return 0, errors.New("uploading backups is turned off for account owners; ask your provider")
		}
		return int64(st.UserMaxGiB) << 30, nil
	}
	return int64(st.MaxGiB) << 30, nil
}

func uploadView(u panelauth.BackupUpload, received int64) map[string]any {
	return map[string]any{"id": u.ID, "account": u.Account, "username": u.Username, "name": u.Name,
		"size": u.Size, "received": received, "updated_at": u.UpdatedAt, "chunk_size": uploadChunk}
}

// ownUpload finds an upload the caller started.
func (s *Server) ownUpload(w http.ResponseWriter, r *http.Request, sess panelauth.Session) (panelauth.BackupUpload, bool) {
	id := r.PathValue("id")
	if !uploadIDRe.MatchString(id) {
		writeErr(w, http.StatusNotFound, "no such upload")
		return panelauth.BackupUpload{}, false
	}
	u, ok, err := s.cfg.Auth.GetBackupUpload(r.Context(), id)
	if err != nil || !ok || (u.Username != sess.Username && sess.Role != panelauth.RoleAdmin) || (u.Dest != "") != fileUploads(r) {
		writeErr(w, http.StatusNotFound, "no such upload")
		return u, false
	}
	return u, true
}

// GET /api/v1/backups/uploads?account=NAME: unfinished uploads.
func (s *Server) handleListUploads(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	s.sweepUploads(r.Context())
	list, err := s.cfg.Auth.ListBackupUploads(r.Context(), acct.Account)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read uploads")
		return
	}
	out := []map[string]any{}
	for _, u := range list {
		if (u.Dest != "") == fileUploads(r) {
			v := uploadView(u, s.received(u))
			if u.Dest != "" {
				v["dest"] = u.Dest
			}
			out = append(out, v)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "uploads": out})
}

// POST /api/v1/backups/uploads {account, name, size}: starts an upload, or
// continues the caller's unfinished upload of the same file.
func (s *Server) handleStartUpload(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if s.cfg.IncomingDir == "" {
		writeErr(w, http.StatusServiceUnavailable, "uploads are not set up on this server")
		return
	}
	var body struct {
		Account string `json:"account"`
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		Dest    string `json:"dest"` // file manager: the path in the home
	}
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid upload request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	var limit int64
	var name, dest string
	if fileUploads(r) {
		dest = strings.TrimPrefix(body.Dest, "/")
		if !validDest(dest) {
			writeErr(w, http.StatusBadRequest, "dest must be a file path in the home, such as public_html/video.mp4")
			return
		}
		name, limit = path.Base(dest), maxFileUpload
	} else {
		var err error
		if limit, err = s.uploadLimit(r.Context(), sess); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		name = strings.TrimSpace(filepath.Base(strings.ReplaceAll(body.Name, "\\", "/")))
		if _, ok := uploadSuffix(name); !ok || len(name) > 255 {
			writeErr(w, http.StatusBadRequest, "choose a backup file: .tar.gz, .tgz, .tar.zst, .tar.bz2 or .tar")
			return
		}
	}
	if body.Size <= 0 {
		writeErr(w, http.StatusBadRequest, "the file is empty")
		return
	}
	if body.Size > limit {
		msg := fmt.Sprintf("the file is larger than the %d GiB allowed", limit>>30)
		if dest != "" {
			msg = "files over 1 GiB go over SFTP"
		}
		writeErr(w, http.StatusRequestEntityTooLarge, msg)
		return
	}
	s.sweepUploads(r.Context())
	all, err := s.cfg.Auth.ListBackupUploads(r.Context(), "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read uploads")
		return
	}
	mine := 0
	for _, u := range all {
		if u.Username != sess.Username {
			continue
		}
		if u.Account == acct.Account && u.Name == name && u.Size == body.Size && u.Dest == dest {
			if got := s.received(u); got >= 0 {
				v := uploadView(u, got)
				v["ok"], v["resumed"] = true, true
				writeJSON(w, http.StatusOK, v)
				return
			}
			s.removeUpload(r.Context(), u)
			continue
		}
		mine++
	}
	if mine >= maxUploadsPerUser {
		writeErr(w, http.StatusTooManyRequests, "finish or cancel your other uploads first")
		return
	}
	// Free space must cover this file and what running uploads still need.
	if free := s.freeBytes(); free >= 0 {
		need := body.Size + uploadMargin
		for _, u := range all {
			if got := s.received(u); got >= 0 {
				need += u.Size - got
			}
		}
		if free < need {
			writeErr(w, http.StatusInsufficientStorage, "there is not enough free disk space for this file")
			return
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not start the upload")
		return
	}
	u := panelauth.BackupUpload{ID: hex.EncodeToString(raw), Account: acct.Account, Username: sess.Username, Name: name, Size: body.Size, Dest: dest}
	f, err := os.OpenFile(s.uploadPart(u.ID), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not start the upload")
		return
	}
	f.Close()
	if err := s.cfg.Auth.CreateBackupUpload(r.Context(), u); err != nil {
		_ = os.Remove(s.uploadPart(u.ID))
		writeErr(w, http.StatusInternalServerError, "could not start the upload")
		return
	}
	kind := "backup-upload"
	if dest != "" {
		kind = "file-upload"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, kind, acct.Account, peerIP(r).String(), "started")
	v := uploadView(u, 0)
	v["ok"] = true
	writeJSON(w, http.StatusCreated, v)
}

// PUT /api/v1/backups/uploads/{id}?offset=N: the next chunk. The offset
// must be exactly what arrived so far; otherwise the reply says where to
// continue.
func (s *Server) handleUploadChunk(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	u, ok := s.ownUpload(w, r, sess)
	if !ok {
		return
	}
	defer s.uploads.lock(u.ID)()
	part := s.uploadPart(u.ID)
	have := fileSize(part)
	if have < 0 {
		writeErr(w, http.StatusConflict, "this upload is already complete")
		return
	}
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset != have {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "continue from the bytes already received", "received": have})
		return
	}
	room := min(int64(uploadChunk), u.Size-have)
	if room <= 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "the file is complete; finish the upload", "received": have})
		return
	}
	// A chunk may take a while on a slow line; the server's own read limit
	// is meant for small requests.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Minute))
	f, err := os.OpenFile(part, os.O_WRONLY, 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not write the upload")
		return
	}
	n, err := io.Copy(io.NewOffsetWriter(f, offset), http.MaxBytesReader(w, r.Body, room))
	if err != nil {
		// Keep only whole chunks: what arrived of this one is dropped.
		_ = f.Truncate(offset)
		f.Close()
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeErr(w, http.StatusRequestEntityTooLarge, "a chunk is larger than allowed or goes past the end of the file")
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "the chunk did not arrive completely; send it again", "received": offset})
		return
	}
	if err := f.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not write the upload")
		return
	}
	_ = s.cfg.Auth.TouchBackupUpload(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "received": offset + n})
}

// POST /api/v1/backups/uploads/{id}/finish: hands the complete file to the
// agent, which takes it over as a new backup of the account.
func (s *Server) handleFinishUpload(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	u, ok := s.ownUpload(w, r, sess)
	if !ok {
		return
	}
	defer s.uploads.lock(u.ID)()
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, u.Account)
	if !ok {
		return
	}
	part, final := s.uploadPart(u.ID), s.uploadFinal(u)
	if have := fileSize(part); have >= 0 {
		if have != u.Size {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "received": have,
				"error": fmt.Sprintf("the upload is not complete: %d of %d bytes", have, u.Size)})
			return
		}
		f, err := os.OpenFile(part, os.O_WRONLY, 0)
		if err == nil {
			err = f.Sync()
			f.Close()
		}
		if err == nil {
			err = os.Rename(part, final)
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not complete the upload")
			return
		}
	} else if fileSize(final) < 0 {
		s.removeUpload(r.Context(), u)
		writeErr(w, http.StatusNotFound, "the uploaded file is gone; upload it again")
		return
	}
	ip := peerIP(r).String()
	if u.Dest != "" {
		// Copied in as the account's user; the staged file goes either way
		// once the agent has answered, as a retry would fail the same.
		resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.FileOpRequest{Action: "file-op",
			Account: acct.Account, Owner: acct.Owner, Op: "import", Path: u.Dest, To: filepath.Base(final), Generation: acct.Gen})
		if err != nil {
			_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "file-upload", acct.Account+":"+u.Dest, ip, "failed")
			s.removeUpload(r.Context(), u)
			writeErr(w, http.StatusBadRequest, "the file could not be saved: "+err.Error())
			return
		}
		s.removeUpload(r.Context(), u)
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "file-upload", acct.Account+":"+u.Dest, ip, "ok")
		var out map[string]any
		_ = json.Unmarshal(resp.Details, &out)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file": out})
		return
	}
	resp, err := s.applyNextGen(r, &acct, func(gen int64) any {
		return agentclient.ImportBackupFileRequest{Action: "import-backup-file", Account: acct.Account, Owner: acct.Owner,
			FileName: filepath.Base(final), Generation: gen}
	})
	if err != nil {
		// The file stays; finishing again retries.
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "backup-upload", acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the server could not take the backup over: "+err.Error())
		return
	}
	_ = s.cfg.Auth.DeleteBackupUpload(r.Context(), u.ID)
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "backup-upload", acct.Account, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "backup": resp.Details})
}

// DELETE /api/v1/backups/uploads/{id}
func (s *Server) handleCancelUpload(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	u, ok := s.ownUpload(w, r, sess)
	if !ok {
		return
	}
	defer s.uploads.lock(u.ID)()
	s.removeUpload(r.Context(), u)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /api/v1/backups/upload-settings: who may upload, and how much. Every
// signed-in user may read it, to know whether to show the upload button.
func (s *Server) handleGetUploadSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	st, err := s.cfg.Auth.GetUploadSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the upload settings")
		return
	}
	limit, lerr := s.uploadLimit(r.Context(), sess)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": st, "may_upload": lerr == nil && s.cfg.IncomingDir != "",
		"max_bytes": limit, "chunk_size": uploadChunk})
}

// POST /api/v1/backups/upload-settings (admin)
func (s *Server) handleSetUploadSettings(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var st panelauth.UploadSettings
	if err := decodeJSON(r, 4<<10, &st); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid upload settings")
		return
	}
	if st.UserMaxGiB < 1 || st.UserMaxGiB > 1000 || st.MaxGiB < 1 || st.MaxGiB > 10000 {
		writeErr(w, http.StatusBadRequest, "sizes must be between 1 GiB and 1000 GiB for owners, 10000 GiB otherwise")
		return
	}
	if err := s.cfg.Auth.SaveUploadSettings(r.Context(), st); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the upload settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "backup-upload-settings", "server", peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": st})
}
