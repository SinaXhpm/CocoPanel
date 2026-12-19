package panelapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path"
	"strconv"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// The file manager (cPanel's File Manager): list, read, write and upload,
// make folders, rename, delete, change permissions, extract and make
// archives, and download, in the account's home. The agent runs each step
// as the account's user in its slice. Writes go 256 KiB at a time (append
// for more); downloads up to 64 MiB, in 512 KiB reads.

const maxDownload = 64 << 20

func (s *Server) fileOp(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string, req agentclient.FileOpRequest) (map[string]any, bool) {
	var acct panelauth.ManagedAccount
	if sess.Role == panelauth.RoleFTP {
		// An FTP account's own login: its account, inside its folder.
		var ok bool
		if acct, ok = s.subAccount(w, r, sess); !ok {
			return nil, false
		}
		req.FtpLogin = sess.Username
	} else {
		var ok bool
		if acct, ok = s.managedAccountFor(w, r, sess, account); !ok {
			return nil, false
		}
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return nil, false
	}
	req.Action, req.Account, req.Owner, req.Generation = "file-op", acct.Account, acct.Owner, acct.Gen
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	var out map[string]any
	_ = json.Unmarshal(resp.Details, &out)
	if out == nil {
		out = map[string]any{}
	}
	return out, true
}

// GET /api/v1/files?account=&path=
func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	if out, ok := s.fileOp(w, r, sess, q.Get("account"), agentclient.FileOpRequest{Op: "list", Path: q.Get("path")}); ok {
		out["ok"] = true
		writeJSON(w, http.StatusOK, out)
	}
}

// GET /api/v1/files/read?account=&path=&offset= : 512 KiB of a file, base64.
func (s *Server) handleReadFile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	off, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
	if out, ok := s.fileOp(w, r, sess, q.Get("account"), agentclient.FileOpRequest{Op: "read", Path: q.Get("path"), Offset: off}); ok {
		out["ok"] = true
		writeJSON(w, http.StatusOK, out)
	}
}

// POST /api/v1/files/write {account, path, content_b64, append, mode}
func (s *Server) handleWriteFile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account    string `json:"account"`
		Path       string `json:"path"`
		ContentB64 string `json:"content_b64"`
		Append     bool   `json:"append"`
		Mode       string `json:"mode"`
	}
	if err := decodeJSON(r, 400<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request (at most 256 KiB at a time)")
		return
	}
	if _, err := base64.StdEncoding.DecodeString(body.ContentB64); err != nil {
		writeErr(w, http.StatusBadRequest, "content_b64 is not base64")
		return
	}
	if out, ok := s.fileOp(w, r, sess, body.Account, agentclient.FileOpRequest{Op: "write", Path: body.Path, ContentB64: body.ContentB64, Append: body.Append, Mode: body.Mode}); ok {
		out["ok"] = true
		writeJSON(w, http.StatusOK, out)
	}
}

// POST /api/v1/files/action {account, op, path, to, mode}: mkdir, rename,
// delete, chmod, extract, compress.
func (s *Server) handleFileAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account string `json:"account"`
		Op      string `json:"op"`
		Path    string `json:"path"`
		To      string `json:"to"`
		Mode    string `json:"mode"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	switch body.Op {
	case "mkdir", "rename", "delete", "chmod", "extract", "compress":
	default:
		writeErr(w, http.StatusBadRequest, "op must be mkdir, rename, delete, chmod, extract or compress")
		return
	}
	out, ok := s.fileOp(w, r, sess, body.Account, agentclient.FileOpRequest{Op: body.Op, Path: body.Path, To: body.To, Mode: body.Mode})
	if !ok {
		return
	}
	if body.Op == "delete" || body.Op == "rename" {
		target := body.Account
		if sess.Role == panelauth.RoleFTP {
			target = sess.Owner
		}
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "file-"+body.Op, target+":"+body.Path, peerIP(r).String(), "ok")
	}
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}

// GET /api/v1/files/download?account=&path=: the file itself (at most 64 MiB).
func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	q := r.URL.Query()
	var off int64
	started := false
	for {
		out, ok := s.fileOp(w, r, sess, q.Get("account"), agentclient.FileOpRequest{Op: "read", Path: q.Get("path"), Offset: off})
		if !ok {
			return // an error before anything was sent is answered by fileOp
		}
		size, _ := out["size"].(float64)
		if !started {
			if size > maxDownload {
				writeErr(w, http.StatusRequestEntityTooLarge, "files over 64 MiB download over SFTP")
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(path.Base(q.Get("path"))))
			w.Header().Set("Content-Length", strconv.FormatInt(int64(size), 10))
			started = true
		}
		chunk, err := base64.StdEncoding.DecodeString(out["content_b64"].(string))
		if err != nil {
			return
		}
		if _, err := w.Write(chunk); err != nil {
			return
		}
		off += int64(len(chunk))
		if eof, _ := out["eof"].(bool); eof || len(chunk) == 0 {
			return
		}
	}
}
