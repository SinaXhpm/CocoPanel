package panelapi

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Account backups. The agent runs backups and restores as background jobs;
// these endpoints start them and report their state.

var backupIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// applyNextGen sends a request at the account's next generation (the same
// counter every other account action uses) and records it on success.
func (s *Server) applyNextGen(r *http.Request, acct *panelauth.ManagedAccount, build func(gen int64) any) (agentclient.Response, error) {
	gen := acct.Gen + 1
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, build(gen))
	if err == nil {
		acct.Gen = gen
		_ = s.cfg.Auth.UpsertManagedAccount(r.Context(), *acct)
	}
	return resp, err
}

func validBackupFormat(f string) bool {
	return slices.Contains(agentclient.BackupFormats, f)
}

// GET /api/v1/backups?account=NAME
func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.ListBackupsRequest{
		Action: "list-backups", Account: acct.Account, Owner: acct.Owner, Generation: acct.Gen + 1,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not list backups")
		return
	}
	var out struct {
		Backups json.RawMessage `json:"backups"`
	}
	_ = json.Unmarshal(resp.Details, &out)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "backups": out.Backups})
}

// POST /api/v1/backups {account, format}
func (s *Server) handleStartBackup(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account string `json:"account"`
		Format  string `json:"format"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil || !validBackupFormat(body.Format) {
		writeErr(w, http.StatusBadRequest, "need an account and a format: coco, cpanel, directadmin, hestia or cyberpanel")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ip := peerIP(r).String()
	resp, err := s.applyNextGen(r, &acct, func(gen int64) any {
		return agentclient.StartBackupRequest{Action: "start-backup", Account: acct.Account, Owner: acct.Owner, Format: body.Format, Generation: gen}
	})
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "start-backup", acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the backup could not be started")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "start-backup", acct.Account+":"+body.Format, ip, "ok")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "job": resp.Details})
}

// POST /api/v1/backups/restore {account, backup_id, mode}
func (s *Server) handleStartRestore(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account  string `json:"account"`
		BackupID string `json:"backup_id"`
		Mode     string `json:"mode"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil || !backupIDRe.MatchString(body.BackupID) || (body.Mode != "inspect" && body.Mode != "unpack") {
		writeErr(w, http.StatusBadRequest, "need an account, a backup ID and a mode: inspect or unpack")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ip := peerIP(r).String()
	action := "restore-backup"
	if body.Mode == "inspect" {
		action = "inspect-backup"
	} else if !s.restoreAllowed(w, r, acct, body.BackupID) {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, acct.Account+":"+body.BackupID, ip, "refused")
		return
	}
	resp, err := s.applyNextGen(r, &acct, func(gen int64) any {
		return agentclient.StartRestoreRequest{Action: "start-restore", Account: acct.Account, Owner: acct.Owner, BackupID: body.BackupID, Mode: body.Mode, Generation: gen}
	})
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, acct.Account+":"+body.BackupID, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the restore could not be started")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, acct.Account+":"+body.BackupID, ip, "ok")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "job": resp.Details})
}

// restoreRefusals are the agent's reasons for not restoring a backup now.
var restoreRefusals = map[string]bool{"incomplete": true, "check-needed": true, "check-running": true, "held": true}

// restoreAllowed asks the agent whether it would restore a backup now. It
// restores one only after a check, made after the backup and for this
// account, found no holds, and refuses the rest itself too. When not, the
// answer is 409 with the reason and, for holds, the holds.
func (s *Server) restoreAllowed(w http.ResponseWriter, r *http.Request, acct panelauth.ManagedAccount, id string) bool {
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.ListBackupsRequest{
		Action: "list-backups", Account: acct.Account, Owner: acct.Owner, Generation: acct.Gen + 1,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the backup")
		return false
	}
	var list struct {
		Backups []struct {
			ID         string `json:"id"`
			Restorable *bool  `json:"restorable"`
			Refused    *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"restore_refused"`
			Inspect *struct {
				Check *struct {
					HoldCount int      `json:"hold_count"`
					Holds     []string `json:"holds"`
				} `json:"check"`
			} `json:"inspect"`
		} `json:"backups"`
	}
	if err := json.Unmarshal(resp.Details, &list); err != nil {
		writeErr(w, http.StatusBadGateway, "malformed backup list")
		return false
	}
	for _, b := range list.Backups {
		if b.ID != id {
			continue
		}
		if b.Restorable == nil {
			writeErr(w, http.StatusConflict, "this agent does not check backups before a restore; update CocoPanel first")
			return false
		}
		if *b.Restorable {
			return true
		}
		out := map[string]any{"ok": false, "code": "refused", "error": "the backup cannot be restored now"}
		if f := b.Refused; f != nil && restoreRefusals[f.Code] {
			out["code"], out["error"] = f.Code, acctbackup.CleanNote(f.Message)
		}
		if c := b.Inspect; out["code"] == "held" && c != nil && c.Check != nil {
			holds := []string{}
			for _, h := range c.Check.Holds[:min(len(c.Check.Holds), 20)] {
				holds = append(holds, acctbackup.CleanNote(h))
			}
			out["hold_count"], out["holds"] = max(c.Check.HoldCount, len(holds)), holds
		}
		writeJSON(w, http.StatusConflict, out)
		return false
	}
	writeErr(w, http.StatusNotFound, "unknown backup")
	return false
}

// GET /api/v1/backups/plan?account=NAME&backup_id=ID
//
// Turns a finished inspection into the restore planner's dry-run report:
// what will be restored, what will change and what cannot move. Password
// hashes and keys stay on the server; only the report is returned.
func (s *Server) handleBackupPlan(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	q := r.URL.Query()
	id := q.Get("backup_id")
	if !backupIDRe.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "invalid backup ID")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, q.Get("account"))
	if !ok {
		return
	}
	backup, ok := s.inspectedBackup(w, r, acct, id)
	if !ok {
		return
	}
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{
		Inputs: backup.PlannerInputs, Account: acct.Account, Owner: acct.Owner, RunID: "restore-" + id, SnapshotID: "restore-" + id,
		DefaultPHP: s.cfg.DefaultPHP,
	}, 0, 0, time.Now())
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "the backup cannot be planned: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "source_format": backup.Product, "report": plan.Report})
}

// backupContents is what an inspection found in a backup. It holds password
// hashes and keys; only chosen parts may go into an answer.
type backupContents struct {
	Product       string                  `json:"product"`
	PlannerInputs migration.ArchiveInputs `json:"planner_inputs"`
	Bundle        settingsToRestore       `json:"bundle"`
	restoring     bool                    // its files are being put back right now
}

// inspectedBackup reads the result of a finished inspection; without one it
// answers the request itself.
func (s *Server) inspectedBackup(w http.ResponseWriter, r *http.Request, acct panelauth.ManagedAccount, id string) (backupContents, bool) {
	var none backupContents
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.ListBackupsRequest{
		Action: "list-backups", Account: acct.Account, Owner: acct.Owner, WithResult: &id, Generation: acct.Gen + 1,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not read the backup")
		return none, false
	}
	var list struct {
		Backups []struct {
			ID      string `json:"id"`
			Inspect *struct {
				State  string          `json:"state"`
				Result *backupContents `json:"result"`
			} `json:"inspect"`
			Restore *struct {
				State string `json:"state"`
			} `json:"restore"`
		} `json:"backups"`
	}
	if err := json.Unmarshal(resp.Details, &list); err != nil {
		writeErr(w, http.StatusBadGateway, "malformed backup list")
		return none, false
	}
	for _, b := range list.Backups {
		if b.ID != id {
			continue
		}
		if b.Inspect == nil || b.Inspect.State != "done" || b.Inspect.Result == nil {
			state := "not inspected"
			if b.Inspect != nil {
				state = b.Inspect.State
			}
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "the backup has not been inspected yet", "state": state})
			return none, false
		}
		found := *b.Inspect.Result
		found.restoring = b.Restore != nil && (b.Restore.State == "queued" || b.Restore.State == "running")
		return found, true
	}
	writeErr(w, http.StatusNotFound, "unknown backup")
	return none, false
}

// POST /api/v1/backups/delete {account, backup_id}
func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account  string `json:"account"`
		BackupID string `json:"backup_id"`
	}
	if err := decodeJSON(r, 1024, &body); err != nil || !backupIDRe.MatchString(body.BackupID) {
		writeErr(w, http.StatusBadRequest, "need an account and a backup ID")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	ip := peerIP(r).String()
	if _, err := s.applyNextGen(r, &acct, func(gen int64) any {
		return agentclient.DeleteBackupRequest{Action: "delete-backup", Account: acct.Account, Owner: acct.Owner, BackupID: body.BackupID, Generation: gen}
	}); err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "delete-backup", acct.Account+":"+body.BackupID, ip, "failed")
		writeErr(w, http.StatusBadRequest, "the backup could not be deleted")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "delete-backup", acct.Account+":"+body.BackupID, ip, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
