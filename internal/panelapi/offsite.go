package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Scheduled off-server backups with restic. The admin chooses where backups
// go and when; the agent checks the target before anything is saved and
// runs the nightly backup. Account owners list their off-server copies and
// bring one back as a local backup, which they check and restore as usual.

func offsiteSpec(o panelauth.OffsiteSettings) agentclient.OffsiteSpec {
	return agentclient.OffsiteSpec{
		Enabled: o.Enabled, Kind: o.Kind, Path: o.Path, Host: o.Host, Port: o.Port, User: o.User,
		Endpoint: o.Endpoint, Bucket: o.Bucket, Region: o.Region, AccessKey: o.AccessKey,
		SecretKey: o.SecretKey, Password: o.Password, ServerName: o.ServerName, Time: o.Time,
		KeepDaily: o.KeepDaily, KeepWeekly: o.KeepWeekly, KeepMonthly: o.KeepMonthly, CPUPercent: o.CPUPercent,
	}
}

// offsiteUnavailable is why nightly backups cannot run on this server (no
// restic, or one older than 0.17), as the agent says; "" when they can or the
// agent did not answer. The agent refuses such changes itself, but its
// refusals reach the panel without their reason.
func offsiteUnavailable(ctx context.Context, apply ApplyFunc, gen int64) string {
	resp, err := apply(ctx, agentclient.HostRequest{Action: "offsite-status", Owner: "root", Generation: gen})
	if err != nil {
		return ""
	}
	var st struct {
		Unavailable string `json:"unavailable"`
	}
	_ = json.Unmarshal(resp.Details, &st)
	return st.Unavailable
}

// GET /api/v1/backups/offsite (admin): settings without secrets, this
// server's SSH key for SFTP targets, the last nightly run, and why restic
// cannot run here, if it cannot.
func (s *Server) handleGetOffsite(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, err := s.cfg.Auth.GetOffsite(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the backup settings")
		return
	}
	out := map[string]any{"ok": true, "settings": st}
	if apply := s.agentApply(); apply != nil {
		if resp, err := apply(r.Context(), agentclient.HostRequest{Action: "offsite-status", Owner: "root", Generation: st.Gen + 1}); err == nil {
			out["status"] = resp.Details
		} else {
			out["status_error"] = err.Error()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/v1/backups/offsite (admin). Empty secret_key and password keep
// the saved ones; without a saved password one is made. The agent checks the
// target (and creates the repository) before the settings are saved.
func (s *Server) handleSetOffsite(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	apply := s.agentApply()
	if apply == nil {
		writeErr(w, http.StatusServiceUnavailable, "the agent is not available")
		return
	}
	var body struct {
		Enabled     bool   `json:"enabled"`
		Kind        string `json:"kind"`
		Path        string `json:"path"`
		Host        string `json:"host"`
		Port        int    `json:"port"`
		User        string `json:"user"`
		Endpoint    string `json:"endpoint"`
		Bucket      string `json:"bucket"`
		Region      string `json:"region"`
		AccessKey   string `json:"access_key"`
		SecretKey   string `json:"secret_key"`
		Password    string `json:"password"`
		ServerName  string `json:"server_name"`
		Time        string `json:"time"`
		KeepDaily   int    `json:"keep_daily"`
		KeepWeekly  int    `json:"keep_weekly"`
		KeepMonthly int    `json:"keep_monthly"`
		CPUPercent  int    `json:"cpu_percent"`
	}
	if err := decodeJSON(r, 16<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid backup settings")
		return
	}
	saved, err := s.cfg.Auth.GetOffsite(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the backup settings")
		return
	}
	next := saved
	trim := strings.TrimSpace
	next.Enabled, next.Kind, next.Path, next.Host, next.Port, next.User = body.Enabled, trim(body.Kind), trim(body.Path), trim(body.Host), body.Port, trim(body.User)
	next.Endpoint, next.Bucket, next.Region, next.AccessKey = trim(body.Endpoint), trim(body.Bucket), trim(body.Region), trim(body.AccessKey)
	next.ServerName, next.Time = trim(body.ServerName), trim(body.Time)
	next.KeepDaily, next.KeepWeekly, next.KeepMonthly, next.CPUPercent = body.KeepDaily, body.KeepWeekly, body.KeepMonthly, body.CPUPercent
	if v := trim(body.SecretKey); v != "" {
		next.SecretKey = v
	}
	if next.Kind != "s3" {
		next.SecretKey = ""
	}
	if v := trim(body.Password); v != "" {
		next.Password = v
	}
	if next.Kind != "" && next.Password == "" {
		if next.Password, err = panelauth.RandomToken(32); err != nil {
			writeErr(w, http.StatusInternalServerError, "could not make a repository password")
			return
		}
	}
	// Turning them off always works, and so does saving a target while off.
	if next.Enabled {
		if why := offsiteUnavailable(r.Context(), apply, saved.Gen+1); why != "" {
			writeErr(w, http.StatusConflict, why)
			return
		}
	}
	// The agent records an attempt before running it, so every attempt
	// takes a new generation, kept even when the agent refuses it.
	next.Gen = saved.Gen + 1
	ip := peerIP(r).String()
	resp, err := apply(r.Context(), agentclient.ConfigureOffsiteBackupRequest{
		Action: "configure-offsite-backup", Owner: "root", Spec: offsiteSpec(next), Generation: next.Gen,
	})
	if err != nil {
		saved.Gen = next.Gen
		_ = s.cfg.Auth.SaveOffsite(r.Context(), saved)
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "offsite-backup", next.Kind, ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.cfg.Auth.SaveOffsite(r.Context(), next); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save the backup settings")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "offsite-backup", next.Kind, ip, "ok")
	next.SecretKeySet, next.PasswordSet = next.SecretKey != "", next.Password != ""
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": next, "result": resp.Details})
}

// POST /api/v1/backups/offsite/run (admin): starts the nightly run now.
func (s *Server) handleRunOffsite(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	apply := s.agentApply()
	if apply == nil {
		writeErr(w, http.StatusServiceUnavailable, "the agent is not available")
		return
	}
	st, err := s.cfg.Auth.GetOffsite(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the backup settings")
		return
	}
	if why := offsiteUnavailable(r.Context(), apply, st.Gen+1); why != "" {
		writeErr(w, http.StatusConflict, why)
		return
	}
	st.Gen++
	_, err = apply(r.Context(), agentclient.HostRequest{Action: "run-offsite-backup", Owner: "root", Generation: st.Gen})
	_ = s.cfg.Auth.SaveOffsite(r.Context(), st)
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "offsite-run", "server", ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "offsite-run", "server", ip, "ok")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

// POST /api/v1/backups/offsite/recovery (admin): the repository password
// and where the backups are, to keep somewhere safe. Without them nobody can
// restore these backups once this server is gone.
func (s *Server) handleOffsiteRecovery(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	st, err := s.cfg.Auth.GetOffsite(r.Context())
	if err != nil || st.Password == "" {
		writeErr(w, http.StatusNotFound, "off-server backups are not set up")
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "offsite-recovery", st.Kind, peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "password": st.Password, "kind": st.Kind,
		"path": st.Path, "host": st.Host, "user": st.User, "endpoint": st.Endpoint, "bucket": st.Bucket,
		"server_name": st.ServerName})
}

// GET /api/v1/backups/offsite/snapshots?account=NAME
func (s *Server) handleListOffsite(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	resp, err := s.cfg.ApplyAgent(r.Context(), s.cfg.AgentSocket, agentclient.ListOffsiteSnapshotsRequest{
		Action: "list-offsite-snapshots", Account: acct.Account, Owner: acct.Owner, Generation: acct.Gen + 1,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not list off-server backups: "+err.Error())
		return
	}
	var out map[string]json.RawMessage
	_ = json.Unmarshal(resp.Details, &out)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "configured": out["configured"],
		"unavailable": out["unavailable"], "snapshots": out["snapshots"], "last": out["last"]})
}

var snapshotIDRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// POST /api/v1/backups/offsite/fetch {account, snapshot_id}: copies an
// off-server backup back as a local backup, ready to check and restore.
func (s *Server) handleFetchOffsite(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var body struct {
		Account    string `json:"account"`
		SnapshotID string `json:"snapshot_id"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil || !snapshotIDRe.MatchString(body.SnapshotID) {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	resp, err := s.applyNextGen(r, &acct, func(gen int64) any {
		return agentclient.FetchOffsiteSnapshotRequest{Action: "fetch-offsite-snapshot", Account: acct.Account,
			Owner: acct.Owner, SnapshotID: body.SnapshotID, Generation: gen}
	})
	ip := peerIP(r).String()
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "offsite-fetch", acct.Account, ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, "offsite-fetch", acct.Account, ip, "ok")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "job": resp.Details})
}
