package panelapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// Passkeys: signing in with a fingerprint, a face, a PIN or a security key
// instead of the password and 2FA code. Both adding one and signing in take
// two requests. The first returns publicKey, which the browser turns into
// options with PublicKeyCredential.parseCreationOptionsFromJSON or
// parseRequestOptionsFromJSON, and ceremony, which it sends back with the
// credential's toJSON().
//
// Mailbox and FTP logins have none, and API tokens cannot reach any of this
// (tokenBlocked).

// panelPorts are where the management web server serves the panel
// (deploy/nginx/coco-management.conf). The host's other ports are not the
// panel, and a page there cannot use its passkeys.
var panelPorts = []string{"2083", "2087"}

// passkeyBody is the largest answer of a browser: far more than a key and a
// signature take.
const passkeyBody = 64 << 10

// passkeySite is the panel at the host name the browser used.
func passkeySite(r *http.Request) panelauth.PasskeySite {
	site := panelauth.PasskeySite{Host: sameHost(r.Host)}
	for _, port := range panelPorts {
		site.Origins = append(site.Origins, "https://"+site.Host+":"+port)
	}
	return site
}

func writePasskeyErr(w http.ResponseWriter, err error) {
	code, msg := http.StatusInternalServerError, "could not do this with the passkey"
	switch {
	case errors.Is(err, panelauth.ErrPasskeyRefused):
		code, msg = http.StatusUnauthorized, err.Error()
	case errors.Is(err, panelauth.ErrAccountSuspended):
		code, msg = http.StatusForbidden, err.Error()
	case errors.Is(err, panelauth.ErrUnknownPasskey), errors.Is(err, panelauth.ErrUnknownUser):
		code, msg = http.StatusNotFound, err.Error()
	case errors.Is(err, panelauth.ErrPasskeyLimit), errors.Is(err, panelauth.ErrPasskeyExists):
		code, msg = http.StatusConflict, err.Error()
	case errors.Is(err, panelauth.ErrPasskeyHost), errors.Is(err, panelauth.ErrPasskeyExpired), errors.Is(err, panelauth.ErrPasskeyName):
		code, msg = http.StatusBadRequest, err.Error()
	}
	writeErr(w, code, msg)
}

// POST /api/v1/auth/passkey/start: a challenge to sign in with. It names no
// login: the browser shows its owner the passkeys it has for the panel.
func (s *Server) handleStartPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	ask, ceremony, err := s.cfg.Auth.StartPasskeyLogin(passkeySite(r), time.Now())
	if err != nil {
		writePasskeyErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ceremony": ceremony, "publicKey": ask})
}

// POST /api/v1/auth/passkey/login {ceremony, credential} answers as a
// sign-in with the password does.
func (s *Server) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeJSON(r, passkeyBody, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid login payload")
		return
	}
	ip, now := peerIP(r), time.Now()
	tok, sess, err := s.cfg.Auth.PasskeyLogin(r.Context(), passkeySite(r), body.Ceremony, body.Credential, ip, now)
	if err != nil {
		if errors.Is(err, panelauth.ErrPasskeyRefused) || errors.Is(err, panelauth.ErrAccountSuspended) {
			s.logAuthEvent(false, ip, sess.Username)
		}
		writePasskeyErr(w, err)
		return
	}
	s.logAuthEvent(true, ip, sess.Username)
	s.noteSignIn(r.Context(), sess.Username, withPasskey, ip, now)
	s.answerSignIn(w, tok, sess)
}

// GET /api/v1/auth/passkeys: the login's own.
func (s *Server) handleListPasskeys(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	list, err := s.cfg.Auth.ListPasskeys(r.Context(), sess.Username)
	if err != nil {
		writePasskeyErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "passkeys": list})
}

// POST /api/v1/auth/passkeys/start {current_password}
func (s *Server) handleStartAddPasskey(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	// A passkey outlives the session and the password, so a stolen session
	// must not be enough to add one.
	ctx := r.Context()
	n, err := s.cfg.Auth.CountRecentDenied(ctx, sess.Username, "password-check", time.Now().Add(-passwordWindow))
	if err != nil {
		writePasskeyErr(w, err)
		return
	}
	if n >= passwordTries {
		writeErr(w, http.StatusTooManyRequests, "too many wrong passwords; try again later")
		return
	}
	if !s.cfg.Auth.CheckUserPassword(ctx, sess.Username, body.CurrentPassword) {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "password-check", sess.Username, peerIP(r).String(), "denied")
		writeErr(w, http.StatusForbidden, "the current password is wrong")
		return
	}
	site := passkeySite(r)
	site.Name = s.sessionBrand(ctx, sess).Name
	made, ceremony, err := s.cfg.Auth.StartAddPasskey(ctx, sess.Username, site, time.Now())
	if err != nil {
		writePasskeyErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ceremony": ceremony, "publicKey": made})
}

// POST /api/v1/auth/passkeys {name, ceremony, credential}
func (s *Server) handleAddPasskey(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Name       string          `json:"name"`
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeJSON(r, passkeyBody, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx, ip := r.Context(), peerIP(r).String()
	key, err := s.cfg.Auth.AddPasskey(ctx, sess.Username, strings.TrimSpace(body.Name), passkeySite(r), body.Ceremony, body.Credential, time.Now())
	if err != nil {
		if errors.Is(err, panelauth.ErrPasskeyRefused) {
			_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "passkey-add", sess.Username, ip, "refused")
			// The session is fine; 401 would send its owner to the sign-in.
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writePasskeyErr(w, err)
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "passkey-add", passkeyTarget(key.ID, key.Name), ip, "ok")
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "passkey": key})
}

func passkeyTarget(id int64, name string) string {
	return strings.TrimSpace("passkey " + strconv.FormatInt(id, 10) + " " + name)
}

// POST /api/v1/auth/passkeys/action {action, id, name}: rename or delete.
func (s *Server) handlePasskeyAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Action string `json:"action"`
		ID     int64  `json:"id"`
		Name   string `json:"name"`
	}
	if err := decodeJSON(r, 4<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	ctx, name := r.Context(), strings.TrimSpace(body.Name)
	var err error
	switch body.Action {
	case "rename":
		err = s.cfg.Auth.RenamePasskey(ctx, sess.Username, body.ID, name)
	case "delete":
		name = ""
		err = s.cfg.Auth.DeletePasskey(ctx, sess.Username, body.ID)
	default:
		writeErr(w, http.StatusBadRequest, "unknown action")
		return
	}
	if err != nil {
		writePasskeyErr(w, err)
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "passkey-"+body.Action, passkeyTarget(body.ID, name), peerIP(r).String(), "ok")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
