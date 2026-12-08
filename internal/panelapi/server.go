// Package panelapi implements the unprivileged AdiosPanel REST API and security middleware.
package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

type Config struct {
	Auth        *panelauth.Store
	AgentSocket string
	IdentityDir string
	StaticFS    http.FileSystem
	ApplyAgent  func(context.Context, string, any) (agentclient.Response, error)
	ReserveID   func(context.Context, string, string, string) (uint32, uint32, error)
	ReadUsage   func(context.Context) ([]byte, error)
}

type Server struct {
	cfg Config
	mux *http.ServeMux
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.Auth == nil {
		return nil, errors.New("panel auth store is required")
	}
	if cfg.ApplyAgent == nil {
		cfg.ApplyAgent = agentclient.Apply
	}
	if cfg.ReserveID == nil {
		cfg.ReserveID = agentclient.ReserveIdentity
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux()}
	s.registerRoutes()
	return s, nil
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.withSession(true, s.handleLogout))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.withSession(false, s.handleMe))
	s.mux.HandleFunc("POST /api/v1/auth/totp/setup", s.withSession(true, s.handleSetupTOTP))
	s.mux.HandleFunc("POST /api/v1/auth/totp/enable", s.withSession(true, s.handleEnableTOTP))

	s.mux.HandleFunc("GET /api/v1/accounts", s.withSession(false, s.handleListAccounts))
	s.mux.HandleFunc("POST /api/v1/accounts", s.withSession(true, s.handleCreateAccount))
	s.mux.HandleFunc("POST /api/v1/accounts/action", s.withSession(true, s.handleAccountAction))
	s.mux.HandleFunc("POST /api/v1/domains", s.withSession(true, s.handleDomainAction))
	s.mux.HandleFunc("POST /api/v1/dns", s.withSession(true, s.handleDNSZone))
	s.mux.HandleFunc("POST /api/v1/services", s.withSession(true, s.handleServices))
	s.mux.HandleFunc("POST /api/v1/tuning", s.withSession(true, s.handleHostTuning))
	s.mux.HandleFunc("GET /api/v1/monitoring", s.withSession(false, s.handleMonitoring))
	s.mux.HandleFunc("GET /api/v1/email/overview", s.withSession(false, s.handleEmailOverview))
	s.mux.HandleFunc("POST /api/v1/email/diagnose", s.withSession(true, s.handleEmailDiagnose))
	s.mux.HandleFunc("POST /api/v1/email/spam-check", s.withSession(true, s.handleEmailSpamCheck))
	s.mux.HandleFunc("POST /api/v1/email/policy", s.withSession(true, s.handleEmailPolicy))
	s.mux.HandleFunc("POST /api/v1/email/mailbox", s.withSession(true, s.handleEmailMailbox))
	s.mux.HandleFunc("POST /api/v1/email/action", s.withSession(true, s.handleEmailAction))
	s.mux.HandleFunc("POST /api/v1/email/reports", s.withSession(true, s.handleEmailIngestReport))
	s.mux.HandleFunc("POST /api/v1/snapshots", s.withSession(true, s.handleCreateSnapshot))
	s.mux.HandleFunc("POST /api/v1/migrations/execute", s.withSession(true, s.handleExecuteMigration))
	s.mux.HandleFunc("POST /api/v1/whmcs/connect", s.withSession(true, s.handleWHMCSConnect))
	s.mux.HandleFunc("GET /api/v1/audit", s.withSession(false, s.handleAudit))

	if s.cfg.StaticFS != nil {
		fsHandler := http.FileServer(s.cfg.StaticFS)
		s.mux.Handle("GET /", fsHandler)
	}
}

func peerIP(r *http.Request) netip.Addr {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(r.RemoteAddr); err == nil {
		return a.Unmap()
	}
	return netip.MustParseAddr("127.0.0.1")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func decodeJSON(r *http.Request, maxBytes int64, dst any) error {
	dec := json.NewDecoder(&io.LimitedReader{R: r.Body, N: maxBytes + 1})
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

type authedHandler func(http.ResponseWriter, *http.Request, panelauth.Session, string)

func (s *Server) withSession(requireCSRF bool, next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("adios_session")
		if err != nil || cookie.Value == "" {
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		sess, err := s.cfg.Auth.ValidateSession(r.Context(), cookie.Value, time.Now())
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		if requireCSRF {
			csrf := r.Header.Get("X-CSRF-Token")
			if !s.cfg.Auth.VerifyCSRF(sess, csrf) {
				writeErr(w, http.StatusForbidden, "invalid CSRF token")
				return
			}
		}
		next(w, r, sess, cookie.Value)
	}
}

func (s *Server) agentReady() error {
	if s.cfg.ApplyAgent != nil && s.cfg.AgentSocket != "" {
		if !agentclient.IsAbsPath(s.cfg.AgentSocket) {
			return errors.New("agent socket path must be absolute")
		}
		return nil
	}
	return errors.New("agent socket is not configured")
}
