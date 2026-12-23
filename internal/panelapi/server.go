// Package panelapi implements the unprivileged CocoPanel REST API and security middleware.
package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/billing"
	"github.com/coco-panel/cocopanel/internal/acmeissue"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/fileclient"
	"github.com/coco-panel/cocopanel/internal/guardclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	Auth        *panelauth.Store
	AgentSocket string
	// DefaultPHP is the PHP version the forms suggest for new sites, where
	// the distribution's is not the built-in 8.4 (COCO_DEFAULT_PHP, set by
	// the installer). Empty keeps 8.4.
	DefaultPHP  string
	IdentityDir string
	StaticFS    http.FileSystem
	ApplyAgent  func(context.Context, string, any) (agentclient.Response, error)
	ReserveID   func(context.Context, string, string, string) (uint32, uint32, error)
	// RetireID frees a deleted account's name in the identity registry
	// (agentclient.RetireIdentity by default).
	RetireID func(context.Context, string, string, string) error
	// SettingsRestoreWait is how long a request waits for settings to be put
	// back before it answers that this goes on; 20 seconds by default.
	SettingsRestoreWait time.Duration
	ReadUsage           func(context.Context) ([]byte, error)
	// AuthEvents receives one line per login result for coco-guard
	// ("auth-failure ip=... user=..."). The service sends it to the journal.
	AuthEvents io.Writer
	// GuardSocket is the coco-guard control socket; empty turns the
	// security endpoints for bans and incidents off.
	GuardSocket string
	GuardCall   func(context.Context, string, any) (json.RawMessage, error)
	// Mail Doctor lookups: ordinary DNS, the spam filter's own resolver for
	// public blocklists, and this server's public addresses.
	DoctorDNS    DNSResolver
	BlocklistDNS DNSResolver
	LocalIPs     func() []netip.Addr
	// HostAddrs lists the addresses on this server's interfaces, private
	// ones too, and those the server itself sends from; nil asks the system.
	HostAddrs func() (all, own []netip.Addr)
	// ACMEChallengeDir receives HTTP-01 answers; the front web server serves
	// it as /.well-known/acme-challenge/ for every domain. Empty turns
	// automatic certificates off.
	ACMEChallengeDir string
	// ACMEHTTPClient talks to the CAs; nil uses the default client.
	ACMEHTTPClient *http.Client
	// ACMECatalog replaces the list of CAs (tests); nil uses acmeissue.Catalog.
	ACMECatalog []acmeissue.CA
	// ACMEDNSWait is how long a DNS-01 record may take to show in public
	// DNS; 0 means two minutes.
	ACMEDNSWait time.Duration
	// CloudflareAPI replaces https://api.cloudflare.com/client/v4 (tests).
	CloudflareAPI string
	// DigitalOceanAPI replaces https://api.digitalocean.com/v2 (tests).
	DigitalOceanAPI string
	// LinodeAPI replaces https://api.linode.com/v4 (tests).
	LinodeAPI string
	// HetznerAPI replaces https://api.hetzner.cloud/v1 (tests).
	HetznerAPI string
	// NameServerDial, when set, connects to an outside name server in place
	// of the network (tests).
	NameServerDial func(ctx context.Context, network, address string) (net.Conn, error)
	// IncomingDir is the agent's incoming backup folder, owned by the panel's
	// user; uploads grow there. Empty turns uploads off.
	IncomingDir string
	// FilesDir holds the sockets of the accounts' file services (the agent's
	// FilesRunDir); empty uses /run/coco-files. FilesDial replaces them
	// (tests).
	FilesDir  string
	FilesDial func(ctx context.Context, account string) (net.Conn, error)
	// FreeBytes replaces the free disk space check (tests).
	FreeBytes func(dir string) int64
	// AlertHTTPClient sends Telegram and webhook alerts (tests); nil uses a
	// client that does not follow redirects.
	AlertHTTPClient *http.Client
	// TelegramAPI replaces https://api.telegram.org (tests).
	TelegramAPI string
	// LookupDS replaces the DS lookup through dig (tests).
	LookupDS func(ctx context.Context, domain string) ([]string, error)
	// RolloverClock replaces the clock of DNSSEC key rollovers (tests).
	RolloverClock func() time.Time
	// TerminalSSHAddr and TerminalHostKey replace this server's sshd
	// (127.0.0.1:22) and its ed25519 host key (tests).
	TerminalSSHAddr string
	TerminalHostKey func() (ssh.PublicKey, error)
}

type Server struct {
	cfg Config
	mux *http.ServeMux
	// routes are the patterns of every API endpoint, in order.
	routes   []string
	certs    certJobs
	uploads  uploadLocks
	alerts   alertState
	plans    planCache
	usage    usageCache
	resets   resetLimiter
	notices  noticeJobs
	git      gitState
	restores settingsRestores
	ds       dsState
	term     terminalState
	files    *fileclient.Client
	fileSt   fileState
	disks    webDiskState
	lists    uploadLocks // one change at a time of lists sent whole
	ai       aiState
	// dnsHosts tracks DNS-01 records added at outside DNS hosts.
	dnsHosts dnsHostState
	// upstream passes the guard's bans on to Cloudflare and the
	// null-route script.
	upstream upstreamState
	bootID   func() string
	// firewallNotes serialises copying the agent's own firewall undos
	// into the audit log.
	firewallNotes sync.Mutex
	// underAttackMu gives each switch for every site its own generation.
	underAttackMu sync.Mutex
	// webSettingsMu keeps a change of a domain's web settings from losing
	// another made meanwhile (under-attack mode is changed on its own).
	webSettingsMu sync.Mutex
	// whm and da serve the billing APIs (WHM API 1 and DirectAdmin).
	whm, da http.Handler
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
	if cfg.RetireID == nil {
		cfg.RetireID = agentclient.RetireIdentity
	}
	if cfg.GuardCall == nil {
		cfg.GuardCall = guardclient.Call
	}
	if cfg.DoctorDNS == nil {
		cfg.DoctorDNS = net.DefaultResolver
	}
	if cfg.BlocklistDNS == nil {
		cfg.BlocklistDNS = spamResolver()
	}
	if cfg.LocalIPs == nil {
		cfg.LocalIPs = publicIPs
	}
	if cfg.HostAddrs == nil {
		cfg.HostAddrs = hostAddrs
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), files: fileclient.New(cfg.FilesDir, cfg.FilesDial), bootID: bootID}
	s.cfg.ApplyAgent = s.numbered(cfg.ApplyAgent)
	if s.cfg.ReadUsage == nil {
		s.cfg.ReadUsage = s.agentUsage
	}
	s.whm, s.da = billing.WHM(s.billingAuthorize), billing.DirectAdmin(s.billingAuthorize)
	s.registerRoutes()
	// A turn of the assistant that was running when the panel stopped did
	// not finish; the conversation can go on.
	_ = cfg.Auth.ResetRunningAI(context.Background())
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
		if r.Header.Get(webDiskHeader) == webDiskService {
			s.serveWebDisk(w, r)
			return
		}
		if ch := s.compatHandler(r.URL.Path); ch != nil {
			ch.ServeHTTP(w, r)
			return
		}
		if bh := s.billingHandler(r.URL.Path); bh != nil {
			bh.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == metricsPath {
			s.handleMetrics(w, r)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

// route serves an API endpoint and lists it, so tests can walk them all.
func (s *Server) route(pattern string, h http.HandlerFunc) {
	s.routes = append(s.routes, pattern)
	s.mux.HandleFunc(pattern, h)
}

func (s *Server) registerRoutes() {
	s.route("GET /api/v1/health", s.handleHealth)
	s.route("POST /api/v1/auth/login", s.handleLogin)
	s.route("POST /api/v1/auth/logout", s.withSession(true, s.handleLogout))
	s.route("GET /api/v1/auth/me", s.withSession(false, s.handleMe))
	s.route("POST /api/v1/auth/passkey/start", s.handleStartPasskeyLogin)
	s.route("POST /api/v1/auth/passkey/login", s.handlePasskeyLogin)
	s.route("GET /api/v1/auth/passkeys", s.withSession(false, s.handleListPasskeys))
	s.route("POST /api/v1/auth/passkeys/start", s.withSession(true, s.handleStartAddPasskey))
	s.route("POST /api/v1/auth/passkeys", s.withSession(true, s.handleAddPasskey))
	s.route("POST /api/v1/auth/passkeys/action", s.withSession(true, s.handlePasskeyAction))
	s.route("POST /api/v1/auth/totp/setup", s.withSession(true, s.handleSetupTOTP))
	s.route("POST /api/v1/auth/totp/enable", s.withSession(true, s.handleEnableTOTP))
	s.route("GET /api/v1/auth/link", s.handleUseLoginLink)
	s.route("POST /api/v1/auth/reset/request", s.handleResetRequest)
	s.route("POST /api/v1/auth/reset", s.handleResetPassword)
	s.route("POST /api/v1/users/email", s.withSession(true, s.handleSetUserEmail))

	s.route("POST /api/v1/terminal", s.withSession(true, s.handleTerminalTicket))
	s.route("GET /api/v1/terminal/ws", s.handleTerminalWS)
	s.route("GET /api/v1/apps", s.withSession(false, s.handleListApps))
	s.route("POST /api/v1/apps", s.withSession(true, s.handleSaveApps))
	s.route("POST /api/v1/apps/action", s.withSession(true, s.handleAppAction))
	s.route("POST /api/v1/apps/restore", s.withSession(true, s.handleRestoreApps))
	s.route("POST /api/v1/apps/compose", s.withSession(true, s.handleComposeApp))
	s.route("POST /api/v1/apps/registries", s.withSession(true, s.handleSaveRegistry))
	s.route("GET /api/v1/apps/registries", s.withSession(false, s.handleListRegistries))
	s.route("GET /api/v1/apps/logs", s.withSession(false, s.handleAppLogs))
	s.route("GET /api/v1/apps/install", s.withSession(false, s.handleAppJob("install-status")))
	s.route("GET /api/v1/apps/run", s.withSession(false, s.handleAppJob("run-status")))
	s.route("GET /api/v1/wordpress", s.withSession(false, s.handleListWordpress))
	s.route("GET /api/v1/wordpress/site", s.withSession(false, s.handleWordpressSite))
	s.route("GET /api/v1/wordpress/task", s.withSession(false, s.handleWordpressTaskStatus))
	s.route("POST /api/v1/wordpress/task", s.withSession(true, s.handleWordpressTask))
	s.route("POST /api/v1/wordpress/install", s.withSession(true, s.handleWordpressInstall))
	s.route("POST /api/v1/wordpress/password", s.withSession(true, s.handleWordpressPassword))
	s.route("GET /api/v1/git", s.withSession(false, s.handleListGit))
	s.route("POST /api/v1/git", s.withSession(true, s.handleGitAction))
	s.route("POST /api/v1/git/hook/{account}/{id}/{key}", s.handleGitHook)
	s.route("GET /api/v1/files/uploads", s.withSession(false, s.handleListUploads))
	s.route("POST /api/v1/files/uploads", s.withSession(true, s.handleStartUpload))
	s.route("PUT /api/v1/files/uploads/{id}", s.withSession(true, s.handleUploadChunk))
	s.route("POST /api/v1/files/uploads/{id}/finish", s.withSession(true, s.handleFinishUpload))
	s.route("DELETE /api/v1/files/uploads/{id}", s.withSession(true, s.handleCancelUpload))
	s.route("GET /api/v1/files", s.withSession(false, s.handleListFiles))
	for name := range fileQueries {
		s.route("GET /api/v1/files/"+name, s.withSession(false, s.handleFileQuery))
	}
	s.route("GET /api/v1/files/jobs/{id}", s.withSession(false, s.handleFileJob))
	s.route("DELETE /api/v1/files/jobs/{id}", s.withSession(true, s.handleFileJob))
	s.route("GET /api/v1/files/settings", s.withSession(false, s.handleGetFileSettings))
	s.route("POST /api/v1/files/settings", s.withSession(true, s.handleSetFileSettings))
	s.route("GET /api/v1/files/download", s.withSession(false, s.handleDownloadFile))
	s.route("GET /api/v1/files/shares", s.withSession(false, s.handleListShares))
	s.route("POST /api/v1/files/shares", s.withSession(true, s.handleCreateShare))
	s.route("DELETE /api/v1/files/shares/{id}", s.withSession(true, s.handleDeleteShare))
	s.route("GET /share/{id}/{key}", s.handleSharedFile)
	s.route("GET /api/v1/files/content", s.withSession(false, s.handleFileContent))
	s.route("PUT /api/v1/files/content", s.withSession(true, s.handlePutContent))
	s.route("GET /api/v1/settings", s.withSession(false, s.handleGetSettings))
	s.route("POST /api/v1/settings", s.withSession(true, s.handleSetSettings))
	s.route("GET /api/v1/cron", s.withSession(false, s.handleListCron))
	s.route("POST /api/v1/cron", s.withSession(true, s.handleCronAction))
	s.route("GET /api/v1/cron/log", s.withSession(false, s.handleCronLog))
	s.route("GET /api/v1/databases", s.withSession(false, s.handleListDatabases))
	s.route("POST /api/v1/databases", s.withSession(true, s.handleDatabaseAction))
	s.route("GET /api/v1/ftp", s.withSession(false, s.handleListFTP))
	s.route("POST /api/v1/ftp", s.withSession(true, s.handleFTPAction))
	s.route("GET /api/v1/ssh-keys", s.withSession(false, s.handleListSSHKeys))
	s.route("POST /api/v1/ssh-keys", s.withSession(true, s.handleSSHKeyAction))
	s.route("GET /api/v1/webdisk", s.withSession(false, s.handleListWebDisks))
	s.route("POST /api/v1/webdisk", s.withSession(true, s.handleWebDiskAction))
	s.route("POST /api/v1/files/write", s.withSession(true, s.handleWriteFile))
	s.route("POST /api/v1/files/action", s.withSession(true, s.handleFileAction))
	s.route("GET /api/v1/logs", s.withSession(false, s.handleAccountLogs))
	s.route("GET /api/v1/stats", s.withSession(false, s.handleAccountStats))
	s.route("GET /api/v1/stats/resources", s.withSession(false, s.handleResourceHistory))
	s.route("GET /api/v1/stats/top", s.withSession(false, s.handleTopAccounts))
	s.route("GET /api/v1/stats/server", s.withSession(false, s.handleServerHistory))
	s.route("GET /api/v1/web/settings", s.withSession(false, s.handleGetWebSettings))
	s.route("POST /api/v1/web/settings", s.withSession(true, s.handleSetWebSettings))
	s.route("GET /api/v1/plans", s.withSession(false, s.handleListPlans))
	s.route("GET /api/v1/plans/features", s.withSession(false, s.handlePlanFeatures))
	s.route("POST /api/v1/plans", s.withSession(true, s.handleSavePlan))
	s.route("POST /api/v1/plans/delete", s.withSession(true, s.handleDeletePlan))
	s.route("GET /api/v1/resellers/limits", s.withSession(false, s.handleGetResellerLimits))
	s.route("POST /api/v1/resellers/limits", s.withSession(true, s.handleSetResellerLimits))
	s.route("GET /api/v1/system/services", s.withSession(false, s.handleServiceStatus))
	s.route("POST /api/v1/system/services", s.withSession(true, s.handleServiceAction))
	s.route("GET /api/v1/system/services/logs", s.withSession(false, s.handleServiceLogs))
	s.route("GET /api/v1/system/processes", s.withSession(false, s.handleProcessList))
	s.route("POST /api/v1/system/processes/kill", s.withSession(true, s.handleKillProcess))
	s.route("GET /api/v1/dns/records", s.withSession(false, s.handleListDNSRecords))
	s.route("POST /api/v1/dns/records", s.withSession(true, s.handleDNSRecordAction))
	s.route("GET /api/v1/branding", s.handleGetBranding)
	s.route("GET /api/v1/branding/images/{digest}", s.handleBrandImage)
	s.route("GET /api/v1/branding/settings", s.withSession(false, s.handleGetBrandSettings))
	s.route("POST /api/v1/branding/settings", s.withSession(true, s.handleSetBrandSettings))
	s.route("DELETE /api/v1/branding/settings", s.withSession(true, s.handleDeleteBrand))
	s.route("PUT /api/v1/branding/images/{kind}", s.withSession(true, s.handlePutBrandImage))
	s.route("DELETE /api/v1/branding/images/{kind}", s.withSession(true, s.handleDeleteBrandImage))
	s.route("GET /api/v1/dns/settings", s.withSession(false, s.handleGetDNSSettings))
	s.route("POST /api/v1/dns/settings", s.withSession(true, s.handleSetDNSSettings))
	s.route("POST /api/v1/dns/zone/default", s.withSession(true, s.handleDefaultZone))
	s.route("GET /api/v1/dns/transfers", s.withSession(false, s.handleGetDNSTransfers))
	s.route("POST /api/v1/dns/transfers", s.withSession(true, s.handleSetDNSTransfers))
	s.route("GET /api/v1/dns/dnssec", s.withSession(false, s.handleGetDNSSEC))
	s.route("POST /api/v1/dns/dnssec", s.withSession(true, s.handleSetDNSSEC))
	s.route("GET /api/v1/email/routing", s.withSession(false, s.handleGetMailRouting))
	s.route("POST /api/v1/email/routing", s.withSession(true, s.handleSetMailRouting))
	s.route("GET /api/v1/addresses", s.withSession(false, s.handleGetAddresses))
	s.route("POST /api/v1/addresses", s.withSession(true, s.handleSetAddresses))
	s.route("GET /api/v1/users", s.withSession(false, s.handleListUsers))
	s.route("POST /api/v1/users", s.withSession(true, s.handleCreateUser))
	s.route("POST /api/v1/users/password", s.withSession(true, s.handleSetUserPassword))
	s.route("POST /api/v1/users/action", s.withSession(true, s.handleUserAction))
	s.route("POST /api/v1/users/login-link", s.withSession(true, s.handleLoginLink))
	s.route("GET /api/v1/tokens", s.withSession(false, s.handleListTokens))
	s.route("POST /api/v1/tokens", s.withSession(true, s.handleCreateToken))
	s.route("POST /api/v1/tokens/revoke", s.withSession(true, s.handleRevokeToken))

	s.route("GET /api/v1/accounts", s.withSession(false, s.handleListAccounts))
	s.route("POST /api/v1/accounts", s.withSession(true, s.handleCreateAccount))
	s.route("POST /api/v1/accounts/action", s.withSession(true, s.handleAccountAction))
	s.route("POST /api/v1/domains", s.withSession(true, s.handleDomainAction))
	s.route("POST /api/v1/dns", s.withSession(true, s.handleDNSZone))
	s.route("POST /api/v1/services", s.withSession(true, s.handleServices))
	s.route("POST /api/v1/tuning", s.withSession(true, s.handleHostTuning))
	s.route("GET /api/v1/monitoring", s.withSession(false, s.handleMonitoring))
	s.route("GET /api/v1/email/overview", s.withSession(false, s.handleEmailOverview))
	s.route("POST /api/v1/email/diagnose", s.withSession(true, s.handleEmailDiagnose))
	s.route("POST /api/v1/email/spam-check", s.withSession(true, s.handleEmailSpamCheck))
	s.route("POST /api/v1/email/policy", s.withSession(true, s.handleEmailPolicy))
	s.route("POST /api/v1/email/doctor", s.withSession(true, s.handleMailDoctor))
	s.route("GET /api/v1/ssl", s.withSession(false, s.handleListCerts))
	s.route("POST /api/v1/ssl/issue", s.withSession(true, s.handleIssueCert))
	s.route("GET /api/v1/ssl/settings", s.withSession(false, s.handleGetACMESettings))
	s.route("POST /api/v1/ssl/settings", s.withSession(true, s.handleSetACMESettings))
	s.route("GET /api/v1/ssl/host", s.withSession(false, s.handleGetHostCert))
	s.route("POST /api/v1/ssl/host", s.withSession(true, s.handleSetHostCert))
	s.route("POST /api/v1/ssl/host/issue", s.withSession(true, s.handleIssueHostCert))
	s.route("GET /api/v1/email/filters", s.withSession(false, s.handleGetFilters))
	s.route("POST /api/v1/email/filters", s.withSession(true, s.handleSetFilters))
	s.route("GET /api/v1/email/calendars", s.withSession(false, s.handleGetCalendars))
	s.route("POST /api/v1/email/calendars", s.withSession(true, s.handleSetCalendars))
	s.route("GET /api/v1/email/senders", s.withSession(false, s.handleGetSenders))
	s.route("POST /api/v1/email/senders", s.withSession(true, s.handleSetSenders))
	s.route("GET /api/v1/email/spam-filter", s.withSession(false, s.handleGetSpamFilter))
	s.route("POST /api/v1/email/spam-filter", s.withSession(true, s.handleSetSpamFilter))
	s.route("POST /api/v1/email/mailbox", s.withSession(true, s.handleEmailMailbox))
	s.route("POST /api/v1/email/action", s.withSession(true, s.handleEmailAction))
	s.route("POST /api/v1/email/webmail-sso", s.withSession(true, s.handleWebmailSso))
	s.route("GET /api/v1/email/import", s.withSession(false, s.handleMailImportStatus))
	s.route("POST /api/v1/email/import", s.withSession(true, s.handleStartMailImport))
	s.route("POST /api/v1/email/reports", s.withSession(true, s.handleEmailIngestReport))
	s.route("POST /api/v1/snapshots", s.withSession(true, s.handleCreateSnapshot))
	s.route("POST /api/v1/migrations/execute", s.withSession(true, s.handleExecuteMigration))
	s.route("POST /api/v1/whmcs/connect", s.withSession(true, s.handleWHMCSConnect))
	s.route("GET /api/v1/audit", s.withSession(false, s.handleAudit))
	// Mailbox and FTP logins, firewall trials and profiles, under-attack mode,
	// DNSSEC rollovers, Cloudflare for DNS-01, Prometheus and alert mail.
	s.route("GET /api/v1/web/under-attack", s.withSession(false, s.handleUnderAttack))
	s.route("POST /api/v1/web/under-attack", s.withSession(true, s.handleSetUnderAttack))
	s.route("POST /api/v1/web/under-attack/all", s.withSession(true, s.handleUnderAttackAll))
	s.route("POST /api/v1/dns/dnssec/ksk", s.withSession(true, s.handleRollDNSSECKSK))
	s.route("GET /api/v1/dns/dnssec/rollover", s.withSession(false, s.handleGetDNSSECRollover))
	s.route("POST /api/v1/dns/dnssec/rollover", s.withSession(true, s.handleSetDNSSECRollover))
	s.route("GET /api/v1/sub/mailbox", s.withSession(false, s.handleSubMailbox))
	s.route("GET /api/v1/sub/mailbox/usage", s.withSession(false, s.handleSubMailboxUsage))
	s.route("POST /api/v1/sub/mailbox/forwarders", s.withSession(true, s.handleSubForwarders))
	s.route("POST /api/v1/sub/mailbox/filters", s.withSession(true, s.handleSubFilters))
	s.route("GET /api/v1/sub/mailbox/calendars", s.withSession(false, s.handleSubGetCalendars))
	s.route("POST /api/v1/sub/mailbox/calendars", s.withSession(true, s.handleSubSetCalendars))
	s.route("GET /api/v1/sub/ftp", s.withSession(false, s.handleSubFTP))
	s.route("GET /api/v1/sub/files", s.withSession(false, s.handleSubListFiles))
	s.route("GET /api/v1/sub/files/download", s.withSession(false, s.handleSubDownload))
	s.route("PUT /api/v1/sub/files/content", s.withSession(true, s.handleSubPutContent))
	s.route("POST /api/v1/sub/files/action", s.withSession(true, s.handleSubFileAction))
	s.route("POST /api/v1/sub/password", s.withSession(true, s.handleSubPassword))
	s.route("GET /api/v1/sublogins", s.withSession(false, s.handleListSubLogins))
	s.route("POST /api/v1/sublogins", s.withSession(true, s.handleSetSubLogin))
	s.route("GET /api/v1/monitoring/prometheus", s.withSession(false, s.handleGetPrometheus))
	s.route("POST /api/v1/monitoring/prometheus", s.withSession(true, s.handleSetPrometheus))
	for i := range dnsProviders {
		p := &dnsProviders[i]
		s.route("GET /api/v1/ssl/"+p.id, s.withSession(false, s.handleGetDNSToken(p)))
		s.route("POST /api/v1/ssl/"+p.id, s.withSession(true, s.handleSetDNSToken(p)))
	}
	s.route("GET /api/v1/firewall", s.withSession(false, s.handleGetFirewall))
	s.route("POST /api/v1/firewall", s.withSession(true, s.handleApplyFirewall))
	s.route("POST /api/v1/firewall/confirm", s.withSession(true, s.handleConfirmFirewall))
	s.route("POST /api/v1/firewall/undo", s.withSession(true, s.handleUndoFirewall))
	s.route("POST /api/v1/firewall/profiles", s.withSession(true, s.handleSaveFirewallProfile))
	s.route("POST /api/v1/firewall/profiles/delete", s.withSession(true, s.handleDeleteFirewallProfile))
	s.route("POST /api/v1/firewall/profiles/apply", s.withSession(true, s.handleApplyFirewallProfile))
	s.route("POST /api/v1/firewall/countries/update", s.withSession(true, s.handleUpdateCountries))
	s.route("POST /api/v1/alerts/mail", s.withSession(true, s.handleSetAlertMail))
	s.route("GET /api/v1/alerts/blocklists", s.withSession(false, s.handleBlocklistStatus))
	s.registerAIRoutes()

	s.route("GET /api/v1/security/overview", s.withSession(false, s.handleSecurityOverview))
	s.route("GET /api/v1/security/incidents", s.withSession(false, s.handleSecurityIncidents))
	s.route("GET /api/v1/security/my-ip", s.withSession(false, s.handleSecurityMyIP))
	s.route("POST /api/v1/security/lift", s.withSession(true, s.handleSecurityLift))
	s.route("POST /api/v1/security/ban", s.withSession(true, s.handleSecurityBan))
	s.route("GET /api/v1/security/cloudflare", s.withSession(false, s.handleGetCloudflareBlocks))
	s.route("POST /api/v1/security/cloudflare", s.withSession(true, s.handleSetCloudflareBlocks))
	s.route("GET /api/v1/security/null-route", s.withSession(false, s.handleGetNullRoute))
	s.route("POST /api/v1/security/null-route", s.withSession(true, s.handleSetNullRoute))
	s.route("POST /api/v1/security/waf", s.withSession(true, s.handleSecurityWaf))
	s.route("POST /api/v1/security/php-guard", s.withSession(true, s.handleSecurityPhpGuard))
	s.route("POST /api/v1/security/malware/scan", s.withSession(true, s.handleMalwareScan))
	s.route("POST /api/v1/security/malware/action", s.withSession(true, s.handleMalwareAction))

	s.route("GET /api/v1/backups", s.withSession(false, s.handleListBackups))
	s.route("POST /api/v1/backups", s.withSession(true, s.handleStartBackup))
	s.route("POST /api/v1/backups/restore", s.withSession(true, s.handleStartRestore))
	s.route("POST /api/v1/backups/settings", s.withSession(true, s.handleRestoreSettings))
	s.route("GET /api/v1/backups/settings", s.withSession(false, s.handleSettingsRestoreStatus))
	s.route("GET /api/v1/backups/plan", s.withSession(false, s.handleBackupPlan))
	s.route("POST /api/v1/backups/delete", s.withSession(true, s.handleDeleteBackup))
	s.route("GET /api/v1/alerts", s.withSession(false, s.handleListAlerts))
	s.route("POST /api/v1/alerts/check", s.withSession(true, s.handleCheckAlerts))
	s.route("POST /api/v1/alerts/test", s.withSession(true, s.handleTestAlerts))
	s.route("GET /api/v1/alerts/settings", s.withSession(false, s.handleGetAlertSettings))
	s.route("POST /api/v1/alerts/settings", s.withSession(true, s.handleSetAlertSettings))
	s.route("GET /api/v1/backups/uploads", s.withSession(false, s.handleListUploads))
	s.route("POST /api/v1/backups/uploads", s.withSession(true, s.handleStartUpload))
	s.route("PUT /api/v1/backups/uploads/{id}", s.withSession(true, s.handleUploadChunk))
	s.route("POST /api/v1/backups/uploads/{id}/finish", s.withSession(true, s.handleFinishUpload))
	s.route("DELETE /api/v1/backups/uploads/{id}", s.withSession(true, s.handleCancelUpload))
	s.route("GET /api/v1/backups/upload-settings", s.withSession(false, s.handleGetUploadSettings))
	s.route("POST /api/v1/backups/upload-settings", s.withSession(true, s.handleSetUploadSettings))
	s.route("GET /api/v1/backups/offsite", s.withSession(false, s.handleGetOffsite))
	s.route("POST /api/v1/backups/offsite", s.withSession(true, s.handleSetOffsite))
	s.route("POST /api/v1/backups/offsite/run", s.withSession(true, s.handleRunOffsite))
	s.route("POST /api/v1/backups/offsite/recovery", s.withSession(true, s.handleOffsiteRecovery))
	s.route("GET /api/v1/backups/offsite/snapshots", s.withSession(false, s.handleListOffsite))
	s.route("POST /api/v1/backups/offsite/fetch", s.withSession(true, s.handleFetchOffsite))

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

// mfaSetupPaths are the only endpoints open to an admin or reseller who has
// not turned on two-factor authentication yet.
var mfaSetupPaths = map[string]bool{
	"/api/v1/auth/me":          true,
	"/api/v1/auth/logout":      true,
	"/api/v1/auth/totp/setup":  true,
	"/api/v1/auth/totp/enable": true,
}

// logAuthEvent writes a login result for coco-guard. The username is reduced
// to a safe character set so it cannot inject fields or lines.
func (s *Server) logAuthEvent(success bool, ip netip.Addr, username string) {
	if s.cfg.AuthEvents == nil {
		return
	}
	var b strings.Builder
	for _, r := range username {
		if b.Len() >= 64 {
			break
		}
		if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._@+-", r)) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	user := b.String()
	if user == "" {
		user = "-"
	}
	kind := "auth-failure"
	if success {
		kind = "auth-success"
	}
	_, _ = io.WriteString(s.cfg.AuthEvents, kind+" ip="+ip.Unmap().String()+" user="+user+"\n")
}

func (s *Server) withSession(requireCSRF bool, next authedHandler) http.HandlerFunc {
	next = s.featureGate(next)
	return func(w http.ResponseWriter, r *http.Request) {
		// The AI assistant calls the API in-process, as the person who chats
		// with it, and only for its tools' endpoints.
		if sess, ok := aiSessionFrom(r.Context()); ok {
			if !s.aiReaches(r) {
				writeErr(w, http.StatusForbidden, "the AI assistant cannot use this")
				return
			}
			next(w, r, sess, "")
			return
		}
		if isLocalRoot(r.Context()) {
			sess, err := s.localSession(r)
			if err != nil {
				writeAPIError(w, err)
				return
			}
			next(w, r, sess, "")
			return
		}
		// API tokens come in the Authorization header. Browsers never add
		// it by themselves, so token requests need no CSRF check.
		if raw, ok := bearerToken(r); ok {
			ip := peerIP(r)
			sess, err := s.cfg.Auth.ValidateAPIToken(r.Context(), raw, ip, time.Now())
			if err != nil {
				s.logAuthEvent(false, ip, "api-token")
				if errors.Is(err, panelauth.ErrAccountSuspended) {
					writeErr(w, http.StatusForbidden, err.Error())
				} else {
					writeErr(w, http.StatusUnauthorized, "invalid or expired API token")
				}
				return
			}
			if tokenBlocked(r.URL.Path) {
				writeErr(w, http.StatusForbidden, "API tokens cannot do this; sign in to the panel")
				return
			}
			if sess.ReadOnly && r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeErr(w, http.StatusForbidden, panelauth.ErrTokenReadOnly.Error())
				return
			}
			if !s.subLoginGate(w, r, sess) {
				return
			}
			next(w, r, sess, "")
			return
		}
		cookie, err := r.Cookie("coco_session")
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
		if sess.MFASetupRequired && !mfaSetupPaths[r.URL.Path] {
			writeErr(w, http.StatusForbidden, "two-factor authentication must be set up first")
			return
		}
		if !s.subLoginGate(w, r, sess) {
			return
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
