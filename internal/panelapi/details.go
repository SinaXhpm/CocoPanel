package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// siteDetails is one domain with its settings, as the agent keeps them.
type siteDetails struct {
	Domain         string  `json:"domain"`
	Kind           string  `json:"kind"` // main, addon, alias, subdomain or redirect
	Www            *string `json:"www"`  // its www name, if it has one
	Docroot        string  `json:"docroot"`
	PHPVersion     *string `json:"php_version"`
	HasTLS         bool    `json:"has_tls"`
	ForceHTTPS     bool    `json:"force_https"`
	RedirectTarget *string `json:"redirect_target"`
	RedirectStatus int     `json:"redirect_status"`
	DNSHere        bool    `json:"dns_here"` // its DNS zone is on this server
	Settings       struct {
		Www              string
		Rewrite          string
		DirectoryListing bool
		IndexFiles       []string
		MaxUploadMiB     int
		MaxSeconds       int
		CacheDays        int
		Compress         bool
		Php              map[string]string
	} `json:"settings"`
}

// phpSetting is a PHP setting the agent accepts.
type phpSetting struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"` // mebibytes, number, switch, choice or time-zone
	Default string   `json:"default"`
	Min     int      `json:"min"`
	Max     int      `json:"max"`
	Choices []string `json:"choices"`
}

type databaseDetails struct {
	Engine string `json:"engine"`
	DbName string `json:"db_name"`
	DbUser string `json:"db_user"`
	Host   string `json:"host"`
}

type ftpLogin struct {
	Login    string `json:"login"`
	Folder   string `json:"folder"`
	QuotaMiB int    `json:"quota_mib"`
	// Own is the account's own login: its name and password, for its home.
	Own bool `json:"own"`
}

// accountDetails is everything the agent keeps about an account that its
// owner may see.
type accountDetails struct {
	Plan   string `json:"plan"`
	Home   string `json:"home"`
	Limits struct {
		MemoryMaxMiB   int
		MaxShell       string
		MaxDatabases   int
		MaxCronJobs    int
		MaxFtpAccounts int
	} `json:"limits"`
	// Services are the parts this server has: databases, ftp, mail, dns.
	Services    map[string]bool           `json:"services"`
	PHPVersions []string                  `json:"php_versions"`
	PHPSettings []phpSetting              `json:"php_settings"`
	Shell       string                    `json:"shell"`
	SSHKeysOnly bool                      `json:"ssh_keys_only"`
	Domains     []siteDetails             `json:"domains"`
	Databases   []databaseDetails         `json:"databases"`
	DBReadOnly  bool                      `json:"db_read_only"`
	Cron        []agentclient.CronJobSpec `json:"cron"`
	FTP         []ftpLogin                `json:"ftp"`
}

// accountDetails asks the agent for them.
func (s *Server) accountDetails(ctx context.Context, acct panelauth.ManagedAccount) (accountDetails, error) {
	var d accountDetails
	if err := s.agentReady(); err != nil {
		return d, errCode(http.StatusServiceUnavailable, err.Error())
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.AccountRequest{Action: "account-details", Account: acct.Account, Owner: acct.Owner, Generation: acct.Gen})
	if err == nil && json.Unmarshal(resp.Details, &d) != nil {
		err = errors.New("the server's answer cannot be read")
	}
	return d, err
}

// has says whether the server has a service.
func (d *accountDetails) has(service string) bool {
	there, known := d.Services[service]
	return there || !known
}

// home is the account's home folder.
func (d *accountDetails) home(account string) string {
	if d.Home != "" {
		return d.Home
	}
	return "/home/" + account
}

// phpVersion is the newest PHP the account's sites use, or else the newest
// of the server: what "php" means on a command line.
func (d *accountDetails) phpVersion() string {
	var all []string
	for _, site := range d.Domains {
		if site.PHPVersion != nil {
			all = append(all, *site.PHPVersion)
		}
	}
	if len(all) == 0 {
		all = slices.Clone(d.PHPVersions)
	}
	if len(all) == 0 {
		return ""
	}
	return slices.MaxFunc(all, func(a, b string) int { // 8.10 is newer than 8.9
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
}

// writeAgentErr answers with the agent's reason for a refusal.
func writeAgentErr(w http.ResponseWriter, err error) {
	var no *agentclient.Rejected
	var ae *apiError
	switch {
	case errors.As(err, &no):
		writeErr(w, http.StatusBadRequest, no.Reason)
	case errors.As(err, &ae):
		writeErr(w, ae.code, ae.msg)
	default:
		writeErr(w, http.StatusServiceUnavailable, "the server does not answer; try again in a moment")
	}
}

// agentReason is why the agent refused something, in its own words, or
// otherwise when it did not say.
func agentReason(err error, otherwise string) string {
	var no *agentclient.Rejected
	if errors.As(err, &no) {
		return no.Reason
	}
	return otherwise
}

// ownAccount finds the account a list request is about, with its details.
func (s *Server) ownAccount(w http.ResponseWriter, r *http.Request, sess panelauth.Session, account string) (panelauth.ManagedAccount, accountDetails, bool) {
	acct, ok := s.managedAccountFor(w, r, sess, account)
	if !ok {
		return acct, accountDetails{}, false
	}
	d, err := s.accountDetails(r.Context(), acct)
	if err != nil {
		writeAgentErr(w, err)
		return acct, d, false
	}
	return acct, d, true
}

// auditResult is how a finished change is written down.
func (s *Server) auditResult(r *http.Request, sess panelauth.Session, action, target string, err error) {
	result := "ok"
	if err != nil {
		result = "failed"
	}
	_ = s.cfg.Auth.AppendAudit(r.Context(), sess.Username, sess.Role, action, target, peerIP(r).String(), result)
}
