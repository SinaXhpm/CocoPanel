package panelapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coco-panel/cocopanel/billing"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The WHM API 1 and DirectAdmin API calls billing systems use (WHMCS,
// Blesta, HostBill, Paymenter, FOSSBilling) are served by the panel itself,
// through the same code as its own API: accounts made by a billing system
// are listed in the panel and get their login, and single sign-on uses
// one-time login links. A billing system authenticates with an admin's or
// reseller's API token: "Authorization: whm <login>:<token>" for WHM, HTTP
// Basic for DirectAdmin. Read-only tokens may only read.

// billingWrites lists the commands that change something.
var billingWrites = map[string]bool{
	"createacct": true, "suspendacct": true, "unsuspendacct": true, "removeacct": true,
	"changepackage": true, "passwd": true, "create_user_session": true,
	"API_ACCOUNT_USER": true, "API_SELECT_USERS": true, "SELECT_USERS": true,
	"API_MODIFY_USER": true, "API_USER_PASSWD": true,
}

// billingAuthorize checks a billing request's API token and returns a
// service bound to its login.
func (s *Server) billingAuthorize(ctx context.Context, protocol, command, user, token string, peer netip.Addr) billing.Service {
	if root := s.localBilling(ctx); root != nil {
		return root
	}
	sess, err := s.cfg.Auth.ValidateAPIToken(ctx, token, peer, time.Now())
	if err != nil || sess.Username != user {
		s.logAuthEvent(false, peer, "billing-api")
		return nil
	}
	if sess.Role != panelauth.RoleAdmin && sess.Role != panelauth.RoleReseller {
		return nil
	}
	if sess.ReadOnly && billingWrites[command] {
		return nil
	}
	return &panelBilling{s: s, sess: sess, ip: peer.String()}
}

// panelBilling is the billing service of one token's login.
type panelBilling struct {
	s    *Server
	sess panelauth.Session
	ip   string
}

func (b *panelBilling) Accounts(ctx context.Context) ([]billing.Account, error) {
	filter := b.sess.Owner
	rows, err := b.s.cfg.Auth.ListManagedAccounts(ctx, b.sess.Role, filter)
	if err != nil {
		return nil, err
	}
	usage := b.s.usageByAccount(ctx)
	shared := b.s.primaryIP(ctx)
	own := map[string]string{}
	for _, a := range b.s.assignedAddresses(ctx) {
		own[a.Account] = a.PublicIPv4
	}
	out := make([]billing.Account, 0, len(rows))
	for _, a := range rows {
		acct := billing.Account{User: a.Account, Domain: a.Domain, Owner: a.Owner, Plan: a.Plan, Suspended: a.Suspended, IP: cmp.Or(own[a.Account], shared), Role: "user"}
		var extras []string
		if json.Unmarshal([]byte(a.Domains), &extras) == nil {
			acct.ExtraDomains = extras
		}
		if u, ok := usage[a.Account]; ok {
			acct.Disk = &billing.DiskUsage{UsedBytes: u.DiskUsedBytes, LimitMiB: u.DiskLimitMiB}
			bw := u.MonthlyBandwidthBytes
			acct.MonthlyBandwidthBytes = &bw
		}
		out = append(out, acct)
	}
	return out, nil
}

func (b *panelBilling) Plans(ctx context.Context) ([]billing.Plan, error) {
	plans, err := b.s.listPlans(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(plans))
	for n := range plans {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]billing.Plan, 0, len(names))
	for _, n := range names {
		p := plans[n]
		limit := func(v uint32, zeroUnlimited bool) *int64 {
			x := int64(v)
			if zeroUnlimited && v == 0 {
				x = -1
			}
			return &x
		}
		out = append(out, billing.Plan{
			Name:        n,
			Permissions: &billing.PlanPermissions{Creatable: true, Editable: false, Viewable: true},
			Limits: &billing.PlanLimits{
				DiskMiB: limit(p.DiskMiB, true), Mailboxes: limit(p.MaxMailboxes, false),
				Databases: limit(p.MaxDatabases, false), FTPAccounts: limit(p.MaxFtpAccounts, false),
				Subdomains: limit(p.MaxDomains, false), MonthlyTrafficMiB: limit(p.MonthlyTrafficMiB, true),
			},
		})
	}
	return out, nil
}

func (b *panelBilling) Apply(ctx context.Context, c billing.Change) (billing.Account, error) {
	user := strings.ToLower(strings.TrimSpace(c.User))
	out := billing.Account{User: user, Domain: c.Domain, Plan: c.Plan, Owner: b.sess.Owner, IP: b.s.accountIP(ctx, user), Role: "user"}
	var err error
	switch c.Operation {
	case "create":
		_, _, err = b.s.createAccount(ctx, b.sess, createAccountInput{
			Account: user, Domain: strings.ToLower(strings.TrimSpace(c.Domain)), Plan: c.Plan, Password: c.Password, Email: c.Email,
		}, b.ip)
	case "suspend", "resume", "terminate", "change-plan":
		_, err = b.s.accountAction(ctx, b.sess, accountActionInput{
			Action: c.Operation, Account: user, Plan: c.Plan, Reason: c.Reason, KeepDNS: c.KeepDNS,
		}, "", b.ip)
	case "password":
		_, err = b.s.accountAction(ctx, b.sess, accountActionInput{
			Action: "set-password", Account: user, Password: c.Password,
		}, "", b.ip)
	default:
		err = errors.New("unsupported operation")
	}
	if err != nil && isLocalRoot(ctx) {
		err = billing.PublicError(err.Error())
	}
	return out, err
}

// CreateSession opens a user's panel once ("single sign-on"). cPanel's
// service names are accepted; every one opens the CocoPanel login.
func (b *panelBilling) CreateSession(ctx context.Context, user, service string) (string, error) {
	switch service {
	case "cpaneld", "webmaild", "whostmgrd":
	default:
		return "", errors.New("unsupported service")
	}
	u, err := b.s.cfg.Auth.GetUser(ctx, user)
	if err != nil || u.Role == panelauth.RoleAdmin || !canManageLogin(b.sess, u) {
		return "", errors.New("unknown login")
	}
	raw, err := b.s.cfg.Auth.CreateLoginLink(ctx, u.Username, b.sess.Username, time.Now())
	if err != nil {
		return "", err
	}
	host, err := b.s.serverFQDN(ctx)
	if err != nil {
		return "", err
	}
	_ = b.s.cfg.Auth.AppendAudit(ctx, b.sess.Username, b.sess.Role, "login-link-create", u.Username, b.ip, "ok billing")
	return "https://" + host + ":2083/api/v1/auth/link?t=" + raw, nil
}

// ResellerIPs lists the public addresses accounts share (DirectAdmin).
func (b *panelBilling) ResellerIPs(ctx context.Context) ([]netip.Addr, error) {
	return b.s.sharedIPs(ctx), nil
}

// primaryIP is the address accounts share, as billing systems show it: the
// first public IPv4, else the first address.
func (s *Server) primaryIP(ctx context.Context) string {
	ips := s.sharedIPs(ctx)
	for _, ip := range ips {
		if ip.Is4() {
			return ip.String()
		}
	}
	if len(ips) > 0 {
		return ips[0].String()
	}
	return ""
}

// planLimits are the plan fields billing systems and the resource history
// show.
type planLimits struct {
	DiskMiB           uint32 `json:"DiskMiB"`
	MaxDomains        uint32 `json:"MaxDomains"`
	MaxDatabases      uint32 `json:"MaxDatabases"`
	MaxFtpAccounts    uint32 `json:"MaxFtpAccounts"`
	MaxMailboxes      uint32 `json:"MaxMailboxes"`
	MonthlyTrafficMiB uint32 `json:"MonthlyTrafficMiB"`
	// What an account is held to while it runs.
	CPUQuotaPercent   uint32 `json:"CPUQuotaPercent"`
	MemoryMaxMiB      uint32 `json:"MemoryMaxMiB"`
	MemoryHighMiB     uint32 `json:"MemoryHighMiB"`
	TasksMax          uint32 `json:"TasksMax"`
	MaxEntryProcesses uint32 `json:"MaxEntryProcesses"`
	PhpConcurrencyCap uint32 `json:"PhpConcurrencyCap"`
	// DisabledFeatures are the panel features the plan leaves out.
	DisabledFeatures []string `json:"DisabledFeatures"`
}

type planCache struct {
	mu    sync.Mutex
	at    time.Time
	plans map[string]planLimits
	// failedAt is the last failed read for feature lists, which then wait
	// a little before asking the agent again.
	failedAt time.Time
}

// listPlans reads the hosting plans from the agent, cached for a minute.
func (s *Server) listPlans(ctx context.Context) (map[string]planLimits, error) {
	s.plans.mu.Lock()
	defer s.plans.mu.Unlock()
	if s.plans.plans != nil && time.Since(s.plans.at) < time.Minute {
		return s.plans.plans, nil
	}
	if err := s.agentReady(); err != nil {
		return nil, err
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.HostRequest{Action: "list-plans", Owner: "root", Generation: 1})
	if err != nil {
		return nil, err
	}
	var d struct {
		Plans map[string]planLimits `json:"plans"`
	}
	if err := json.Unmarshal(resp.Details, &d); err != nil {
		return nil, err
	}
	if d.Plans == nil {
		d.Plans = map[string]planLimits{}
	}
	s.plans.plans, s.plans.at = d.Plans, time.Now()
	return d.Plans, nil
}

type usageCache struct {
	mu  sync.Mutex
	at  time.Time
	raw []byte
}

// agentUsage asks the agent for every account's usage, cached for a few
// minutes: counting reads quotas and database sizes.
func (s *Server) agentUsage(ctx context.Context) ([]byte, error) {
	s.usage.mu.Lock()
	defer s.usage.mu.Unlock()
	if s.usage.raw != nil && time.Since(s.usage.at) < 4*time.Minute {
		return s.usage.raw, nil
	}
	if err := s.agentReady(); err != nil {
		return nil, err
	}
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, agentclient.HostRequest{Action: "account-usage", Owner: "root", Generation: 1})
	if err != nil {
		return nil, err
	}
	raw := []byte(resp.Details)
	if len(raw) == 0 {
		raw = []byte("[]")
	}
	s.usage.raw, s.usage.at = raw, time.Now()
	return raw, nil
}

// dropUsage forgets the last usage report. It waits for one being read.
func (s *Server) dropUsage() {
	s.usage.mu.Lock()
	defer s.usage.mu.Unlock()
	s.usage.raw = nil
}

// usageRow is one account in the agent's usage report.
type usageRow struct {
	User                  string `json:"user"`
	DiskUsedBytes         uint64 `json:"disk_used_bytes"`
	DiskLimitMiB          uint64 `json:"disk_limit_mib"`
	MonthlyBandwidthBytes uint64 `json:"monthly_bandwidth_bytes"`
	TrafficLimitMiB       uint64 `json:"traffic_limit_mib"`
	TrafficPercent        int    `json:"traffic_percent"`
	TrafficExceeded       bool   `json:"traffic_exceeded"`
	QuotaPercent          int    `json:"quota_percent"`
	Exceeded              bool   `json:"exceeded_100"`
}

// usageByAccount reads the latest usage report, when there is one.
func (s *Server) usageByAccount(ctx context.Context) map[string]usageRow {
	out := map[string]usageRow{}
	if s.cfg.ReadUsage == nil {
		return out
	}
	raw, err := s.cfg.ReadUsage(ctx)
	if err != nil {
		return out
	}
	var rows []usageRow
	if json.Unmarshal(raw, &rows) == nil {
		for _, r := range rows {
			out[r.User] = r
		}
	}
	return out
}

// billingHandler serves /json-api/ (WHM) and /CMD_ (DirectAdmin), or
// returns nil for other paths.
func (s *Server) billingHandler(path string) http.Handler {
	switch {
	case strings.HasPrefix(path, "/json-api/"):
		return s.whm
	case strings.HasPrefix(path, "/CMD_"):
		return s.da
	}
	return nil
}
