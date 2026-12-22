// Package agentclient submits typed provisioning requests to the root coco-agent Unix socket.
package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/quotaclient"
)

const (
	DomainKindMain      = "main"
	DomainKindAddon     = "addon"
	DomainKindSubdomain = "subdomain"
	DomainKindAlias     = "alias"
	DomainKindRedirect  = "redirect"

	ShellNone   = "none"
	ShellSFTP   = "sftp"
	ShellJailed = "jailed"

	DbEngineMariaDB    = "mariadb"
	DbEnginePostgreSQL = "postgresql"
)

type AccountSummary struct {
	Account    string `json:"account"`
	Owner      string `json:"owner"`
	UID        uint32 `json:"uid"`
	Project    uint32 `json:"project"`
	Plan       string `json:"plan"`
	Status     string `json:"status"`
	Generation int64  `json:"generation"`
}

type Response struct {
	OK      bool            `json:"ok"`
	Error   string          `json:"error,omitempty"`
	Account *AccountSummary `json:"account,omitempty"`
	Details json.RawMessage `json:"details,omitempty"`
}

type CreateAccountRequest struct {
	Action       string               `json:"Action"`
	Account      string               `json:"Account"`
	Owner        string               `json:"Owner"`
	UID          uint32               `json:"UID"`
	Project      uint32               `json:"Project"`
	Domain       string               `json:"Domain"`
	Plan         string               `json:"Plan"`
	Shell        string               `json:"Shell,omitempty"`
	PhpVersion   string               `json:"PhpVersion,omitempty"`
	DocrootRel   string               `json:"DocrootRel,omitempty"`
	SSHKeys      []string             `json:"SSHKeys,omitempty"`
	PasswordHash string               `json:"PasswordHash,omitempty"`
	Htaccess     string               `json:"Htaccess,omitempty"`
	Generation   int64                `json:"Generation"`
	Billing      *quotaclient.Binding `json:"Billing,omitempty"`
}

type SuspendAccountRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Reason     string `json:"Reason,omitempty"`
	Generation int64  `json:"Generation"`
}

type ResumeAccountRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Generation int64  `json:"Generation"`
}

type TerminateAccountRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	KeepDNS    bool   `json:"KeepDNS,omitempty"`
	Generation int64  `json:"Generation"`
}

type ChangePlanRequest struct {
	Action     string               `json:"Action"`
	Account    string               `json:"Account"`
	Owner      string               `json:"Owner"`
	Plan       string               `json:"Plan"`
	Generation int64                `json:"Generation"`
	Billing    *quotaclient.Binding `json:"Billing,omitempty"`
}

type SetPasswordRequest struct {
	Action       string `json:"Action"`
	Account      string `json:"Account"`
	Owner        string `json:"Owner"`
	PasswordHash string `json:"PasswordHash"`
	Generation   int64  `json:"Generation"`
}

type CreateSnapshotRequest struct {
	Action           string `json:"Action"`
	Account          string `json:"Account,omitempty"`
	Owner            string `json:"Owner"`
	SnapshotID       string `json:"SnapshotId"`
	Reason           string `json:"Reason"`
	IncludeDatabases bool   `json:"IncludeDatabases,omitempty"`
	IncludeDNS       bool   `json:"IncludeDns,omitempty"`
	Generation       int64  `json:"Generation"`
}

type ConfigureWebRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	DocrootRel string `json:"DocrootRel,omitempty"`
	PhpVersion string `json:"PhpVersion,omitempty"`
	Htaccess   string `json:"Htaccess,omitempty"`
	Generation int64  `json:"Generation"`
}

type AddDomainRequest struct {
	Action         string `json:"Action"`
	Account        string `json:"Account"`
	Owner          string `json:"Owner"`
	Domain         string `json:"Domain"`
	Kind           string `json:"Kind,omitempty"`
	DocrootRel     string `json:"DocrootRel,omitempty"`
	PhpVersion     string `json:"PhpVersion,omitempty"`
	Htaccess       string `json:"Htaccess,omitempty"`
	ForceHTTPS     bool   `json:"ForceHttps,omitempty"`
	RedirectTarget string `json:"RedirectTarget,omitempty"`
	RedirectStatus uint16 `json:"RedirectStatus,omitempty"`
	Generation     int64  `json:"Generation"`
}

type RemoveDomainRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	Generation int64  `json:"Generation"`
}

type InstallTLSRequest struct {
	Action  string `json:"Action"`
	Account string `json:"Account"`
	Owner   string `json:"Owner"`
	Domain  string `json:"Domain"`
	CertPEM string `json:"CertPem"`
	KeyPEM  string `json:"KeyPem"`
	// ForceHTTPS left nil keeps the domain's current redirect setting.
	ForceHTTPS *bool `json:"ForceHttps,omitempty"`
	Generation int64 `json:"Generation"`
}

type ProvisionDatabaseRequest struct {
	Action       string `json:"Action"`
	Account      string `json:"Account"`
	Owner        string `json:"Owner"`
	Engine       string `json:"Engine"`
	DbName       string `json:"DbName"`
	DbUser       string `json:"DbUser"`
	Host         string `json:"Host"`
	Secret       string `json:"Secret,omitempty"`
	PasswordHash string `json:"PasswordHash,omitempty"`
	Generation   int64  `json:"Generation"`
}

type DropDatabaseRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Engine     string `json:"Engine"`
	DbName     string `json:"DbName"`
	DbUser     string `json:"DbUser"`
	Host       string `json:"Host"`
	Generation int64  `json:"Generation"`
}

type CronJobSpec struct {
	Name     string   `json:"Name"`
	Schedule string   `json:"Schedule"`
	Command  string   `json:"Command"`
	Args     []string `json:"Args,omitempty"`
}

type ConfigureCronRequest struct {
	Action     string        `json:"Action"`
	Account    string        `json:"Account"`
	Owner      string        `json:"Owner"`
	Jobs       []CronJobSpec `json:"Jobs"`
	Generation int64         `json:"Generation"`
}

type ConfigureSSHRequest struct {
	Action   string   `json:"Action"`
	Account  string   `json:"Account"`
	Owner    string   `json:"Owner"`
	Shell    string   `json:"Shell,omitempty"`
	SSHKeys  []string `json:"SSHKeys,omitempty"`
	KeysOnly bool     `json:"KeysOnly,omitempty"`
	// KeepKeys leaves the account's keys as they are and ignores SSHKeys.
	KeepKeys   bool  `json:"KeepKeys,omitempty"`
	Generation int64 `json:"Generation"`
}

// FirewallSpec is the host firewall (crates/coco-agent-core/src/firewall.rs).
// Ports left at 0 take the agent's defaults. RestrictOutboundSMTP nil sends
// nothing, which the agent takes as true. CountryScope is "all" (the
// default) or "logins".
type FirewallSpec struct {
	SSHPort              uint16   `json:"SshPort,omitempty"`
	UserPanelPort        uint16   `json:"UserPanelPort,omitempty"`
	AdminPanelPort       uint16   `json:"AdminPanelPort,omitempty"`
	WebmailPort          uint16   `json:"WebmailPort,omitempty"`
	DavPort              uint16   `json:"DavPort,omitempty"`
	WebDiskPort          uint16   `json:"WebDiskPort,omitempty"`
	DavBackendPort       uint16   `json:"DavBackendPort,omitempty"`
	WebmailHTTPPort      uint16   `json:"WebmailHttpPort,omitempty"`
	AdminAllowCIDRs      []string `json:"AdminAllowCidrs,omitempty"`
	TCPPorts             []uint16 `json:"TcpPorts,omitempty"`
	UDPPorts             []uint16 `json:"UdpPorts,omitempty"`
	EnableFTPPassive     bool     `json:"EnableFtpPassive,omitempty"`
	RestrictOutboundSMTP *bool    `json:"RestrictOutboundSmtp,omitempty"`
	BlockedCountries     []string `json:"BlockedCountries,omitempty"`
	CountryScope         string   `json:"CountryScope,omitempty"`
	CountryAllowCIDRs    []string `json:"CountryAllowCidrs,omitempty"`
}

// ApplyFirewallRequest puts firewall rules in force on trial: the agent
// undoes them unless ConfirmFirewallRequest follows in time. DryRun only
// checks them. ClientIP and ClientPort are the admin's address and panel
// port; a change that shuts them out needs AcceptLockout. Label names the
// profile the rules come from.
type ApplyFirewallRequest struct {
	Action        string       `json:"Action"` // apply-firewall
	Owner         string       `json:"Owner"`
	Spec          FirewallSpec `json:"Spec"`
	Label         string       `json:"Label,omitempty"`
	ClientIP      string       `json:"ClientIp,omitempty"`
	ClientPort    uint16       `json:"ClientPort,omitempty"`
	DryRun        bool         `json:"DryRun,omitempty"`
	AcceptLockout bool         `json:"AcceptLockout,omitempty"`
	Generation    int64        `json:"Generation"`
}

// ConfirmFirewallRequest keeps the change on trial, when its rules let
// ClientIP open a new connection to ClientPort.
type ConfirmFirewallRequest struct {
	Action     string `json:"Action"` // confirm-firewall
	Owner      string `json:"Owner"`
	Trial      string `json:"Trial"`
	ClientIP   string `json:"ClientIp"`
	ClientPort uint16 `json:"ClientPort"`
	Generation int64  `json:"Generation"`
}

// UndoFirewallRequest takes the change on trial back now. The firewall's
// status and a country data update are HostRequests (firewall-status,
// update-countries).
type UndoFirewallRequest struct {
	Action     string `json:"Action"` // undo-firewall
	Owner      string `json:"Owner"`
	Trial      string `json:"Trial"`
	Generation int64  `json:"Generation"`
}

type FTPAccountSpec struct {
	Username     string `json:"Username"`
	PasswordHash string `json:"PasswordHash"`
	RelHome      string `json:"RelHome,omitempty"`
	QuotaMiB     uint32 `json:"QuotaMiB,omitempty"`
}

type ConfigureFTPRequest struct {
	Action     string           `json:"Action"`
	Account    string           `json:"Account"`
	Owner      string           `json:"Owner"`
	Accounts   []FTPAccountSpec `json:"Accounts"`
	Generation int64            `json:"Generation"`
}

type MailboxSpec struct {
	Email        string `json:"Email"`
	PasswordHash string `json:"PasswordHash"`
	QuotaMiB     uint32 `json:"QuotaMiB,omitempty"`
}

type MailForwarderSpec struct {
	Source       string   `json:"Source"`
	Destinations []string `json:"Destinations"`
}

type ConfigureMailRequest struct {
	Action     string              `json:"Action"`
	Account    string              `json:"Account"`
	Owner      string              `json:"Owner"`
	Mailboxes  []MailboxSpec       `json:"Mailboxes,omitempty"`
	Forwarders []MailForwarderSpec `json:"Forwarders,omitempty"`
	Generation int64               `json:"Generation"`
}

type ManageMailEntryRequest struct {
	Action       string              `json:"Action"`
	Account      string              `json:"Account"`
	Owner        string              `json:"Owner"`
	EntryAction  string              `json:"EntryAction"` // upsert-mailbox, delete-mailbox, sync-forwarders
	Email        string              `json:"Email,omitempty"`
	PasswordHash string              `json:"PasswordHash,omitempty"`
	QuotaMiB     uint32              `json:"QuotaMiB,omitempty"`
	Forwarders   []MailForwarderSpec `json:"Forwarders,omitempty"`
	Generation   int64               `json:"Generation"`
}

// WebmailSsoTicketRequest asks for a one-time ticket that lets webmail open
// a mailbox without its password. The answer names the ticket; the password
// it stands for is left in a file only webmail can read.
type WebmailSsoTicketRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Email      string `json:"Email"`
	Generation int64  `json:"Generation"`
}

// MailImportSpec is the login on the old provider's server. The password
// goes to the agent over the local socket for this one request and is never
// kept in the panel's own state.
type MailImportSpec struct {
	Host           string `json:"Host"`
	Port           uint16 `json:"Port,omitempty"`
	Security       string `json:"Security,omitempty"`
	User           string `json:"User"`
	Password       string `json:"Password"`
	Folder         string `json:"Folder,omitempty"`
	AllowUntrusted bool   `json:"AllowUntrusted,omitempty"`
}

// MailImportRequest starts a background copy of a mailbox at another
// provider into one here. Force is needed when the local mailbox already
// holds mail, because the import makes it a copy of the old one.
type MailImportRequest struct {
	Action     string         `json:"Action"`
	Account    string         `json:"Account"`
	Owner      string         `json:"Owner"`
	Email      string         `json:"Email"`
	Spec       MailImportSpec `json:"Spec"`
	Force      bool           `json:"Force,omitempty"`
	Generation int64          `json:"Generation"`
}

// MailImportStatusRequest asks how this account's imports are going.
type MailImportStatusRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Generation int64  `json:"Generation"`
}

type MailSecurityPolicy struct {
	Preset              string   `json:"Preset,omitempty"`
	GreylistEnabled     bool     `json:"GreylistEnabled"`
	QuarantineTenths    uint16   `json:"QuarantineTenths"`
	RejectTenths        uint16   `json:"RejectTenths"`
	OutboundHourlyLimit uint32   `json:"OutboundHourlyLimit"`
	OutboundSpamHold    bool     `json:"OutboundSpamHold"`
	DkimSelector        string   `json:"DkimSelector,omitempty"`
	AllowlistSenders    []string `json:"AllowlistSenders,omitempty"`
	BlocklistSenders    []string `json:"BlocklistSenders,omitempty"`
}

type ConfigureMailPolicyRequest struct {
	Action     string             `json:"Action"`
	Account    string             `json:"Account"`
	Owner      string             `json:"Owner"`
	Policy     MailSecurityPolicy `json:"Policy"`
	Generation int64              `json:"Generation"`
}

type DiagnoseMailRequest struct {
	Action         string `json:"Action"`
	Account        string `json:"Account"`
	Owner          string `json:"Owner"`
	Domain         string `json:"Domain"`
	ServerHostname string `json:"ServerHostname"`
	ServerIPv4     string `json:"ServerIpv4,omitempty"`
	ServerIPv6     string `json:"ServerIpv6,omitempty"`
	ZoneText       string `json:"ZoneText,omitempty"`
	PTRHostname    string `json:"PtrHostname,omitempty"`
	Scenario       string `json:"Scenario,omitempty"`
	AutoFixDNS     bool   `json:"AutoFixDns,omitempty"`
	Generation     int64  `json:"Generation"`
}

type MailQueueActionRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	MailAction string `json:"MailAction"`
	QueueID    string `json:"QueueId,omitempty"`
	Domain     string `json:"Domain,omitempty"`
	Generation int64  `json:"Generation"`
}

type DNSRecord struct {
	Name     string  `json:"name"`
	TTL      uint32  `json:"ttl"`
	Kind     string  `json:"kind"`
	Value    string  `json:"value"`
	Priority *uint16 `json:"priority,omitempty"`
}

type DNSZone struct {
	Origin     string      `json:"origin"`
	DefaultTTL uint32      `json:"default_ttl"`
	Records    []DNSRecord `json:"records"`
}

type IPRewritePlan struct {
	OldIPv4                      []string `json:"old_ipv4,omitempty"`
	NewIPv4                      string   `json:"new_ipv4,omitempty"`
	OldIPv6                      []string `json:"old_ipv6,omitempty"`
	NewIPv6                      string   `json:"new_ipv6,omitempty"`
	CutoverTTL                   *uint32  `json:"cutover_ttl,omitempty"`
	EnsureServiceSubdomains      bool     `json:"ensure_service_subdomains,omitempty"`
	IncludeLegacyPanelSubdomains bool     `json:"include_legacy_panel_subdomains,omitempty"`
}

type ConfigureDNSZoneRequest struct {
	Action     string         `json:"Action"`
	Account    string         `json:"Account"`
	Owner      string         `json:"Owner"`
	Domain     string         `json:"Domain"`
	ZoneText   string         `json:"ZoneText,omitempty"`
	Zone       *DNSZone       `json:"Zone,omitempty"`
	IPRewrite  *IPRewritePlan `json:"IpRewrite,omitempty"`
	Generation int64          `json:"Generation"`
}

type ContainerMountSpec struct {
	SourceRel string `json:"SourceRel"`
	Target    string `json:"Target"`
	ReadOnly  bool   `json:"ReadOnly,omitempty"`
}

type ContainerPortSpec struct {
	HostPort      uint16 `json:"HostPort"`
	ContainerPort uint16 `json:"ContainerPort"`
	UDP           bool   `json:"Udp,omitempty"`
}

// ContainerWorkloadSpec is a container in the short form of the panel's
// /api/v1/services. It becomes a container app.
type ContainerWorkloadSpec struct {
	Name            string               `json:"Name"`
	Image           string               `json:"Image"`
	MemoryMaxMiB    uint32               `json:"MemoryMaxMiB"`
	CPUQuotaPercent uint32               `json:"CPUQuotaPercent"`
	PidsLimit       uint32               `json:"PidsLimit"`
	StorageMiB      uint32               `json:"StorageMiB"`
	LogMaxBytes     uint64               `json:"LogMaxBytes,omitempty"`
	ReadOnlyRoot    bool                 `json:"ReadOnlyRoot,omitempty"`
	Restart         string               `json:"Restart,omitempty"`
	Mounts          []ContainerMountSpec `json:"Mounts,omitempty"`
	Ports           []ContainerPortSpec  `json:"Ports,omitempty"`
	Env             map[string]string    `json:"Env,omitempty"`
}

type EnforceDbQuotaRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	ReadOnly   bool   `json:"ReadOnly"`
	Generation int64  `json:"Generation"`
}

type HostHardwareProfile struct {
	CPUCores       uint32 `json:"cpu_cores"`
	TotalRAMMiB    uint64 `json:"total_ram_mib"`
	DiskKind       string `json:"disk_kind"` // nvme, ssd, hdd
	ActiveAccounts uint32 `json:"active_accounts"`
	EnableClamAV   bool   `json:"enable_clamav"`
	HostDatabases  bool   `json:"host_databases"`
}

type PinnedOverrides struct {
	NginxWorkerProcesses       *uint32 `json:"nginx_worker_processes,omitempty"`
	MariaDBInnoDBBufferPoolMiB *uint64 `json:"mariadb_innodb_buffer_pool_mib,omitempty"`
	PostgresSharedBuffersMiB   *uint64 `json:"postgres_shared_buffers_mib,omitempty"`
	PHPTotalBudgetMiB          *uint64 `json:"php_total_budget_mib,omitempty"`
}

type ApplyHostTuningRequest struct {
	Action                 string              `json:"Action"`
	Owner                  string              `json:"Owner"`
	Profile                HostHardwareProfile `json:"Profile"`
	Pins                   *PinnedOverrides    `json:"Pins,omitempty"`
	MariadbMaxConnections  *uint32             `json:"MariadbMaxConnections,omitempty"`
	PostgresMaxConnections *uint32             `json:"PostgresMaxConnections,omitempty"`
	SystemMemMinMiB        *uint32             `json:"SystemMemMinMib,omitempty"`
	ApplyDatabases         bool                `json:"ApplyDatabases,omitempty"`
	ApplySysctl            bool                `json:"ApplySysctl,omitempty"`
	Generation             int64               `json:"Generation"`
}

// Rejected is the agent's refusal. Its reason is written for the person who
// asked; what went wrong inside the server is only in the server's log.
type Rejected struct{ Reason string }

func (r *Rejected) Error() string { return r.Reason }

func plainReason(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if s = strings.TrimSpace(s); s == "" {
		return "the server did not confirm the change"
	}
	if len(s) > 400 {
		s = strings.ToValidUTF8(s[:400], "") + "..."
	}
	return s
}

// IsAbsPath checks clean absolute filesystem/socket paths across Linux and Windows unit mocks.
func IsAbsPath(p string) bool {
	if p == "" || strings.Contains(p, "..") || strings.ContainsAny(p, "\x00\n\r") {
		return false
	}
	if filepath.IsAbs(p) {
		return true
	}
	return runtime.GOOS == "windows" && strings.HasPrefix(p, "/")
}

// Apply dispatches one typed request over the root agent's socket-activated Unix stream.
func Apply(ctx context.Context, socket string, req any) (Response, error) {
	if !IsAbsPath(socket) || req == nil {
		return Response{}, errors.New("absolute agent socket path and non-nil request required")
	}
	return applyDial(ctx, func(dctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(dctx, "unix", socket)
	}, req)
}

func applyDial(ctx context.Context, dial func(context.Context) (net.Conn, error), req any) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	conn, err := dial(ctx)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		if err := uc.CloseWrite(); err != nil {
			return Response{}, err
		}
	}

	// Scan reports can list many files; the reply comes from the root agent.
	const maxReply = 1 << 20
	data, err := io.ReadAll(io.LimitReader(conn, maxReply+1))
	if err != nil {
		return Response{}, err
	}
	if len(data) > maxReply {
		return Response{}, errors.New("agent response exceeds safety limit")
	}
	var reply Response
	if err := json.Unmarshal(data, &reply); err != nil {
		return Response{}, errors.New("malformed agent response")
	}
	if !reply.OK {
		return reply, &Rejected{Reason: plainReason(reply.Error)}
	}
	return reply, nil
}

// SetAcmeChallengeRequest publishes the DNS-01 answers of a domain whose DNS
// zone the server hosts; no values remove them.
type SetAcmeChallengeRequest struct {
	Action     string   `json:"Action"` // set-acme-challenge
	Account    string   `json:"Account"`
	Owner      string   `json:"Owner"`
	Domain     string   `json:"Domain"`
	Values     []string `json:"Values"`
	Generation int64    `json:"Generation"`
}

// InstallHostCertificateRequest installs the server's own certificate for
// the management web server, Postfix and Dovecot.
type InstallHostCertificateRequest struct {
	Action     string `json:"Action"` // install-host-certificate
	Owner      string `json:"Owner"`
	CertPEM    string `json:"CertPem"`
	KeyPEM     string `json:"KeyPem"`
	Generation int64  `json:"Generation"`
}

// ConfigureMailRoutingRequest sets whether a domain's mail is handled here
// (local) or by another server (remote).
type ConfigureMailRoutingRequest struct {
	Action     string `json:"Action"` // configure-mail-routing
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	Remote     bool   `json:"Remote"`
	Generation int64  `json:"Generation"`
}

// AccountAddresses are the IP addresses an account has of its own, as this
// server's interfaces have them. MailDomains send from Ipv4, greeting other
// servers as Helo.
type AccountAddresses struct {
	Ipv4        string   `json:"Ipv4,omitempty"`
	Ipv6        string   `json:"Ipv6,omitempty"`
	MailDomains []string `json:"MailDomains,omitempty"`
	Helo        string   `json:"Helo,omitempty"`
}

// ConfigureAddressesRequest replaces an account's own addresses; none takes
// them away.
type ConfigureAddressesRequest struct {
	Action     string           `json:"Action"` // configure-addresses
	Account    string           `json:"Account"`
	Owner      string           `json:"Owner"`
	Addresses  AccountAddresses `json:"Addresses"`
	Generation int64            `json:"Generation"`
}

// ZoneTemplate is what a new DNS zone is made from.
type ZoneTemplate struct {
	Nameservers []string `json:"Nameservers"`
	Ipv4        string   `json:"Ipv4,omitempty"`
	Ipv6        string   `json:"Ipv6,omitempty"`
	CaaIssuers  []string `json:"CaaIssuers,omitempty"`
}

// CreateDefaultZoneRequest creates a domain's zone from the template.
type CreateDefaultZoneRequest struct {
	Action     string       `json:"Action"` // create-default-zone
	Account    string       `json:"Account"`
	Owner      string       `json:"Owner"`
	Domain     string       `json:"Domain"`
	Template   ZoneTemplate `json:"Template"`
	Generation int64        `json:"Generation"`
}

// ConfigureDnssecRequest signs a hosted zone or stops signing it.
type ConfigureDnssecRequest struct {
	Action     string `json:"Action"` // configure-dnssec
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	Enabled    bool   `json:"Enabled"`
	Generation int64  `json:"Generation"`
}

// DnssecDsRequest reads a signed zone's DS records.
type DnssecDsRequest struct {
	Action     string `json:"Action"` // dnssec-ds
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	Generation int64  `json:"Generation"`
}

// DnssecKeysRequest reads a signed zone's keys and the TTLs a key
// rollover waits for.
type DnssecKeysRequest struct {
	Action     string `json:"Action"` // dnssec-keys
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	Generation int64  `json:"Generation"`
}

// DnssecKeyRequest is one step of a key rollover. KeyOp is add-zsk,
// add-ksk (a new key, published, not signing), activate (KeyID, retiring
// Retire if set), deactivate, unpublish or remove (KeyID).
type DnssecKeyRequest struct {
	Action     string `json:"Action"` // dnssec-key
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	KeyOp      string `json:"KeyOp"`
	KeyID      uint32 `json:"KeyId,omitempty"`
	Retire     uint32 `json:"Retire,omitempty"`
	Generation int64  `json:"Generation"`
}

// DnssecKeyMaterial is one DNSSEC key a backup brings: its flags (257
// with the SEP bit, 256 without), algorithm, state, and the private key in
// BIND's format as `pdnsutil export-zone-key` writes it.
type DnssecKeyMaterial struct {
	Flags     int    `json:"Flags"`
	Algorithm int    `json:"Algorithm"`
	Active    bool   `json:"Active"`
	Published bool   `json:"Published"`
	Private   string `json:"Private"`
}

// ImportDnssecKeysRequest signs a hosted zone with a backup's keys when
// it has none here yet; a zone signed here keeps its own keys.
type ImportDnssecKeysRequest struct {
	Action     string              `json:"Action"` // import-dnssec-keys
	Account    string              `json:"Account"`
	Owner      string              `json:"Owner"`
	Domain     string              `json:"Domain"`
	Keys       []DnssecKeyMaterial `json:"Keys"`
	Generation int64               `json:"Generation"`
}

// ServiceActionRequest starts, stops, restarts or reloads a managed service.
type ServiceActionRequest struct {
	Action     string `json:"Action"` // service-action
	Owner      string `json:"Owner"`
	Unit       string `json:"Unit"`
	Verb       string `json:"Verb"` // start, stop, restart, reload
	Generation int64  `json:"Generation"`
}

// ServiceLogsRequest reads a managed service's recent log lines.
type ServiceLogsRequest struct {
	Action     string `json:"Action"` // service-logs
	Owner      string `json:"Owner"`
	Unit       string `json:"Unit"`
	Lines      uint32 `json:"Lines"`
	Generation int64  `json:"Generation"`
}

// ProcessListRequest lists the busiest processes, all or one account's.
type ProcessListRequest struct {
	Action     string `json:"Action"` // process-list
	Owner      string `json:"Owner"`
	Account    string `json:"Account,omitempty"`
	Generation int64  `json:"Generation"`
}

// KillProcessRequest stops a hosting account's process.
type KillProcessRequest struct {
	Action     string `json:"Action"` // kill-process
	Owner      string `json:"Owner"`
	Account    string `json:"Account,omitempty"`
	Pid        uint32 `json:"Pid"`
	Generation int64  `json:"Generation"`
}

// SavePlanRequest adds or changes a hosting plan; Plan holds its fields as
// the agent's policy names them (DiskMiB, MaxMailboxes, ...).
type SavePlanRequest struct {
	Action     string          `json:"Action"` // save-plan
	Owner      string          `json:"Owner"`
	Name       string          `json:"Name"`
	Plan       json.RawMessage `json:"Plan"`
	Generation int64           `json:"Generation"`
}

// DeletePlanRequest deletes a plan no account uses.
type DeletePlanRequest struct {
	Action     string `json:"Action"` // delete-plan
	Owner      string `json:"Owner"`
	Name       string `json:"Name"`
	Generation int64  `json:"Generation"`
}

// WebSettings are a domain's protected folders, hotlink protection,
// blocked addresses, error pages and under-attack mode.
type WebSettings struct {
	ProtectedDirs []ProtectedDir `json:"ProtectedDirs"`
	Hotlink       *Hotlink       `json:"Hotlink,omitempty"`
	DenyIps       []string       `json:"DenyIps"`
	ErrorPages    []ErrorPage    `json:"ErrorPages"`
	UnderAttack   *UnderAttack   `json:"UnderAttack,omitempty"`
}

// UnderAttack is a site's under-attack mode: every visitor passes the
// guard's browser check first, except on /.well-known/ and ExemptPaths.
type UnderAttack struct {
	On          bool     `json:"On"`
	ExemptPaths []string `json:"ExemptPaths"`
}

// SetUnderAttackAllRequest turns under-attack mode on or off for every
// site of the server at once.
type SetUnderAttackAllRequest struct {
	Action     string `json:"Action"` // set-under-attack-all
	Owner      string `json:"Owner"`
	On         bool   `json:"On"`
	Generation int64  `json:"Generation"`
}

type ProtectedDir struct {
	Path  string    `json:"Path"`
	Realm string    `json:"Realm"`
	Users []DirUser `json:"Users"`
}

// DirUser's PasswordHash left empty keeps the user's current password.
type DirUser struct {
	Name         string `json:"Name"`
	PasswordHash string `json:"PasswordHash,omitempty"`
}

type Hotlink struct {
	Extensions   []string `json:"Extensions"`
	AllowedSites []string `json:"AllowedSites"`
	AllowDirect  bool     `json:"AllowDirect"`
}

type ErrorPage struct {
	Code int    `json:"Code"`
	Path string `json:"Path"`
}

// ConfigureWebProtectionRequest replaces a domain's web settings.
type ConfigureWebProtectionRequest struct {
	Action     string      `json:"Action"` // configure-web-protection
	Account    string      `json:"Account"`
	Owner      string      `json:"Owner"`
	Domain     string      `json:"Domain"`
	Settings   WebSettings `json:"Settings"`
	Generation int64       `json:"Generation"`
}

// AccountLogsRequest reads the last lines of an account's web log.
type AccountLogsRequest struct {
	Action     string `json:"Action"` // account-logs
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Kind       string `json:"Kind"` // access, error, php
	Lines      uint32 `json:"Lines"`
	Generation int64  `json:"Generation"`
}

// AccountStatsRequest reads visitor statistics from an account's access log.
type AccountStatsRequest struct {
	Action     string `json:"Action"` // account-stats
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain,omitempty"`
	Days       int    `json:"Days,omitempty"` // of history; 0: the last two logs
	Generation int64  `json:"Generation"`
}

// GitOpRequest is one Git deployment step in an account's home: key,
// clone, pull, deploy or status.
type GitOpRequest struct {
	Action     string `json:"Action"` // git-op
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Op         string `json:"Op"`
	Path       string `json:"Path,omitempty"`
	URL        string `json:"Url,omitempty"`
	Branch     string `json:"Branch,omitempty"`
	Target     string `json:"Target,omitempty"`
	Generation int64  `json:"Generation"`
}
