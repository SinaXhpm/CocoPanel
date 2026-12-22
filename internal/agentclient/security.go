package agentclient

// Request types for the root agent's security actions. Field names match the
// agent's PascalCase JSON; the agent validates every value again.

// WafExclusion turns off one CRS rule for a site, optionally only for a path
// prefix and one field such as "ARGS:content".
type WafExclusion struct {
	RuleID     uint32  `json:"RuleId"`
	PathPrefix *string `json:"PathPrefix,omitempty"`
	Target     *string `json:"Target,omitempty"`
}

// DomainWaf holds one site's WAF settings. Mode is "on", "detect-only" or
// "off"; CMS names select CRS exclusion plugins ("wordpress", "drupal", ...).
type DomainWaf struct {
	Domain     string         `json:"Domain"`
	Mode       string         `json:"Mode"`
	CMS        []string       `json:"Cms,omitempty"`
	Exclusions []WafExclusion `json:"Exclusions,omitempty"`
}

type WafSpec struct {
	DefaultMode       string      `json:"DefaultMode"`
	ParanoiaLevel     uint8       `json:"ParanoiaLevel,omitempty"`
	InboundThreshold  uint16      `json:"InboundThreshold,omitempty"`
	OutboundThreshold uint16      `json:"OutboundThreshold,omitempty"`
	RequestBodyLimit  uint32      `json:"RequestBodyLimit,omitempty"`
	CRSDir            string      `json:"CrsDir"`
	CRSVersion        string      `json:"CrsVersion"`
	Domains           []DomainWaf `json:"Domains,omitempty"`
}

type ConfigureWafRequest struct {
	Action     string  `json:"Action"`
	Owner      string  `json:"Owner"`
	Spec       WafSpec `json:"Spec"`
	Generation int64   `json:"Generation"`
}

// PhpGuardPolicy configures Snuffleupagus for one account. Mode is "off",
// "detect-only" or "enforce"; Profile is "standard" or "strict".
type PhpGuardPolicy struct {
	Mode           string   `json:"Mode,omitempty"`
	Profile        string   `json:"Profile,omitempty"`
	AllowFunctions []string `json:"AllowFunctions,omitempty"`
	DenyFunctions  []string `json:"DenyFunctions,omitempty"`
}

type ConfigurePhpGuardRequest struct {
	Action     string         `json:"Action"`
	Account    string         `json:"Account"`
	Owner      string         `json:"Owner"`
	Policy     PhpGuardPolicy `json:"Policy"`
	Generation int64          `json:"Generation"`
}

type ScanMalwareRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Generation int64  `json:"Generation"`
}

// MalwareFileActionRequest quarantines, cleans or restores one file.
// FileAction is "quarantine", "clean" or "restore".
type MalwareFileActionRequest struct {
	Action       string  `json:"Action"`
	Account      string  `json:"Account"`
	Owner        string  `json:"Owner"`
	FileAction   string  `json:"FileAction"`
	Path         *string `json:"Path,omitempty"`
	QuarantineID *string `json:"QuarantineId,omitempty"`
	Generation   int64   `json:"Generation"`
}

// Account backups. Format is one of BackupFormats; Mode is "inspect" (read
// the backup) or "unpack" (restore it into the account).

// BackupFormats are the formats the agent writes backups in
// (BackupFormat in crates/coco-agent-core/src/account_backup.rs).
var BackupFormats = []string{"coco", "cpanel", "directadmin", "hestia", "cyberpanel"}

type StartBackupRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Format     string `json:"Format"`
	Generation int64  `json:"Generation"`
}

type StartRestoreRequest struct {
	Action   string `json:"Action"`
	Account  string `json:"Account"`
	Owner    string `json:"Owner"`
	BackupID string `json:"BackupId"`
	Mode     string `json:"Mode"`
	// SkipCheck lets a restore start without a current check of the backup.
	// Only the migration tool sets it: it plans and holds accounts itself.
	SkipCheck  bool  `json:"SkipCheck,omitempty"`
	Generation int64 `json:"Generation"`
}

type ListBackupsRequest struct {
	Action     string  `json:"Action"`
	Account    string  `json:"Account"`
	Owner      string  `json:"Owner"`
	WithResult *string `json:"WithResult,omitempty"`
	Generation int64   `json:"Generation"`
}

type DeleteBackupRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	BackupID   string `json:"BackupId"`
	Generation int64  `json:"Generation"`
}

// ImportBackupFileRequest makes a file in the agent's incoming folder a new
// backup of the account. FileName is a plain name inside that folder.
type ImportBackupFileRequest struct {
	Action     string `json:"Action"` // import-backup-file
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	FileName   string `json:"FileName"`
	Generation int64  `json:"Generation"`
}

// SpamFilterSpec mirrors coco_agent_core::spamfilter::SpamFilterSpec.
type SpamFilterSpec struct {
	SpamhausDqsKey  string   `json:"SpamhausDqsKey,omitempty"`
	ExtraBlocklists []string `json:"ExtraBlocklists,omitempty"`
	GlobalAllow     []string `json:"GlobalAllow,omitempty"`
	GlobalBlock     []string `json:"GlobalBlock,omitempty"`
}

// ConfigureSpamFilterRequest sets the server-wide spam filter: public
// blocklists and the admin's allow and block lists.
type ConfigureSpamFilterRequest struct {
	Action     string         `json:"Action"` // configure-spam-filter
	Owner      string         `json:"Owner"`
	Spec       SpamFilterSpec `json:"Spec"`
	Generation int64          `json:"Generation"`
}

// TraceMailRequest asks the agent what happened to recent mail of one
// address (Mail Doctor). It only reads logs.
type TraceMailRequest struct {
	Action     string `json:"Action"` // trace-mail
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Address    string `json:"Address"`
	Peer       string `json:"Peer,omitempty"`
	Hours      uint32 `json:"Hours"`
	Generation int64  `json:"Generation"`
}

// FilterRule mirrors coco_agent_core::sieve::FilterRule. Field: from, to,
// subject or body; Op: contains or is; Action: move, copy, forward,
// forward-copy, discard or mark-read; Target: folder or address.
type FilterRule struct {
	Field  string `json:"Field"`
	Op     string `json:"Op"`
	Value  string `json:"Value"`
	Action string `json:"Action"`
	Target string `json:"Target"`
}

// Autoreply mirrors coco_agent_core::sieve::Autoreply. Start and End are
// YYYY-MM-DD or empty.
type Autoreply struct {
	Enabled bool   `json:"Enabled"`
	Subject string `json:"Subject"`
	Message string `json:"Message"`
	Days    uint32 `json:"Days"`
	Start   string `json:"Start"`
	End     string `json:"End"`
}

// MailFilters is one mailbox's filters and autoreply.
type MailFilters struct {
	Rules     []FilterRule `json:"Rules"`
	Autoreply *Autoreply   `json:"Autoreply,omitempty"`
}

// ConfigureMailFiltersRequest writes a mailbox's Sieve script.
type ConfigureMailFiltersRequest struct {
	Action     string      `json:"Action"` // configure-mail-filters
	Account    string      `json:"Account"`
	Owner      string      `json:"Owner"`
	Email      string      `json:"Email"`
	Filters    MailFilters `json:"Filters"`
	Generation int64       `json:"Generation"`
}

// NullRouteRequest runs the administrator's null-route script for blocked
// addresses that came and went; without any it only looks at the script.
type NullRouteRequest struct {
	Action     string   `json:"Action"` // null-route
	Owner      string   `json:"Owner"`
	Add        []string `json:"Add,omitempty"`
	Remove     []string `json:"Remove,omitempty"`
	Generation int64    `json:"Generation"`
}

// NullRouteResult is the agent's answer. Script tells whether the script can
// run and Reason why not. An address in neither Done nor Failed was not
// begun, for lack of time.
type NullRouteResult struct {
	Script bool              `json:"script"`
	Reason string            `json:"reason"`
	Done   []string          `json:"done"`
	Failed map[string]string `json:"failed"`
}
