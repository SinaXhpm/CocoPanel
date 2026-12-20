package agentclient

// AccountRequest is an action that needs nothing but the account:
// account-details (everything its owner can see and set, read-only) and
// open-files (make the file manager answer again).
type AccountRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Generation int64  `json:"Generation"`
}

// SiteChanges are changes to one domain. What is left out stays as it is.
type SiteChanges struct {
	DocrootRel       *string  `json:"DocrootRel,omitempty"`
	PhpVersion       *string  `json:"PhpVersion,omitempty"` // or none
	ForceHTTPS       *bool    `json:"ForceHttps,omitempty"`
	RedirectTarget   *string  `json:"RedirectTarget,omitempty"`
	RedirectStatus   *int     `json:"RedirectStatus,omitempty"`
	Www              *string  `json:"Www,omitempty"`     // both, www or bare
	Rewrite          *string  `json:"Rewrite,omitempty"` // auto, single-page or off
	DirectoryListing *bool    `json:"DirectoryListing,omitempty"`
	IndexFiles       []string `json:"IndexFiles,omitempty"`
	MaxUploadMiB     *int     `json:"MaxUploadMiB,omitempty"`
	MaxSeconds       *int     `json:"MaxSeconds,omitempty"`
	CacheDays        *int     `json:"CacheDays,omitempty"`
	Compress         *bool    `json:"Compress,omitempty"`
	// Php holds PHP settings by name; nil returns one to its default.
	Php map[string]*string `json:"Php,omitempty"`
}

// ConfigureSiteRequest changes one domain's settings.
type ConfigureSiteRequest struct {
	Action     string      `json:"Action"` // configure-site
	Account    string      `json:"Account"`
	Owner      string      `json:"Owner"`
	Domain     string      `json:"Domain"`
	Changes    SiteChanges `json:"Changes"`
	Generation int64       `json:"Generation"`
}

// CronActionRequest is about the account's cron jobs on the running
// system: status (all of them), run (one now) or log (what one printed).
type CronActionRequest struct {
	Action     string `json:"Action"` // cron-action
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Verb       string `json:"Verb"`
	Name       string `json:"Name,omitempty"`
	Generation int64  `json:"Generation"`
}

// DNSZoneRecordsRequest reads one of the account's DNS zones.
type DNSZoneRecordsRequest struct {
	Action     string `json:"Action"` // dns-zone-records
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Domain     string `json:"Domain"`
	Generation int64  `json:"Generation"`
}

// FTPChange adds, changes or deletes one FTP login. A login without a new
// password keeps the one it has.
type FTPChange struct {
	Username     string `json:"Username"`
	Delete       bool   `json:"Delete,omitempty"`
	PasswordHash string `json:"PasswordHash,omitempty"`
	RelHome      string `json:"RelHome,omitempty"`
	QuotaMiB     *int   `json:"QuotaMiB,omitempty"`
}

// ManageFTPRequest changes one FTP login; the others are not touched.
type ManageFTPRequest struct {
	Action     string    `json:"Action"` // manage-ftp
	Account    string    `json:"Account"`
	Owner      string    `json:"Owner"`
	Change     FTPChange `json:"Change"`
	Generation int64     `json:"Generation"`
}
