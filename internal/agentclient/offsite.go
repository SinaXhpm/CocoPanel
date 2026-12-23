package agentclient

// Scheduled off-server backups (coco_agent_core::offsite).

// OffsiteSpec mirrors coco_agent_core::offsite::OffsiteSpec. Kind is
// "local", "sftp" or "s3"; Path is the local folder, SFTP folder or S3
// prefix. Password is the restic repository password.
type OffsiteSpec struct {
	Enabled     bool   `json:"Enabled"`
	Kind        string `json:"Kind"`
	Path        string `json:"Path"`
	Host        string `json:"Host"`
	Port        int    `json:"Port"`
	User        string `json:"User"`
	Endpoint    string `json:"Endpoint"`
	Bucket      string `json:"Bucket"`
	Region      string `json:"Region"`
	AccessKey   string `json:"AccessKey"`
	SecretKey   string `json:"SecretKey"`
	Password    string `json:"Password"`
	ServerName  string `json:"ServerName"`
	Time        string `json:"Time"`
	KeepDaily   int    `json:"KeepDaily"`
	KeepWeekly  int    `json:"KeepWeekly"`
	KeepMonthly int    `json:"KeepMonthly"`
	CPUPercent  int    `json:"CpuPercent"`
}

type ConfigureOffsiteBackupRequest struct {
	Action     string      `json:"Action"` // configure-offsite-backup
	Owner      string      `json:"Owner"`
	Spec       OffsiteSpec `json:"Spec"`
	Generation int64       `json:"Generation"`
}

// HostRequest is a host-level action without arguments: run-offsite-backup
// or offsite-status.
type HostRequest struct {
	Action     string `json:"Action"`
	Owner      string `json:"Owner"`
	Generation int64  `json:"Generation"`
}

// SendAlertMailRequest hands one alert message to the server's mail system.
type SendAlertMailRequest struct {
	Action  string   `json:"Action"` // send-alert-mail
	Owner   string   `json:"Owner"`
	To      []string `json:"To"`
	Subject string   `json:"Subject"`
	Body    string   `json:"Body"`
	// FromName is the sender's name; empty for CocoPanel.
	FromName   string `json:"FromName,omitempty"`
	Generation int64  `json:"Generation"`
}

// ListOffsiteSnapshotsRequest is list-offsite-snapshots.
type ListOffsiteSnapshotsRequest struct {
	Action     string `json:"Action"`
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	Generation int64  `json:"Generation"`
}

// FetchOffsiteSnapshotRequest copies an off-server backup back as a local
// backup of the account.
type FetchOffsiteSnapshotRequest struct {
	Action     string `json:"Action"` // fetch-offsite-snapshot
	Account    string `json:"Account"`
	Owner      string `json:"Owner"`
	SnapshotID string `json:"SnapshotId"`
	Generation int64  `json:"Generation"`
}
