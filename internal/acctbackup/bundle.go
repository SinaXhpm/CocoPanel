// Package acctbackup reads and writes whole-account backups in the formats
// of common hosting control panels, and in AdiosPanel's own format.
//
// Every format is read into one neutral Bundle (account settings, domains,
// mailboxes, databases, DNS, TLS, cron, FTP) while the archive's data —
// website files, mail and database dumps — streams into an account home and a
// dump directory. Writers do the reverse. Converting between panels is a read
// followed by a write.
//
// Archives are hostile input. Paths are confined with os.Root, entry counts
// and sizes are bounded, and links, devices and FIFOs never leave the archive.
package acctbackup

import (
	"fmt"
	"regexp"
	"strings"
)

// Product names a backup format.
type Product string

const (
	ProductAuto        Product = ""
	ProductNative      Product = "adios"
	ProductCPanel      Product = "cpanel"
	ProductDirectAdmin Product = "directadmin"
	ProductHestia      Product = "hestia" // HestiaCP, VestaCP and myVesta
	ProductCyberPanel  Product = "cyberpanel"
)

// ParseProduct accepts the names users type.
func ParseProduct(s string) (Product, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return ProductAuto, nil
	case "adios", "adiospanel", "native":
		return ProductNative, nil
	case "cpanel", "whm", "cpmove":
		return ProductCPanel, nil
	case "directadmin", "da":
		return ProductDirectAdmin, nil
	case "hestia", "hestiacp", "vesta", "vestacp", "myvesta":
		return ProductHestia, nil
	case "cyberpanel":
		return ProductCyberPanel, nil
	}
	return "", fmt.Errorf("unsupported backup format %q", s)
}

// FormatVersion of the native manifest. Readers refuse newer versions.
const FormatVersion = 1

// Domain kinds, matching the agent's DomainKind.
const (
	KindMain      = "main"
	KindAddon     = "addon"
	KindAlias     = "alias"
	KindSubdomain = "subdomain"
	KindRedirect  = "redirect"
)

type Domain struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	DocrootRel     string `json:"docroot_rel,omitempty"`
	PHPVersion     string `json:"php_version,omitempty"`
	RedirectTarget string `json:"redirect_target,omitempty"`
	ForceHTTPS     bool   `json:"force_https,omitempty"`
}

type Mailbox struct {
	Address      string `json:"address"`
	PasswordHash string `json:"password_hash"`
	QuotaMiB     uint32 `json:"quota_mib,omitempty"`
}

type Forwarder struct {
	Source       string   `json:"source"` // local@domain, or @domain for a catch-all
	Destinations []string `json:"destinations"`
}

type DBUser struct {
	Name         string `json:"name"`
	Host         string `json:"host"`
	PasswordHash string `json:"password_hash"`
}

type Database struct {
	Engine string   `json:"engine"` // mysql or postgresql
	Name   string   `json:"name"`
	Users  []DBUser `json:"users,omitempty"`
	// Dump is the dump's path inside the dump directory, empty if the
	// archive had no data for this database.
	Dump string `json:"dump,omitempty"`
}

type DNSZone struct {
	Domain string `json:"domain"`
	Zone   string `json:"zone"` // BIND master-file text
}

type TLSCert struct {
	Domain   string `json:"domain"`
	CertPEM  string `json:"cert_pem"`
	KeyPEM   string `json:"key_pem"`
	ChainPEM string `json:"chain_pem,omitempty"`
}

type FTPAccount struct {
	Login        string `json:"login"`
	PasswordHash string `json:"password_hash"`
	DirRel       string `json:"dir_rel"`
}

// App is a Node.js, Python, Rust or Laravel app of the account, in the form of
// the panel's /api/v1/apps. Only AdiosPanel's own format keeps apps. The
// agent checks every setting again when an app is put back.
type App struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // node, python, rust or laravel
	Root    string `json:"root"`
	Startup string `json:"startup"`
	Domain  string `json:"domain"`
	Path    string `json:"path"`
	// Env holds extra environment variables; a Laravel project has .env.
	Env     map[string]string `json:"env"`
	Enabled bool              `json:"enabled"`
	// Listen is socket or port; empty leaves it to the kind (Rust: port).
	Listen string `json:"listen,omitempty"`
	// Args are the startup program's arguments (Rust and Node.js).
	Args    []string    `json:"args,omitempty"`
	Workers []AppWorker `json:"workers,omitempty"`
	// PHP, Scheduler, Websockets and Migrate are for Laravel projects.
	PHP        string `json:"php,omitempty"`
	Scheduler  bool   `json:"scheduler,omitempty"`
	Websockets bool   `json:"websockets,omitempty"`
	Migrate    bool   `json:"migrate,omitempty"`
}

// AppWorker is a background program of an app, such as a queue worker.
type AppWorker struct {
	Name      string   `json:"name"`
	Run       []string `json:"run"`
	Processes int      `json:"processes"`
}

// MaxApps is more than an account can have; a backup with more is not ours.
const MaxApps = 50

// Bundle is one account in neutral form. Passwords of logins are hashes; an
// app's environment variables are kept as its owner set them.
type Bundle struct {
	FormatVersion int    `json:"format_version"`
	SourceProduct string `json:"source_product"`
	SourceVersion string `json:"source_version,omitempty"`
	CreatedAt     int64  `json:"created_at,omitempty"`

	Account       string `json:"account"`
	Owner         string `json:"owner,omitempty"`
	Plan          string `json:"plan,omitempty"`
	PrimaryDomain string `json:"primary_domain"`
	PasswordHash  string `json:"password_hash,omitempty"`
	Shell         string `json:"shell,omitempty"` // none, sftp or jailed
	ContactEmail  string `json:"contact_email,omitempty"`
	QuotaMiB      int64  `json:"quota_mib,omitempty"`
	Suspended     bool   `json:"suspended,omitempty"`
	PHPVersion    string `json:"php_version,omitempty"`

	Domains    []Domain     `json:"domains"`
	Mailboxes  []Mailbox    `json:"mailboxes,omitempty"`
	Forwarders []Forwarder  `json:"forwarders,omitempty"`
	Databases  []Database   `json:"databases,omitempty"`
	DNSZones   []DNSZone    `json:"dns_zones,omitempty"`
	TLS        []TLSCert    `json:"tls,omitempty"`
	Cron       []string     `json:"cron,omitempty"` // crontab lines
	FTP        []FTPAccount `json:"ftp,omitempty"`
	SSHKeys    []string     `json:"ssh_keys,omitempty"`
	// Sender lists for the spam filter: "user@domain" or "@domain".
	MailAllow []string `json:"mail_allow,omitempty"`
	MailBlock []string `json:"mail_block,omitempty"`
	Apps      []App    `json:"apps,omitempty"`

	Warnings []string `json:"warnings,omitempty"`
}

var (
	accountRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	domainRe  = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	localRe   = regexp.MustCompile(`^[a-z0-9!#$%&'*+/=?^_{|}~.-]{1,64}$`)
	dbNameRe  = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	appNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

func normDomain(raw string) (string, bool) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	return d, len(d) <= 253 && domainRe.MatchString(d)
}

func normAccount(raw string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(raw))
	return a, accountRe.MatchString(a)
}

func normAddress(raw string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(raw))
	local, dom, ok := strings.Cut(a, "@")
	if !ok || !localRe.MatchString(local) {
		return "", false
	}
	d, ok := normDomain(dom)
	return local + "@" + d, ok
}

// cleanCrypt strips a Dovecot scheme prefix ("{SHA512-CRYPT}$6$...") so the
// hash is plain crypt(3) text. Unknown schemes are returned unchanged and the
// planner decides whether they are usable.
func cleanCrypt(h string) string {
	h = strings.TrimSpace(h)
	for _, p := range []string{"{CRYPT}", "{MD5-CRYPT}", "{SHA256-CRYPT}", "{SHA512-CRYPT}", "{BLF-CRYPT}"} {
		if rest, ok := strings.CutPrefix(h, p); ok {
			return rest
		}
	}
	return h
}

func (b *Bundle) warn(format string, args ...any) {
	if len(b.Warnings) < 500 {
		b.Warnings = append(b.Warnings, fmt.Sprintf(format, args...))
	}
}

func (b *Bundle) hasDomain(name string) bool {
	for _, d := range b.Domains {
		if d.Name == name {
			return true
		}
	}
	return false
}

func (b *Bundle) addDomain(d Domain) {
	if n, ok := normDomain(d.Name); ok && !b.hasDomain(n) {
		d.Name = n
		b.Domains = append(b.Domains, d)
	}
}

// cleanApps drops entries that cannot be an app, so that one of them does not
// stand in the way of the rest of the backup.
func (b *Bundle) cleanApps() {
	seen := map[string]bool{}
	var kept []App
	for _, a := range b.Apps {
		if !appNameRe.MatchString(a.Name) || seen[a.Name] || len(kept) == MaxApps {
			b.warn("an app of this backup was left out: its name is not valid or not its own")
			continue
		}
		seen[a.Name] = true
		kept = append(kept, a)
	}
	b.Apps = kept
}

// appNames lists the apps for a message.
func (b *Bundle) appNames() string {
	names := make([]string, len(b.Apps))
	for i, a := range b.Apps {
		names[i] = a.Name
	}
	return strings.Join(names, ", ")
}

// Validate checks the fields every writer and the restore planner rely on.
func (b *Bundle) Validate() error {
	if _, ok := normAccount(b.Account); !ok {
		return fmt.Errorf("invalid account name %q", b.Account)
	}
	if _, ok := normDomain(b.PrimaryDomain); !ok {
		return fmt.Errorf("invalid primary domain %q", b.PrimaryDomain)
	}
	if len(b.Domains) == 0 || b.Domains[0].Name != b.PrimaryDomain || b.Domains[0].Kind != KindMain {
		return fmt.Errorf("the first domain must be the main domain %q", b.PrimaryDomain)
	}
	for _, d := range b.Domains {
		if _, ok := normDomain(d.Name); !ok {
			return fmt.Errorf("invalid domain %q", d.Name)
		}
		if !safeRel(d.DocrootRel) {
			return fmt.Errorf("unsafe document root for %s", d.Name)
		}
	}
	for _, db := range b.Databases {
		if !dbNameRe.MatchString(db.Name) || (db.Engine != "mysql" && db.Engine != "postgresql") {
			return fmt.Errorf("invalid database %q", db.Name)
		}
	}
	for _, list := range [][]string{b.MailAllow, b.MailBlock} {
		if len(list) > MaxSenderList {
			return fmt.Errorf("a sender list has more than %d entries", MaxSenderList)
		}
		for _, s := range list {
			if NormalizeSender(s) != s {
				return fmt.Errorf("invalid sender list entry %q", s)
			}
		}
	}
	return nil
}

// safeRel accepts an empty path or a clean relative path without "..".
func safeRel(p string) bool {
	if p == "" {
		return true
	}
	if strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00") || len(p) > 1024 {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}
