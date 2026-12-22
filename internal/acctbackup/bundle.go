// Package acctbackup reads and writes whole-account backups in the formats
// of common hosting control panels, and in CocoPanel's own format.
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
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
)

// Product names a backup format.
type Product string

const (
	ProductAuto        Product = ""
	ProductNative      Product = "coco"
	ProductCPanel      Product = "cpanel"
	ProductDirectAdmin Product = "directadmin"
	ProductHestia      Product = "hestia" // HestiaCP, VestaCP and myVesta
	ProductCyberPanel  Product = "cyberpanel"
	ProductPlesk       Product = "plesk"
	ProductAAPanel     Product = "aapanel"
	ProductCWP         Product = "cwp" // Control Web Panel, formerly CentOS Web Panel
)

// ParseProduct accepts the names users type.
func ParseProduct(s string) (Product, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return ProductAuto, nil
	case "coco", "cocopanel", "native":
		return ProductNative, nil
	case "cpanel", "whm", "cpmove":
		return ProductCPanel, nil
	case "directadmin", "da":
		return ProductDirectAdmin, nil
	case "hestia", "hestiacp", "vesta", "vestacp", "myvesta":
		return ProductHestia, nil
	case "cyberpanel":
		return ProductCyberPanel, nil
	case "plesk":
		return ProductPlesk, nil
	case "aapanel":
		return ProductAAPanel, nil
	case "cwp", "centoswebpanel", "controlwebpanel":
		return ProductCWP, nil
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

// DNSSECZone is a signed zone's keys. Only CocoPanel backups carry them:
// other panels document no format for theirs.
type DNSSECZone struct {
	Domain string                `json:"domain"`
	Keys   []migration.DNSSECKey `json:"keys"`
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
	DNSSEC     []DNSSECZone `json:"dnssec,omitempty"`
	TLS        []TLSCert    `json:"tls,omitempty"`
	Cron       []string     `json:"cron,omitempty"` // crontab lines
	FTP        []FTPAccount `json:"ftp,omitempty"`
	SSHKeys    []string     `json:"ssh_keys,omitempty"`
	// Sender lists for the spam filter: "user@domain" or "@domain".
	MailAllow []string `json:"mail_allow,omitempty"`
	MailBlock []string `json:"mail_block,omitempty"`
	// Settings are inlined: sites, mail_filters, git_repos and apps.
	Settings

	Warnings []string `json:"warnings,omitempty"`
	// Holds name what is missing or unusable in the backup itself; the
	// restore planner stops the account until someone looks at them.
	Holds []string `json:"holds,omitempty"`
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

// reservedAccounts are the host and service users the agent refuses as
// account names (validate_account_name in crates/coco-agent-core). Names
// with hyphens are left out: CocoPanel account names never have them.
var reservedAccounts = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true, "games": true, "man": true,
	"lp": true, "mail": true, "news": true, "uucp": true, "proxy": true, "backup": true, "list": true,
	"irc": true, "_apt": true, "nobody": true, "messagebus": true, "sshd": true, "postfix": true,
	"dovecot": true, "dovenull": true, "rspamd": true, "_rspamd": true, "pdns": true, "unbound": true,
	"mysql": true, "mariadb": true, "postgres": true, "pureftpd": true, "ftp": true, "clamav": true,
	"coco": true,
}

var agentAccountRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// agentAccount reports whether name can be an CocoPanel account: a letter,
// then letters, digits or underscores, at most 32 bytes, not a system user.
func agentAccount(name string) bool {
	return agentAccountRe.MatchString(name) && !reservedAccounts[name]
}

// deriveAccount makes an account name from a name the old panel used: lower
// case, letters, digits and underscores only, a letter first ("u" is put in
// front otherwise), at most 16 bytes, and "1" added to a system user's name.
func deriveAccount(raw string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(raw) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' {
			sb.WriteRune(r)
		}
	}
	s := sb.String()
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		s = "u" + s
	}
	if len(s) > 16 {
		s = s[:16]
	}
	if reservedAccounts[s] {
		s = s[:min(len(s), 15)] + "1"
	}
	return s
}

// accountFromDomain names an account after the first label of a domain,
// skipping a leading "www": shop.example.com becomes shop.
func accountFromDomain(dom string) string {
	labels := strings.Split(dom, ".")
	if len(labels) > 2 && labels[0] == "www" {
		labels = labels[1:]
	}
	return deriveAccount(labels[0])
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
	for _, p := range []string{"{CRYPT}", "{MD5-CRYPT}", "{SHA256-CRYPT}", "{SHA512-CRYPT}", "{BLF-CRYPT}", "{ARGON2ID}"} {
		if rest, ok := strings.CutPrefix(h, p); ok {
			return rest
		}
	}
	return h
}

// cryptHashLike reports a crypt(3) hash of a scheme CocoPanel accepts.
func cryptHashLike(h string) bool {
	if len(h) < 16 || len(h) > 256 || strings.ContainsAny(h, ": \t\r\n") {
		return false
	}
	for _, p := range []string{"$1$", "$5$", "$6$", "$y$", "$2a$", "$2b$", "$2y$", "$argon2id$"} {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
}

// maxPlainHashes bounds the plain passwords one backup may have hashed:
// SHA-512 crypt is slow on purpose, and an account has at most 512
// mailboxes and 256 FTP accounts.
const maxPlainHashes = 1024

// hasher hashes the plain passwords a backup holds; the plain text is not
// kept.
type hasher struct{ n int }

func (h *hasher) sha512(pw string) string {
	if pw == "" || h.n >= maxPlainHashes {
		return ""
	}
	h.n++
	s, err := agentclient.HashPasswordSHA512(pw)
	if err != nil {
		return ""
	}
	return s
}

// PostgreSQL's defaults for a new SCRAM-SHA-256 secret: 4096 rounds
// (scram_iterations) and a 16-byte salt. Its SASLprep refuses passwords
// longer than 1024 bytes.
const (
	pgSCRAMIterations = 4096
	pgSCRAMSaltLen    = 16
	pgMaxPassword     = 1024
)

// scram turns a plain password into the SCRAM-SHA-256 secret PostgreSQL
// stores for it, with a new salt. Only ASCII: PostgreSQL takes an ASCII
// password as it is, but runs any other through SASLprep first, which is
// not done here, so such a password gets no secret ("") rather than one
// that would never match.
func (h *hasher) scram(pw string) string {
	if pw == "" || len(pw) > pgMaxPassword || h.n >= maxPlainHashes {
		return ""
	}
	for i := 0; i < len(pw); i++ {
		if pw[i] == 0 || pw[i] >= 0x80 {
			return ""
		}
	}
	salt := make([]byte, pgSCRAMSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return ""
	}
	h.n++
	return pgSCRAMSecret(pw, salt, pgSCRAMIterations)
}

// pgSCRAMSecret writes a secret as PostgreSQL keeps it,
// SCRAM-SHA-256$<rounds>:<salt>$<StoredKey>:<ServerKey> in Base64, from the
// keys of RFC 5802 and RFC 7677: SaltedPassword is PBKDF2 with HMAC-SHA-256,
// StoredKey is SHA-256 of HMAC(SaltedPassword, "Client Key") and ServerKey
// is HMAC(SaltedPassword, "Server Key").
func pgSCRAMSecret(pw string, salt []byte, rounds int) string {
	salted, err := pbkdf2.Key(sha256.New, pw, salt, rounds, sha256.Size)
	if err != nil {
		return ""
	}
	mac := func(msg string) []byte {
		m := hmac.New(sha256.New, salted)
		m.Write([]byte(msg))
		return m.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", rounds, enc(salt), enc(stored[:]), enc(mac("Server Key")))
}

// mailHash turns a stored mail password into a crypt(3) hash: Dovecot's
// {PLAIN} and {CLEARTEXT} passwords are hashed, a crypt hash loses its
// scheme prefix, and anything else is dropped.
func (h *hasher) mailHash(pw string) string {
	pw = strings.TrimSpace(pw)
	for _, s := range []string{"{PLAIN}", "{CLEARTEXT}"} {
		if len(pw) >= len(s) && strings.EqualFold(pw[:len(s)], s) {
			return h.sha512(pw[len(s):])
		}
	}
	if c := cleanCrypt(pw); cryptHashLike(c) {
		return c
	}
	return ""
}

func (b *Bundle) warn(format string, args ...any) {
	if len(b.Warnings) < 500 {
		b.Warnings = append(b.Warnings, note(format, args...))
	}
}

func (b *Bundle) hold(format string, args ...any) {
	if len(b.Holds) < 100 {
		b.Holds = append(b.Holds, note(format, args...))
	}
}

// note formats a warning or hold. Names from the backup lose their control
// characters and the text is clipped, so a hostile backup cannot garble a
// terminal or flood a report.
func note(format string, args ...any) string {
	s := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, fmt.Sprintf(format, args...))
	if len(s) > 500 {
		s = strings.ToValidUTF8(s[:500], "") + "..."
	}
	return s
}

// CleanNote makes text that came from a backup safe to show, as note does.
func CleanNote(s string) string { return note("%s", s) }

// maxForwardTargets is how many destinations an CocoPanel forwarder may
// have.
const maxForwardTargets = 32

// tidyForwarders keeps the first forwarder of each address and leaves out
// those CocoPanel cannot hold, saying so.
func (b *Bundle) tidyForwarders() {
	seen := map[string]bool{}
	var twice []string
	kept := b.Forwarders[:0]
	for _, f := range b.Forwarders {
		switch {
		case len(f.Destinations) > maxForwardTargets:
			b.warn("the forwarder %s has more than %d destinations, more than CocoPanel allows; it was not carried over", f.Source, maxForwardTargets)
		case seen[f.Source]:
			twice = append(twice, f.Source)
		default:
			seen[f.Source] = true
			kept = append(kept, f)
		}
	}
	b.Forwarders = kept
	if len(twice) > 0 {
		b.warn("the backup forwards %s more than once; only the first forwarder of each was carried over", listSome(twice))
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
	for _, z := range b.DNSSEC {
		if d, ok := normDomain(z.Domain); !ok || d != z.Domain {
			return fmt.Errorf("invalid DNSSEC zone %q", z.Domain)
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
