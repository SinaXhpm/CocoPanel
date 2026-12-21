package migration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
)

var (
	accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	domainRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	phpRe     = regexp.MustCompile(`^(5\.6|7\.[0-4]|8\.[0-5])$`)
	// A cron program name that may be shown in a report.
	cronProgram = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
)

// PlanRequest defines inputs for dry-run migration analysis without touching target services.
type PlanRequest struct {
	ArchiveBase64 string        `json:"archive_base64,omitempty"`
	Inputs        ArchiveInputs `json:"inputs,omitempty"`
	Account       string        `json:"account,omitempty"`
	Owner         string        `json:"owner,omitempty"`
	TargetPlan    string        `json:"target_plan,omitempty"`
	NewIPv4       string        `json:"new_ipv4,omitempty"`
	NewIPv6       string        `json:"new_ipv6,omitempty"`
	DefaultPHP    string        `json:"default_php,omitempty"`
	RunID         string        `json:"run_id,omitempty"`
	SnapshotID    string        `json:"snapshot_id,omitempty"`
}

// PreservedSettings summarizes settings carried over from the source control panel.
type PreservedSettings struct {
	SourceProduct        string `json:"source_product"`
	SourceVersion        string `json:"source_version,omitempty"`
	SourcePlan           string `json:"source_plan,omitempty"`
	Suspended            bool   `json:"suspended"`
	Shell                string `json:"shell"`
	DefaultPHP           string `json:"default_php,omitempty"`
	ContactEmail         string `json:"contact_email,omitempty"`
	DiskQuotaMiB         int64  `json:"disk_quota_mib,omitempty"`
	BandwidthLimitMiB    int64  `json:"bandwidth_limit_mib,omitempty"`
	AccountHashPreserved bool   `json:"account_hash_preserved"`
	AccountHashScheme    string `json:"account_hash_scheme,omitempty"`
}

// WHMCCandidate flags an installation found in the backup for one-click WHMCS pairing.
type WHMCCandidate struct {
	Domain             string `json:"domain"`
	RelPath            string `json:"rel_path"`
	SuggestedPanelMode string `json:"suggested_panel_mode"`
}

// MigratedDomainSummary reports domain and docroot mappings without secrets.
type MigratedDomainSummary struct {
	Domain     string `json:"domain"`
	Kind       string `json:"kind"`
	DocrootRel string `json:"docroot_rel"`
	PhpVersion string `json:"php_version,omitempty"`
	ForceHTTPS bool   `json:"force_https"`
}

// MigratedApp is a Node.js, Python, Rust or Laravel app of an CocoPanel
// backup. Its environment variables are never part of a report.
type MigratedApp struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Root    string `json:"root"`
	Domain  string `json:"domain"`
	Path    string `json:"path"`
	Enabled bool   `json:"enabled"`
}

// DatabaseCompatibilitySummary reports database grants and MariaDB 11.8 compatibility.
type DatabaseCompatibilitySummary struct {
	Engine        string `json:"engine"`
	DbName        string `json:"db_name"`
	DbUser        string `json:"db_user"`
	Host          string `json:"host"`
	Compatible    bool   `json:"compatible"`
	HashPreserved bool   `json:"hash_preserved"`
	Note          string `json:"note,omitempty"`
}

// DryRunReport contains the non-secret pre-flight audit stored in panel DB & shown in UI.
type DryRunReport struct {
	RunID                string                         `json:"run_id"`
	SnapshotID           string                         `json:"snapshot_id"`
	Account              string                         `json:"account"`
	Owner                string                         `json:"owner"`
	PrimaryDomain        string                         `json:"primary_domain"`
	TargetPlan           string                         `json:"target_plan"`
	Settings             PreservedSettings              `json:"settings"`
	Domains              []MigratedDomainSummary        `json:"domains"`
	DNSZones             []string                       `json:"dns_zones"`
	DNSSECZones          []string                       `json:"dnssec_zones"` // signed with the backup's keys
	FTPAccountsPreserved int                            `json:"ftp_accounts_preserved"`
	MailboxesPreserved   int                            `json:"mailboxes_preserved"`
	ForwardersCount      int                            `json:"forwarders_count"`
	TLSCertsCount        int                            `json:"tls_certs_count"`
	CronJobsCount        int                            `json:"cron_jobs_count"`
	SSHKeysCount         int                            `json:"ssh_keys_count"`
	Databases            []DatabaseCompatibilitySummary `json:"databases"`
	// Put back after the files, not by the operations: apps, and the names of
	// sites with settings, mailboxes with filters and Git repositories.
	Apps            []MigratedApp   `json:"apps,omitempty"`
	Sites           []string        `json:"sites,omitempty"`
	MailFilters     []string        `json:"mail_filters,omitempty"`
	GitRepos        []string        `json:"git_repos,omitempty"`
	WHMCSCandidates []WHMCCandidate `json:"whmcs_candidates"`
	Warnings        []string        `json:"warnings"`
	Holds           []string        `json:"holds"`
	ReadyToExecute  bool            `json:"ready_to_execute"`
	CustomerNotice  string          `json:"customer_notice"`
}

// PlanResult bundles the secret-free DryRunReport with compiled AgentRequests for execution.
type PlanResult struct {
	Report     DryRunReport      `json:"report"`
	Operations []json.RawMessage `json:"operations"`
}

func findMetaFile(files map[string]string, target string) (string, bool) {
	if v, ok := files[target]; ok {
		return v, true
	}
	return "", false
}

func parseKV(text string) map[string]string {
	m := make(map[string]string)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		} else if k, v, ok := strings.Cut(line, ":"); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func normalizeDomain(raw string) (string, error) {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if !domainRe.MatchString(clean) || len(clean) > 253 {
		return "", fmt.Errorf("invalid domain %q", raw)
	}
	return clean, nil
}

func normalizePHP(raw, fallback string) (string, string) {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" || t == "inherit" || t == "system" || t == "default" {
		if fallback != "" {
			return fallback, ""
		}
		return "8.4", ""
	}
	if phpRe.MatchString(t) {
		return t, ""
	}
	var digits strings.Builder
	for _, r := range t {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}
	d := digits.String()
	if len(d) >= 2 {
		cand := string(d[0]) + "." + string(d[1])
		if phpRe.MatchString(cand) {
			return cand, ""
		}
	}
	def := "8.4"
	if fallback != "" {
		def = fallback
	}
	return def, fmt.Sprintf("unrecognized PHP tag %q mapped to %s", raw, def)
}

// accountCredential accepts a standalone hash or a shadow record for the source
// user. A passwd placeholder is usable only with a separate shadow credential.
func accountCredential(account string, files map[string]string, paths ...string) (string, string) {
	var hash string
	present := false
	for _, path := range paths {
		content, ok := files[path]
		if !ok {
			continue
		}
		present = true
		lines := strings.Split(strings.TrimSpace(content), "\n")
		matched := false
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			user, rest, named := strings.Cut(line, ":")
			candidate := line
			if named {
				if user != account {
					continue
				}
				candidate, _, _ = strings.Cut(rest, ":")
			} else if len(lines) != 1 {
				return "", "Ambiguous account credential records"
			}
			matched = true
			if path == "backup/user.passwd" && candidate == "x" {
				continue
			}
			if _, valid := modularCrypt(candidate); !valid {
				return "", "Source account credential is disabled or unsupported"
			}
			if hash != "" && hash != candidate {
				return "", "Conflicting source account credentials"
			}
			hash = candidate
		}
		if !matched {
			return "", "Account credential file lacks a record for the source account"
		}
	}
	if present && hash == "" {
		return "", "Account credential requires a matching shadow record"
	}
	return hash, ""
}

// Match the formats and bounds accepted by the Rust Dovecot passwd-file renderer.
func mailboxCrypt(hash string) (legacy, ok bool) {
	if len(hash) > 256 {
		return false, false
	}
	for _, prefix := range []string{"{CRYPT}", "{MD5-CRYPT}", "{SHA256-CRYPT}", "{SHA512-CRYPT}", "{BLF-CRYPT}", "{ARGON2ID}"} {
		if inner, found := strings.CutPrefix(hash, prefix); found {
			hash = inner
			break
		}
	}
	return modularCrypt(hash)
}

func modularCrypt(hash string) (legacy, ok bool) {
	if len(hash) < 16 || len(hash) > 256 || strings.Count(hash, "$") < 3 {
		return false, false
	}
	for i := range len(hash) {
		if hash[i] < '!' || hash[i] > '~' || hash[i] == ':' {
			return false, false
		}
	}
	_, tail, found := strings.Cut(hash, "$")
	if !found || hash[0] != '$' {
		return false, false
	}
	scheme, _, _ := strings.Cut(tail, "$")
	switch scheme {
	case "1", "5":
		return true, true
	case "6", "y", "2a", "2b", "2y", "argon2id":
		return false, true
	}
	return false, false
}

func readMigrationMailboxes(domain, records string, quotas map[string]uint32, mailboxes *[]agentclient.MailboxSpec, holds, warnings *[]string) {
	for _, line := range strings.Split(records, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, fields, found := strings.Cut(line, ":")
		local := strings.ToLower(strings.TrimSpace(name))
		if !found || !validExportLocalPart(local) {
			*holds = append(*holds, fmt.Sprintf("Malformed mailbox entry for domain %s requires review", domain))
			continue
		}
		hash, _, _ := strings.Cut(fields, ":")
		hash = strings.TrimSpace(hash)
		email := local + "@" + domain
		legacy, ok := mailboxCrypt(hash)
		if !ok {
			*holds = append(*holds, fmt.Sprintf("Mailbox %s has an unsupported or disabled credential. Review its login state before migration.", email))
			continue
		}
		if legacy {
			*warnings = append(*warnings, fmt.Sprintf("mailbox %s uses a legacy password hash", email))
		}
		*mailboxes = append(*mailboxes, agentclient.MailboxSpec{Email: email, PasswordHash: hash, QuotaMiB: quotas[email]})
	}
}

func stripAccountHomePrefix(rawPath, account string) string {
	norm := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/"), "/")
	for _, prefix := range []string{
		"/home/" + account + "/",
		"/home2/" + account + "/",
		"/var/www/vhosts/" + account + "/",
		"/home/" + account,
		"/home2/" + account,
	} {
		if strings.HasPrefix(norm, prefix) {
			rest := strings.TrimLeft(strings.TrimPrefix(norm, prefix), "/")
			if rest == "" {
				return "."
			}
			return rest
		}
	}
	rel := strings.TrimLeft(norm, "/")
	if rel == "" {
		return "public_html"
	}
	return rel
}

func safeDocroot(rawPath, account, fallback string) string {
	rel := stripAccountHomePrefix(rawPath, account)
	if rel == "." || strings.Contains(rel, "..") || strings.ContainsRune(rel, '\x00') {
		return fallback
	}
	return rel
}

func detectSourceProduct(inputs ArchiveInputs) (string, error) {
	if inputs.Product == "cpanel" || inputs.Product == "directadmin" {
		return inputs.Product, nil
	}
	_, hasDA := findMetaFile(inputs.Files, "backup/user.conf")
	if !hasDA {
		for _, p := range inputs.TreePaths {
			if p == "backup/user.conf" || strings.HasSuffix(p, "/backup/user.conf") {
				hasDA = true
				break
			}
		}
	}
	hasCP := false
	for k := range inputs.Files {
		rel := stripWrapperPrefix(k)
		if rel == "version" || strings.HasPrefix(rel, "cp/") || strings.HasPrefix(k, "cpmove-") {
			hasCP = true
			break
		}
	}
	if hasCP && hasDA {
		return "", errors.New("ambiguous archive contains both cPanel and DirectAdmin markers")
	}
	if hasCP {
		return "cpanel", nil
	}
	if hasDA {
		return "directadmin", nil
	}
	return "", errors.New("could not recognize cPanel or DirectAdmin archive layout")
}

func detectWHMCSCandidates(treePaths []string, primaryDomain string) []WHMCCandidate {
	hasConfig := make(map[string]bool)
	roots := make(map[string]bool)
	hasDA := false
	for _, raw := range treePaths {
		norm := strings.TrimPrefix(raw, "./")
		if strings.HasSuffix(norm, "/configuration.php") {
			hasConfig[strings.TrimSuffix(norm, "/configuration.php")] = true
		} else if strings.HasSuffix(norm, "/crons/cron.php") {
			hasConfig[strings.TrimSuffix(norm, "/crons/cron.php")] = true
		}
		if strings.HasSuffix(norm, "/includes/whmcsfunctions.php") {
			roots[strings.TrimSuffix(norm, "/includes/whmcsfunctions.php")] = true
		} else if strings.HasSuffix(norm, "/modules/servers/cpanel/cpanel.php") {
			roots[strings.TrimSuffix(norm, "/modules/servers/cpanel/cpanel.php")] = true
		} else if strings.HasSuffix(norm, "/modules/servers/directadmin/directadmin.php") {
			roots[strings.TrimSuffix(norm, "/modules/servers/directadmin/directadmin.php")] = true
			hasDA = true
		}
	}
	var rootList []string
	for r := range roots {
		if hasConfig[r] {
			rootList = append(rootList, r)
		}
	}
	sort.Strings(rootList)
	mode := "whm-2087"
	if hasDA {
		mode = "directadmin-2222"
	}
	var out []WHMCCandidate
	for _, r := range rootList {
		dom := primaryDomain
		if strings.HasPrefix(r, "domains/") {
			parts := strings.Split(strings.TrimPrefix(r, "domains/"), "/")
			if parts[0] != "" {
				dom = parts[0]
			}
		}
		out = append(out, WHMCCandidate{Domain: dom, RelPath: r, SuggestedPanelMode: mode})
	}
	return out
}

func detectAccountName(inputs ArchiveInputs, product, explicit string) (string, error) {
	if explicit != "" {
		acc := strings.ToLower(strings.TrimSpace(explicit))
		if !accountRe.MatchString(acc) {
			return "", errors.New("invalid target account name")
		}
		return acc, nil
	}
	if product == "cpanel" {
		for k := range inputs.Files {
			rel := stripWrapperPrefix(k)
			if strings.HasPrefix(rel, "cp/") {
				cand := strings.ToLower(strings.TrimPrefix(rel, "cp/"))
				if accountRe.MatchString(cand) {
					return cand, nil
				}
			}
		}
	}
	if conf, ok := findMetaFile(inputs.Files, "backup/user.conf"); ok {
		kv := parseKV(conf)
		if cand := strings.ToLower(strings.TrimSpace(kv["username"])); accountRe.MatchString(cand) {
			return cand, nil
		}
	}
	return "", errors.New("could not infer source account username from archive metadata")
}

// Each metadata bundle describes one source account. Use its account marker
// to scope lookups before reading credentials, domains or service settings.
func scopeAccountMembers(inputs ArchiveInputs) (ArchiveInputs, error) {
	var marker, prefix string
	for member := range inputs.Files {
		root, rest, wrapped := strings.Cut(member, "/")
		rel := stripWrapperPrefix(member)
		if wrapped && rest == "cp/"+root && accountRe.MatchString(root) {
			rel = rest
		}
		account, cp := strings.CutPrefix(rel, "cp/")
		if !(cp && accountRe.MatchString(account)) && rel != "backup/user.conf" {
			continue
		}
		if marker != "" {
			return inputs, errors.New("multiple source account markers in migration input")
		}
		marker = member
		prefix = strings.TrimSuffix(member, rel)
	}
	if marker == "" {
		return inputs, errors.New("migration input lacks a recognized account marker")
	}
	files := make(map[string]string, len(inputs.Files))
	for member, content := range inputs.Files {
		rel, ok := strings.CutPrefix(member, prefix)
		if !ok || stripWrapperPrefix(rel) != rel {
			return inputs, errors.New("mixed account roots in migration input")
		}
		files[rel] = content
	}
	inputs.Files = files
	if inputs.EntriesRead > 0 && prefix != "" {
		tree := make([]string, 0, len(inputs.TreePaths))
		for _, path := range inputs.TreePaths {
			rel, ok := strings.CutPrefix(path, prefix)
			if !ok {
				return inputs, errors.New("mixed account roots in archive tree")
			}
			tree = append(tree, rel)
		}
		inputs.TreePaths = tree
	}
	return inputs, nil
}

// BuildDryRunPlan parses extracted cPanel/DirectAdmin metadata into a verified pre-flight report
// and compiles deterministic, pre-snapshot-protected AgentRequests for execution.
func BuildDryRunPlan(req PlanRequest, uid, project uint32, now time.Time) (PlanResult, error) {
	var res PlanResult
	inputs := req.Inputs
	if req.ArchiveBase64 != "" {
		if len(inputs.Files) != 0 || len(inputs.TreePaths) != 0 {
			return res, errors.New("provide either an archive or extracted members")
		}
		if len(req.ArchiveBase64) > base64.StdEncoding.EncodedLen(MaxArchiveUploadBytes) {
			return res, errors.New("encoded archive exceeds staging limit")
		}
		raw, err := base64.StdEncoding.DecodeString(req.ArchiveBase64)
		if err != nil {
			return res, errors.New("invalid base64 archive")
		}
		parsed, err := InspectTarArchive(raw)
		if err != nil {
			return res, err
		}
		parsed.Product, parsed.VersionHint = inputs.Product, inputs.VersionHint
		inputs = parsed
	}
	if len(inputs.Files) == 0 {
		return res, errors.New("provide a supported tar archive or extracted metadata bundle")
	}
	if req.NewIPv4 != "" {
		if addr, err := netip.ParseAddr(req.NewIPv4); err != nil || !addr.Is4() {
			return res, errors.New("invalid target IPv4 rewrite address")
		}
	}
	if req.NewIPv6 != "" {
		if addr, err := netip.ParseAddr(req.NewIPv6); err != nil || !addr.Is6() {
			return res, errors.New("invalid target IPv6 rewrite address")
		}
	}

	inputs, err := scopeAccountMembers(inputs)
	if err != nil {
		return res, err
	}
	product, err := detectSourceProduct(inputs)
	if err != nil {
		return res, err
	}
	account, err := detectAccountName(inputs, product, req.Account)
	if err != nil {
		return res, err
	}
	owner := strings.TrimSpace(req.Owner)
	if owner == "" {
		owner = "root"
	}
	targetPlan := strings.TrimSpace(req.TargetPlan)
	if targetPlan == "" {
		targetPlan = "starter"
	}
	runID := req.RunID
	if runID == "" {
		runID = fmt.Sprintf("mig-%s-%d", account, now.Unix())
	}
	snapID := req.SnapshotID
	if snapID == "" {
		snapID = fmt.Sprintf("pre-mig-%s-%d", account, now.Unix())
	}

	var warnings, holds []string
	// CocoPanel account names have no hyphens: systemd reads a hyphen in a
	// slice name as nesting, so the account's resource limits would land
	// inside another account's slice. The agent refuses such names.
	if strings.Contains(account, "-") {
		holds = append(holds, "account name "+account+" contains a hyphen, which CocoPanel account names cannot have; rename the account on the old server first")
	}
	var domains []MigratedDomainSummary
	seenDomains := make(map[string]bool)
	var mailboxes []agentclient.MailboxSpec
	var forwarders []agentclient.MailForwarderSpec
	var ftpAccounts []agentclient.FTPAccountSpec
	var dnsZones []string
	var dnsReqs []agentclient.ConfigureDNSZoneRequest
	var tlsReqs []agentclient.InstallTLSRequest
	var dbSummaries []DatabaseCompatibilitySummary
	var dbReqs []agentclient.ProvisionDatabaseRequest
	var cronJobs []agentclient.CronJobSpec
	var sshKeys []string

	settings := PreservedSettings{SourceProduct: product, SourceVersion: inputs.VersionHint}
	var primaryDomain, acctPwHash, credentialHold string

	if product == "cpanel" {
		if v, ok := findMetaFile(inputs.Files, "version"); ok {
			settings.SourceVersion = strings.TrimSpace(v)
		}
		cpRaw, ok := findMetaFile(inputs.Files, "cp/"+account)
		if !ok {
			return res, fmt.Errorf("cPanel backup missing cp/%s metadata", account)
		}
		cp := parseKV(cpRaw)
		domain := cp["DNS"]
		if domain == "" {
			domain = cp["DOMAIN"]
		}
		primaryDomain, err = normalizeDomain(domain)
		if err != nil {
			return res, fmt.Errorf("cPanel cp/%s missing valid DOMAIN", account)
		}
		if o := strings.TrimSpace(cp["OWNER"]); o != "" && req.Owner == "" && accountRe.MatchString(strings.ToLower(o)) {
			owner = strings.ToLower(o)
		}
		if cp["PLAN"] != "" {
			settings.SourcePlan = cp["PLAN"]
			if req.TargetPlan == "" && accountRe.MatchString(strings.ToLower(cp["PLAN"])) {
				targetPlan = strings.ToLower(cp["PLAN"])
			}
		}
		settings.Suspended = cp["SUSPENDED"] == "1" || strings.EqualFold(cp["SUSPENDED"], "yes")
		settings.ContactEmail = cp["CONTACTEMAIL"]
		settings.DiskQuotaMiB, _ = strconv.ParseInt(cp["QUOTA"], 10, 64)
		if bwBytes, err := strconv.ParseInt(cp["BWLIMIT"], 10, 64); err == nil {
			settings.BandwidthLimitMiB = bwBytes / (1024 * 1024)
		}
		defPHP, phpWarn := normalizePHP(cp["PHP_VERSION"], req.DefaultPHP)
		settings.DefaultPHP = defPHP
		if phpWarn != "" {
			warnings = append(warnings, phpWarn)
		}
		shellTxt, _ := findMetaFile(inputs.Files, "shell")
		shLower := strings.ToLower(shellTxt + " " + cp["SHELL"])
		switch {
		case strings.Contains(shLower, "jailshell") || strings.Contains(shLower, "/bin/bash") || strings.Contains(shLower, "/bin/sh"):
			settings.Shell = agentclient.ShellJailed
		case strings.Contains(shLower, "sftp"):
			settings.Shell = agentclient.ShellSFTP
		default:
			settings.Shell = agentclient.ShellNone
		}
		acctPwHash, credentialHold = accountCredential(account, inputs.Files, "shadow")
		domains = append(domains, MigratedDomainSummary{Domain: primaryDomain, Kind: "main", DocrootRel: "public_html", PhpVersion: defPHP})
		seenDomains[primaryDomain] = true

		if addons, ok := findMetaFile(inputs.Files, "addons"); ok {
			for _, line := range strings.Split(addons, "\n") {
				domRaw, docRaw, hasEq := strings.Cut(strings.TrimSpace(line), "=")
				if !hasEq {
					continue
				}
				if dom, err := normalizeDomain(domRaw); err == nil && !seenDomains[dom] {
					seenDomains[dom] = true
					domains = append(domains, MigratedDomainSummary{Domain: dom, Kind: "addon", DocrootRel: safeDocroot(docRaw, account, "public_html/"+dom), PhpVersion: defPHP})
				}
			}
		}
		for _, sdsKey := range []string{"sds", "sds2"} {
			if sds, ok := findMetaFile(inputs.Files, sdsKey); ok {
				for _, line := range strings.Split(sds, "\n") {
					t := strings.TrimSpace(line)
					if t == "" || strings.HasPrefix(t, "#") {
						continue
					}
					left, right, _ := strings.Cut(t, "=")
					fqdn := left
					if !strings.Contains(left, ".") {
						fqdn = left + "." + primaryDomain
					}
					if sub, err := normalizeDomain(fqdn); err == nil && !seenDomains[sub] {
						seenDomains[sub] = true
						domains = append(domains, MigratedDomainSummary{Domain: sub, Kind: "subdomain", DocrootRel: safeDocroot(right, account, "public_html/"+sub), PhpVersion: defPHP})
					}
				}
			}
		}
		if pds, ok := findMetaFile(inputs.Files, "pds"); ok {
			for _, line := range strings.Split(pds, "\n") {
				domRaw := strings.SplitN(strings.TrimSpace(line), "=", 2)[0]
				if alias, err := normalizeDomain(domRaw); err == nil && !seenDomains[alias] {
					seenDomains[alias] = true
					domains = append(domains, MigratedDomainSummary{Domain: alias, Kind: "alias", DocrootRel: "public_html", PhpVersion: defPHP})
				}
			}
		}
		// Apply userdata/<domain> document root & PHP overrides. An addon
		// domain's are in the userdata of the internal subdomain that
		// userdata/main names for it; that file wins, as in cPanel.
		userdata := map[string]string{}
		var addonSubs map[string]string
		for k, content := range inputs.Files {
			name, ok := strings.CutPrefix(stripWrapperPrefix(k), "userdata/")
			if !ok {
				continue
			}
			if name == "main" {
				addonSubs = addonSubdomains(content)
			} else if dom, err := normalizeDomain(name); err == nil {
				userdata[dom] = content
			}
		}
		for i := range domains {
			content, ok := userdata[addonSubs[domains[i].Domain]]
			if !ok || domains[i].Kind != "addon" {
				content, ok = userdata[domains[i].Domain]
			}
			if !ok {
				continue
			}
			kv := parseKV(content)
			if kv["documentroot"] != "" {
				domains[i].DocrootRel = safeDocroot(kv["documentroot"], account, domains[i].DocrootRel)
			}
			if kv["phpversion"] != "" {
				phpVer, w := normalizePHP(kv["phpversion"], defPHP)
				domains[i].PhpVersion = phpVer
				if w != "" {
					warnings = append(warnings, domains[i].Domain+": "+w)
				}
			}
		}
		// A parked domain shows the main domain's site.
		for i := range domains {
			if domains[i].Kind == "alias" {
				domains[i].DocrootRel = domains[0].DocrootRel
			}
		}
		// DNS zones
		for k, content := range inputs.Files {
			rel := stripWrapperPrefix(k)
			if rest, ok := strings.CutPrefix(rel, "dnszones/"); ok && strings.HasSuffix(rest, ".db") {
				if dom, err := normalizeDomain(strings.TrimSuffix(rest, ".db")); err == nil {
					dnsZones = append(dnsZones, dom)
					dnsReqs = append(dnsReqs, buildDNSReq(account, owner, dom, content, req.NewIPv4, req.NewIPv6))
				}
			}
		}
		// FTP accounts
		if ftpTxt, ok := findMetaFile(inputs.Files, "proftpdpasswd"); ok {
			readMigrationFTP(account, "", ftpTxt, &ftpAccounts, &holds, &warnings)
		}
		// Mail quotas & mailboxes (`etc/<dom>/quota` & `etc/<dom>/shadow`)
		quotas := make(map[string]uint32)
		mailFiles := make(map[string]string)
		for member, content := range inputs.Files {
			if rest, ok := cpanelMailboxMember(stripWrapperPrefix(member)); ok {
				if previous, exists := mailFiles[rest]; exists && content != previous {
					return res, fmt.Errorf("conflicting cPanel mailbox metadata for %s", rest)
				}
				mailFiles[rest] = content
			}
		}
		for rest, content := range mailFiles {
			if domRaw, file, okSplit := strings.Cut(rest, "/"); okSplit && file == "quota" {
				if dom, err := normalizeDomain(domRaw); err == nil {
					for _, line := range strings.Split(content, "\n") {
						cols := strings.Split(line, ":")
						if len(cols) >= 2 {
							if b, err := strconv.ParseUint(strings.TrimSpace(cols[1]), 10, 64); err == nil {
								quotas[strings.ToLower(strings.TrimSpace(cols[0]))+"@"+dom] = uint32(b / (1024 * 1024))
							}
						}
					}
				}
			}
		}
		for rest, content := range mailFiles {
			if domRaw, file, okSplit := strings.Cut(rest, "/"); okSplit && file == "shadow" {
				if dom, err := normalizeDomain(domRaw); err == nil {
					readMigrationMailboxes(dom, content, quotas, &mailboxes, &holds, &warnings)
				}
			}
		}
		// Forwarders (`va/<dom>`)
		for k, content := range inputs.Files {
			rel := stripWrapperPrefix(k)
			if domRaw, ok := strings.CutPrefix(rel, "va/"); ok {
				if dom, err := normalizeDomain(domRaw); err == nil {
					forwarders = append(forwarders, parseForwarderLines(dom, content)...)
				}
			}
		}
		// Databases (`mysql_grants.txt`)
		granted := map[string]bool{}
		if grants, ok := findMetaFile(inputs.Files, "mysql_grants.txt"); ok {
			for _, line := range strings.Split(grants, "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				cols := strings.SplitN(line, "|", 4)
				if len(cols) < 3 {
					holds = append(holds, "Malformed database grant record requires review")
					continue
				}
				dbName, dbUser, hash := strings.TrimSpace(cols[0]), strings.TrimSpace(cols[1]), strings.TrimSpace(cols[2])
				granted[dbName] = true
				host := "localhost"
				if len(cols) == 4 && strings.TrimSpace(cols[3]) != "" {
					host = strings.TrimSpace(cols[3])
				}
				if !validDBIdentifier(account, dbName) || !validDBIdentifier(account, dbUser) || !validDBHost(host) {
					holds = append(holds, fmt.Sprintf("Database grant has an unsupported identifier or client host: database %s, user %s@%s (names must start with %s_; hosts are localhost, an IP address or a network)", quoteName(dbName), quoteName(dbUser), quoteName(host), account))
					continue
				}
				if strings.HasPrefix(hash, "$A$") {
					holds = append(holds, fmt.Sprintf("MariaDB user %s uses MySQL 8 caching_sha2_password ($A$); operator password reset needed", dbUser))
					dbSummaries = append(dbSummaries, DatabaseCompatibilitySummary{
						Engine: "mariadb", DbName: dbName, DbUser: dbUser, Host: host, Compatible: false,
						Note: "MySQL 8 caching_sha2_password incompatible with MariaDB 11.8",
					})
					continue
				}
				compat := mariaDBHash.MatchString(hash)
				if !compat {
					holds = append(holds, fmt.Sprintf("MariaDB user %s has an unsupported password hash", dbUser))
				}
				dbSummaries = append(dbSummaries, DatabaseCompatibilitySummary{
					Engine: "mariadb", DbName: dbName, DbUser: dbUser, Host: host, Compatible: compat, HashPreserved: compat,
				})
				if compat {
					dbReqs = append(dbReqs, agentclient.ProvisionDatabaseRequest{
						Action: "provision-database", Account: account, Owner: owner, Engine: "mariadb",
						DbName: dbName, DbUser: dbUser, Host: host, PasswordHash: hash,
					})
				}
			}
		}
		// `mysql_databases.txt` lists every database in the backup. One
		// without a user is not created here, so its dump waits too.
		if list, ok := findMetaFile(inputs.Files, "mysql_databases.txt"); ok {
			for _, line := range strings.Split(list, "\n") {
				dbName := strings.TrimSpace(line)
				if dbName == "" || granted[dbName] {
					continue
				}
				granted[dbName] = true
				if !validDBIdentifier(account, dbName) {
					holds = append(holds, fmt.Sprintf("Database %s does not start with %s_ as CocoPanel database names must; rename it, and the site settings that name it, on the old server", quoteName(dbName), account))
					continue
				}
				warnings = append(warnings, fmt.Sprintf("database %s has no database user in the backup, so it is not created: add it and its user to the account, then restore the backup again to import its data", dbName))
			}
		}
		// PostgreSQL (`pgsql_grants.txt` and `pgsql_databases.txt`, which
		// only acctbackup.PlannerInputs writes): `db|user|hash`, as
		// PostgreSQL users have no client host. Unlike MariaDB's, a user
		// without a usable hash does not hold the restore: Plesk backups have
		// one only for users with a plain password, and recent Hestia
		// backups none. The user is left out and reported.
		pgCreated := map[string]bool{}
		pgListed := map[string]bool{}
		if grants, ok := findMetaFile(inputs.Files, "pgsql_grants.txt"); ok {
			for _, line := range strings.Split(grants, "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				cols := strings.SplitN(line, "|", 3)
				if len(cols) < 3 {
					holds = append(holds, "Malformed database grant record requires review")
					continue
				}
				dbName, dbUser, hash := strings.TrimSpace(cols[0]), strings.TrimSpace(cols[1]), strings.TrimSpace(cols[2])
				pgListed[dbName] = true
				if !validDBIdentifier(account, dbName) || !validDBIdentifier(account, dbUser) {
					holds = append(holds, fmt.Sprintf("PostgreSQL database grant has an unsupported identifier: database %s, user %s (names must start with %s_)", quoteName(dbName), quoteName(dbUser), account))
					continue
				}
				summary := DatabaseCompatibilitySummary{Engine: agentclient.DbEnginePostgreSQL, DbName: dbName, DbUser: dbUser, Host: "localhost"}
				switch {
				case len(hash) <= 256 && pgSCRAMHash.MatchString(hash):
					summary.Compatible, summary.HashPreserved = true, true
				case pgMD5Hash.MatchString(hash):
					// PostgreSQL here keeps SCRAM-SHA-256 passwords, and its
					// default client authentication accepts no other kind.
					summary.HashPreserved = true
					summary.Note = "MD5 password hash: set a new password after the restore"
					warnings = append(warnings, fmt.Sprintf("PostgreSQL user %s has an MD5 password hash, which PostgreSQL here is likely to refuse at sign-in: set a new password for it after the restore", dbUser))
				default:
					summary.Note = "no usable password hash in the backup"
					warnings = append(warnings, fmt.Sprintf("PostgreSQL user %s of database %s has no usable password hash in the backup, so it is not created: add it to the account after the restore", dbUser, dbName))
					dbSummaries = append(dbSummaries, summary)
					continue
				}
				dbSummaries = append(dbSummaries, summary)
				pgCreated[dbName] = true
				dbReqs = append(dbReqs, agentclient.ProvisionDatabaseRequest{
					Action: "provision-database", Account: account, Owner: owner, Engine: agentclient.DbEnginePostgreSQL,
					DbName: dbName, DbUser: dbUser, Host: "localhost", PasswordHash: hash,
				})
			}
		}
		if list, ok := findMetaFile(inputs.Files, "pgsql_databases.txt"); ok {
			for _, line := range strings.Split(list, "\n") {
				dbName := strings.TrimSpace(line)
				if dbName == "" || pgCreated[dbName] {
					continue
				}
				pgCreated[dbName] = true
				valid := validDBIdentifier(account, dbName)
				switch {
				case pgListed[dbName] && valid:
					warnings = append(warnings, fmt.Sprintf("database %s has no database user that can be created, so it is not created: add it and its user to the account, then restore the backup again to import its data", dbName))
				case pgListed[dbName]:
					// Held with its grant.
				case !valid:
					holds = append(holds, fmt.Sprintf("Database %s does not start with %s_ as CocoPanel database names must; rename it, and the site settings that name it, on the old server", quoteName(dbName), account))
				default:
					warnings = append(warnings, fmt.Sprintf("database %s has no database user in the backup, so it is not created: add it and its user to the account, then restore the backup again to import its data", dbName))
				}
			}
		}
		// TLS pairs (`sslcerts/<dom>.crt` + `sslkeys/<dom>.key`)
		for k, certPEM := range inputs.Files {
			rel := stripWrapperPrefix(k)
			if rest, ok := strings.CutPrefix(rel, "sslcerts/"); ok && strings.HasSuffix(rest, ".crt") {
				if dom, err := normalizeDomain(strings.TrimSuffix(rest, ".crt")); err == nil {
					if keyPEM, okKey := findMetaFile(inputs.Files, "sslkeys/"+dom+".key"); okKey {
						if strings.Contains(certPEM, "BEGIN CERTIFICATE") && strings.Contains(keyPEM, "PRIVATE KEY") {
							tlsReqs = append(tlsReqs, agentclient.InstallTLSRequest{
								Action: "install-tls-certificate", Account: account, Owner: owner,
								Domain: dom, CertPEM: certPEM, KeyPEM: keyPEM,
							})
						}
					}
				}
			}
		}
		if cronTxt, ok := findMetaFile(inputs.Files, "cron/"+account); ok {
			cronJobs, warnings = parseCrontab(cronTxt, defPHP, warnings)
		}
		if keysTxt, ok := findMetaFile(inputs.Files, ".ssh/authorized_keys"); ok {
			sshKeys = parseSSHKeys(keysTxt)
		} else if keysTxt, ok := findMetaFile(inputs.Files, "ssh_keys"); ok {
			sshKeys = parseSSHKeys(keysTxt)
		}
	} else {
		// DirectAdmin layout (`backup/user.conf`)
		confRaw, ok := findMetaFile(inputs.Files, "backup/user.conf")
		if !ok {
			return res, errors.New("DirectAdmin backup missing backup/user.conf")
		}
		uc := parseKV(confRaw)
		primaryDomain, err = normalizeDomain(uc["domain"])
		if err != nil {
			return res, errors.New("DirectAdmin user.conf missing valid domain")
		}
		if o := strings.TrimSpace(uc["creator"]); o != "" && req.Owner == "" && accountRe.MatchString(strings.ToLower(o)) {
			owner = strings.ToLower(o)
		}
		if uc["package"] != "" {
			settings.SourcePlan = uc["package"]
			if req.TargetPlan == "" && accountRe.MatchString(strings.ToLower(uc["package"])) {
				targetPlan = strings.ToLower(uc["package"])
			}
		}
		settings.Suspended = strings.EqualFold(uc["suspended"], "yes") || strings.EqualFold(uc["suspended"], "on")
		settings.ContactEmail = uc["email"]
		settings.DiskQuotaMiB, _ = strconv.ParseInt(uc["quota"], 10, 64)
		settings.BandwidthLimitMiB, _ = strconv.ParseInt(uc["bandwidth"], 10, 64)
		phpTag := uc["php1_release"]
		if phpTag == "" {
			phpTag = uc["php1_select"]
		}
		defPHP, phpWarn := normalizePHP(phpTag, req.DefaultPHP)
		settings.DefaultPHP = defPHP
		if phpWarn != "" {
			warnings = append(warnings, phpWarn)
		}
		if strings.EqualFold(uc["ssh"], "ON") {
			settings.Shell = agentclient.ShellJailed
		} else {
			settings.Shell = agentclient.ShellNone
		}
		sourceUser := uc["username"]
		if sourceUser == "" {
			sourceUser = account
		}
		acctPwHash, credentialHold = accountCredential(sourceUser, inputs.Files, "backup/user.passwd", "backup/shadow")
		daList := []string{primaryDomain}
		if listTxt, ok := findMetaFile(inputs.Files, "backup/domains.list"); ok {
			for _, line := range strings.Split(listTxt, "\n") {
				if d, err := normalizeDomain(line); err == nil && d != primaryDomain {
					daList = append(daList, d)
				}
			}
		}
		for i, dom := range daList {
			kind := "addon"
			if i == 0 {
				kind = "main"
			}
			domConf := map[string]string{}
			if dcTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/domain.conf"); ok {
				domConf = parseKV(dcTxt)
			}
			domPHP, _ := normalizePHP(domConf["php1_release"], defPHP)
			docroot := safeDocroot(domConf["docroot"], account, "domains/"+dom+"/public_html")
			forceHTTPS := strings.EqualFold(domConf["force_ssl"], "yes") || strings.EqualFold(domConf["force_ssl"], "on")
			if !seenDomains[dom] {
				seenDomains[dom] = true
				domains = append(domains, MigratedDomainSummary{Domain: dom, Kind: kind, DocrootRel: docroot, PhpVersion: domPHP, ForceHTTPS: forceHTTPS})
			}
			if subTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/subdomains.list"); ok {
				for _, line := range strings.Split(subTxt, "\n") {
					subPrefix := strings.TrimSpace(strings.SplitN(line, "=", 2)[0])
					if subPrefix == "" {
						continue
					}
					if subFQDN, err := normalizeDomain(subPrefix + "." + dom); err == nil && !seenDomains[subFQDN] {
						seenDomains[subFQDN] = true
						domains = append(domains, MigratedDomainSummary{
							Domain: subFQDN, Kind: "subdomain", DocrootRel: "domains/" + dom + "/public_html/" + subPrefix,
							PhpVersion: domPHP, ForceHTTPS: forceHTTPS,
						})
					}
				}
			}
			if ptrTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/pointers.list"); ok {
				for _, line := range strings.Split(ptrTxt, "\n") {
					ptrDomRaw, ptrType, _ := strings.Cut(line, "=")
					if ptrDom, err := normalizeDomain(ptrDomRaw); err == nil && !seenDomains[ptrDom] {
						seenDomains[ptrDom] = true
						pKind := "redirect"
						if strings.EqualFold(strings.TrimSpace(ptrType), "alias") {
							pKind = "alias"
						}
						domains = append(domains, MigratedDomainSummary{
							Domain: ptrDom, Kind: pKind, DocrootRel: "domains/" + dom + "/public_html", PhpVersion: domPHP, ForceHTTPS: forceHTTPS,
						})
					}
				}
			}
			if zoneTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/domain.db"); ok {
				dnsZones = append(dnsZones, dom)
				dnsReqs = append(dnsReqs, buildDNSReq(account, owner, dom, zoneTxt, req.NewIPv4, req.NewIPv6))
			}
			domQuotas := make(map[string]uint32)
			if qTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/email.quota"); ok {
				for _, line := range strings.Split(qTxt, "\n") {
					if l, v, okEq := strings.Cut(line, "="); okEq {
						if qv, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32); err == nil {
							domQuotas[strings.ToLower(strings.TrimSpace(l))+"@"+dom] = uint32(qv)
						}
					}
				}
			}
			if emTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/email.passwd"); ok {
				readMigrationMailboxes(dom, emTxt, domQuotas, &mailboxes, &holds, &warnings)
			}
			if alTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/aliases"); ok {
				forwarders = append(forwarders, parseForwarderLines(dom, alTxt)...)
			}
			if ftpTxt, ok := findMetaFile(inputs.Files, "backup/"+dom+"/ftp.passwd"); ok {
				readMigrationFTP(account, dom, ftpTxt, &ftpAccounts, &holds, &warnings)
			}
			if certTxt, okCert := findMetaFile(inputs.Files, "backup/"+dom+"/domain.cert"); okCert {
				if keyTxt, okKey := findMetaFile(inputs.Files, "backup/"+dom+"/domain.key"); okKey {
					tlsReqs = append(tlsReqs, agentclient.InstallTLSRequest{
						Action: "install-tls-certificate", Account: account, Owner: owner,
						Domain: dom, CertPEM: certTxt, KeyPEM: keyTxt, ForceHTTPS: new(forceHTTPS),
					})
				}
			}
		}
		if ftpTxt, ok := findMetaFile(inputs.Files, "backup/ftp.passwd"); ok {
			readMigrationFTP(account, "", ftpTxt, &ftpAccounts, &holds, &warnings)
		}
		if cronTxt, ok := findMetaFile(inputs.Files, "backup/crontab.conf"); ok {
			cronJobs, warnings = parseCrontab(cronTxt, defPHP, warnings)
		}
		if keysTxt, ok := findMetaFile(inputs.Files, "backup/ssh_keys"); ok {
			sshKeys = parseSSHKeys(keysTxt)
		}
	}

	if hold := nativeDatabaseHold(inputs, product, account); hold != "" {
		holds = append(holds, hold)
	}
	if credentialHold != "" {
		holds = append(holds, credentialHold)
	}
	warnings = append(warnings, readerNotes(inputs.Warnings)...)
	holds = append(holds, readerNotes(inputs.Holds)...)
	if acctPwHash != "" {
		settings.AccountHashPreserved = true
		id, _, _ := strings.Cut(acctPwHash[1:], "$")
		settings.AccountHashScheme = map[string]string{"6": "SHA-512 ($6$)", "5": "SHA-256 ($5$)", "1": "MD5 ($1$)", "y": "yescrypt ($y$)", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "argon2id": "Argon2id"}[id]
		if legacy, _ := modularCrypt(acctPwHash); legacy {
			warnings = append(warnings, "Source account uses a legacy password hash")
		}
	}
	whmcs := detectWHMCSCandidates(inputs.TreePaths, primaryDomain)
	if len(whmcs) > 0 {
		warnings = append(warnings, fmt.Sprintf("detected WHMCS at %s; use Auto-Fill WHMCS Connect after migration cutover", whmcs[0].RelPath))
	}
	// DNSSEC keys (`dnssec/<dom>.json`, which only acctbackup.PlannerInputs
	// writes, from CocoPanel backups) sign the zones the plan restores, so
	// the DS records at the registrars stay valid.
	var dnssecReqs []agentclient.ImportDnssecKeysRequest
	for k, content := range inputs.Files {
		rest, ok := strings.CutPrefix(stripWrapperPrefix(k), "dnssec/")
		if !ok || !strings.HasSuffix(rest, ".json") {
			continue
		}
		dom, err := normalizeDomain(strings.TrimSuffix(rest, ".json"))
		if err != nil {
			continue
		}
		if !slices.Contains(dnsZones, dom) {
			warnings = append(warnings, fmt.Sprintf("the backup has DNSSEC keys for %s but not its DNS zone, so they are left out", dom))
			continue
		}
		keys, err := ParseDNSSECKeyFile(content)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("the DNSSEC keys of %s cannot be used (%v): its zone is restored unsigned, so validating resolvers fail while the registrar has a DS record for it; remove that DS record, or turn DNSSEC on again and give the registrar the new one", dom, err))
			continue
		}
		dnssecReqs = append(dnssecReqs, agentclient.ImportDnssecKeysRequest{
			Action: "import-dnssec-keys", Account: account, Owner: owner, Domain: dom, Keys: AgentKeys(keys),
		})
	}
	sort.Slice(dnssecReqs, func(i, j int) bool { return dnssecReqs[i].Domain < dnssecReqs[j].Domain })
	dnssecZones := []string{}
	for _, d := range dnssecReqs {
		dnssecZones = append(dnssecZones, d.Domain)
	}
	// cPanel's backups carry keys too (dnssec_keys/<domain>/), but cPanel
	// documents neither their format nor their state, so they are not read.
	var cpanelSigned []string
	for _, p := range inputs.TreePaths {
		rest, ok := strings.CutPrefix(stripWrapperPrefix(p), "dnssec_keys/")
		dir, _, nested := strings.Cut(rest, "/")
		if dom, err := normalizeDomain(dir); ok && nested && err == nil && slices.Contains(dnsZones, dom) && !slices.Contains(cpanelSigned, dom) {
			cpanelSigned = append(cpanelSigned, dom)
		}
	}
	if len(cpanelSigned) > 0 {
		sort.Strings(cpanelSigned)
		warnings = append(warnings, fmt.Sprintf("the backup has cPanel's DNSSEC keys for %s, which are not read (their format is not documented): the zones are restored unsigned, so remove their DS records at the registrar, or turn DNSSEC on again and give the registrar the new ones", strings.Join(cpanelSigned, ", ")))
	}
	if len(dnssecZones) > 0 {
		warnings = append(warnings, fmt.Sprintf("DNSSEC: %s will be signed with the keys from the backup, so the DS records at the registrar stay valid; a zone already signed on this server keeps the keys it has here instead, and the registrar needs their DS records", strings.Join(dnssecZones, ", ")))
	}

	// Compile ordered, generation-monotonic agent requests starting with automated pre-migration backup snapshot.
	baseGen := now.UnixMilli()
	if baseGen < 1000 {
		baseGen = 1000
	}
	var ops []json.RawMessage
	appendOp := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		ops = append(ops, b)
		return nil
	}
	gen := int64(1)
	if err := appendOp(agentclient.CreateSnapshotRequest{
		Action: "create-snapshot", Owner: owner, SnapshotID: snapID,
		Reason: "pre-migration safety backup (" + product + ")", IncludeDatabases: true, IncludeDNS: true, Generation: gen,
	}); err != nil {
		return res, err
	}
	gen++
	mainDocroot := "public_html"
	if len(domains) > 0 {
		mainDocroot = domains[0].DocrootRel
	}
	if err := appendOp(agentclient.CreateAccountRequest{
		Action: "create-account", Account: account, Owner: owner, UID: uid, Project: project,
		Domain: primaryDomain, Plan: targetPlan, Shell: settings.Shell, PhpVersion: settings.DefaultPHP,
		DocrootRel: mainDocroot, SSHKeys: sshKeys, PasswordHash: acctPwHash, Generation: gen,
	}); err != nil {
		return res, err
	}
	gen++
	for _, dom := range domains[1:] {
		if err := appendOp(agentclient.AddDomainRequest{
			Action: "add-domain", Account: account, Owner: owner, Domain: dom.Domain, Kind: dom.Kind,
			DocrootRel: dom.DocrootRel, PhpVersion: dom.PhpVersion, ForceHTTPS: dom.ForceHTTPS, Generation: gen,
		}); err != nil {
			return res, err
		}
		gen++
	}
	for _, t := range tlsReqs {
		t.Generation = gen
		if err := appendOp(t); err != nil {
			return res, err
		}
		gen++
	}
	for _, d := range dbReqs {
		d.Generation = gen
		if err := appendOp(d); err != nil {
			return res, err
		}
		gen++
	}
	if len(ftpAccounts) > 0 {
		if err := appendOp(agentclient.ConfigureFTPRequest{
			Action: "configure-ftp", Account: account, Owner: owner, Accounts: ftpAccounts, Generation: gen,
		}); err != nil {
			return res, err
		}
		gen++
	}
	if len(mailboxes) > 0 || len(forwarders) > 0 {
		if err := appendOp(agentclient.ConfigureMailRequest{
			Action: "configure-mail", Account: account, Owner: owner, Mailboxes: mailboxes, Forwarders: forwarders, Generation: gen,
		}); err != nil {
			return res, err
		}
		gen++
	}
	for _, z := range dnsReqs {
		z.Generation = gen
		if err := appendOp(z); err != nil {
			return res, err
		}
		gen++
	}
	for _, d := range dnssecReqs {
		d.Generation = gen
		if err := appendOp(d); err != nil {
			return res, err
		}
		gen++
	}
	if len(cronJobs) > 0 {
		if err := appendOp(agentclient.ConfigureCronRequest{
			Action: "configure-cron", Account: account, Owner: owner, Jobs: cronJobs, Generation: gen,
		}); err != nil {
			return res, err
		}
		gen++
	}
	if settings.Suspended {
		if err := appendOp(agentclient.SuspendAccountRequest{
			Action: "suspend-account", Account: account, Owner: owner, Reason: "preserved source panel suspension", Generation: gen,
		}); err != nil {
			return res, err
		}
	}

	sort.Strings(dnsZones)
	notice := fmt.Sprintf("Migration ready for %s (%s) from %s %s: %d domain(s), %d DNS zone(s), %d mailbox(es), %d FTP account(s), %d database(s) preserved; pre-migration snapshot %s will run first.",
		account, primaryDomain, product, settings.SourceVersion, len(domains), len(dnsZones), len(mailboxes), len(ftpAccounts), len(dbReqs), snapID)

	if len(holds) > 0 {
		sort.Strings(holds)
		notice = fmt.Sprintf("Migration for %s has %d unresolved hold(s). Review the holds before cutover.", account, len(holds))
	}
	res.Report = DryRunReport{
		RunID: runID, SnapshotID: snapID, Account: account, Owner: owner, PrimaryDomain: primaryDomain,
		TargetPlan: targetPlan, Settings: settings, Domains: domains, DNSZones: dnsZones, DNSSECZones: dnssecZones,
		FTPAccountsPreserved: len(ftpAccounts), MailboxesPreserved: len(mailboxes), ForwardersCount: len(forwarders),
		TLSCertsCount: len(tlsReqs), CronJobsCount: len(cronJobs), SSHKeysCount: len(sshKeys),
		Databases: dbSummaries, Apps: inputs.Apps, Sites: inputs.Sites, MailFilters: inputs.MailFilters, GitRepos: inputs.GitRepos,
		WHMCSCandidates: whmcs, Warnings: warnings, Holds: holds,
		ReadyToExecute: len(holds) == 0, CustomerNotice: notice,
	}
	res.Operations = ops
	return res, nil
}

// quoteName quotes a name from a backup for a message, clipped, with any
// control characters escaped.
func quoteName(s string) string {
	if len(s) > 64 {
		s = strings.ToValidUTF8(s[:64], "") + "..."
	}
	return strconv.Quote(s)
}

// readerNotes bounds the notes a backup reader passed on; they come back
// from stored inspection results.
func readerNotes(notes []string) []string {
	var out []string
	for _, n := range notes {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if len(out) == 200 {
			out = append(out, "further notes from the backup reader were left out")
			break
		}
		if len(n) > 500 {
			n = strings.ToValidUTF8(n[:500], "") + "..."
		}
		out = append(out, n)
	}
	return out
}

func buildDNSReq(account, owner, dom, zoneText, newIPv4, newIPv6 string) agentclient.ConfigureDNSZoneRequest {
	var ttl uint32 = 300
	var plan *agentclient.IPRewritePlan
	if newIPv4 != "" || newIPv6 != "" {
		plan = &agentclient.IPRewritePlan{
			NewIPv4: newIPv4, NewIPv6: newIPv6, CutoverTTL: &ttl,
			EnsureServiceSubdomains: true, IncludeLegacyPanelSubdomains: true,
		}
	}
	return agentclient.ConfigureDNSZoneRequest{
		Action: "configure-dns-zone", Account: account, Owner: owner, Domain: dom,
		ZoneText: zoneText, IPRewrite: plan,
	}
}

func parseForwarderLines(dom, content string) []agentclient.MailForwarderSpec {
	var out []agentclient.MailForwarderSpec
	for _, raw := range strings.Split(content, "\n") {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		src, destRaw, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		s := strings.ToLower(strings.TrimSpace(src))
		source := s
		if s == "*" {
			source = "@" + dom
		} else if !strings.Contains(s, "@") {
			source = s + "@" + dom
		}
		var dests []string
		for _, d := range strings.Split(destRaw, ",") {
			if dt := strings.TrimSpace(d); dt != "" {
				dests = append(dests, dt)
			}
		}
		if len(dests) > 0 {
			out = append(out, agentclient.MailForwarderSpec{Source: source, Destinations: dests})
		}
	}
	return out
}

func parseCrontab(content, defPHP string, warnings []string) ([]agentclient.CronJobSpec, []string) {
	var jobs []agentclient.CronJobSpec
	idx := 0
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.Contains(strings.SplitN(line, " ", 2)[0], "=") {
			continue
		}
		fields := strings.Fields(line)
		var when, sched, cmdStr string
		if strings.HasPrefix(fields[0], "@") && len(fields) >= 2 {
			when = fields[0]
			sched = strings.TrimPrefix(strings.ToLower(fields[0]), "@")
			cmdStr = strings.Join(fields[1:], " ")
		} else if len(fields) >= 6 {
			sched = strings.Join(fields[:5], " ")
			when = sched
			cmdStr = strings.Join(fields[5:], " ")
		} else {
			continue
		}
		if strings.ContainsAny(cmdStr, "|;&><`$") {
			warnings = append(warnings, cronLabel(when, cmdStr)+" was not carried over: it uses shell pipes, redirects, chaining or variables; set it up again by hand")
			continue
		}
		cmdFields := strings.Fields(cmdStr)
		if len(cmdFields) == 0 {
			continue
		}
		bin := cmdFields[0]
		if strings.Contains(bin, "ea-php") || strings.Contains(bin, "alt-php") || bin == "php" || bin == "/usr/local/bin/php" {
			bin = "/usr/bin/php" + defPHP
		}
		if !strings.HasPrefix(bin, "/") {
			warnings = append(warnings, cronLabel(when, cmdStr)+" was not carried over: its program is not given by its full path; set it up again by hand")
			continue
		}
		idx++
		jobs = append(jobs, agentclient.CronJobSpec{
			Name:     fmt.Sprintf("migrated-job-%d", idx),
			Schedule: sched,
			Command:  bin,
			Args:     cmdFields[1:],
		})
	}
	return jobs, warnings
}

// cronLabel names a cron job in the report by its schedule and program
// only: the rest of the command may hold passwords or tokens.
func cronLabel(when, cmd string) string {
	prog := "a command"
	if f := strings.Fields(cmd); len(f) > 0 {
		if base := path.Base(f[0]); cronProgram.MatchString(base) {
			prog = quoteName(base)
		}
	}
	return "cron job " + quoteName(when) + " running " + prog
}

// addonSubdomains maps each addon domain to its internal subdomain, from the
// addon_domains block of cPanel's userdata/main.
func addonSubdomains(userdataMain string) map[string]string {
	out := map[string]string{}
	in := false
	for _, raw := range strings.Split(userdataMain, "\n") {
		line := strings.TrimRight(raw, " \t\r")
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			in = line == "addon_domains:"
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !in || !ok {
			continue
		}
		addon, err1 := normalizeDomain(strings.Trim(k, `"' `))
		sub, err2 := normalizeDomain(strings.Trim(v, `"' `))
		if err1 == nil && err2 == nil {
			out[addon] = sub
		}
	}
	return out
}

func parseSSHKeys(content string) []string {
	var keys []string
	for _, raw := range strings.Split(content, "\n") {
		t := strings.TrimSpace(raw)
		if t != "" && !strings.HasPrefix(t, "#") && (strings.HasPrefix(t, "ssh-ed25519 ") || strings.HasPrefix(t, "ecdsa-sha2-") || strings.HasPrefix(t, "ssh-rsa ")) {
			keys = append(keys, t)
		}
	}
	return keys
}

func validExportLocalPart(s string) bool {
	if len(s) == 0 || len(s) > 64 || s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return false
	}
	for _, ch := range s {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("!#$%&'*+/=?^_`{|}~-.", ch)) {
			return false
		}
	}
	return true
}

// ExportArchiveTarGz creates a secret-free, standard cPanel (cpmove-<acct>.tar.gz) or DirectAdmin
// backup tarball containing account metadata, domains, aliases/subdomains, and forwarders.
func ExportArchiveTarGz(product, account, owner, domain, plan string, suspended bool, extraDomains []string, forwarders []agentclient.MailForwarderSpec) ([]byte, string, error) {
	if !accountRe.MatchString(account) {
		return nil, "", errors.New("invalid export account name")
	}
	if product != "cpanel" && product != "directadmin" {
		return nil, "", errors.New("export product must be cpanel or directadmin")
	}
	if !accountRe.MatchString(owner) || !accountRe.MatchString(plan) {
		return nil, "", errors.New("invalid export owner or plan")
	}
	domain, err := normalizeDomain(domain)
	if err != nil {
		return nil, "", err
	}
	domains := []string{domain}
	owned := map[string]bool{domain: true}
	for _, raw := range extraDomains {
		d, err := normalizeDomain(raw)
		if err != nil {
			return nil, "", err
		}
		if !owned[d] {
			owned[d] = true
			domains = append(domains, d)
		}
	}
	extraDomains = domains[1:]
	files := make(map[string]string)
	var filename string
	if product == "cpanel" {
		root := "cpmove-" + account
		filename = root + ".tar.gz"
		files[root+"/version"] = "11.122.0.99\n"
		suspVal := "0"
		if suspended {
			suspVal = "1"
		}
		files[root+"/cp/"+account] = fmt.Sprintf("DOMAIN=%s\nOWNER=%s\nPLAN=%s\nSUSPENDED=%s\nSHELL=/usr/sbin/nologin\n", domain, owner, plan, suspVal)
		files[root+"/shell"] = "/usr/sbin/nologin\n"
		if len(extraDomains) > 0 {
			var addons []string
			for _, d := range extraDomains {
				addons = append(addons, fmt.Sprintf("%s=/home/%s/public_html/%s", d, account, d))
			}
			files[root+"/addons"] = strings.Join(addons, "\n") + "\n"
		}
	} else {
		filename = fmt.Sprintf("user.%s.%s.tar.gz", owner, account)
		suspStr := "no"
		if suspended {
			suspStr = "yes"
		}
		files["backup/user.conf"] = fmt.Sprintf("username=%s\ncreator=%s\npackage=%s\ndomain=%s\nsuspended=%s\nssh=OFF\n", account, owner, plan, domain, suspStr)
		files["backup/domains.list"] = strings.Join(domains, "\n") + "\n"
		for _, d := range domains {
			files["backup/"+d+"/domain.conf"] = fmt.Sprintf("docroot=/home/%s/domains/%s/public_html\nforce_ssl=no\n", account, d)
		}
	}
	routes := make(map[string][]string)
	for _, fwd := range forwarders {
		local, dom, ok := strings.Cut(strings.ToLower(fwd.Source), "@")
		if !ok || !owned[dom] || (local != "" && !validExportLocalPart(local)) || strings.HasPrefix(local, "#") || local == "*" {
			return nil, "", errors.New("invalid or unowned export forwarder")
		}
		if len(fwd.Destinations) == 0 || len(fwd.Destinations) > 32 {
			return nil, "", errors.New("invalid number of export forwarder destinations")
		}
		for _, dest := range fwd.Destinations {
			if dest != ":blackhole:" && dest != "discard" {
				user, host, ok := strings.Cut(dest, "@")
				if !ok || !validExportLocalPart(user) || !domainRe.MatchString(strings.ToLower(host)) || len(host) > 253 || strings.HasPrefix(dest, "|") || strings.HasPrefix(dest, "/") {
					return nil, "", errors.New("unsupported export forwarder destination")
				}
			}
		}
		if local == "" {
			local = "*"
		}
		routes[dom] = append(routes[dom], local+": "+strings.Join(fwd.Destinations, ", "))
	}
	for dom, lines := range routes {
		member := "backup/" + dom + "/aliases"
		if product == "cpanel" {
			member = "cpmove-" + account + "/va/" + dom
		}
		sort.Strings(lines)
		files[member] = strings.Join(lines, "\n") + "\n"
	}

	var keys []string
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now().UTC()
	for _, k := range keys {
		body := []byte(files[k])
		if err := tw.WriteHeader(&tar.Header{
			Name:    k,
			Mode:    0640,
			Size:    int64(len(body)),
			ModTime: now,
		}); err != nil {
			return nil, "", err
		}
		if _, err := tw.Write(body); err != nil {
			return nil, "", err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, "", err
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), filename, nil
}
