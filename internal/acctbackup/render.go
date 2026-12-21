package acctbackup

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/migration"
)

type cpanelDialect int

const (
	// cpanelReal is what cPanel's restorepkg reads.
	cpanelReal cpanelDialect = iota
	// cpanelPlanner adds the normalized files the CocoPanel restore planner reads.
	cpanelPlanner
)

func cpanelShell(mode string, d cpanelDialect) string {
	switch mode {
	case "jailed":
		return "/usr/local/cpanel/bin/jailshell"
	case "sftp":
		if d == cpanelPlanner {
			return "/usr/lib/openssh/sftp-server"
		}
	}
	return "/usr/local/cpanel/bin/noshell"
}

func eaPHP(v string) string {
	return "ea-php" + strings.ReplaceAll(v, ".", "")
}

// cpanelAddonSub is the internal subdomain cPanel keeps for an addon domain.
func cpanelAddonSub(addon, main string) string {
	label, _, _ := strings.Cut(addon, ".")
	return label + "." + main
}

func escapeLikeDB(name string) string {
	return strings.ReplaceAll(name, "_", `\_`)
}

// renderCPanelMeta renders the cPanel account metadata for b. Paths are
// relative to the archive's cpmove-<user>/ directory.
func renderCPanelMeta(b *Bundle, d cpanelDialect) map[string]string {
	f := map[string]string{}
	acct := b.Account
	owner := b.Owner
	if owner == "" {
		owner = "root"
	}
	plan := b.Plan
	if plan == "" {
		plan = "default"
	}
	f["version"] = "pkgacct version: 10\narchive version: 4\n"
	// The planner holds an account whose shadow file names no password;
	// PlannerInputs warns about a missing one instead.
	if d == cpanelReal || b.PasswordHash != "" {
		f["shadow"] = b.PasswordHash + "\n"
	}
	f["shell"] = cpanelShell(b.Shell, d) + "\n"
	if b.QuotaMiB > 0 {
		f["quota"] = fmt.Sprintf("%d\n", b.QuotaMiB)
	}

	var cp strings.Builder
	fmt.Fprintf(&cp, "USER=%s\nDNS=%s\nOWNER=%s\nPLAN=%s\nRS=jupiter\nLOCALE=en\nFEATURELIST=default\n", acct, b.PrimaryDomain, owner, plan)
	if b.ContactEmail != "" {
		fmt.Fprintf(&cp, "CONTACTEMAIL=%s\n", b.ContactEmail)
	}
	if b.Suspended {
		cp.WriteString("SUSPENDED=1\n")
	}
	if d == cpanelPlanner && b.PHPVersion != "" {
		fmt.Fprintf(&cp, "PHP_VERSION=%s\n", b.PHPVersion)
	}
	n := 1
	for _, dom := range b.Domains {
		if dom.Kind == KindAddon || dom.Kind == KindAlias {
			fmt.Fprintf(&cp, "DNS%d=%s\n", n, dom.Name)
			n++
		}
	}
	cp.WriteString("MAXADDON=unlimited\nMAXPARK=unlimited\nMAXSUB=unlimited\nMAXPOP=unlimited\nMAXSQL=unlimited\nMAXFTP=unlimited\n")
	f["cp/"+acct] = cp.String()

	// userdata/main and per-domain userdata.
	ud := func(name, docroot, php string) string {
		var sb strings.Builder
		fmt.Fprintf(&sb, "---\ndocumentroot: /home/%s/%s\nhomedir: /home/%s\nowner: %s\nservername: %s\nserveralias: www.%s\nuser: %s\n", acct, docroot, acct, owner, name, name, acct)
		if php != "" {
			fmt.Fprintf(&sb, "phpversion: %s\n", eaPHP(php))
		}
		return sb.String()
	}
	var addons, parked, subs, addonLines, pdsLines, sdsLines []string
	for _, dom := range b.Domains {
		switch dom.Kind {
		case KindMain:
			f["userdata/"+dom.Name] = ud(dom.Name, dom.DocrootRel, dom.PHPVersion)
		case KindAddon:
			sub := cpanelAddonSub(dom.Name, b.PrimaryDomain)
			addons = append(addons, fmt.Sprintf("  %s: %s", dom.Name, sub))
			subs = append(subs, sub)
			f["userdata/"+sub] = ud(sub, dom.DocrootRel, dom.PHPVersion)
			addonLines = append(addonLines, dom.Name+"="+dom.DocrootRel)
		case KindSubdomain:
			subs = append(subs, dom.Name)
			f["userdata/"+dom.Name] = ud(dom.Name, dom.DocrootRel, dom.PHPVersion)
			sdsLines = append(sdsLines, dom.Name+"="+dom.DocrootRel)
		case KindAlias, KindRedirect:
			parked = append(parked, dom.Name)
			pdsLines = append(pdsLines, dom.Name)
		}
	}
	var main strings.Builder
	main.WriteString("---\n")
	if len(addons) > 0 {
		main.WriteString("addon_domains:\n" + strings.Join(addons, "\n") + "\n")
	} else {
		main.WriteString("addon_domains: {}\n")
	}
	fmt.Fprintf(&main, "main_domain: %s\n", b.PrimaryDomain)
	writeList := func(key string, items []string) {
		if len(items) == 0 {
			fmt.Fprintf(&main, "%s: []\n", key)
			return
		}
		fmt.Fprintf(&main, "%s:\n", key)
		for _, it := range items {
			fmt.Fprintf(&main, "  - %s\n", it)
		}
	}
	writeList("parked_domains", parked)
	writeList("sub_domains", subs)
	f["userdata/main"] = main.String()
	if len(addonLines) > 0 {
		f["addons"] = strings.Join(addonLines, "\n") + "\n"
	}
	if len(pdsLines) > 0 {
		f["pds"] = strings.Join(pdsLines, "\n") + "\n"
	}
	if len(sdsLines) > 0 {
		f["sds"] = strings.Join(sdsLines, "\n") + "\n"
	}

	// Mailboxes: homedir/etc/<domain>/{passwd,shadow,quota}.
	type mailFiles struct{ passwd, shadow, quota strings.Builder }
	byDom := map[string]*mailFiles{}
	for _, m := range b.Mailboxes {
		local, dom, _ := strings.Cut(m.Address, "@")
		mf := byDom[dom]
		if mf == nil {
			mf = &mailFiles{}
			byDom[dom] = mf
		}
		fmt.Fprintf(&mf.passwd, "%s:x::::/home/%s/mail/%s/%s:/home/%s\n", local, acct, dom, local, acct)
		fmt.Fprintf(&mf.shadow, "%s:%s:::::::\n", local, m.PasswordHash)
		if m.QuotaMiB > 0 {
			fmt.Fprintf(&mf.quota, "%s:%d\n", local, uint64(m.QuotaMiB)<<20)
		}
	}
	for dom, mf := range byDom {
		f["homedir/etc/"+dom+"/passwd"] = mf.passwd.String()
		f["homedir/etc/"+dom+"/shadow"] = mf.shadow.String()
		f["homedir/etc/"+dom+"/quota"] = mf.quota.String()
	}

	// Forwarders: va/<domain>.
	va := map[string]*strings.Builder{}
	for _, fw := range b.Forwarders {
		local, dom, _ := strings.Cut(fw.Source, "@")
		if va[dom] == nil {
			va[dom] = &strings.Builder{}
		}
		src := fw.Source
		if local == "" {
			src = "*"
		}
		fmt.Fprintf(va[dom], "%s: %s\n", src, strings.Join(fw.Destinations, ","))
	}
	for dom, sb := range va {
		f["va/"+dom] = sb.String()
	}

	for _, z := range b.DNSZones {
		f["dnszones/"+z.Domain+".db"] = z.Zone
	}
	// cPanel backups hold no DNSSEC keys; the planner reads them here.
	if d == cpanelPlanner {
		for _, z := range b.DNSSEC {
			if raw, err := json.Marshal(migration.DNSSECKeyFile{Keys: z.Keys}); err == nil {
				f["dnssec/"+z.Domain+".json"] = string(raw)
			}
		}
	}

	// Databases and grants.
	var grants, plannerGrants, plannerDBs, pgGrants, pgDBs strings.Builder
	for _, db := range b.Databases {
		if db.Engine == "postgresql" {
			// PostgreSQL roles have no client host.
			pgDBs.WriteString(db.Name + "\n")
			for _, u := range db.Users {
				fmt.Fprintf(&pgGrants, "%s|%s|%s\n", db.Name, u.Name, u.PasswordHash)
			}
			continue
		}
		if db.Engine != "mysql" {
			continue
		}
		f["mysql/"+db.Name+".create"] = fmt.Sprintf("CREATE DATABASE `%s` /*!40100 DEFAULT CHARACTER SET utf8mb4 */;\n", db.Name)
		plannerDBs.WriteString(db.Name + "\n")
		for _, u := range db.Users {
			fmt.Fprintf(&grants, "GRANT USAGE ON *.* TO '%s'@'%s' IDENTIFIED BY PASSWORD '%s';\n", u.Name, u.Host, u.PasswordHash)
			fmt.Fprintf(&grants, "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%s';\n", escapeLikeDB(db.Name), u.Name, u.Host)
			fmt.Fprintf(&plannerGrants, "%s|%s|%s|%s\n", db.Name, u.Name, u.PasswordHash, u.Host)
		}
	}
	if d == cpanelPlanner && pgGrants.Len() > 0 {
		f["pgsql_grants.txt"] = pgGrants.String()
	}
	if d == cpanelPlanner && pgDBs.Len() > 0 {
		f["pgsql_databases.txt"] = pgDBs.String()
	}
	// The planner reads grants from mysql_grants.txt. It treats mysql.sql as
	// a dump it cannot restore, while here the dumps are restored by the job.
	if d == cpanelReal && grants.Len() > 0 {
		f["mysql.sql"] = grants.String()
	}
	if d == cpanelPlanner && plannerGrants.Len() > 0 {
		f["mysql_grants.txt"] = plannerGrants.String()
	}
	if d == cpanelPlanner && plannerDBs.Len() > 0 {
		f["mysql_databases.txt"] = plannerDBs.String()
	}

	for _, t := range b.TLS {
		f["sslkeys/"+t.Domain+".key"] = t.KeyPEM
		f["sslcerts/"+t.Domain+".crt"] = t.CertPEM + t.ChainPEM
	}
	if len(b.Cron) > 0 {
		f["cron/"+acct] = strings.Join(b.Cron, "\n") + "\n"
	}
	if len(b.FTP) > 0 {
		var sb strings.Builder
		for _, a := range b.FTP {
			dir := "/home/" + acct
			if a.DirRel != "." && a.DirRel != "" {
				dir += "/" + a.DirRel
			}
			fmt.Fprintf(&sb, "%s:%s:0:0:%s:%s:/bin/ftpsh\n", a.Login, a.PasswordHash, acct, dir)
		}
		f["proftpdpasswd"] = sb.String()
	}
	if len(b.SSHKeys) > 0 {
		// cPanel keeps keys in the home; the planner reads ssh_keys.
		f["homedir/.ssh/authorized_keys"] = strings.Join(b.SSHKeys, "\n") + "\n"
		if d == cpanelPlanner {
			f["ssh_keys"] = f["homedir/.ssh/authorized_keys"]
		}
	}
	return f
}

var whmcsMarkers = []string{
	"/configuration.php", "/crons/cron.php", "/includes/whmcsfunctions.php",
	"/modules/servers/cpanel/cpanel.php", "/modules/servers/directadmin/directadmin.php",
}

// PlannerInputs prepares a read backup for the restore planner
// (migration.BuildDryRunPlan), whatever its original format.
func PlannerInputs(res *ReadResult) migration.ArchiveInputs {
	files := renderCPanelMeta(&res.Bundle, cpanelPlanner)
	// The planner looks at file names only to find WHMCS installations.
	var tree []string
	for _, p := range res.HomePaths {
		if len(tree) >= 1000 {
			break
		}
		for _, marker := range whmcsMarkers {
			if strings.HasSuffix(p, marker) {
				tree = append(tree, "homedir/"+p)
				break
			}
		}
	}
	sort.Strings(tree)
	var apps []migration.MigratedApp
	for _, a := range res.Bundle.Apps {
		apps = append(apps, migration.MigratedApp{Name: a.Name, Kind: a.Kind, Root: a.Root, Domain: a.Domain, Path: a.Path, Enabled: a.Enabled})
	}
	// What the reader could not carry over goes into the planner's report.
	b := &res.Bundle
	warnings := append([]string(nil), b.Warnings...)
	holds := append([]string(nil), b.Holds...)
	if b.PasswordHash == "" {
		warnings = append(warnings, note("the backup has no usable password for the account %s; it is created without one, so set a password after the move", b.Account))
	}
	for _, d := range b.Domains {
		if d.Kind == KindRedirect {
			warnings = append(warnings, note("%s redirects to %s on the old server; the restore adds it as an alias of %s, so set up the redirect again after the move", d.Name, d.RedirectTarget, b.PrimaryDomain))
		}
	}
	for _, db := range b.Databases {
		if db.Dump == "" {
			holds = append(holds, note("database %s is listed in the backup, but its data is not in it", db.Name))
		}
		// The planner's files separate fields with | and :.
		for _, u := range db.Users {
			if strings.ContainsAny(u.Name+u.Host+u.PasswordHash, "|\r\n") {
				holds = append(holds, note("the database user %q of %s cannot be passed to the restore: its name, host or password hash holds | or a line break", clip(u.Name), db.Name))
			}
		}
	}
	for _, f := range b.FTP {
		if strings.ContainsAny(f.Login+f.PasswordHash+f.DirRel, ":\r\n") {
			holds = append(holds, note("the FTP account %q cannot be passed to the restore: its login, folder or password hash holds : or a line break", clip(f.Login)))
		}
	}
	return migration.ArchiveInputs{
		Product:     "cpanel",
		VersionHint: string(res.Product),
		Files:       files,
		TreePaths:   tree,
		Apps:        apps,
		Sites:       res.Bundle.SiteNames(),
		MailFilters: res.Bundle.FilterAddresses(),
		GitRepos:    res.Bundle.RepoPaths(),
		Warnings:    warnings,
		Holds:       holds,
	}
}

// CheckVersion numbers the rules that find holds. Raise it whenever a reader,
// PlannerInputs or the planner finds a new kind of hold: backups checked
// under an older number must be checked again before they are restored. The
// agent keeps the same number (CHECK_VERSION in
// crates/coco-agent-core/src/account_backup.rs).
const CheckVersion = 2

// maxCheckHolds bounds the holds a check lists; HoldCount has them all.
const maxCheckHolds = 100

// Check is what stops a restore of a backup into Account: the reader's holds
// and the restore planner's, the same that hold an account in migrate
// -execute. The panel and the agent refuse a restore while it has holds.
type Check struct {
	Version   int      `json:"version"`
	Account   string   `json:"account"`
	HoldCount int      `json:"hold_count"`
	Holds     []string `json:"holds"`
}

// RestoreCheck checks a read backup for a restore into its account
// (ReadOptions.Account renames it). A backup the planner cannot plan at all
// is held too. The holds come from the archive, so they are cleaned and
// bounded like every note.
func RestoreCheck(res *ReadResult) Check {
	c := Check{Version: CheckVersion, Account: res.Bundle.Account, Holds: []string{}}
	var holds []string
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res), Account: res.Bundle.Account}, 0, 0, time.Now())
	if err != nil {
		holds = []string{"the restore cannot be planned: " + err.Error()}
	} else {
		holds = plan.Report.Holds
	}
	c.HoldCount = len(holds)
	for _, h := range holds {
		if len(c.Holds) == maxCheckHolds {
			break
		}
		c.Holds = append(c.Holds, CleanNote(h))
	}
	return c
}
