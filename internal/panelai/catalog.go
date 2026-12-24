package panelai

import (
	"fmt"
	"strings"
)

// The tools, in the order the model sees them. Keep the order and the
// texts stable: they are part of the prompt the provider caches.
//
// Left out on purpose, even with approval: passwords and logins, API
// tokens, login links, the terminal, commands in apps, deleting files for
// good, restoring or deleting backups, creating or terminating accounts,
// plans, and the server's own security, DNS, certificate and backup
// settings. The assistant tells the person where to do those.
var catalog = []Tool{
	// ---- Reading: accounts and resources ----
	{
		Name: "list_accounts", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/accounts",
		Description: "List the hosting accounts this login can see (an account's owner sees only their own) with " +
			"each one's main domain, other domains, plan, shell access and whether it is suspended. Call it " +
			"first when you need exact account or domain names.",
	},
	{
		Name: "get_usage", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/monitoring",
		Description: "Current resource use against the plan's limits for each account this login can see: disk " +
			"space and file count, database size, this month's traffic, memory, processes, CPU throttling and " +
			"containers. Use it for slow sites, 'disk full', 'over quota' and 'resource limit reached'.",
	},
	{
		Name: "get_usage_history", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/stats/resources",
		Account: NeedAccount, Params: []Param{
			{Name: "range", Type: "string", Enum: []string{"day", "week", "month"}, Desc: "How far back; day if left out."},
		},
		Description: "An account's CPU, memory, disk IO, processes, disk space, traffic and sent mail over the last " +
			"day, week or month, and which of its plan's limits it reached, when, what that means and what helps. " +
			"Use it to see when a slowdown or a spike started, and for 'resource limit reached' (error 508).",
	},
	{
		Name: "get_server_history", Kind: Read, Roles: ForAdmin, Method: "GET", Path: "/api/v1/stats/server",
		Params: []Param{
			{Name: "range", Type: "string", Enum: []string{"day", "week", "month"}, Desc: "How far back; day if left out."},
		},
		Description: "The server's load, CPU, memory, swap, network, processes, mail queue and fullest disk over " +
			"the last day, week or month.",
	},
	{
		Name: "list_processes", Kind: Read, Roles: ForAll, Feature: "processes", Method: "GET", Path: "/api/v1/system/processes",
		Account: MaybeAccount,
		Description: "The busiest running processes of an account (or, for admins, of the server) with their " +
			"memory and CPU use.",
	},
	{
		Name: "list_plans", Kind: Read, Roles: ForStaff, Method: "GET", Path: "/api/v1/plans",
		Description: "The hosting plans this login may use, with their limits and the features they leave out.",
	},
	// ---- Reading: sites, files and logs ----
	{
		Name: "get_site_settings", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/settings",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Desc: "The site's domain; the account's main domain if left out."},
		},
		Description: "Every setting of a site with its value, allowed values and default: PHP version and PHP " +
			"options (memory_limit, upload sizes, ...), document root, redirects and other web options, and the " +
			"account's file manager and SSH options. Read it before proposing change_site_settings.",
	},
	{
		Name: "get_web_protection", Kind: Read, Roles: ForAll, Feature: "web-settings", Method: "GET", Path: "/api/v1/web/settings",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Required: true, Desc: "The site's domain."},
		},
		Description: "A site's password-protected folders, hotlink protection, blocked IP addresses and custom " +
			"error pages. Check it when a site answers 401 or 403.",
	},
	{
		Name: "read_web_log", Kind: Read, Roles: ForAll, Feature: "logs", Method: "GET", Path: "/api/v1/logs",
		Account: NeedAccount, Params: []Param{
			{Name: "kind", Type: "string", Enum: []string{"error", "access", "php"}, Desc: "Which log; error if left out."},
			{Name: "lines", Type: "integer", Max: 500, Desc: "How many of the last lines; 200 if left out."},
		},
		Description: "The last lines of an account's web server error log, access log or PHP error log (lines " +
			"name their domain). Read the error log first for 500 errors, blank pages, 403 or 404 problems and " +
			"broken PHP.",
	},
	{
		Name: "get_visitor_stats", Kind: Read, Roles: ForAll, Feature: "logs", Method: "GET", Path: "/api/v1/stats",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Desc: "One domain; all of the account's if left out."},
			{Name: "days", Type: "integer", Max: 400, Desc: "How many days of history; the last two if left out."},
		},
		Description: "Visitor statistics from the server's logs: requests, visitors and bytes per day, top pages, " +
			"referring sites and status codes.",
	},
	{
		Name: "list_files", Kind: Read, Roles: ForAll, Feature: "files", Method: "GET", Path: "/api/v1/files",
		Account: NeedAccount, Fixed: map[string]any{"limit": "500"}, Params: []Param{
			{Name: "path", Type: "string", Max: 4096, Desc: "A folder relative to the home, such as public_html; the home if left out."},
			{Name: "hidden", Type: "boolean", Desc: "Also names that start with a dot, such as .htaccess."},
		},
		Description: "List a folder of the account's home: names, types, sizes, permissions and change times (at " +
			"most 500 entries).",
	},
	{
		Name: "read_file", Kind: Read, Roles: ForAll, Feature: "files", Method: "GET", Path: "/api/v1/files/read",
		Account: NeedAccount, Params: []Param{
			{Name: "path", Type: "string", Max: 4096, Required: true, Desc: "The file, relative to the home, such as public_html/.htaccess."},
			{Name: "offset", Type: "integer", Desc: "Where to start, in bytes; 0 if left out."},
		},
		Render: renderFile,
		Description: "Read a text file of the account, such as .htaccess, wp-config.php, a PHP file or a log in the " +
			"home. Shows up to 32 KiB from offset; call again with the next offset for more. Passwords and " +
			"keys are masked as [redacted], and files that hold only secrets are not shown.",
	},
	{
		Name: "search_files", Kind: Read, Roles: ForAll, Feature: "files", Method: "GET", Path: "/api/v1/files/search",
		Account: NeedAccount, Wait: 25, Params: []Param{
			{Name: "path", Type: "string", Max: 4096, Desc: "The folder to search; the home if left out."},
			{Name: "name", Type: "string", Max: 255, Desc: "Part of a file name, or a pattern with * and ?."},
			{Name: "content", Type: "string", Max: 1000, Desc: "Text to look for inside files."},
			{Name: "limit", Type: "integer", Max: 500, Desc: "Most results; 100 if left out."},
		},
		Description: "Find files by name and, with content, by text inside them.",
	},
	{
		Name: "get_disk_usage", Kind: Read, Roles: ForAll, Feature: "files", Method: "GET", Path: "/api/v1/files/usage",
		Account: NeedAccount, Wait: 25, Params: []Param{
			{Name: "path", Type: "string", Max: 4096, Desc: "The folder; the home if left out."},
		},
		Description: "What takes the space in a folder, biggest first. Use it when the disk is full.",
	},
	{
		Name: "check_file_job", Kind: Read, Roles: ForAll, Feature: "files", Method: "GET", Path: "/api/v1/files/jobs/{id}",
		Account: NeedAccount, Wait: 20, Params: []Param{
			{Name: "id", Type: "string", Max: 64, Required: true, Desc: "The job's id from an earlier answer."},
		},
		Description: "The result of a file search, disk usage scan or file operation that was still running.",
	},
	// ---- Reading: domains, DNS, certificates ----
	{
		Name: "list_dns_records", Kind: Read, Roles: ForAll, Feature: "dns", Method: "GET", Path: "/api/v1/dns/records",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Required: true, Desc: "The zone's domain."},
		},
		Description: "The records of a domain's DNS zone as the name server serves them, each with the id that " +
			"change_dns_record needs.",
	},
	{
		Name: "get_dnssec", Kind: Read, Roles: ForAll, Feature: "dns", Method: "GET", Path: "/api/v1/dns/dnssec",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Required: true, Desc: "The zone's domain."},
		},
		Description: "Whether DNSSEC signs a domain's zone, the DS records for the registrar, and whether the " +
			"registrar publishes them (a mismatch makes the domain unreachable).",
	},
	{
		Name: "list_certificates", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/ssl",
		Account: NeedAccount,
		Description: "The SSL certificates of an account's domains: names covered, authority, expiry, renewal " +
			"state and the last error. Use it for certificate warnings and HTTPS problems.",
	},
	// ---- Reading: mail ----
	{
		Name: "get_mail_overview", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/email/overview",
		Params: []Param{
			{Name: "account", Type: "string", Max: 64, Desc: "Only this account's mail (resellers and admins)."},
			{Name: "domain", Type: "string", Max: 253, Desc: "Only this domain's mail."},
			{Name: "direction", Type: "string", Enum: []string{"inbound", "outbound"}, Desc: "Only mail in or out."},
			{Name: "status", Type: "string", Max: 32, Desc: "Only messages with this status, such as delivered, deferred, bounced or quarantined."},
			{Name: "q", Type: "string", Max: 256, Desc: "Text to look for in senders, recipients and subjects."},
		},
		Description: "Mailboxes, forwarders, spam settings and the latest 100 messages of the mail log with their " +
			"delivery status, spam score and the remote server's reply.",
	},
	{
		Name: "diagnose_mail", Kind: Read, Roles: ForAll, Method: "POST", Path: "/api/v1/email/doctor",
		Params: []Param{
			{Name: "address", Type: "string", Max: 254, Required: true, Desc: "The mailbox address with the problem."},
			{Name: "problem", Type: "string", Enum: []string{"send", "receive"}, Required: true, Desc: "Whether sending or receiving fails."},
			{Name: "other", Type: "string", Max: 254, Desc: "The other side's address or domain, if known."},
			{Name: "hours", Type: "integer", Max: 72, Desc: "How many hours of logs to read; 24 if left out."},
		},
		Description: "The Mail Doctor: finds why a mailbox cannot send or receive. It checks DNS records, delivery " +
			"attempts and the remote servers' replies, spam scores, failed logins, bans and the quota. It changes " +
			"nothing.",
	},
	// ---- Reading: cron, databases, logins, apps, backups ----
	{
		Name: "list_cron_jobs", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/cron", Account: NeedAccount,
		Description: "An account's cron jobs: schedule, command, when each last ran, how it ended and when it " +
			"runs next.",
	},
	{
		Name: "get_cron_log", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/cron/log", Account: NeedAccount,
		Params: []Param{
			{Name: "name", Type: "string", Max: 128, Required: true, Desc: "The job's name from list_cron_jobs."},
		},
		Description: "What a cron job printed on its latest runs. Use it when a job fails or seems to do nothing.",
	},
	{
		Name: "list_databases", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/databases", Account: NeedAccount,
		Description: "An account's MariaDB and PostgreSQL databases and database users with sizes and remote " +
			"hosts. Passwords are never shown.",
	},
	{
		Name: "list_ftp_logins", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/ftp", Account: NeedAccount,
		Description: "An account's FTP logins with their folders and quotas.",
	},
	{
		Name: "list_ssh_keys", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/ssh-keys", Account: NeedAccount,
		Description: "The SSH public keys that may log in to an account, and its shell access.",
	},
	{
		Name: "list_apps", Kind: Read, Roles: ForAll, Feature: "apps", Method: "GET", Path: "/api/v1/apps", Account: NeedAccount,
		Description: "An account's Node.js, Python, Rust, Laravel, static and container apps with their state, why " +
			"one does not run, restarts, address and resource use.",
	},
	{
		Name: "get_app_logs", Kind: Read, Roles: ForAll, Feature: "apps", Method: "GET", Path: "/api/v1/apps/logs",
		Account: NeedAccount, Params: []Param{
			{Name: "name", Type: "string", Max: 128, Required: true, Desc: "The app's name from list_apps."},
		},
		Description: "The last 200 log lines of an app's services (and Laravel's own log). Use it when an app does " +
			"not start or answers with errors.",
	},
	{
		Name: "list_wordpress", Kind: Read, Roles: ForAll, Feature: "wordpress", Method: "GET", Path: "/api/v1/wordpress",
		Account: NeedAccount,
		Description: "An account's WordPress sites with their domain, folder, version and address, and whether a " +
			"WordPress task runs.",
	},
	{
		Name: "get_wordpress_site", Kind: Read, Roles: ForAll, Feature: "wordpress", Method: "GET", Path: "/api/v1/wordpress/site",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Required: true, Desc: "The site's domain from list_wordpress."},
			{Name: "path", Type: "string", Max: 129, Desc: "Its folder from list_wordpress, if it has one."},
		},
		Description: "What one WordPress site says about itself: its plugins and themes with versions and waiting " +
			"updates, automatic updates, maintenance mode, or the error that keeps it from starting.",
	},
	{
		Name: "get_wordpress_task", Kind: Read, Roles: ForAll, Feature: "wordpress", Method: "GET", Path: "/api/v1/wordpress/task",
		Account:     NeedAccount,
		Description: "Whether an account's WordPress task runs, how the last one ended and the end of its log.",
	},
	{
		Name: "list_backups", Kind: Read, Roles: ForAll, Feature: "backups", Method: "GET", Path: "/api/v1/backups",
		Account:     NeedAccount,
		Description: "An account's backups with their dates, formats, sizes and states.",
	},
	// ---- Reading: security and health ----
	{
		Name: "get_security_overview", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/security/overview",
		Account: MaybeAccount,
		Description: "Blocked attacks, bans, malware scan results, the web application firewall's mode and PHP " +
			"protection, for an account (or, for admins, the whole server).",
	},
	{
		Name: "list_security_incidents", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/security/incidents",
		Account: MaybeAccount, Params: []Param{
			{Name: "limit", Type: "integer", Max: 200, Desc: "Most incidents; the panel's default if left out."},
		},
		Description: "The latest security incidents (brute-force attempts, bans, malware, blocked requests) of an " +
			"account (or, for admins, the whole server).",
	},
	{
		Name: "check_my_ip", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/security/my-ip",
		Description: "Whether the address this person uses right now is blocked by the brute-force protection, and " +
			"why. Use it when they cannot log in to mail, FTP, SSH or a site's admin page.",
	},
	{
		Name: "list_alerts", Kind: Read, Roles: ForAll, Method: "GET", Path: "/api/v1/alerts", Account: MaybeAccount,
		Description: "Open problems the panel's checks found (disk, quotas, services, certificates, backups, mail, " +
			"blocklists) and those solved lately, for an account (or, for admins, the server).",
	},
	{
		Name: "list_services", Kind: Read, Roles: ForAdmin, Method: "GET", Path: "/api/v1/system/services",
		Description: "The state of the server's hosting services: web servers, PHP, mail, DNS, databases, FTP and " +
			"the panel's own.",
	},
	{
		Name: "read_service_log", Kind: Read, Roles: ForAdmin, Method: "GET", Path: "/api/v1/system/services/logs",
		Params: []Param{
			{Name: "unit", Type: "string", Max: 128, Required: true, Desc: "The service's unit from list_services."},
			{Name: "lines", Type: "integer", Max: 500, Desc: "How many of the last lines."},
		},
		Description: "The latest log lines of one of the server's services.",
	},
	{
		Name: "read_audit_log", Kind: Read, Roles: ForAdmin, Method: "GET", Path: "/api/v1/audit",
		Description: "The latest 100 entries of the panel's audit log: who did what, from where, and whether it " +
			"worked.",
	},

	// ---- Changes: each runs only after the person approves it ----
	{
		Name: "edit_file", Kind: Change, Roles: ForAll, Feature: "files", Method: "POST", Path: "/api/v1/files/write",
		Account: NeedAccount, Params: []Param{
			{Name: "path", Type: "string", Max: 4096, Required: true, Desc: "The file, relative to the home."},
			{Name: "old_text", Type: "text", Max: 64 << 10, Required: true, Desc: "Text that occurs exactly once in the file, copied exactly."},
			{Name: "new_text", Type: "text", Max: 64 << 10, Required: true, Desc: "What replaces it."},
		},
		Prepare: prepareEdit,
		Summary: func(in Input) string { return "Edit the file " + in.Str("path") },
		Description: "Change one part of a text file: old_text, which must occur exactly once, becomes new_text. " +
			"Prefer it to write_file for existing files. Read the file first. It fails if the file changed in " +
			"the meantime.",
	},
	{
		Name: "write_file", Kind: Change, Roles: ForAll, Feature: "files", Method: "POST", Path: "/api/v1/files/write",
		Account: NeedAccount, Params: []Param{
			{Name: "path", Type: "string", Max: 4096, Required: true, Desc: "The file, relative to the home."},
			{Name: "content", Type: "text", Max: 256 << 10, Required: true, Desc: "The whole new content."},
		},
		Prepare: prepareWrite,
		Summary: func(in Input) string { return "Write the file " + in.Str("path") },
		Description: "Create a text file, or replace a whole file with new content. The folders above it are made " +
			"when missing.",
	},
	{
		Name: "file_action", Kind: Change, Roles: ForAll, Feature: "files", Method: "POST", Path: "/api/v1/files/action",
		Account: NeedAccount, Wait: 25, Fixed: map[string]any{"permanent": false}, Params: []Param{
			{Name: "op", Type: "string", Required: true,
				Enum: []string{"mkdir", "rename", "copy", "move", "delete", "chmod", "fix-permissions", "compress", "extract"},
				Desc: "mkdir (path), rename (path and name), copy or move (paths and to), delete (paths; to the trash), " +
					"chmod (paths, mode, recursive), fix-permissions (paths: 0644 files, 0755 folders), compress " +
					"(paths, to: the archive, format), extract (path: the archive, to: a folder)."},
			{Name: "path", Type: "string", Max: 4096, Desc: "One file or folder."},
			{Name: "paths", Type: "strings", Max: 100, Desc: "Several files or folders."},
			{Name: "to", Type: "string", Max: 4096, Desc: "Where to copy, move, compress or extract to."},
			{Name: "name", Type: "string", Max: 255, Desc: "The new name for rename."},
			{Name: "mode", Type: "string", Max: 4, Desc: "Octal permissions such as 0644 or 0755."},
			{Name: "recursive", Type: "boolean", Desc: "chmod the folders' contents too."},
			{Name: "format", Type: "string", Enum: []string{"zip", "tar", "tar.gz", "tar.zst"}, Desc: "The archive's format."},
		},
		Summary: summarizeFileAction,
		Description: "Make a folder, or rename, copy, move, delete (to the trash, which can be undone), change the " +
			"permissions of, compress or extract files.",
	},
	{
		Name: "change_site_settings", Kind: Change, Roles: ForAll, Method: "POST", Path: "/api/v1/settings",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Desc: "The site's domain; the main one if left out; * for every site."},
			{Name: "set", Type: "pairs", Max: 30, Desc: "Settings to change, by the names get_site_settings shows."},
			{Name: "reset", Type: "strings", Max: 30, Desc: "Settings to put back to their default."},
		},
		Summary: summarizeSettings,
		Description: "Change a site's settings, such as the PHP version, PHP options or document root, by the names " +
			"and allowed values get_site_settings shows.",
	},
	{
		Name: "change_dns_record", Kind: Change, Roles: ForAll, Feature: "dns", Method: "POST", Path: "/api/v1/dns/records",
		Account: NeedAccount, Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Required: true, Desc: "The zone's domain."},
			{Name: "op", Type: "string", Enum: []string{"add", "change", "delete"}, Required: true, Desc: "What to do."},
			{Name: "id", Type: "string", Max: 256, Desc: "The record's id from list_dns_records (change and delete)."},
			{Name: "name", Type: "string", Max: 253, Desc: "The record's name, such as www or @."},
			{Name: "type", Type: "string", Max: 16, Desc: "A, AAAA, CNAME, MX, TXT, SRV, CAA, ..."},
			{Name: "ttl", Type: "integer", Max: 604800, Desc: "Seconds."},
			{Name: "value", Type: "string", Max: 4096, Desc: "The record's value."},
			{Name: "priority", Type: "integer", Max: 65535, Desc: "For MX and SRV."},
		},
		Summary:     summarizeDNS,
		Description: "Add, change or delete one DNS record of a domain's zone. A change keeps what is left out.",
	},
	{
		Name: "change_cron_job", Kind: Change, Roles: ForAll, Method: "POST", Path: "/api/v1/cron", Account: NeedAccount,
		Params: []Param{
			{Name: "op", Type: "string", Enum: []string{"add", "change", "delete", "run"}, Required: true, Desc: "run starts the job now."},
			{Name: "name", Type: "string", Max: 128, Desc: "The job's name (may be left out when adding)."},
			{Name: "schedule", Type: "string", Max: 128, Desc: "A crontab schedule such as */15 * * * *."},
			{Name: "command", Type: "string", Max: 4096, Desc: "The command, as in a crontab line."},
			{Name: "rename", Type: "string", Max: 128, Desc: "A new name (change)."},
		},
		Summary: summarizeCron,
		Description: "Add, change, delete or run now one of an account's cron jobs. Commands run as the account's " +
			"own user.",
	},
	{
		Name: "app_action", Kind: Change, Roles: ForAll, Feature: "apps", Method: "POST", Path: "/api/v1/apps/action",
		Account: NeedAccount, Params: []Param{
			{Name: "name", Type: "string", Max: 128, Required: true, Desc: "The app's name from list_apps."},
			{Name: "action", Type: "string", Enum: []string{"start", "stop", "restart", "install"}, Required: true,
				Desc: "install fetches the dependencies and builds the app, then restarts it."},
		},
		Summary: func(in Input) string {
			return fmt.Sprintf("%s the app %s", capital(in.Str("action")), in.Str("name"))
		},
		Description: "Start, stop, restart or install (fetch dependencies, build, restart) one of an account's apps.",
	},
	{
		Name: "issue_certificate", Kind: Change, Roles: ForAll, Method: "POST", Path: "/api/v1/ssl/issue", Account: NeedAccount,
		Params: []Param{
			{Name: "domain", Type: "string", Max: 253, Required: true, Desc: "The domain."},
			{Name: "wildcard", Type: "boolean", Desc: "Also *.domain (needs the zone on this server)."},
		},
		Summary:     func(in Input) string { return "Get a new SSL certificate for " + in.Str("domain") },
		Description: "Get a free SSL certificate for a domain now, instead of waiting for the automatic renewal.",
	},
	{
		Name: "start_backup", Kind: Change, Roles: ForAll, Feature: "backups", Method: "POST", Path: "/api/v1/backups",
		Account: NeedAccount, Params: []Param{
			{Name: "format", Type: "string", Enum: []string{"coco", "cpanel", "directadmin", "hestia", "cyberpanel"}, Required: true,
				Desc: "coco unless the person wants a cPanel, DirectAdmin, HestiaCP or CyberPanel archive."},
		},
		Summary:     func(in Input) string { return "Make a backup of the account (" + in.Str("format") + " format)" },
		Description: "Make a new backup of an account now.",
	},
	{
		Name: "start_malware_scan", Kind: Change, Roles: ForAll, Method: "POST", Path: "/api/v1/security/malware/scan",
		Account: NeedAccount,
		Summary: func(Input) string { return "Scan the account's files for malware" },
		Description: "Scan an account's files for web shells and injected code now. Results show in " +
			"get_security_overview when it is done.",
	},
	{
		Name: "change_mail_senders", Kind: Change, Roles: ForAll, Method: "POST", Path: "/api/v1/email/senders",
		Account: NeedAccount, Params: []Param{
			{Name: "list", Type: "string", Enum: []string{"block", "allow"}, Required: true, Desc: "Which list."},
			{Name: "add", Type: "strings", Max: 50, Desc: "Addresses, @domain or domain to add."},
			{Name: "remove", Type: "strings", Max: 50, Desc: "Entries to take off."},
		},
		Summary:     summarizeSenders,
		Description: "Block or allow senders for an account's mail. Adding to one list takes the sender off the other.",
	},
	{
		Name: "lift_my_block", Kind: Change, Roles: ForAll, Method: "POST", Path: "/api/v1/security/lift",
		Summary:     func(Input) string { return "Lift the block on the address you are using now" },
		Description: "Lift the brute-force block on the address this person is using right now.",
	},
	{
		Name: "kill_process", Kind: Change, Roles: ForAll, Feature: "processes", Method: "POST", Path: "/api/v1/system/processes/kill",
		Account: MaybeAccount, Params: []Param{
			{Name: "pid", Type: "integer", Required: true, Max: 1 << 22, Desc: "The process id from list_processes."},
		},
		Summary:     func(in Input) string { n, _ := in.Int("pid"); return fmt.Sprintf("Stop the process %d", n) },
		Description: "Stop a stuck process of an account (admins: any hosting process).",
	},
	{
		Name: "account_action", Kind: Change, Roles: ForStaff, Method: "POST", Path: "/api/v1/accounts/action",
		Account: NeedAccount, Params: []Param{
			{Name: "action", Type: "string", Enum: []string{"suspend", "resume"}, Required: true, Desc: "What to do."},
			{Name: "reason", Type: "string", Max: 256, Desc: "Why (suspend)."},
		},
		Summary: func(in Input) string {
			if in.Str("action") == "suspend" {
				return "Suspend the account " + in.Str(AccountParam)
			}
			return "Resume the account " + in.Str(AccountParam)
		},
		Description: "Suspend an account (its sites, mail and logins stop) or resume it.",
	},
	{
		Name: "service_action", Kind: Change, Roles: ForAdmin, Method: "POST", Path: "/api/v1/system/services",
		Params: []Param{
			{Name: "unit", Type: "string", Max: 128, Required: true, Desc: "The service's unit from list_services."},
			{Name: "action", Type: "string", Enum: []string{"start", "restart", "reload"}, Required: true, Desc: "What to do."},
		},
		Summary:     func(in Input) string { return capital(in.Str("action")) + " the service " + in.Str("unit") },
		Description: "Start, restart or reload one of the server's services.",
	},
	{
		Name: "block_ip", Kind: Change, Roles: ForAdmin, Method: "POST", Path: "/api/v1/security/ban",
		Params: []Param{
			{Name: "ip", Type: "string", Max: 64, Required: true, Desc: "The address to block."},
			{Name: "secs", Type: "integer", Max: 30 * 86400, Desc: "For how long, in seconds."},
		},
		Summary: func(in Input) string {
			if n, ok := in.Int("secs"); ok && n > 0 {
				return fmt.Sprintf("Block %s for %d seconds", in.Str("ip"), n)
			}
			return "Block " + in.Str("ip")
		},
		Description: "Block an attacking address on the server's firewall.",
	},
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func summarizeFileAction(in Input) string {
	what := in.Str("path")
	if l := in.Strings("paths"); len(l) > 0 {
		what = strings.Join(l, ", ")
		if len(l) > 3 {
			what = fmt.Sprintf("%s and %d more", strings.Join(l[:3], ", "), len(l)-3)
		}
	}
	switch op := in.Str("op"); op {
	case "mkdir":
		return "Make the folder " + what
	case "rename":
		return "Rename " + what + " to " + in.Str("name")
	case "copy", "move":
		return capital(op) + " " + what + " to " + in.Str("to")
	case "delete":
		return "Move " + what + " to the trash"
	case "chmod":
		s := "Set the permissions of " + what + " to " + in.Str("mode")
		if in.Bool("recursive") {
			s += ", with everything inside"
		}
		return s
	case "fix-permissions":
		return "Reset the permissions of " + what + " (files 0644, folders 0755)"
	case "compress":
		return "Compress " + what + " into " + in.Str("to")
	case "extract":
		return "Extract " + what + " into " + in.Str("to")
	default:
		return op + " " + what
	}
}

func summarizeSettings(in Input) string {
	var parts []string
	if l, ok := in["set"].([]Pair); ok {
		for _, p := range l {
			parts = append(parts, fmt.Sprintf("%s = %v", p.Name, p.Value))
		}
	}
	for _, n := range in.Strings("reset") {
		parts = append(parts, n+" back to its default")
	}
	dom := in.Str("domain")
	switch dom {
	case "":
		dom = "the main site"
	case "*":
		dom = "every site"
	}
	return "Change the settings of " + dom + ": " + strings.Join(parts, "; ")
}

func summarizeDNS(in Input) string {
	rec := strings.TrimSpace(fmt.Sprintf("%s %s %s", in.Str("name"), in.Str("type"), in.Str("value")))
	if p, ok := in.Int("priority"); ok {
		rec += fmt.Sprintf(" (priority %d)", p)
	}
	if t, ok := in.Int("ttl"); ok {
		rec += fmt.Sprintf(" (TTL %d)", t)
	}
	switch in.Str("op") {
	case "add":
		return "Add the DNS record " + rec + " to " + in.Str("domain")
	case "change":
		return "Change the DNS record " + in.Str("id") + " of " + in.Str("domain") + " to " + rec
	default:
		return "Delete the DNS record " + in.Str("id") + " of " + in.Str("domain")
	}
}

func summarizeCron(in Input) string {
	switch in.Str("op") {
	case "add":
		return fmt.Sprintf("Add a cron job (%s) that runs: %s", in.Str("schedule"), in.Str("command"))
	case "change":
		s := "Change the cron job " + in.Str("name")
		if v := in.Str("schedule"); v != "" {
			s += "; schedule: " + v
		}
		if v := in.Str("command"); v != "" {
			s += "; command: " + v
		}
		if v := in.Str("rename"); v != "" {
			s += "; new name: " + v
		}
		return s
	case "delete":
		return "Delete the cron job " + in.Str("name")
	default:
		return "Run the cron job " + in.Str("name") + " now"
	}
}

func summarizeSenders(in Input) string {
	var parts []string
	if l := in.Strings("add"); len(l) > 0 {
		parts = append(parts, "add "+strings.Join(l, ", "))
	}
	if l := in.Strings("remove"); len(l) > 0 {
		parts = append(parts, "remove "+strings.Join(l, ", "))
	}
	return "Mail " + in.Str("list") + " list: " + strings.Join(parts, "; ")
}

// Lookup finds a tool by name.
func Lookup(name string) *Tool {
	for i := range catalog {
		if catalog[i].Name == name {
			return &catalog[i]
		}
	}
	return nil
}

// Available says whether a login with this role and access level, whose
// plan leaves out these features, may use the tool. Admins and resellers
// are never held back by plan features: they manage those parts for the
// account.
func (t *Tool) Available(role Roles, access string, disabled []string) bool {
	if t.Roles&role == 0 || access == AccessOff || access == "" {
		return false
	}
	if t.Kind == Change && access != AccessChange {
		return false
	}
	if role == ForUser && t.Feature != "" {
		for _, f := range disabled {
			if f == t.Feature {
				return false
			}
		}
	}
	return true
}

// ToolsFor is every tool a login may use, in catalog order.
func ToolsFor(role Roles, access string, disabled []string) []*Tool {
	var out []*Tool
	for i := range catalog {
		if catalog[i].Available(role, access, disabled) {
			out = append(out, &catalog[i])
		}
	}
	return out
}

// Endpoints is every method and path some tool calls, for the panel's
// last check on what an assistant's request may reach.
func Endpoints() map[string]bool {
	out := map[string]bool{}
	for _, t := range catalog {
		p := t.Path
		if i := strings.IndexByte(p, '{'); i >= 0 {
			p = p[:i] + "*"
		}
		out[t.Method+" "+p] = true
	}
	return out
}

// EndpointAllowed reports whether a request of the assistant goes to one
// of the tools' endpoints.
func EndpointAllowed(endpoints map[string]bool, method, path string) bool {
	if endpoints[method+" "+path] {
		return true
	}
	if i := strings.LastIndexByte(path, '/'); i > 0 {
		return endpoints[method+" "+path[:i+1]+"*"]
	}
	return false
}
