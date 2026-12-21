package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelapi"
	"github.com/coco-panel/cocopanel/internal/panelauth"
	"github.com/coco-panel/cocopanel/internal/remotemig"
)

const migrateUsage = `coco-panel migrate: move accounts to this CocoPanel server.

Run it on the NEW server as the panel user. The old server keeps serving and
is not changed; nothing changes here either until you add -execute.

  # 1. See the accounts on the old server
  sudo -u coco-panel coco-panel migrate -from cpanel -host OLD -key KEY -host-key SHA256:... -list
  # 2. Copy and check (dry run): prints what will move and what cannot
  sudo -u coco-panel coco-panel migrate -from cpanel -host OLD -key KEY -host-key SHA256:...
  # 3. Create the accounts and restore them
  sudo -u coco-panel coco-panel migrate ... -execute
  # 4. Just before switching DNS: copy recent changes again
  sudo -u coco-panel coco-panel migrate ... -execute -resync

  # Backup files already on this server (cPanel, DirectAdmin, Hestia, CyberPanel,
  # Plesk, aaPanel, CWP, CocoPanel)
  sudo -u coco-panel coco-panel migrate -from local -dir /path/to/backups [-execute]

Flags:
`

var runNameRe = regexp.MustCompile(`[^a-z0-9]+`)

func runMigrate(args []string, out, logw io.Writer, stdin io.Reader) error {
	f := flag.NewFlagSet("migrate", flag.ContinueOnError)
	f.SetOutput(logw)
	f.Usage = func() { fmt.Fprint(logw, migrateUsage); f.PrintDefaults() }
	from := f.String("from", "", "cpanel, directadmin or local")
	host := f.String("host", "", "old server (name or IP)")
	port := f.Int("port", 22, "old server SSH port")
	user := f.String("user", "root", "SSH user on the old server (cPanel and DirectAdmin need root)")
	key := f.String("key", "", "SSH private key for the old server")
	pwStdin := f.Bool("password-stdin", false, "read the SSH password from standard input instead of using a key")
	hostKey := f.String("host-key", "", "the old server's SSH host key fingerprint (SHA256:...)")
	knownHosts := f.String("known-hosts", "", "known_hosts file that lists the old server")
	remoteTmp := f.String("remote-tmp", "", "folder on the old server for its temporary backup files (default /home or /home/admin)")
	dir := f.String("dir", "", "with -from local: folder holding the backup files")
	accounts := f.String("accounts", "", "comma-separated accounts (default: all)")
	list := f.Bool("list", false, "only list the old server's accounts")
	execute := f.Bool("execute", false, "create and restore accounts (without it, nothing changes)")
	resync := f.Bool("resync", false, "copy files, mail and databases again for accounts already migrated")
	owner := f.String("owner", "root", "CocoPanel owner (reseller) of new accounts")
	plan := f.String("plan", "", "CocoPanel plan for new accounts (default: the planner's choice)")
	php := f.String("php", "", "PHP version when the old server does not say")
	ipv4 := f.String("new-ipv4", "", "this server's IPv4: rewrites the old IP in copied DNS zones")
	ipv6 := f.String("new-ipv6", "", "this server's IPv6: rewrites the old IP in copied DNS zones")
	sourceIP := f.String("source-ip", "", "old web server IP for fallback HTTPS checks without DNS changes")
	previewIP := f.String("preview-ip", "", "destination web server IP for HTTPS checks without DNS changes")
	runID := f.String("run", "", "run name; use the same one for the dry run, -execute and -resync (default: from the host)")
	asJSON := f.Bool("json", false, "print the report as JSON")
	stateDir := f.String("state", "/var/lib/coco-panel", "private panel state directory")
	incoming := f.String("incoming", "/var/backups/coco-incoming", "the agent's incoming backup folder")
	agentSocket := f.String("agent-socket", "/run/coco-agent.sock", "root agent Unix socket path")
	identityDir := f.String("identity-dir", "/var/lib/coco-account-id", "coco-account-id state directory")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	for _, addr := range []string{*sourceIP, *previewIP} {
		if addr != "" {
			ip, err := netip.ParseAddr(addr)
			if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
				return errors.New("source-ip and preview-ip require individual IPv4 or IPv6 addresses")
			}
		}
	}
	if *from != "cpanel" && *from != "directadmin" && *from != "local" {
		f.Usage()
		return errors.New("choose -from cpanel, directadmin or local")
	}
	logf := func(format string, a ...any) { fmt.Fprintf(logw, "==> "+format+"\n", a...) }

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var src remotemig.Source
	if *from != "local" {
		if *host == "" {
			return errors.New("give the old server with -host")
		}
		cfg := remotemig.SSHConfig{Host: *host, Port: *port, User: *user, KeyFile: *key, HostKey: *hostKey, KnownHosts: *knownHosts}
		if *pwStdin {
			line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
			if err != nil && err != io.EOF {
				return err
			}
			cfg.Password = strings.TrimRight(line, "\r\n")
		}
		conn, err := remotemig.Dial(ctx, cfg)
		if err != nil {
			return err
		}
		defer conn.Close()
		if *from == "cpanel" {
			src = &remotemig.CPanel{SSH: conn, TempBase: *remoteTmp}
		} else {
			src = &remotemig.DirectAdmin{SSH: conn, TempBase: *remoteTmp}
		}
		if *list {
			return listAccounts(ctx, src, out, *asJSON)
		}
	} else if *dir == "" {
		return errors.New("give the folder with the backup files with -dir")
	}

	if *runID == "" {
		*runID = "local"
		if *from != "local" {
			*runID = strings.Trim(runNameRe.ReplaceAllString(strings.ToLower(*host), "-"), "-")
			if len(*runID) > 31 {
				*runID = (*runID)[:31]
			}
		}
	}
	store, err := panelauth.Open(*stateDir)
	if err != nil {
		return err
	}
	defer store.Close()
	opt := remotemig.Options{
		Incoming: *incoming, StateDir: filepath.Join(*stateDir, "migrate"), RunID: *runID,
		Execute: *execute, Resync: *resync, Owner: *owner, TargetPlan: *plan, DefaultPHP: *php,
		NewIPv4: *ipv4, NewIPv6: *ipv6, Registry: store, Log: logf,
		SourceIP: *sourceIP, PreviewIP: *previewIP,
		Agent: func(ctx context.Context, req any) (agentclient.Response, error) {
			return agentclient.Apply(ctx, *agentSocket, req)
		},
		Reserve: func(ctx context.Context, owner, account string) (uint32, uint32, error) {
			return agentclient.ReserveIdentity(ctx, *identityDir, owner, account)
		},
		SenderLists: func(ctx context.Context, account string, allow, block []string) error {
			acct, err := store.GetManagedAccount(ctx, account)
			if err != nil {
				return err
			}
			_, err = panelapi.SetSenderLists(ctx, store, func(ctx context.Context, req any) (agentclient.Response, error) {
				return agentclient.Apply(ctx, *agentSocket, req)
			}, &acct, allow, block)
			return err
		},
		Settings: func(ctx context.Context, account string, set acctbackup.Settings) ([]string, error) {
			results, err := panelapi.RestoreSettings(ctx, store, func(ctx context.Context, req any) (agentclient.Response, error) {
				return agentclient.Apply(ctx, *agentSocket, req)
			}, account, set)
			return settingNotes(results), err
		},
		Images: func(ctx context.Context, account string, apps []string) []string {
			return panelapi.FetchImagesAndWait(ctx, store, func(ctx context.Context, req any) (agentclient.Response, error) {
				return agentclient.Apply(ctx, *agentSocket, req)
			}, account, apps, 30*time.Minute, 3*time.Second)
		},
		// The panel then watches the zone's DS and rolls its keys.
		DNSSECSigned: func(ctx context.Context, account, domain string) {
			if err := store.EnsureDNSSECRollover(ctx, domain, account, time.Now()); err != nil {
				logf("%s: the panel does not follow the key rollovers of %s: %v", account, domain, err)
			}
		},
		Audit: func(action, target, status string) {
			_ = store.AppendAudit(context.Background(), "cli-migrate", panelauth.RoleAdmin, action, target, "local", status)
		},
	}
	for _, a := range strings.Split(*accounts, ",") {
		if a = strings.TrimSpace(a); a != "" {
			opt.Accounts = append(opt.Accounts, a)
		}
	}
	if !*execute {
		logf("dry run: copying and checking only; nothing changes on this server")
	}
	var reports []remotemig.AccountReport
	if src != nil {
		reports, err = remotemig.RunRemote(ctx, src, opt)
	} else {
		reports, err = remotemig.RunLocal(ctx, *dir, opt)
	}
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			return err
		}
	} else {
		printReports(out, reports, *execute)
	}
	for _, r := range reports {
		if r.State == "failed" || r.State == "held" {
			return errors.New("some accounts did not move; see the report")
		}
	}
	return nil
}

// settingWords says what each part of a restore of settings
// (panelapi.SettingParts) holds, for the report.
var settingWords = map[string]string{"sites": "settings of sites", "protection": "folder passwords and protection of sites",
	"senders": "the spam filter's allowed and blocked senders", "filters": "filters of mailboxes", "apps": "apps",
	"git": "Git repositories", "webdisk": "Web Disk logins", "files": "file manager preferences"}

// settingNotes is a report of settings: how many of each part were put back,
// and by name what was not, or not completely.
func settingNotes(results []panelapi.SettingRestore) []string {
	what := settingWords
	var parts, notes []string
	count := map[string]int{}
	for _, r := range results {
		if r.Restored {
			if count[r.Part]++; count[r.Part] == 1 {
				parts = append(parts, r.Part)
			}
		}
		if r.Error != "" || r.Note != "" {
			notes = append(notes, fmt.Sprintf("%s, %s: %s", what[r.Part], r.Name, cmp.Or(r.Error, r.Note)))
		}
	}
	for i, p := range parts {
		parts[i] = fmt.Sprintf("%s: %d put back", what[p], count[p])
	}
	return append(parts, notes...)
}

func listAccounts(ctx context.Context, src remotemig.Source, out io.Writer, asJSON bool) error {
	ver, err := src.Version(ctx)
	if err != nil {
		return err
	}
	accts, err := src.Accounts(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"panel": src.Name(), "version": ver, "accounts": accts})
	}
	fmt.Fprintf(out, "%s %s, %d accounts\n", src.Name(), ver, len(accts))
	tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ACCOUNT\tDOMAIN\tOWNER\tDISK MiB\tSUSPENDED")
	for _, a := range accts {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%v\n", a.User, a.Domain, a.Owner, a.DiskMiB, a.Suspended)
	}
	return tw.Flush()
}

func printReports(out io.Writer, reports []remotemig.AccountReport, executed bool) {
	tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ACCOUNT\tRESULT\tDETAILS")
	for _, r := range reports {
		detail := r.Error
		if detail == "" && r.Report != nil {
			detail = fmt.Sprintf("%d domains, %d mailboxes, %d databases", len(r.Report.Domains), r.Report.MailboxesPreserved, len(r.Report.Databases))
			if n := len(r.Report.Apps); n > 0 {
				detail += fmt.Sprintf(", %d apps", n)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Account, r.State, detail)
	}
	_ = tw.Flush()
	for _, r := range reports {
		var notes []string
		if r.DomainBackup != "" {
			notes = append(notes, "Original domains and DNS saved in "+r.DomainBackup)
		}
		notes = append(notes, r.SiteChecks...)
		notes = append(notes, r.Notes...)
		if r.Report != nil {
			notes = append(notes, r.Report.Warnings...)
		}
		if len(notes) > 0 {
			fmt.Fprintf(out, "\n%s:\n", r.Account)
			for _, n := range notes {
				fmt.Fprintf(out, "  - %s\n", n)
			}
		}
	}
	if !executed {
		fmt.Fprintln(out, "\nDry run: nothing changed. Run again with -execute to create and restore these accounts.")
		return
	}
	fmt.Fprint(out, `
Before switching DNS for a migrated site:
  1. Open the site on this server (for example with a hosts-file entry) and check it.
  2. Run the same command with -execute -resync to copy recent changes.
  3. Point DNS (or the domain's name servers) at this server. Lower the TTL a day before.
  4. Keep the old server running until DNS has moved everywhere (at least 48 hours).
`)
}
