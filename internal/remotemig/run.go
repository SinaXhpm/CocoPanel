package remotemig

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
	"github.com/coco-panel/cocopanel/internal/panelauth"
	"github.com/klauspost/compress/zstd"
)

// Registry is the panel's account list (*panelauth.Store).
type Registry interface {
	GetManagedAccount(ctx context.Context, account string) (panelauth.ManagedAccount, error)
	UpsertManagedAccount(ctx context.Context, acct panelauth.ManagedAccount) error
}

// Options controls a migration run.
type Options struct {
	// Incoming is the agent's incoming folder. Archives are written here and
	// the agent moves them into the account's backups.
	Incoming string
	// StateDir keeps one small progress file per account, so a run can be
	// stopped and started again.
	StateDir string
	RunID    string
	// Accounts limits the run; empty means every account.
	Accounts []string
	// Execute creates and restores accounts. Without it the run only copies
	// and plans, and changes nothing on CocoPanel.
	Execute bool
	// Resync copies files, mail and databases again for accounts this run
	// already created: the final sync just before switching DNS.
	Resync bool
	// Owner is the CocoPanel owner (reseller or root) of new accounts.
	Owner                  string
	TargetPlan, DefaultPHP string
	NewIPv4, NewIPv6       string
	SourceIP, PreviewIP    string
	Agent                  func(ctx context.Context, req any) (agentclient.Response, error)
	Reserve                func(ctx context.Context, owner, account string) (uint32, uint32, error)
	Registry               Registry
	// SenderLists applies the spam filter lists carried over from the old
	// server (SpamAssassin's whitelist_from and blacklist_from).
	SenderLists func(ctx context.Context, account string, allow, block []string) error
	// Settings puts back the settings of an CocoPanel backup (sites, mail
	// filters, apps, Git repositories) once the files are there; the notes
	// say what does not fit this server.
	Settings func(ctx context.Context, account string, set acctbackup.Settings) (notes []string, err error)
	// Images gets what a backup leaves out, the images of the apps that run
	// in containers, once their settings are back; the notes say how it went.
	Images func(ctx context.Context, account string, apps []string) (notes []string)
	// DNSSECSigned is told of a zone signed with the keys from its backup,
	// whose key rollovers the panel then follows.
	DNSSECSigned              func(ctx context.Context, account, domain string)
	Audit                     func(action, target, status string)
	Log                       func(format string, args ...any)
	WaitRestore, PollInterval time.Duration
	Now                       func() time.Time
}

// AccountReport is the outcome for one account.
type AccountReport struct {
	Account string `json:"account"`
	Source  string `json:"source"`
	// State: planned, held, migrated, synced, skipped or failed.
	State        string                  `json:"state"`
	BackupID     string                  `json:"backup_id,omitempty"`
	DomainBackup string                  `json:"domain_backup,omitempty"`
	SiteChecks   []string                `json:"site_checks,omitempty"`
	Report       *migration.DryRunReport `json:"report,omitempty"`
	Notes        []string                `json:"notes,omitempty"`
	Error        string                  `json:"error,omitempty"`
}

type accountState struct {
	DomainBackup string `json:"domain_backup,omitempty"`
	Spooled      string `json:"spooled,omitempty"` // archive name in the incoming folder
	Created      bool   `json:"created"`
	BackupID     string `json:"backup_id,omitempty"`
	Restored     int64  `json:"restored_at,omitempty"`
	// Settings wait here for the files; they are put back once, so that a
	// later sync keeps what changed on this server.
	Settings *acctbackup.Settings `json:"settings,omitempty"`
}

// RunIDs are short so snapshot and file names stay within the agent's limits.
var runIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

func (o *Options) check() error {
	if !filepath.IsAbs(o.Incoming) || !filepath.IsAbs(o.StateDir) {
		return errors.New("the incoming and state folders must be absolute paths")
	}
	if !runIDRe.MatchString(o.RunID) {
		return errors.New("run ID: up to 31 lowercase letters, digits and dashes")
	}
	if o.Execute && (o.Agent == nil || o.Reserve == nil || o.Registry == nil) {
		return errors.New("execute needs the agent and the account registry")
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	if o.Audit == nil {
		o.Audit = func(string, string, string) {}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.WaitRestore == 0 {
		o.WaitRestore = 12 * time.Hour
	}
	if o.PollInterval == 0 {
		o.PollInterval = 5 * time.Second
	}
	return nil
}

func (o *Options) runDir() string { return filepath.Join(o.StateDir, o.RunID) }

func (o *Options) wanted(user string) bool {
	if len(o.Accounts) == 0 {
		return true
	}
	for _, a := range o.Accounts {
		if a == user {
			return true
		}
	}
	return false
}

// lock keeps two runs with the same ID apart.
func (o *Options) lock() (func(), error) {
	if err := os.MkdirAll(o.runDir(), 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(o.runDir(), ".lock")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("run %s is already active; if it crashed, delete %s", o.RunID, p)
		}
		return nil, err
	}
	fmt.Fprintf(f, "%d\n", os.Getpid())
	f.Close()
	return func() { os.Remove(p) }, nil
}

func (o *Options) statePath(user string) string {
	return filepath.Join(o.runDir(), user+".json")
}

func (o *Options) loadState(user string) accountState {
	var st accountState
	if b, err := os.ReadFile(o.statePath(user)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func (o *Options) saveState(user string, st accountState) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := o.statePath(user) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, o.statePath(user))
}

// spoolName is the archive's name in the incoming folder.
func (o *Options) spoolName(user, suffix string) string {
	return o.RunID + "-" + user + suffix
}

// fetchToSpool writes one account as a zstd tar into the incoming folder.
// A partial file never takes the place of a complete one.
func fetchToSpool(ctx context.Context, src Source, a Account, dest string) error {
	part := filepath.Join(filepath.Dir(dest), "."+filepath.Base(dest)+".part")
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(part)
	zw, err := zstd.NewWriter(f, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		f.Close()
		return err
	}
	tw := tar.NewWriter(zw)
	ferr := src.Fetch(ctx, a, tw)
	for _, c := range []func() error{tw.Close, zw.Close, f.Sync, f.Close} {
		if err := c(); ferr == nil {
			ferr = err
		}
	}
	if ferr != nil {
		return ferr
	}
	return os.Rename(part, dest)
}

// RunRemote migrates accounts from an old server.
func RunRemote(ctx context.Context, src Source, opt Options) ([]AccountReport, error) {
	if err := opt.check(); err != nil {
		return nil, err
	}
	unlock, err := opt.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	ver, err := src.Version(ctx)
	if err != nil {
		return nil, err
	}
	opt.Log("old server: %s %s", src.Name(), ver)
	accts, err := src.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	r := &runner{opt: &opt}
	var reports []AccountReport
	seen := map[string]bool{}
	for _, a := range accts {
		if !opt.wanted(a.User) {
			continue
		}
		seen[a.User] = true
		rep := AccountReport{Account: a.User, Source: src.Name()}
		if a.Home != "" && a.Home != "/home/"+a.User {
			rep.Notes = append(rep.Notes, fmt.Sprintf("the home folder moves from %s to /home/%s; settings files that name the old path (for example wp-config.php) must be updated", a.Home, a.User))
		}
		st := opt.loadState(a.User)
		rep.DomainBackup = st.DomainBackup
		if done, why := r.finished(st); done {
			rep.State, rep.BackupID, rep.Error = "skipped", st.BackupID, why
			reports = append(reports, rep)
			continue
		}
		if needFetch(st, opt) {
			if free := freeMiB0(opt.Incoming); free >= 0 && free < a.DiskMiB*2+1024 {
				rep.State, rep.Error = "failed", fmt.Sprintf("this server has %d MiB free for the copy and the restore, and the account needs about %d MiB", free, a.DiskMiB*2+1024)
				reports = append(reports, rep)
				continue
			}
			opt.Log("%s: copying from the old server (%d MiB)", a.User, a.DiskMiB)
			name := opt.spoolName(a.User, ".tar.zst")
			if err := fetchToSpool(ctx, src, a, filepath.Join(opt.Incoming, name)); err != nil {
				rep.State, rep.Error = "failed", "copying: "+err.Error()
				reports = append(reports, rep)
				continue
			}
			st.Spooled = name
			_ = opt.saveState(a.User, st)
		}
		reports = append(reports, r.process(ctx, a.User, st, rep))
	}
	for _, want := range opt.Accounts {
		if !seen[want] {
			reports = append(reports, AccountReport{Account: want, Source: src.Name(), State: "failed", Error: "no such account on the old server"})
		}
	}
	return reports, nil
}

// RunLocal imports backup files that are already on this server: cPanel,
// DirectAdmin, HestiaCP/VestaCP, CyberPanel, Plesk, aaPanel, CWP or
// CocoPanel backups.
func RunLocal(ctx context.Context, dir string, opt Options) ([]AccountReport, error) {
	if err := opt.check(); err != nil {
		return nil, err
	}
	unlock, err := opt.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && archiveSuffix(e.Name()) != "" && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	r := &runner{opt: &opt}
	var reports []AccountReport
	for _, n := range names {
		path := filepath.Join(dir, n)
		rep := AccountReport{Source: n}
		b, err := readBundle(path)
		if err != nil {
			rep.State, rep.Error = "failed", err.Error()
			reports = append(reports, rep)
			continue
		}
		user := b.Account
		rep.Account = user
		if !opt.wanted(user) {
			continue
		}
		st := opt.loadState(user)
		rep.DomainBackup = st.DomainBackup
		if done, why := r.finished(st); done {
			rep.State, rep.BackupID, rep.Error = "skipped", st.BackupID, why
			reports = append(reports, rep)
			continue
		}
		if needFetch(st, opt) {
			name := opt.spoolName(user, archiveSuffix(n))
			if err := placeInSpool(path, filepath.Join(opt.Incoming, name)); err != nil {
				rep.State, rep.Error = "failed", err.Error()
				reports = append(reports, rep)
				continue
			}
			st.Spooled = name
			_ = opt.saveState(user, st)
		}
		reports = append(reports, r.process(ctx, user, st, rep))
	}
	return reports, nil
}

func archiveSuffix(n string) string {
	for _, s := range []string{".tar.zst", ".tar.gz", ".tgz", ".tar.bz2", ".tar", ".zst"} {
		if strings.HasSuffix(n, s) {
			return s
		}
	}
	return ""
}

// needFetch reports whether the account's archive must be (re)made.
func needFetch(st accountState, opt Options) bool {
	if opt.Resync && st.Restored != 0 {
		return true // the final sync takes a fresh copy
	}
	if st.Created && st.BackupID != "" && st.Restored == 0 {
		return false // a failed restore is retried from the imported backup
	}
	return st.Spooled == ""
}

func readBundle(path string) (*acctbackup.Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	res, err := acctbackup.Read(f, acctbackup.ReadOptions{})
	if err != nil {
		return nil, fmt.Errorf("reading the backup: %w", err)
	}
	return &res.Bundle, nil
}

// placeInSpool moves a file that is already in the incoming folder, or
// copies one from elsewhere.
func placeInSpool(src, dst string) error {
	if filepath.Dir(src) == filepath.Dir(dst) {
		return os.Rename(src, dst)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	part := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".part")
	out, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(part)
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(part, dst)
}

type runner struct {
	opt      *Options
	snapshot bool // a safety snapshot was taken in this run
}

func (r *runner) finished(st accountState) (bool, string) {
	if st.Restored != 0 && !r.opt.Resync {
		return true, "already migrated by this run; run the final sync (--resync) to copy recent changes"
	}
	return false, ""
}

// process plans one spooled account and, with Execute, creates and restores it.
func (r *runner) process(ctx context.Context, user string, st accountState, rep AccountReport) AccountReport {
	opt := r.opt
	rep.DomainBackup = st.DomainBackup
	fail := func(format string, args ...any) AccountReport {
		rep.State, rep.Error = "failed", fmt.Sprintf(format, args...)
		opt.Audit("migrate-account", user, "failed")
		return rep
	}
	var plan migration.PlanResult
	var bundle *acctbackup.Bundle
	if st.Spooled != "" {
		f, err := os.Open(filepath.Join(opt.Incoming, st.Spooled))
		if err != nil {
			return fail("%v", err)
		}
		res, err := acctbackup.Read(f, acctbackup.ReadOptions{})
		f.Close()
		if err != nil {
			return fail("reading the copied backup: %v", err)
		}
		if res.Bundle.Account != user {
			return fail("the backup is for account %q, not %q", res.Bundle.Account, user)
		}
		bundle = &res.Bundle
		if len(res.Mail.Mdbox) > 0 && !st.Created {
			rep.State, rep.Error = "held", "mailboxes in Dovecot's mdbox format cannot be copied as files: "+strings.Join(res.Mail.Mdbox, ", ")+"; convert them to Maildir on the old server first (WHM: Mailbox Conversion), then run again"
			return rep
		}
		if m := res.Mail; m.Mailboxes > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("mail: %d mailboxes, %d folders, %d messages; folders, flags and IMAP UIDs are kept", m.Mailboxes, m.Folders, m.Messages))
		}
		owner := opt.Owner
		if owner == "" {
			owner = "root"
		}
		req := migration.PlanRequest{
			Inputs: acctbackup.PlannerInputs(res), Account: user, Owner: owner, TargetPlan: opt.TargetPlan,
			DefaultPHP: opt.DefaultPHP, NewIPv4: opt.NewIPv4, NewIPv6: opt.NewIPv6,
			RunID: opt.RunID + "-" + user, SnapshotID: "pre-" + opt.RunID,
		}
		var uid, project uint32
		if !st.Created && opt.Registry != nil {
			if _, err := opt.Registry.GetManagedAccount(ctx, user); err == nil {
				rep.State, rep.Error = "held", "an account named "+user+" already exists on CocoPanel; it is never overwritten"
				return rep
			}
		}
		if opt.Execute && !st.Created {
			if uid, project, err = opt.Reserve(ctx, owner, user); err != nil {
				return fail("reserving the account's user ID: %v", err)
			}
		}
		if plan, err = migration.BuildDryRunPlan(req, uid, project, opt.Now()); err != nil {
			rep.State, rep.Error = "held", err.Error()
			return rep
		}
		rep.Report = &plan.Report
		for _, d := range plan.Report.Domains {
			if probe := siteProbe(d.Domain, opt.SourceIP); probe != "" {
				rep.SiteChecks = append(rep.SiteChecks, probe+" # source")
			}
			if probe := siteProbe(d.Domain, opt.PreviewIP); probe != "" {
				rep.SiteChecks = append(rep.SiteChecks, probe+" # destination")
			}
		}
		if len(bundle.DNSZones) == 0 {
			rep.Notes = append(rep.Notes, "No DNS zones in the source backup. Export externally hosted DNS before cutover.")
		}
		if len(plan.Report.Holds) > 0 && !st.Created {
			rep.State, rep.Error = "held", "fix these first: "+strings.Join(plan.Report.Holds, "; ")
			return rep
		}
	}
	if !opt.Execute {
		rep.State = "planned"
		return rep
	}

	if bundle != nil {
		path, err := saveDomainBackup(opt.runDir(), bundle)
		if err != nil {
			return fail("saving original domains and DNS: %v", err)
		}
		if st.Created && st.DomainBackup != "" && st.DomainBackup != path {
			rep.Notes = append(rep.Notes, "Source domains or DNS changed. Compare with "+st.DomainBackup+" and reconcile destination settings before switching DNS.")
		}
		st.DomainBackup, rep.DomainBackup = path, path
		if err := opt.saveState(user, st); err != nil {
			return fail("saving domain backup reference: %v", err)
		}
	}
	if !st.Created {
		if err := r.create(ctx, user, plan, bundle); err != nil {
			return fail("%v", err)
		}
		st.Created = true
		if !bundle.Settings.Empty() {
			st.Settings = &bundle.Settings
		}
		if err := opt.saveState(user, st); err != nil {
			return fail("%v", err)
		}
		if b := bundle; opt.SenderLists != nil && (len(b.MailAllow) > 0 || len(b.MailBlock) > 0) {
			if err := opt.SenderLists(ctx, user, b.MailAllow, b.MailBlock); err != nil {
				rep.Notes = append(rep.Notes, "the spam filter's sender lists were not carried over: "+err.Error())
			} else {
				rep.Notes = append(rep.Notes, fmt.Sprintf("spam filter: %d allowed and %d blocked senders carried over", len(b.MailAllow), len(b.MailBlock)))
			}
		}
	}
	if st.Spooled != "" {
		resp, err := r.send(ctx, user, func(acct panelauth.ManagedAccount, gen int64) any {
			return agentclient.ImportBackupFileRequest{Action: "import-backup-file", Account: user, Owner: acct.Owner, FileName: st.Spooled, Generation: gen}
		})
		if err != nil {
			return fail("handing the copy to the agent: %v", err)
		}
		var imp struct {
			BackupID string `json:"backup_id"`
		}
		if json.Unmarshal(resp.Details, &imp) != nil || imp.BackupID == "" {
			return fail("the agent did not return a backup ID")
		}
		st.Spooled, st.BackupID, st.Restored = "", imp.BackupID, 0
		if err := opt.saveState(user, st); err != nil {
			return fail("recording imported backup %s: %v", imp.BackupID, err)
		}
	}
	rep.BackupID = st.BackupID
	// Containers first, so that files of their users find them. What does not
	// work here is tried again, and reported, with the other settings.
	if apps := st.Settings.Containers(); len(apps) > 0 && opt.Settings != nil {
		_, _ = opt.Settings(ctx, user, acctbackup.Settings{Apps: apps})
	}
	opt.Log("%s: restoring files, mail and databases (backup %s)", user, st.BackupID)
	// The account was planned and its holds refused above, so the agent's
	// own check of the backup is skipped.
	if _, err := r.send(ctx, user, func(acct panelauth.ManagedAccount, gen int64) any {
		return agentclient.StartRestoreRequest{Action: "start-restore", Account: user, Owner: acct.Owner, BackupID: st.BackupID, Mode: "unpack", SkipCheck: true, Generation: gen}
	}); err != nil {
		return fail("starting the restore: %v", err)
	}
	if state, msg := r.waitRestore(ctx, user, st.BackupID); state != "done" {
		return fail("restore %s: %s", state, msg)
	}
	if st.Settings != nil && opt.Settings != nil {
		notes, err := opt.Settings(ctx, user, *st.Settings)
		rep.Notes = append(rep.Notes, notes...)
		if err != nil {
			rep.Notes = append(rep.Notes, "not all settings were put back, the next sync tries again: "+err.Error())
		} else {
			if opt.Images != nil && len(st.Settings.Apps) > 0 {
				var names []string
				for _, a := range st.Settings.Apps {
					names = append(names, a.Name)
				}
				rep.Notes = append(rep.Notes, opt.Images(ctx, user, names)...)
			}
			st.Settings = nil
		}
	}
	resynced := st.Restored != 0 || opt.Resync
	st.Restored = opt.Now().Unix()
	if err := opt.saveState(user, st); err != nil {
		return fail("recording completed restore: %v", err)
	}
	rep.State = "migrated"
	if resynced {
		rep.State = "synced"
	}
	opt.Audit("migrate-account", user, "ok")
	return rep
}

// create applies the planner's steps for a new account and records it.
func (r *runner) create(ctx context.Context, user string, plan migration.PlanResult, b *acctbackup.Bundle) error {
	opt := r.opt
	if plan.Report.Account == "" || b == nil {
		return errors.New("no copy of the account to create it from")
	}
	if !r.snapshot {
		// One safety snapshot of CocoPanel's own state before the first new
		// account. The planner's per-account snapshot step is skipped.
		id := fmt.Sprintf("pre-%s-%d", opt.RunID, opt.Now().Unix())
		if _, err := opt.Agent(ctx, agentclient.CreateSnapshotRequest{
			Action: "create-snapshot", Owner: "root", SnapshotID: id, Reason: "before migrating accounts (" + opt.RunID + ")",
			IncludeDatabases: true, IncludeDNS: true, Generation: opt.Now().UnixNano(),
		}); err != nil {
			return fmt.Errorf("the safety snapshot failed, nothing was changed: %v", err)
		}
		r.snapshot = true
		opt.Log("safety snapshot %s taken", id)
	}
	opt.Log("%s: creating the account (%d steps)", user, len(plan.Operations))
	var last int64
	var signed []string
	for i, raw := range plan.Operations {
		var head struct {
			Action     string `json:"Action"`
			Domain     string `json:"Domain"`
			Generation int64  `json:"Generation"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			return err
		}
		if head.Action == "create-snapshot" {
			continue
		}
		if _, err := opt.Agent(ctx, raw); err != nil {
			if last > 0 {
				r.register(ctx, plan, last) // keep the partial account visible to the admin
			}
			return fmt.Errorf("step %d of %d (%s) was refused by the agent: %v", i+1, len(plan.Operations), head.Action, err)
		}
		if head.Action == "import-dnssec-keys" {
			signed = append(signed, head.Domain)
		}
		last = max(last, head.Generation)
	}
	if err := r.register(ctx, plan, last); err != nil {
		return err
	}
	r.keepLogins(ctx, plan)
	for _, d := range signed {
		if opt.DNSSECSigned != nil {
			opt.DNSSECSigned(ctx, plan.Report.Account, d)
		}
	}
	return nil
}

func (r *runner) register(ctx context.Context, plan migration.PlanResult, gen int64) error {
	rep := plan.Report
	var domains []string
	for _, d := range rep.Domains {
		if !strings.EqualFold(d.Domain, rep.PrimaryDomain) {
			domains = append(domains, d.Domain)
		}
	}
	dj, _ := json.Marshal(append([]string{}, domains...))
	zones, _ := json.Marshal(append([]string{}, rep.DNSZones...))
	shell := rep.Settings.Shell
	if shell == "" {
		shell = "sftp"
	}
	return r.opt.Registry.UpsertManagedAccount(ctx, panelauth.ManagedAccount{
		Account: rep.Account, Owner: rep.Owner, Domain: rep.PrimaryDomain, Plan: rep.TargetPlan, Shell: shell,
		Suspended: rep.Settings.Suspended, Domains: string(dj), Databases: "[]", DNSZones: string(zones), Gen: gen,
	})
}

// loginKeeper is what the panel's store (*panelauth.Store) does with the
// passwords of a new account.
type loginKeeper interface {
	SetAccountLoginHash(ctx context.Context, account, owner, hash string) error
	UpsertMailbox(ctx context.Context, m panelauth.MailboxRecord) error
	SetSubLoginHash(ctx context.Context, kind, name, account, hash string) error
}

var _ loginKeeper = (*panelauth.Store)(nil)

// keepLogins gives a new account its panel login with the password it had
// on the old server, as cPanel did, and lists its mailboxes in the panel.
// Its mailboxes and FTP accounts keep their passwords too, so their own
// panel logins can be turned on without new ones. A password the panel
// cannot check (only SHA-512 crypt is) leaves that login to be set by hand.
func (r *runner) keepLogins(ctx context.Context, plan migration.PlanResult) {
	keep, ok := r.opt.Registry.(loginKeeper)
	if !ok {
		return
	}
	rep := plan.Report
	for _, raw := range plan.Operations {
		var op struct {
			Action       string
			PasswordHash string
			Mailboxes    []agentclient.MailboxSpec
			Accounts     []agentclient.FTPAccountSpec
		}
		if json.Unmarshal(raw, &op) != nil {
			continue
		}
		switch op.Action {
		case "create-account":
			if err := keep.SetAccountLoginHash(ctx, rep.Account, rep.Owner, op.PasswordHash); err != nil {
				r.opt.Log("%s: no panel login with the old password (%v); a reseller or admin sets one", rep.Account, err)
			}
		case "configure-mail":
			for _, m := range op.Mailboxes {
				email := strings.ToLower(m.Email)
				_, domain, _ := strings.Cut(email, "@")
				if err := keep.UpsertMailbox(ctx, panelauth.MailboxRecord{Email: email, Account: rep.Account, Owner: rep.Owner,
					Domain: domain, QuotaMiB: m.QuotaMiB, Status: "active"}); err != nil {
					r.opt.Log("%s: the mailbox %s is not listed in the panel: %v", rep.Account, email, err)
					continue
				}
				_ = keep.SetSubLoginHash(ctx, panelauth.RoleMailbox, email, rep.Account, m.PasswordHash)
			}
		case "configure-ftp":
			for _, f := range op.Accounts {
				_ = keep.SetSubLoginHash(ctx, panelauth.RoleFTP, f.Username, rep.Account, f.PasswordHash)
			}
		}
	}
}

// send applies a request at the account's next generation, the counter every
// other panel action uses, and records it.
func (r *runner) send(ctx context.Context, user string, build func(panelauth.ManagedAccount, int64) any) (agentclient.Response, error) {
	acct, err := r.opt.Registry.GetManagedAccount(ctx, user)
	if err != nil {
		return agentclient.Response{}, fmt.Errorf("the account is not registered in the panel: %v", err)
	}
	gen := acct.Gen + 1
	resp, err := r.opt.Agent(ctx, build(acct, gen))
	if err != nil {
		return resp, err
	}
	acct.Gen = gen
	return resp, r.opt.Registry.UpsertManagedAccount(ctx, acct)
}

func (r *runner) waitRestore(ctx context.Context, user, id string) (string, string) {
	opt := r.opt
	deadline := opt.Now().Add(opt.WaitRestore)
	for {
		acct, err := opt.Registry.GetManagedAccount(ctx, user)
		if err != nil {
			return "failed", err.Error()
		}
		resp, err := opt.Agent(ctx, agentclient.ListBackupsRequest{Action: "list-backups", Account: user, Owner: acct.Owner, Generation: acct.Gen + 1})
		if err == nil {
			var list struct {
				Backups []struct {
					ID      string `json:"id"`
					Restore *struct {
						State string `json:"state"`
						Error string `json:"error"`
					} `json:"restore"`
				} `json:"backups"`
			}
			_ = json.Unmarshal(resp.Details, &list)
			for _, b := range list.Backups {
				if b.ID == id && b.Restore != nil && (b.Restore.State == "done" || b.Restore.State == "failed") {
					return b.Restore.State, b.Restore.Error
				}
			}
		}
		if opt.Now().After(deadline) {
			return "still running", "check the Backups tab, then run the migration again"
		}
		select {
		case <-ctx.Done():
			return "stopped", ctx.Err().Error()
		case <-time.After(opt.PollInterval):
		}
	}
}
