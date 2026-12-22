package remotemig

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
	"github.com/coco-panel/cocopanel/internal/panelauth"
	"github.com/klauspost/compress/gzip"
	"golang.org/x/crypto/ssh"
)

const (
	sha512Hash = "$6$rounds=5000$saltsaltsaltsalt$Qz1DlU2sYc3bZy4rZ7cQ4k6n0c1oYQm1gk8yJp9lB2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4"
	mysqlHash  = "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"
	tmpDir     = "/home/.coco-migrate.Ab12Cd34"
)

// Maildir names carry ":2,S" on Linux; Windows cannot store ':' in names.
var mdName = func() string {
	if runtime.GOOS == "windows" {
		return "1700.M1.host_2,S"
	}
	return "1700.M1.host:2,S"
}()

// ---------- a fake cPanel server over real SSH ----------

type fakeCPanel struct {
	t       *testing.T
	addr    string
	host    ssh.Signer
	keyFile string

	mu      sync.Mutex
	cmds    []string
	freeMiB int64
	cpmove  map[string][]byte // user -> pkgacct output (no home)
	homes   map[string][]byte // home path -> tar of the home
	files   map[string][]byte // files pkgacct wrote
}

var quotedRe = regexp.MustCompile(`'([^']*)'`)

func args(cmd string) []string {
	var out []string
	for _, m := range quotedRe.FindAllStringSubmatch(cmd, -1) {
		out = append(out, m[1])
	}
	return out
}

func (s *fakeCPanel) run(cmd string) ([]byte, string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, cmd)
	a := args(cmd)
	switch {
	case cmd == "cat /usr/local/cpanel/version":
		return []byte("11.120.0.5\n"), "", 0
	case cmd == "/usr/local/cpanel/bin/whmapi1 --output=json listaccts":
		return []byte(`{"metadata":{"result":1,"reason":"OK"},"data":{"acct":[
			{"user":"alice","domain":"Example.com","owner":"root","plan":"gold","diskused":"12M","suspended":0,"partition":"home2"},
			{"user":"bob","domain":"bob.example","owner":"seller","plan":"basic","diskused":"3M","suspended":0,"partition":"home"},
			{"user":"../evil","domain":"x","owner":"root","plan":"x","diskused":"1M","suspended":0,"partition":"home"}]}}`), "", 0
	case strings.HasPrefix(cmd, "df -Pm "):
		return []byte(fmt.Sprintf("Filesystem 1048576-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 50000 %d 50%% /home\n", s.freeMiB)), "", 0
	case strings.HasPrefix(cmd, "getent passwd ") && len(a) == 1:
		home := map[string]string{"alice": "/home2/alice", "bob": "/home/bob"}[a[0]]
		if home == "" {
			return nil, "", 2
		}
		return []byte(a[0] + ":x:1001:1001::" + home + ":/bin/bash\n"), "", 0
	case strings.HasPrefix(cmd, "mktemp -d "):
		return []byte(tmpDir + "\n"), "", 0
	case strings.HasPrefix(cmd, "nice -n 19 ionice -c3 /usr/local/cpanel/scripts/pkgacct --skiphomedir ") && len(a) == 2:
		s.files[a[1]+"/cpmove-"+a[0]+".tar.gz"] = s.cpmove[a[0]]
		return nil, "", 0
	case strings.HasPrefix(cmd, "cat -- ") && len(a) == 1:
		if b, ok := s.files[a[0]]; ok {
			return b, "", 0
		}
		return nil, "No such file", 1
	case strings.HasPrefix(cmd, "nice -n 19 ionice -c3 tar -C ") && len(a) >= 1:
		return s.homes[a[0]], "", 0
	case strings.HasPrefix(cmd, "for f in /usr/local/directadmin/data/users/"):
		return []byte("==/usr/local/directadmin/data/users/admin/user.conf\nusertype=admin\nusername=admin\n" +
			"==/usr/local/directadmin/data/users/dave/user.conf\nusername=dave\nusertype=user\ndomain=Dave.example\ncreator=admin\npackage=pro\nquota=unlimited\nsuspended=no\n" +
			"\n--usage\nquota=345.6\nbandwidth=12\n" +
			"==/usr/local/directadmin/data/users/erin/user.conf\nusername=erin\nusertype=user\ndomain=erin.example\ncreator=reseller1\nquota=1000\nsuspended=yes\n"), "", 0
	case strings.HasPrefix(cmd, "rm -f -- "):
		for _, p := range a {
			delete(s.files, p)
		}
		return nil, "", 0
	}
	return nil, "unknown command", 127
}

func (s *fakeCPanel) serve(ln net.Listener, cfg *ssh.ServerConfig) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			_, chans, reqs, err := ssh.NewServerConn(c, cfg)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			for nc := range chans {
				if nc.ChannelType() != "session" {
					_ = nc.Reject(ssh.UnknownChannelType, "")
					continue
				}
				ch, creqs, err := nc.Accept()
				if err != nil {
					continue
				}
				go func() {
					defer ch.Close()
					for req := range creqs {
						if req.Type != "exec" {
							_ = req.Reply(false, nil)
							continue
						}
						var p struct{ Command string }
						_ = ssh.Unmarshal(req.Payload, &p)
						_ = req.Reply(true, nil)
						out, errText, code := s.run(p.Command)
						_, _ = ch.Write(out)
						_, _ = ch.Stderr().Write([]byte(errText))
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
						return
					}
				}()
			}
		}()
	}
}

func newFakeCPanel(t *testing.T) *fakeCPanel {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	clientPub, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(clientPub)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), sshPub.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unknown key")
	}}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &fakeCPanel{
		t: t, addr: ln.Addr().String(), host: hostSigner, keyFile: keyFile, freeMiB: 50000,
		cpmove: map[string][]byte{}, homes: map[string][]byte{}, files: map[string][]byte{},
	}
	s.cpmove["alice"], s.homes["/home2/alice"] = cpanelAccount(t, "alice", "example.com")
	s.cpmove["bob"], s.homes["/home/bob"] = cpanelAccount(t, "bob", "bob.example")
	go s.serve(ln, cfg)
	return s
}

func (s *fakeCPanel) dial(t *testing.T) *SSH {
	t.Helper()
	host, port, _ := net.SplitHostPort(s.addr)
	var p int
	fmt.Sscan(port, &p)
	c, err := Dial(context.Background(), SSHConfig{Host: host, Port: p, KeyFile: s.keyFile, HostKey: ssh.FingerprintSHA256(s.host.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (s *fakeCPanel) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

// cpanelAccount returns what pkgacct --skiphomedir writes and a tar of the
// home as `tar -C home -cf - .` prints it. Both come from one full cpmove
// archive, so the home holds cPanel's own files (etc/<domain>/shadow...).
func cpanelAccount(t *testing.T, user, domain string) ([]byte, []byte) {
	t.Helper()
	dumps, home := t.TempDir(), t.TempDir()
	for p, body := range map[string]string{
		filepath.Join(dumps, "mysql", user+"_wp.sql"):              "CREATE TABLE t (id int);\n",
		filepath.Join(home, "public_html", "index.php"):            "<?php echo '" + user + "';",
		filepath.Join(home, "mail", domain, "info", "cur", mdName): "Subject: hi\n\nhello",
		filepath.Join(home, ".spamassassin", "user_prefs"):         "whitelist_from *@partner.example\nblacklist_from spammer@bad.example\n",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b := &acctbackup.Bundle{
		FormatVersion: acctbackup.FormatVersion, SourceProduct: "cpanel",
		Account: user, Owner: "root", Plan: "gold", PrimaryDomain: domain, PasswordHash: sha512Hash, Shell: "sftp",
		Domains:   []acctbackup.Domain{{Name: domain, Kind: acctbackup.KindMain, DocrootRel: "public_html", PHPVersion: "8.3"}},
		Mailboxes: []acctbackup.Mailbox{{Address: "info@" + domain, PasswordHash: sha512Hash, QuotaMiB: 100}},
		Databases: []acctbackup.Database{{Engine: "mysql", Name: user + "_wp", Users: []acctbackup.DBUser{{Name: user + "_u", Host: "localhost", PasswordHash: mysqlHash}}, Dump: "mysql/" + user + "_wp.sql"}},
		DNSZones:  []acctbackup.DNSZone{{Domain: domain, Zone: "$TTL 3600\n@ IN A 192.0.2.10\n"}},
	}
	var full bytes.Buffer
	if _, err := acctbackup.Write(&full, acctbackup.WriteOptions{Product: acctbackup.ProductCPanel, Bundle: b, HomeDir: home, DumpDir: dumps}); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&full)
	if err != nil {
		t.Fatal(err)
	}
	var meta, homeTar bytes.Buffer
	mz := gzip.NewWriter(&meta)
	mw, hw := tar.NewWriter(mz), tar.NewWriter(&homeTar)
	homePrefix := "cpmove-" + user + "/homedir/"
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		w := mw
		if rel, ok := strings.CutPrefix(h.Name, homePrefix); ok {
			h.Name, w = "./"+rel, hw
		} else if h.Name == strings.TrimSuffix(homePrefix, "/") || h.Name == homePrefix {
			continue
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(w, tr); err != nil {
			t.Fatal(err)
		}
	}
	mw.Close()
	mz.Close()
	hw.Close()
	return meta.Bytes(), homeTar.Bytes()
}

// ---------- a fake agent and panel registry ----------

type fakeAgent struct {
	mu       sync.Mutex
	incoming string
	last     map[string]int64
	ops      []string
	imported map[string]string // backup id -> file
}

func (a *fakeAgent) apply(_ context.Context, req any) (agentclient.Response, error) {
	raw, _ := json.Marshal(req)
	var h struct {
		Action, Account, FileName, BackupID, Mode string
		SkipCheck                                 bool
		Generation                                int64
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return agentclient.Response{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// The agent restores an imported backup it never checked only for the
	// migration tool.
	if h.Action == "start-restore" && h.Mode == "unpack" && !h.SkipCheck {
		return agentclient.Response{}, errors.New("the backup needs a current check before it is restored")
	}
	if h.Action == "list-backups" {
		var items []string
		for id := range a.imported {
			items = append(items, fmt.Sprintf(`{"id":%q,"restore":{"state":"done"}}`, id))
		}
		return agentclient.Response{OK: true, Details: json.RawMessage(`{"backups":[` + strings.Join(items, ",") + `]}`)}, nil
	}
	// The agent's rule: each account's generation only moves forward.
	key := h.Account
	if key == "" {
		key = "__system_snapshot__"
	}
	if h.Generation <= a.last[key] {
		return agentclient.Response{}, fmt.Errorf("stale generation %d for %s (last %d)", h.Generation, key, a.last[key])
	}
	a.last[key] = h.Generation
	a.ops = append(a.ops, h.Account+":"+h.Action)
	switch h.Action {
	case "import-backup-file":
		if strings.ContainsAny(h.FileName, `/\`) {
			return agentclient.Response{}, errors.New("not a plain name")
		}
		if _, err := os.Stat(filepath.Join(a.incoming, h.FileName)); err != nil {
			return agentclient.Response{}, err
		}
		id := fmt.Sprintf("imp-%d", len(a.imported)+1)
		a.imported[id] = h.FileName
		os.Remove(filepath.Join(a.incoming, h.FileName))
		return agentclient.Response{OK: true, Details: json.RawMessage(fmt.Sprintf(`{"backup_id":%q}`, id))}, nil
	}
	return agentclient.Response{OK: true}, nil
}

func (a *fakeAgent) opsFor(acct string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, o := range a.ops {
		if strings.HasPrefix(o, acct+":") {
			out = append(out, strings.TrimPrefix(o, acct+":"))
		}
	}
	return out
}

type fakeRegistry struct {
	mu    sync.Mutex
	accts map[string]panelauth.ManagedAccount
}

func (r *fakeRegistry) GetManagedAccount(_ context.Context, a string) (panelauth.ManagedAccount, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	acct, ok := r.accts[a]
	if !ok {
		return acct, sql.ErrNoRows
	}
	return acct, nil
}

func (r *fakeRegistry) UpsertManagedAccount(_ context.Context, a panelauth.ManagedAccount) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accts[a.Account] = a
	return nil
}

// keptLogins is a registry that also keeps passwords, as the panel's does.
type keptLogins struct {
	fakeRegistry
	calls []string
}

func (k *keptLogins) SetAccountLoginHash(_ context.Context, account, owner, hash string) error {
	k.calls = append(k.calls, "login "+account+" "+owner+" "+hash)
	if hash == "" {
		return errors.New("no hash")
	}
	return nil
}

func (k *keptLogins) UpsertMailbox(_ context.Context, m panelauth.MailboxRecord) error {
	k.calls = append(k.calls, fmt.Sprintf("mailbox %s %s %s %s %d", m.Email, m.Account, m.Owner, m.Domain, m.QuotaMiB))
	return nil
}

func (k *keptLogins) SetSubLoginHash(_ context.Context, kind, name, account, hash string) error {
	k.calls = append(k.calls, kind+" "+name+" "+account+" "+hash)
	return nil
}

// A new account keeps the passwords of its panel login, mailboxes and FTP
// accounts, and its mailboxes are listed in the panel.
func TestNewAccountsKeepTheirPasswords(t *testing.T) {
	keep := &keptLogins{fakeRegistry: fakeRegistry{accts: map[string]panelauth.ManagedAccount{}}}
	var logged []string
	r := &runner{opt: &Options{Registry: keep, Log: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}}
	plan := migration.PlanResult{}
	plan.Report.Account, plan.Report.Owner = "alice", "seller"
	for _, op := range []any{
		agentclient.CreateAccountRequest{Action: "create-account", Account: "alice", PasswordHash: "$6$a$b"},
		agentclient.ConfigureFTPRequest{Action: "configure-ftp", Accounts: []agentclient.FTPAccountSpec{{Username: "deploy@alice.example", PasswordHash: "$6$f$g"}}},
		agentclient.ConfigureMailRequest{Action: "configure-mail", Mailboxes: []agentclient.MailboxSpec{{Email: "Info@Alice.example", PasswordHash: "$6$m$n", QuotaMiB: 100}}},
	} {
		raw, _ := json.Marshal(op)
		plan.Operations = append(plan.Operations, raw)
	}
	r.keepLogins(context.Background(), plan)
	want := "login alice seller $6$a$b|ftp deploy@alice.example alice $6$f$g|mailbox info@alice.example alice seller alice.example 100|mailbox info@alice.example alice $6$m$n"
	if got := strings.Join(keep.calls, "|"); got != want || len(logged) != 0 {
		t.Fatalf("got  %s\nwant %s\n%v", got, want, logged)
	}
	// Without a password hash the panel login is left to a reseller or admin.
	keep.calls, plan.Operations = nil, plan.Operations[:1]
	plan.Operations[0], _ = json.Marshal(agentclient.CreateAccountRequest{Action: "create-account", Account: "alice"})
	r.keepLogins(context.Background(), plan)
	if len(logged) != 1 || !strings.Contains(logged[0], "a reseller or admin sets one") {
		t.Fatal(logged)
	}
}

func options(t *testing.T, agent *fakeAgent, reg *fakeRegistry) Options {
	in := t.TempDir()
	agent.incoming = in
	return Options{
		Incoming: in, StateDir: t.TempDir(), RunID: "old-server", Agent: agent.apply, Registry: reg,
		Reserve:      func(context.Context, string, string) (uint32, uint32, error) { return 40001, 40001, nil },
		PollInterval: time.Millisecond, WaitRestore: 5 * time.Second,
	}
}

// ---------- tests ----------

func TestHostKeyMustBePinned(t *testing.T) {
	s := newFakeCPanel(t)
	host, port, _ := net.SplitHostPort(s.addr)
	var p int
	fmt.Sscan(port, &p)
	_, err := Dial(context.Background(), SSHConfig{Host: host, Port: p, KeyFile: s.keyFile})
	var hk *HostKeyError
	if !errors.As(err, &hk) || hk.Mismatch || hk.Fingerprint != ssh.FingerprintSHA256(s.host.PublicKey()) {
		t.Fatalf("unpinned server must be refused with its fingerprint: %v", err)
	}
	_, err = Dial(context.Background(), SSHConfig{Host: host, Port: p, KeyFile: s.keyFile, HostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	if !errors.As(err, &hk) || !hk.Mismatch {
		t.Fatalf("wrong host key must be refused: %v", err)
	}
	if len(s.commands()) != 0 {
		t.Fatal("no command may run on a server that was not verified")
	}
}

func TestCPanelFetchIsGentleAndCleansUp(t *testing.T) {
	s := newFakeCPanel(t)
	src := &CPanel{SSH: s.dial(t)}
	accts, err := src.Accounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(accts) != 2 || accts[0].User != "alice" || accts[0].Domain != "example.com" || accts[0].Home != "/home2/alice" || accts[0].DiskMiB != 12 {
		t.Fatalf("accounts: %+v", accts)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := src.Fetch(context.Background(), accts[0], tw); err != nil {
		t.Fatal(err)
	}
	tw.Close()

	home, dumps := t.TempDir(), t.TempDir()
	sink, err := acctbackup.NewSink(home, dumps)
	if err != nil {
		t.Fatal(err)
	}
	res, err := acctbackup.Read(bytes.NewReader(buf.Bytes()), acctbackup.ReadOptions{Sink: sink})
	sink.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.Product != acctbackup.ProductCPanel || res.Bundle.Account != "alice" || res.Bundle.PrimaryDomain != "example.com" || len(res.Bundle.Mailboxes) != 1 {
		t.Fatalf("bundle: %s %+v", res.Product, res.Bundle)
	}
	for p, want := range map[string]string{
		filepath.Join(home, "public_html", "index.php"):                   "<?php echo 'alice';",
		filepath.Join(home, "mail", "example.com", "info", "cur", mdName): "Subject: hi\n\nhello",
		filepath.Join(dumps, "mysql", "alice_wp.sql"):                     "CREATE TABLE t (id int);\n",
	} {
		if b, err := os.ReadFile(p); err != nil || string(b) != want {
			t.Fatalf("%s: %q %v", p, b, err)
		}
	}

	allowed := []string{
		"cat /usr/local/cpanel/version", "/usr/local/cpanel/bin/whmapi1 --output=json listaccts", "df -Pm ",
		"getent passwd ", "mktemp -d ", "nice -n 19 ionice -c3 /usr/local/cpanel/scripts/pkgacct --skiphomedir ",
		"cat -- ", "nice -n 19 ionice -c3 tar -C ", "rm -f -- ",
	}
	cmds := s.commands()
	for _, c := range cmds {
		ok := false
		for _, a := range allowed {
			ok = ok || strings.HasPrefix(c, a)
		}
		if !ok || strings.Contains(c, "rm -r") || strings.Contains(c, "rm -fr") {
			t.Fatalf("unexpected command on the old server: %s", c)
		}
	}
	last := cmds[len(cmds)-1]
	if !strings.Contains(last, "rmdir -- '"+tmpDir+"'") || !strings.Contains(last, "'"+tmpDir+"/cpmove-alice.tar.gz'") {
		t.Fatalf("temporary files must be removed by name: %s", last)
	}
	if len(s.files) != 0 {
		t.Fatalf("files left on the old server: %v", s.files)
	}
}

func TestDirectAdminAccountList(t *testing.T) {
	s := newFakeCPanel(t)
	accts, err := (&DirectAdmin{SSH: s.dial(t)}).Accounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(accts) != 2 {
		t.Fatalf("admin accounts are not migrated: %+v", accts)
	}
	d, e := accts[0], accts[1]
	if d.User != "dave" || d.Domain != "dave.example" || d.Owner != "admin" || d.Plan != "pro" || d.DiskMiB != 345 || d.Suspended || d.Home != "/home/dave" {
		t.Fatalf("dave: %+v", d)
	}
	if e.User != "erin" || !e.Suspended || e.DiskMiB != 0 {
		t.Fatalf("erin (size comes from usage, not the quota limit): %+v", e)
	}
}

func TestLowDiskOnOldServerStopsBeforeWriting(t *testing.T) {
	s := newFakeCPanel(t)
	s.freeMiB = 100
	src := &CPanel{SSH: s.dial(t)}
	err := src.Fetch(context.Background(), Account{User: "alice", DiskMiB: 12}, tar.NewWriter(io.Discard))
	if err == nil || !strings.Contains(err.Error(), "MiB free") {
		t.Fatalf("expected a disk space refusal, got %v", err)
	}
	for _, c := range s.commands() {
		if strings.HasPrefix(c, "mktemp") || strings.Contains(c, "pkgacct") {
			t.Fatalf("nothing may be written on a full server: %s", c)
		}
	}
}

func TestDomainBackupRevisions(t *testing.T) {
	dir := t.TempDir()
	b := &acctbackup.Bundle{Account: "alice", DNSZones: []acctbackup.DNSZone{{Domain: "example.com", Zone: "original"}}}
	first, err := saveDomainBackup(dir, b)
	if err != nil {
		t.Fatal(err)
	}
	b.DNSZones[0].Zone = "updated"
	next, err := saveDomainBackup(dir, b)
	if err != nil || first == next {
		t.Fatalf("revision lost: %v", err)
	}
	if data, err := os.ReadFile(first); err != nil || !bytes.Contains(data, []byte("original")) {
		t.Fatal("original lost")
	}
	if err := os.WriteFile(next, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := saveDomainBackup(dir, b); err == nil {
		t.Fatal("accepted damaged backup")
	}
	if siteProbe("invalid host", "192.0.2.1") != "" {
		t.Fatal("invalid probe host")
	}
}

func TestRemoteRunDryRunThenExecuteThenResync(t *testing.T) {
	s := newFakeCPanel(t)
	src := &CPanel{SSH: s.dial(t)}
	agent := &fakeAgent{last: map[string]int64{}, imported: map[string]string{}}
	reg := &fakeRegistry{accts: map[string]panelauth.ManagedAccount{}}
	opt := options(t, agent, reg)
	opt.Accounts = []string{"alice", "nobody"}
	opt.SourceIP, opt.PreviewIP = "192.0.2.10", "2001:db8::8"
	opt.NewIPv4 = "203.0.113.8"
	ctx := context.Background()

	// Dry run: copies and plans, changes nothing.
	reps, err := RunRemote(ctx, src, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 2 || reps[0].State != "planned" || reps[0].Report == nil || reps[1].State != "failed" {
		t.Fatalf("dry run: %+v", reps)
	}
	if len(agent.ops) != 0 || len(reg.accts) != 0 {
		t.Fatalf("a dry run must not change anything: %v %v", agent.ops, reg.accts)
	}
	if reps[0].DomainBackup != "" || len(reps[0].SiteChecks) != 2 || !strings.Contains(reps[0].SiteChecks[1], "example.com:443:[2001:db8::8]") {
		t.Fatal("missing dry-run verification commands")
	}
	if len(reps[0].Notes) == 0 || !strings.Contains(reps[0].Notes[0], "/home/alice") {
		t.Fatalf("a home outside /home must be reported: %v", reps[0].Notes)
	}
	spooled := filepath.Join(opt.Incoming, "old-server-alice.tar.zst")
	if _, err := os.Stat(spooled); err != nil {
		t.Fatal("the copy must wait in the incoming folder:", err)
	}

	// Execute: reuses the copy, creates, imports and restores.
	fetches := strings.Count(strings.Join(s.commands(), "\n"), "pkgacct")
	lists := map[string][]string{}
	opt.SenderLists = func(_ context.Context, account string, allow, block []string) error {
		lists[account] = append(append(lists[account], allow...), block...)
		return nil
	}
	opt.Execute, opt.Accounts = true, []string{"alice"}
	reps, err = RunRemote(ctx, src, opt)
	if err != nil {
		t.Fatal(err)
	}
	if reps[0].State != "migrated" || reps[0].BackupID == "" {
		t.Fatalf("execute: %+v", reps[0])
	}
	if strings.Count(strings.Join(s.commands(), "\n"), "pkgacct") != fetches {
		t.Fatal("execute after a dry run must reuse the copy")
	}
	ops := agent.opsFor("alice")
	if ops[0] != "create-account" || ops[len(ops)-2] != "import-backup-file" || ops[len(ops)-1] != "start-restore" {
		t.Fatalf("operations: %v", ops)
	}
	if agent.opsFor("")[0] != "create-snapshot" {
		t.Fatalf("a safety snapshot comes first: %v", agent.ops)
	}
	acct := reg.accts["alice"]
	original := reps[0].DomainBackup
	data, err := os.ReadFile(original)
	if err != nil || !bytes.Contains(data, []byte("192.0.2.10")) || bytes.Contains(data, []byte(sha512Hash)) || acct.DNSZones != `["example.com"]` {
		t.Fatalf("invalid source zone backup or registration: %v, %s", err, acct.DNSZones)
	}
	if acct.Gen != agent.last["alice"] || acct.Domain != "example.com" || acct.Owner != "root" {
		t.Fatalf("panel and agent must agree on the account: %+v vs gen %d", acct, agent.last["alice"])
	}

	// Running again does nothing; the final sync copies and restores again.
	reps, _ = RunRemote(ctx, src, opt)
	if reps[0].State != "skipped" {
		t.Fatalf("second run: %+v", reps[0])
	}
	before := len(agent.opsFor("alice"))
	opt.Resync = true
	reps, err = RunRemote(ctx, src, opt)
	if err != nil {
		t.Fatal(err)
	}
	if reps[0].State != "synced" {
		t.Fatalf("resync: %+v", reps[0])
	}
	if reps[0].DomainBackup != original {
		t.Fatal("identical zones should reuse their original backup")
	}
	if got := agent.opsFor("alice")[before:]; strings.Join(got, ",") != "import-backup-file,start-restore" {
		t.Fatalf("resync must only import and restore: %v", got)
	}
	if strings.Join(lists["alice"], ",") != "@partner.example,spammer@bad.example" {
		t.Fatalf("SpamAssassin lists must be carried over once: %v", lists)
	}
	if reg.accts["alice"].Gen != agent.last["alice"] {
		t.Fatal("generations drifted apart after the resync")
	}
	if n := strings.Count(strings.Join(agent.opsFor(""), ","), "create-snapshot"); n != 1 {
		t.Fatalf("one snapshot per run that creates accounts, got %d", n)
	}
}

func TestExistingAccountIsNeverOverwritten(t *testing.T) {
	s := newFakeCPanel(t)
	agent := &fakeAgent{last: map[string]int64{}, imported: map[string]string{}}
	reg := &fakeRegistry{accts: map[string]panelauth.ManagedAccount{"bob": {Account: "bob", Owner: "root", Gen: 7}}}
	opt := options(t, agent, reg)
	opt.Execute, opt.Accounts = true, []string{"bob"}
	reps, err := RunRemote(context.Background(), &CPanel{SSH: s.dial(t)}, opt)
	if err != nil {
		t.Fatal(err)
	}
	if reps[0].State != "held" || !strings.Contains(reps[0].Error, "already exists") || len(agent.ops) != 0 || reg.accts["bob"].Gen != 7 {
		t.Fatalf("existing account: %+v ops=%v", reps[0], agent.ops)
	}
	// The dry run already reports it.
	opt.Execute = false
	if reps, _ = RunRemote(context.Background(), &CPanel{SSH: s.dial(t)}, opt); reps[0].State != "held" {
		t.Fatalf("dry run must show the conflict: %+v", reps[0])
	}
}

func TestLocalImportKeepsTheOriginal(t *testing.T) {
	cp, _ := cpanelAccount(t, "carol", "carol.example")
	dir := t.TempDir()
	src := filepath.Join(dir, "cpmove-carol.tar.gz")
	os.WriteFile(src, cp, 0o600)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not a backup"), 0o600)
	agent := &fakeAgent{last: map[string]int64{}, imported: map[string]string{}}
	reg := &fakeRegistry{accts: map[string]panelauth.ManagedAccount{}}
	opt := options(t, agent, reg)
	opt.RunID = "local"
	reps, err := RunLocal(context.Background(), dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 1 || reps[0].Account != "carol" || reps[0].State != "planned" {
		t.Fatalf("local: %+v", reps)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatal("the original backup must stay where it was")
	}
	if _, err := os.Stat(filepath.Join(opt.Incoming, "local-carol.tar.gz")); err != nil {
		t.Fatal(err)
	}
	opt.Execute = true
	if reps, _ = RunLocal(context.Background(), dir, opt); reps[0].State != "migrated" {
		t.Fatalf("local execute: %+v", reps[0])
	}
}

// The settings of an CocoPanel backup are put back when the files are there,
// once: a later sync keeps what changed on this server.
func TestSettingsFollowTheirFiles(t *testing.T) {
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, "apps", "api"), 0o755)
	_ = os.WriteFile(filepath.Join(home, "apps", "api", "main.rs"), []byte("fn main() {}"), 0o644)
	b := &acctbackup.Bundle{Account: "erin", Owner: "root", PrimaryDomain: "erin.example", Shell: "sftp",
		PasswordHash: "$6$saltsalt$" + strings.Repeat("a", 86),
		Domains:      []acctbackup.Domain{{Name: "erin.example", Kind: "main", DocrootRel: "public_html"}},
		Settings: acctbackup.Settings{Apps: []acctbackup.App{{Name: "api", Kind: "rust", Root: "apps/api", Startup: "api", Domain: "erin.example", Path: "/", Env: map[string]string{"KEY": "k-123"}, Enabled: true},
			{Name: "cache", Kind: "container", Root: "apps/cache", Path: "/", Image: "redis:8", Enabled: true}},
			GitRepos: []acctbackup.GitRepo{{Path: "repos/site"}}}}
	dir := t.TempDir()
	var arc bytes.Buffer
	if _, err := acctbackup.Write(&arc, acctbackup.WriteOptions{Product: acctbackup.ProductNative, Bundle: b, HomeDir: home}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "erin-backup.tar.zst"), arc.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := &fakeAgent{last: map[string]int64{}, imported: map[string]string{}}
	reg := &fakeRegistry{accts: map[string]panelauth.ManagedAccount{}}
	opt := options(t, agent, reg)
	opt.RunID, opt.Execute = "local", true
	var calls []string
	var fail error
	opt.Settings = func(_ context.Context, account string, set acctbackup.Settings) ([]string, error) {
		apps := set.Apps
		ops := agent.opsFor(account)
		// Containers come before the files that may belong to their users.
		if len(apps) == 1 && apps[0].Name == "cache" && len(set.GitRepos) == 0 {
			calls = append(calls, fmt.Sprintf("cache:%d", strings.Count(strings.Join(ops, " "), "start-restore")))
			return nil, fail
		}
		if len(set.GitRepos) != 1 || len(apps) != 2 {
			t.Errorf("settings: %+v", set)
		}
		if ops[len(ops)-1] != "start-restore" {
			t.Errorf("before the files: %v", ops)
		}
		calls = append(calls, account+":"+apps[0].Name+":"+apps[0].Env["KEY"])
		return []string{"app " + apps[0].Name + ": set up as before"}, fail
	}
	var images []string
	opt.Images = func(_ context.Context, account string, apps []string) []string {
		images = append(images, account+":"+strings.Join(apps, ","))
		return []string{"app cache: its images were fetched, and it runs with them"}
	}
	fail = errors.New("the agent did not answer")
	reps, err := RunLocal(context.Background(), dir, opt)
	if err != nil || reps[0].State != "migrated" || len(reps[0].Report.Apps) != 2 {
		t.Fatalf("%+v %v", reps, err)
	}
	if notes := strings.Join(reps[0].Notes, "\n"); !strings.Contains(notes, "the next sync tries again: the agent did not answer") {
		t.Fatalf("notes: %s", notes)
	}
	if all, _ := json.Marshal(reps); strings.Contains(string(all), "k-123") {
		t.Fatal("an app's variables in the report")
	}
	if len(images) != 0 {
		t.Fatalf("images before the settings: %v", images)
	}
	fail, opt.Resync = nil, true
	for i := range 2 {
		if reps, err = RunLocal(context.Background(), dir, opt); err != nil || reps[0].State != "synced" {
			t.Fatalf("sync: %+v %v", reps, err)
		}
		if got := strings.Contains(strings.Join(reps[0].Notes, "\n"), "app cache: its images were fetched"); got != (i == 0) {
			t.Fatalf("sync %d: %v", i, reps[0].Notes)
		}
	}
	if strings.Join(calls, " ") != "cache:0 erin:api:k-123 cache:1 erin:api:k-123" {
		t.Fatalf("once more after the failure, then no more: %v", calls)
	}
	if strings.Join(images, " ") != "erin:api,cache" {
		t.Fatalf("images: %v", images)
	}
	if raw, _ := os.ReadFile(opt.statePath("erin")); len(raw) == 0 || strings.Contains(string(raw), "k-123") {
		t.Fatalf("the progress file keeps what it no longer needs: %s", raw)
	}
}

func TestRunsWithTheSameIDDoNotOverlap(t *testing.T) {
	opt := Options{Incoming: t.TempDir(), StateDir: t.TempDir(), RunID: "r1"}
	if err := opt.check(); err != nil {
		t.Fatal(err)
	}
	unlock, err := opt.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opt.lock(); err == nil {
		t.Fatal("a second run with the same ID must be refused")
	}
	unlock()
	for _, bad := range []string{"", "Upper", "../x", strings.Repeat("a", 40)} {
		o := Options{Incoming: opt.Incoming, StateDir: opt.StateDir, RunID: bad}
		if o.check() == nil {
			t.Fatalf("run ID %q accepted", bad)
		}
	}
}
